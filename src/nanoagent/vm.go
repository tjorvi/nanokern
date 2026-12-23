package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

type request struct {
	Op, Name  string
	Arguments object
	Text      *string
	IsError   bool `json:"is_error"`
	Mounts    []string
}

func (a *session) dispatch(ctx context.Context, r request) object {
	switch r.Op {
	case "list":
		a.boot.Do(func() { close(a.booted) })
		return object{"tools": a.definitions}
	case "next":
		select {
		case task, ok := <-a.inbox:
			if !ok {
				return object{"finish": true}
			}
			return object{"task": task}
		case <-time.After(WAIT_SECONDS * time.Second):
			return object{}
		case <-ctx.Done():
			return nil
		}
	case "call":
		return a.invoke(ctx, r.Name, r.Arguments)
	case "message":
		if r.Text == nil {
			return nil
		}
		if r.Mounts == nil {
			r.Mounts = []string{}
		}
		e := object{"type": "message", "text": *r.Text, "is_error": r.IsError, "mounts": r.Mounts}
		if checkSize(e) != nil {
			e = object{"type": "message", "text": "agent output too large", "is_error": true}
		}
		if !a.emit(ctx, e) {
			return nil
		}
		return object{}
	}
	return nil
}

// Borderguard half-closes each private connection after a single request.
func (a *session) handle(ctx context.Context, c net.Conn) {
	defer c.Close()
	ctx, cancel := context.WithTimeout(ctx, IO_SECONDS*time.Second)
	defer cancel()
	defer context.AfterFunc(ctx, func() { c.Close() })()
	data, err := io.ReadAll(io.LimitReader(c, FRAME_BYTES+1))
	var r request
	if err != nil || len(data) > FRAME_BYTES || json.Unmarshal(data, &r) != nil {
		return
	}
	result := a.dispatch(ctx, r)
	if result == nil {
		return
	}
	if data, err = json.Marshal(result); err == nil && len(data) <= FRAME_BYTES {
		c.Write(data)
	}
}

func (a *session) listen(ctx context.Context, l net.Listener) {
	var handlers sync.WaitGroup
	defer handlers.Wait()
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		handlers.Go(func() { a.handle(ctx, conn) })
	}
}

func (rt runtimePaths) run(a *session, p launch) object {
	failed := object{"type": "failed", "text": "VM failed to start"}
	dir, err := os.MkdirTemp("/tmp", "nanoagent-")
	if err != nil {
		return failed
	}
	defer os.RemoveAll(dir)
	guest := filepath.Join(dir, "guest")
	if os.Mkdir(guest, 0700) != nil || os.WriteFile(filepath.Join(guest, "bridge.py"), []byte(rt.driver), 0600) != nil {
		return failed
	}
	socket := filepath.Join(dir, "agent.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		return failed
	}
	ctx, stop := context.WithCancel(a.ctx)
	var listener sync.WaitGroup
	listener.Go(func() { a.listen(ctx, l) })
	defer func() { stop(); l.Close(); listener.Wait() }()

	state := filepath.Join(rt.overlays, a.name)
	for _, sub := range []string{"upper", "work"} {
		if os.Mkdir(filepath.Join(state, sub), 0700) != nil {
			return failed
		}
	}
	// Only host processes inherit these pipes. A guest message cannot impersonate a denial.
	// ExtraFiles[0] becomes runner fd 3 and ExtraFiles[1] becomes provider fd 4.
	var writers []*os.File
	for range []string{"runner", "provider"} {
		reader, writer, err := os.Pipe()
		if err != nil {
			return failed
		}
		defer reader.Close()
		defer writer.Close()
		writers = append(writers, writer)
		listener.Go(func() {
			dec := json.NewDecoder(reader)
			for {
				var event object
				if dec.Decode(&event) != nil {
					return
				}
				if (event["type"] == "access_denied" || event["type"] == "policy_error") && checkSize(event) == nil {
					a.emit(ctx, event)
				}
			}
		})
	}
	save := func(path string, value any) error {
		data, err := json.Marshal(value)
		if err != nil {
			return err
		}
		return os.WriteFile(path, data, 0600)
	}
	if save(dir+"/layers.json", p.restrictions) != nil {
		return failed
	}
	args := append(p.options, "--agent-layers", dir+"/layers.json", "--capture", "off", "--sessions", rt.data+"/agent-sessions", "--agent-socket", socket,
		"gateway", rt.runner, "--bundled", "--nanofs", p.image+":/:ro", "--guest-tmpfs", "/tmp", "--mount", state+":/nano-state:rw", "--mount", guest+":/opt/nanoagent:ro")
	if len(p.directories) > 0 {
		if save(dir+"/directories.json", p.directories) != nil {
			return failed
		}
		args = append(args, "--directory-policy", dir+"/directories.json", "--directory-events", "3")
	}
	args = append(args, p.exports...)
	args = append(args, "@gateway", "--", "HOME=/root", "IS_SANDBOX=1")
	if p.model != "" {
		args = append(args, "NANOAGENT_MODEL="+p.model)
	}
	args = append(args, "/usr/bin/python3", "/linux/service/guest.py", "/usr/bin/python3", "/opt/nanoagent/bridge.py", p.profile)
	cmd := exec.Command(rt.provider, append(args, p.targets...)...)
	cmd.ExtraFiles = writers
	cmd.Dir = filepath.Dir(rt.runner)
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if ctx.Err() != nil || cmd.Start() != nil {
		return failed
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	timer := time.NewTimer(rt.lifetime)
	defer timer.Stop()
	select {
	case <-done:
	case <-ctx.Done():
	case <-timer.C:
		failed["text"] = "VM lifetime expired"
	}
	// The provider and its runner must both die before removing the mount.
	syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	<-done
	if cmd.ProcessState.Exited() {
		return object{"type": "exited", "status": cmd.ProcessState.ExitCode()}
	}
	return failed
}
