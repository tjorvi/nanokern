package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// Never read login material here. The official CLI owns the dedicated file.
func refresh(ctx context.Context) error {
	base := os.Getenv("BORDERGUARD_AGENTS_DIR")
	if base == "" {
		config := os.Getenv("XDG_CONFIG_HOME")
		if config == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			config = filepath.Join(home, ".config")
		}
		base = filepath.Join(config, "borderguard/agents")
	}
	dir, err := filepath.Abs(filepath.Join(base, "codex"))
	if err != nil {
		return err
	}
	fresh := func() bool {
		info, err := os.Stat(filepath.Join(dir, "auth.json"))
		return err == nil && time.Since(info.ModTime()) < REFRESH_SECONDS*time.Second
	}
	if fresh() {
		return nil
	}
	lock, err := os.OpenFile(filepath.Join(dir, ".nanoagent-refresh"), os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	if fresh() {
		return nil
	}
	if _, err = os.Stat(filepath.Join(dir, "auth.json")); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "nanoagent-login-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	cli := os.Getenv("NANOAGENT_CODEX")
	if cli == "" {
		cli = "codex"
	}
	cmd := exec.CommandContext(ctx, cli, "app-server", "-c", `cli_auth_credentials_store="file"`)
	cmd.Dir = tmp
	cmd.Env = append(os.Environ(), "CODEX_HOME="+dir)
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	defer out.Close()
	if err = cmd.Start(); err != nil {
		return err
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	scanner := bufio.NewScanner(out)
	scanner.Buffer(nil, FRAME_BYTES)
	rpc := func(method string, params object, id int) (object, error) {
		req := object{"method": method, "params": params}
		if id != 0 {
			req["id"] = id
		}
		if err := json.NewEncoder(in).Encode(req); err != nil || id == 0 {
			return nil, err
		}
		for scanner.Scan() {
			var reply struct {
				ID     int
				Result object
			}
			if json.Unmarshal(scanner.Bytes(), &reply) == nil && reply.ID == id {
				if reply.Result == nil {
					break
				}
				return reply.Result, nil
			}
		}
		return nil, errors.New("Codex login service failed")
	}
	if _, err = rpc("initialize", object{"clientInfo": object{"name": "nanoagent", "version": "0.1.1"}}, 1); err != nil {
		return err
	}
	if _, err = rpc("initialized", object{}, 0); err != nil {
		return err
	}
	result, err := rpc("account/read", object{"refreshToken": true}, 2)
	if err != nil || result["account"] == nil || !fresh() {
		return errors.New("refresh the dedicated host Codex login")
	}
	return nil
}
