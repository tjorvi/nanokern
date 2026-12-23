package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Only the writable store holds trusted, derived NanoFS and executable data.
// Read-only sources supply digest-verified OCI blobs, never host programs.
type imageCache struct {
	assets, root string
	args         []string
	offline      bool
	gate         chan struct{}
}

func (rt *runtimePaths) configureCache(store string, sources []string, offline bool) error {
	if store == "" && len(sources) == 0 {
		// Preserve existing development images and intentional v0.1.5 installs.
		if _, err := os.Lstat(filepath.Join(rt.data, "agent.nfs")); !os.IsNotExist(err) {
			return nil
		}
	}
	defaultStore := os.Getenv("XDG_DATA_HOME")
	if defaultStore == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		defaultStore = filepath.Join(home, ".local", "share")
	}
	defaultStore = filepath.Join(defaultStore, "nanostore")
	if store == "" || store == "default" {
		store = defaultStore
	}
	store, err := filepath.Abs(store)
	if err != nil || strings.Contains(store, ":") {
		return errors.New("invalid OCI store path")
	}
	prefix := filepath.Dir(rt.runner)
	if layout == "installed" {
		prefix = filepath.Join(filepath.Dir(prefix), "share", "nanokern")
	}
	assets := filepath.Join(prefix, "runtime")
	keyBytes, err := os.ReadFile(filepath.Join(assets, "key"))
	if err != nil {
		return errors.New("missing nanoagent runtime assets; rebuild or reinstall the package")
	}
	key := strings.TrimSpace(string(keyBytes))
	if _, err := hex.DecodeString(key); err != nil || key == "" {
		return errors.New("invalid runtime cache key")
	}
	c := &imageCache{assets: assets, root: filepath.Join(store, ".nanoagent", key), offline: offline, gate: make(chan struct{}, 1)}
	for _, source := range sources {
		if source == "default" {
			source = defaultStore
		}
		c.args = append(c.args, "--from", source)
	}
	c.args = append(c.args, "--store", store)
	if offline {
		c.args = append(c.args, "--no-pull")
	}
	rt.cache = c
	return nil
}

func validEntry(dir string, files []string) bool {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return false
	}
	for _, file := range files {
		info, err := os.Lstat(filepath.Join(dir, file))
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || file != "agent.nfs" && info.Mode().Perm()&0111 == 0 {
			return false
		}
	}
	return true
}

func (rt runtimePaths) ensure(ctx context.Context, profile string) error {
	if profile != "probe" && profile != "claude" && profile != "codex" {
		return errors.New("expected probe, claude or codex")
	}
	c := rt.cache
	if c == nil {
		_, err := rt.guestFiles(launch{profile: profile})
		return err
	}
	select {
	case c.gate <- struct{}{}:
		defer func() { <-c.gate }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := rt.materialize(ctx, "probe", []string{"agent.nfs"}); err != nil {
		return err
	}
	switch profile {
	case "claude":
		return rt.materialize(ctx, profile, []string{"claude"})
	case "codex":
		return rt.materialize(ctx, profile, []string{"codex", "codex-code-mode-host"})
	}
	return nil
}

type downloadFailure struct{ profile, reason string }

func (e *downloadFailure) Error() string {
	return fmt.Sprintf("%s download from registry.npmjs.org failed (%s)", e.profile, e.reason)
}

func (rt runtimePaths) materialize(ctx context.Context, profile string, files []string) error {
	for attempt := 0; ; attempt++ {
		err := rt.prepareOnce(ctx, profile, files)
		var failure *downloadFailure
		if !errors.As(err, &failure) || attempt >= CLI_RETRIES {
			return err
		}
		delay := time.Second << attempt
		fmt.Fprintf(os.Stderr, "%v, retrying in %s\n", failure, delay)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
}

func (rt runtimePaths) prepareOnce(ctx context.Context, profile string, files []string) error {
	c := rt.cache
	dest := filepath.Join(c.root, profile)
	if validEntry(dest, files) {
		return nil
	}
	if c.offline && profile != "probe" {
		return fmt.Errorf("%s is not cached (--no-pull)", profile)
	}
	if err := os.MkdirAll(c.root, 0700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(c.root, ".pull-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	args := []string{profile, tmp, rt.runner, rt.provider, filepath.Join(c.root, "probe", "agent.nfs")}
	cmd := exec.CommandContext(ctx, filepath.Join(c.assets, "materialize"), append(args, c.args...)...)
	// Reserve stdout for MCP framing, including during an automatic pull.
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if c.offline {
			return errors.New("base image unavailable locally (--no-pull)")
		}
		// Retry only a known transient error from the installer. Never
		// follow guest links or forward arbitrary output to an MCP caller.
		if profile != "probe" {
			for code, reason := range map[string]string{
				"transport":   "HTTP 502, Borderguard could not reach npm",
				"gateway":     "HTTP 502, nanogate could not get a provider response",
				"interrupted": "connection interrupted",
				"500":         "upstream HTTP 500", "502": "upstream HTTP 502",
				"503": "upstream HTTP 503", "504": "upstream HTTP 504",
			} {
				if fi, e := os.Lstat(filepath.Join(tmp, "result", ".retry-"+code)); e == nil && fi.Mode().IsRegular() {
					return &downloadFailure{profile, reason}
				}
			}
		}
		return fmt.Errorf("could not prepare %s image: %w", profile, err)
	}
	result := filepath.Join(tmp, "result")
	if !validEntry(result, files) {
		return fmt.Errorf("incomplete %s image", profile)
	}
	// Independent MCP processes can finish the same pull concurrently.
	if err := os.Rename(result, dest); err != nil && !validEntry(dest, files) {
		return err
	}
	return nil
}
