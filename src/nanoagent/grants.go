package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/oauth2"
)

// Keep the same paths and JSON formats as Borderguard. Never use the
// interactive Codex home as the dedicated broker store.
func grantDir(name string) (string, error) {
	base := os.Getenv("BORDERGUARD_AGENTS_DIR")
	if base == "" {
		config := os.Getenv("XDG_CONFIG_HOME")
		if config == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", err
			}
			config = filepath.Join(home, ".config")
		}
		base = filepath.Join(config, "borderguard", "agents")
	}
	dir, err := filepath.Abs(filepath.Join(base, name))
	if err != nil {
		return "", err
	}
	if name == "codex" {
		home, _ := os.UserHomeDir()
		for _, real := range []string{os.Getenv("CODEX_HOME"), filepath.Join(home, ".codex")} {
			if real == "" {
				continue
			}
			a, e1 := os.Stat(dir)
			b, e2 := os.Stat(real)
			if dir == filepath.Clean(real) || (e1 == nil && e2 == nil && os.SameFile(a, b)) {
				return "", errors.New("refusing to use interactive Codex home for broker credentials")
			}
		}
	}
	return dir, nil
}

func withGrant(dir string, fn func(string) error) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0022 != 0 {
		return errors.New("broker grant directory must be private and not a symlink")
	}
	lockName := ".lock"
	if filepath.Base(dir) == "codex" {
		lockName = ".nanoagent-refresh"
	}
	lock, err := os.OpenFile(filepath.Join(dir, lockName), os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("another login or refresh is in progress, retry shortly")
	}
	path := filepath.Join(dir, "auth.json")
	if fi, err := os.Lstat(path); err == nil && !fi.Mode().IsRegular() {
		return errors.New("expected a regular grant file")
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	return fn(path)
}

func saveGrant(path string, grant object) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".grant-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(grant)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

// Token metadata is only a refresh hint and a compatibility field. It
// confers no authority. Borderguard still gates every outbound request.
func tokenMetadata(token string) (int64, string) {
	_, rest, _ := strings.Cut(token, ".")
	payload, _, _ := strings.Cut(rest, ".")
	data, _ := base64.RawURLEncoding.DecodeString(payload)
	var claims struct {
		Exp  int64
		Auth struct {
			Account string `json:"chatgpt_account_id"`
		} `json:"https://api.openai.com/auth"`
	}
	if json.Unmarshal(data, &claims) != nil {
		return 0, ""
	}
	return claims.Exp, claims.Auth.Account
}

func (p provider) grant(t *oauth2.Token) object {
	now := time.Now().UTC()
	if p.name == "codex" {
		id, _ := t.Extra("id_token").(string)
		tokens := object{"access_token": t.AccessToken, "refresh_token": t.RefreshToken, "id_token": id}
		if _, a := tokenMetadata(id); a != "" {
			tokens["account_id"] = a
		}
		return object{"auth_mode": "chatgpt", "OPENAI_API_KEY": nil, "tokens": tokens, "last_refresh": now}
	}
	scope, _ := t.Extra("scope").(string)
	if scope == "" {
		scope = strings.Join(p.config.Scopes, " ")
	}
	expiry := t.Expiry
	if expiry.IsZero() {
		expiry = now.Add(CLAUDE_TTL_SECONDS * time.Second)
	}
	return object{"access_token": t.AccessToken, "refresh_token": t.RefreshToken, "expires_at": expiry.UnixMilli(), "scope": scope, "last_refresh": now}
}

func (p provider) login(ctx context.Context, force bool, open func(context.Context, string) error) error {
	dir, err := grantDir(p.name)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	return withGrant(dir, func(path string) error {
		if _, err := os.Stat(path); err == nil && !force {
			fmt.Fprintf(os.Stderr, "A %s grant already exists. To replace it, run nanoagent login %s --force\n", p.name, p.name)
			return nil
		}
		t, err := p.authorize(ctx, open)
		if err != nil {
			return err
		}
		if err = saveGrant(path, p.grant(t)); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Signed in for %s. Start a new nanoagent session to use this grant.\n", p.name)
		return nil
	})
}

// As in Borderguard's CodexBroker, serialize refresh token rotation across
// launches, rereading the grant under the lock. Claude refresh lives in Rust.

func (p provider) refreshCodex(ctx context.Context) error {
	dir, err := grantDir("codex")
	if err != nil {
		return err
	}
	return withGrant(dir, func(path string) error {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, FRAME_BYTES+1))
		var grant object
		if err != nil || len(data) > FRAME_BYTES || json.Unmarshal(data, &grant) != nil {
			return errors.New("invalid Codex grant")
		}
		tokens, _ := grant["tokens"].(object)
		access, _ := tokens["access_token"].(string)
		refresh, _ := tokens["refresh_token"].(string)
		if access == "" || refresh == "" {
			return errors.New("missing Codex grant")
		}
		if expiry, _ := tokenMetadata(access); expiry > time.Now().Unix()+REFRESH_EARLY_SECONDS {
			return nil
		}
		body, _ := json.Marshal(object{"client_id": p.config.ClientID, "grant_type": "refresh_token", "refresh_token": refresh})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.config.Endpoint.TokenURL, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := tokenClient().Do(req)
		if err != nil {
			return errors.New("cannot reach Codex token service")
		}
		defer resp.Body.Close()
		data, err = io.ReadAll(io.LimitReader(resp.Body, FRAME_BYTES+1))
		var reply object
		if resp.StatusCode != http.StatusOK || err != nil || len(data) > FRAME_BYTES || json.Unmarshal(data, &reply) != nil {
			return errors.New("Codex refresh failed")
		}
		if v, _ := reply["access_token"].(string); v == "" {
			return errors.New("Codex refresh returned no access token")
		}
		for _, key := range []string{"access_token", "refresh_token", "id_token"} {
			if v, _ := reply[key].(string); v != "" {
				tokens[key] = v
			}
		}
		grant["last_refresh"] = time.Now().UTC()
		return saveGrant(path, grant)
	})
}

// Return only host instructions, never filesystem or OAuth details, to MCP.
func checkGrant(ctx context.Context, name string) error {
	dir, err := grantDir(name)
	if err == nil {
		_, err = os.Stat(filepath.Join(dir, "auth.json"))
	}
	if err != nil {
		return fmt.Errorf("host grant unavailable, run nanoagent login %s", name)
	}
	if name == "codex" {
		p, _ := loginProvider(name)
		if err = p.refreshCodex(ctx); err != nil {
			return errors.New("Codex grant check failed, retry or run nanoagent login codex --force")
		}
	}
	return nil
}
