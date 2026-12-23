package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// Run after just bundle nanoagent with NANOAGENT_PULL_FIXTURE pointing
// to a store containing the pinned base. All CLI traffic stays on loopback.
func TestInstallerFailures(t *testing.T) {
	fixture := os.Getenv("NANOAGENT_PULL_FIXTURE")
	if fixture == "" {
		t.Skip("requires a local OCI base and Apple silicon")
	}
	exe, err := filepath.Abs("../../build/bin/nanoagent")
	if err != nil {
		t.Fatal(err)
	}
	rt := paths(exe, "")
	root := t.TempDir()
	if err := rt.configureCache(root, []string{fixture}, true); err != nil {
		t.Fatal(err)
	}
	if err := rt.ensure(t.Context(), "probe"); err != nil {
		t.Fatal(err)
	}
	rt.cache.offline = false
	rt.cache.args = nil
	t.Setenv("REAL_PROVIDER", rt.provider)
	rt.provider = filepath.Join(root, "test-provider")
	if err := os.WriteFile(rt.provider, []byte(`#!/bin/sh
exec "$REAL_PROVIDER" --stand-in "$TEST_ORIGIN" "$@"
`), 0700); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name       string
		status     int
		body, want string
		tries      int32
	}{
		{"registry", 502, "upstream unavailable", "upstream HTTP 502", CLI_RETRIES + 1},
		{"broker", 502, `{"reason_code":"upstream_transport_failed"}`, "Borderguard could not reach npm", CLI_RETRIES + 1},
		{"gateway", 502, "nano gateway: the provider gave no answer", "nanogate could not get a provider response", CLI_RETRIES + 1},
		{"denied", 403, "no access", "could not prepare", 1},
		{"integrity", 200, "not the expected tarball", "could not prepare", 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || !strings.HasPrefix(r.URL.Path, "/@openai/codex/-/") {
					t.Error("wrong package request")
				}
				requests.Add(1)
				w.WriteHeader(test.status)
				fmt.Fprint(w, test.body)
			}))
			defer server.Close()
			t.Setenv("TEST_ORIGIN", server.Listener.Addr().String())
			err := rt.ensure(t.Context(), "codex")
			if err == nil || !strings.Contains(err.Error(), test.want) || requests.Load() != test.tries {
				t.Fatalf("got %v after %d requests", err, requests.Load())
			}
			entries, err := os.ReadDir(rt.cache.root)
			if err != nil || len(entries) != 1 || entries[0].Name() != "probe" {
				t.Fatal("failed pull left partial cache entry")
			}
		})
	}
}
