package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMissingImage(t *testing.T) {
	rt := runtimePaths{data: t.TempDir()}
	in := startRequest{Profile: "probe", NetworkPolicy: "offline"}
	if err := os.WriteFile(filepath.Join(rt.data, "agent.nfs"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.plan(in); err == nil || !strings.Contains(err.Error(), "agent.nfs") ||
		!strings.Contains(err.Error(), "setup-agents") || strings.Contains(err.Error(), rt.data) {
		t.Fatalf("expected setup guidance without host paths, got %v", err)
	}
}

func TestClaudeMount(t *testing.T) {
	dir := t.TempDir()
	rt := runtimePaths{data: dir, config: filepath.Join(dir, "config.toml")}
	for name, data := range map[string]string{"config.toml": "[network.claude]\nagent='claude'\n", "agent.nfs": "fixture"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	in := startRequest{Profile: "claude", NetworkPolicy: "claude"}
	if p, err := rt.plan(in); err != nil || len(p.exports) != 0 {
		t.Fatalf("in-image Claude: %v %v", p.exports, err)
	}
	bin := filepath.Join(dir, "claude-linux")
	if err := os.Mkdir(bin, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "claude"), []byte("fixture"), 0700); err != nil {
		t.Fatal(err)
	}
	if p, err := rt.plan(in); err != nil || len(p.exports) != 2 || p.exports[0] != "--mount" || p.exports[1] != bin+":/opt/claude:ro" {
		t.Fatalf("external Claude: %v %v", p.exports, err)
	}
	if p, err := rt.plan(startRequest{Profile: "probe", NetworkPolicy: "offline"}); err != nil || len(p.exports) != 0 {
		t.Fatalf("probe received a mount: %v %v", p.exports, err)
	}
}

func TestTools(t *testing.T) {
	for _, schema := range []object{
		{"type": "object", "properties": object{"x": object{"$ref": "file:///tmp/test"}}},
		{"type": "object", "allOf": []any{object{"$dynamicRef": "https://example.org"}}},
		{"type": "object", "required": "bad"},
	} {
		if _, err := compileTools([]definition{{Name: "ask", InputSchema: schema}}); err == nil {
			t.Fatal("accepted", schema)
		}
	}
}

func TestRefresh(t *testing.T) {
	base := t.TempDir()
	t.Setenv("BORDERGUARD_AGENTS_DIR", base)
	dir := filepath.Join(base, "codex")
	login := filepath.Join(dir, "auth.json")
	cli := filepath.Join(base, "cli")
	t.Setenv("NANOAGENT_CODEX", cli)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Mkdir(dir, 0700))
	must(os.WriteFile(login, []byte("{}"), 0600))
	must(refresh(t.Context()))
	must(os.Chtimes(login, time.Unix(0, 0), time.Unix(0, 0)))
	must(os.WriteFile(cli, []byte(`#!/bin/sh
set -eu
read -r init
echo '{"id":1,"result":{}}'
read -r ready
read -r request
case "$request" in *account/read*refreshToken*true*) ;; *) exit 1;; esac
touch "$CODEX_HOME/auth.json"
echo '{"id":2,"result":{"account":{}}}'
`), 0700))
	must(refresh(t.Context()))
}

func TestLifecycle(t *testing.T) {
	if os.Getenv("NANOAGENT_INTEGRATION") == "" {
		t.Skip("requires just setup-agents")
	}
	exe, err := filepath.Abs("../../build/bin/nanoagent")
	if err != nil {
		t.Fatal(err)
	}
	rt := paths(exe, "")
	rt.config = ""
	rt.replyTimeout = time.Second
	rt.lifetime = 3 * time.Second
	h := newHost(t.Context(), rt)
	defer h.close()
	in := startRequest{Profile: "probe", NetworkPolicy: "offline", Task: "Timeout?", Mounts: []mount{},
		Tools: []definition{{Name: "ask", InputSchema: object{"type": "object"}}}}
	start := func() string {
		t.Helper()
		result, err := h.start(t.Context(), in)
		if err != nil {
			t.Fatal(err)
		}
		return result["agent_id"].(string)
	}
	event := func(kind string) object {
		t.Helper()
		e, err := h.wait(t.Context(), WAIT_SECONDS*time.Second)
		if err != nil || e["type"] != kind {
			t.Fatal(kind, e, err)
		}
		return e
	}
	id := start()
	pending := event("tool_call")
	if event("message")["is_error"] != true {
		t.Fatal("expected timeout")
	}
	if _, err := h.respond(context.Background(), response{AgentID: id, CallID: pending["call_id"].(string), Result: "late"}); err == nil {
		t.Fatal("accepted late response")
	}
	if event("failed")["text"] != "VM lifetime expired" {
		t.Fatal("expected expiry")
	}
	if _, err := h.send(id, "after timeout"); err == nil {
		t.Fatal("accepted send after expiry")
	}
	h.cancel(id)
	driver, _, _ := strings.Cut(bridge, `if __name__ == "__main__":`)
	h.rt.driver = driver + "rpc('list')\nrpc('next')\nsys.exit(42)\n"
	in.Tools = []definition{}
	id = start()
	e := event("exited")
	if e["status"] != 42 || e["agent_id"] != id {
		t.Fatal(e)
	}
}
