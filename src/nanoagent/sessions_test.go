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
	for _, model := range []string{"--version", "foo bar", "foo\x00bar"} {
		if _, err := rt.plan(startRequest{Profile: "claude", NetworkPolicy: "claude", Model: model}); err == nil {
			t.Fatalf("accepted invalid model %q", model)
		}
	}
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

func TestOverlayNames(t *testing.T) {
	base := t.TempDir()
	t.Setenv("XDG_DATA_HOME", base)
	dir, err := overlayRoot("")
	if err != nil || dir != filepath.Join(base, "nanoagent/overlays") {
		t.Fatal(dir, err)
	}
	rt := runtimePaths{overlays: dir}
	in := startRequest{Profile: "probe"}
	name, err := newHost(t.Context(), rt).reserveName(in)
	if err != nil || name != "probe-1" {
		t.Fatal(name, err)
	}
	other := newHost(t.Context(), rt)
	if _, err := other.reserveName(startRequest{Name: &name}); err == nil {
		t.Fatal("reused existing state")
	}
	if next, err := other.reserveName(in); err != nil || next != "probe-2" {
		t.Fatal(next, err)
	}
}

func TestCancelledWaitPreservesMessage(t *testing.T) {
	h := newHost(t.Context(), runtimePaths{})
	a := &session{host: h, ctx: t.Context(), events: make(chan object, BACKLOG)}
	h.sessions = []*session{a}
	a.emit(t.Context(), object{"type": "message", "text": "ready"})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := h.wait(ctx, time.Second); err != context.Canceled {
		t.Fatal(err)
	}
	if e, err := h.wait(t.Context(), time.Second); err != nil || e["text"] != "ready" {
		t.Fatal(e, err)
	}
}

func TestFullMailboxDoesNotAcknowledgeDroppedMessage(t *testing.T) {
	h := newHost(t.Context(), runtimePaths{})
	a := &session{host: h, ctx: t.Context(), events: make(chan object, BACKLOG)}
	for range BACKLOG {
		a.emit(t.Context(), object{"type": "message"})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	text := "undelivered"
	if a.dispatch(ctx, request{Op: "message", Text: &text}) != nil {
		t.Fatal("acknowledged an undelivered turn")
	}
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
	rt.overlays = t.TempDir()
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
	h.rt.driver = driver + `
mount_root([])
assert not os.path.exists('/nano-state')
with open('/etc/agent-test', 'w') as f:
    f.write('retained')
rpc('list')
rpc('next')
sys.exit(42)
`
	in.Tools = []definition{}
	id = start()
	e := event("exited")
	if e["status"] != 42 || e["agent_id"] != id {
		t.Fatal(e)
	}
	data, err := os.ReadFile(filepath.Join(rt.overlays, e["name"].(string), "upper/etc/agent-test"))
	if err != nil || string(data) != "retained" {
		t.Fatal(string(data), err)
	}
}

func TestBedrockPolicy(t *testing.T) {
	dir := t.TempDir()
	rt := runtimePaths{data: dir, config: filepath.Join(dir, "config.toml")}
	if err := os.WriteFile(filepath.Join(dir, "agent.nfs"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	const model = "us.anthropic.claude-sonnet-4-5-20250929-v1:0"
	for _, tc := range []struct {
		profile, region, model string
		valid                  bool
	}{
		{"claude", "us-east-1", model, true},
		{"claude", "us-east-1.example.org", model, false},
		{"claude", "us-east-1", "", false},
		{"codex", "us-east-1", model, false},
	} {
		config := "[network.work]\nagent='" + tc.profile + "'\nbedrock={region='" + tc.region + "',model='" + tc.model + "'}\n"
		if err := os.WriteFile(rt.config, []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
		p, err := rt.plan(startRequest{Profile: tc.profile, NetworkPolicy: "work"})
		if tc.valid {
			if _, err := rt.plan(startRequest{Profile: tc.profile, NetworkPolicy: "work", Model: "opus"}); err == nil {
				t.Fatal("overrode pinned Bedrock model")
			}
		}
		if (err == nil) != tc.valid || tc.valid && (!p.bedrock || strings.Join(p.options, " ") != "--bedrock us-east-1:"+model) {
			t.Fatalf("%+v: %v %v", tc, p.options, err)
		}
	}
}

func TestBuiltinBedrock(t *testing.T) {
	rt := runtimePaths{data: t.TempDir()}
	if err := os.WriteFile(filepath.Join(rt.data, "agent.nfs"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	in := startRequest{Profile: "claude", NetworkPolicy: "bedrock", Model: "us.anthropic.claude-sonnet-4-6"}
	check := func(want bool) {
		t.Helper()
		caps, err := rt.capabilities()
		if err != nil {
			t.Fatal(err)
		}
		available := caps["network"].(map[string]string)["bedrock"] == "claude"
		p, err := rt.plan(in)
		if available != want || (err == nil) != want {
			t.Fatalf("available=%v plan=%v want=%v", available, err, want)
		}
		if want && (!p.bedrock || p.model != "" || strings.Join(p.options, " ") != "--bedrock auto:"+in.Model) {
			t.Fatalf("unexpected launch %+v", p)
		}
	}
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_BEARER_TOKEN_BEDROCK", "ignored")
	check(false)
	t.Setenv("AWS_PROFILE", "work")
	check(true)
	for _, model := range []string{"", "opus", "us.anthropic.claude-x/bad"} {
		bad := in
		bad.Model = model
		if _, err := rt.plan(bad); err == nil {
			t.Fatalf("accepted model %q", model)
		}
	}
	rt.upstream = "fixture"
	check(false)
	rt.upstream = ""
	rt.config = filepath.Join(rt.data, "config.toml")
	for _, config := range []string{
		"[network.work]\nagent='claude'\nbedrock={region='us-east-1',model='anthropic.claude-pinned'}",
		"[network.bedrock]\nagent='codex'",
	} {
		if err := os.WriteFile(rt.config, []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
		check(false)
	}
}
