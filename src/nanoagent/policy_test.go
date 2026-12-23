package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T) (runtimePaths, string) {
	t.Helper()
	exe, _ := filepath.Abs("../../build/bin/nanoagent")
	rt := paths(exe, "")
	rt.overlays = t.TempDir()
	rt.config = filepath.Join(t.TempDir(), "policy.json")
	root := t.TempDir()
	dir := filepath.Join(root, "child")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := object{"filesystem": object{"jobs": rootPolicy{Path: root, Rules: []rule{
		{Pattern: "**", Allow: []string{"create", "delete"}},
		{Pattern: "child/secret*", Deny: []string{"see"}},
		{Pattern: "**/fixed", Deny: []string{"write"}},
	}}}}
	data, _ := json.Marshal(cfg)
	if err := os.WriteFile(rt.config, data, 0600); err != nil {
		t.Fatal(err)
	}
	return rt, dir
}

func TestMountBoundary(t *testing.T) {
	rt, _ := fixture(t)
	cfg, err := rt.settings()
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"../outside", "/tmp", "child//x", "child/.", "child/../child"} {
		var p launch
		if p.mount(cfg, mount{Source: "jobs", Path: path, Target: "/work/test"}) == nil {
			t.Fatal(path)
		}
	}
	for _, bad := range []rule{{Pattern: "**", Allow: []string{"update"}}, {Pattern: "/a", Deny: []string{"see"}}, {Pattern: "a**", Allow: []string{"see"}}} {
		if validRules([]rule{bad}) {
			t.Fatal(bad)
		}
	}
}

func TestLayeredWorkspace(t *testing.T) {
	if os.Getenv("NANOAGENT_INTEGRATION") == "" {
		t.Skip("requires bundled runner")
	}
	rt, dir := fixture(t)
	for _, name := range []string{"secret.txt", "fixed", "note"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("original"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	driver, _, _ := strings.Cut(bridge, `if __name__ == "__main__":`)
	rt.driver = driver + `
mount_root(sys.argv[2:])
rpc("list")
entries = os.listdir("/")
assert len(entries) == len(set(entries)), entries
assert "task" not in os.listdir("/proc/thread-self")
for name in ("live", "copy", "scratch"):
    path = "/work/" + name
    assert os.path.isdir(path) and not os.path.islink(path)
    assert not os.path.lexists("/mnt/" + name)
os.chdir("/work/live")
assert "secret.txt" not in os.listdir(".")
assert open("note").read() == "original"
for name, mode in [("secret.txt","r"), ("SECRET.txt","r"), ("fixed","w"), ("note","w")]:
    try:
        open(name,mode)
    except OSError:
        pass
    else:
        raise AssertionError(name)
with open("made","w") as out:
    out.write("created")
try:
    os.unlink("note")
except OSError:
    pass
else:
    raise AssertionError("deleted")
assert open("/work/copy/note").read() == "original"
with open("/work/copy/note","w") as out:
    out.write("private")
assert open("/work/copy/note").read()=="private"
assert sorted(os.listdir("/work/copy")) == ["fixed", "made", "note"]
with open("/work/scratch/test","w") as out:
    out.write("temporary")
rpc("message",text="ok")
`
	mode := "rw"
	in := startRequest{Profile: "probe", NetworkPolicy: "offline", Tools: []definition{}, Mounts: []mount{
		{Source: "jobs", Path: "child", Mode: &mode, Target: "/work/live", Rules: []rule{{Pattern: "**", Allow: []string{"create"}}, {Pattern: "note", Deny: []string{"write"}}}},
		{Source: "jobs", Path: "child", Type: "overlay", Target: "/work/copy"},
		{Type: "tmpfs", Target: "/work/scratch"},
	}}
	h := newHost(t.Context(), rt)
	defer h.close()
	if _, err := h.start(t.Context(), in); err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	for {
		event, err := h.wait(t.Context(), WAIT_SECONDS*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Log(event)
		if event["type"] == "message" && event["text"] == "ok" {
			break
		}
		if event["type"] != "access_denied" {
			t.Fatal(event)
		}
		seen[event["path"].(string)] = event["denied_by"].([]any)[0].(string)
	}
	if seen["/work/live/fixed"] != "host" || seen["/work/live/note"] != "session" || seen["/work/live/secret.txt"] != "host" {
		t.Fatal(seen)
	}
	for name, want := range map[string]string{"note": "original", "fixed": "original", "made": "created"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(b) != want {
			t.Fatal(name, string(b), err)
		}
	}
}

func TestLayeredHiddenSource(t *testing.T) {
	if os.Getenv("NANOAGENT_INTEGRATION") == "" {
		t.Skip("requires bundled runner")
	}
	rt, dir := fixture(t)
	if err := os.MkdirAll(filepath.Join(dir, "secret", "deep"), 0700); err != nil {
		t.Fatal(err)
	}
	h := newHost(t.Context(), rt)
	defer h.close()
	in := startRequest{Profile: "probe", NetworkPolicy: "offline", Tools: []definition{}, Mounts: []mount{
		{Source: "jobs", Path: "child/secret/deep", Target: "/work/hidden"},
	}}
	if _, err := h.start(t.Context(), in); err == nil || !strings.Contains(err.Error(), "/work/hidden") || !strings.Contains(err.Error(), "host") {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	in.Mounts[0].Path = "child/alias"
	if _, err := h.start(t.Context(), in); err == nil {
		t.Fatal("followed symlink in source")
	}
}
