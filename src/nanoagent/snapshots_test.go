package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSnapshotPolicy(t *testing.T) {
	rt, _ := fixture(t)
	config := `[git.stable]
path = "/private/repo"
revision = "release"
[git.experiment]
path = "/private/repo"
revision = "experiment"
writable = true
[git.history]
path = "/private/repo"
revision = "*"
[nanofs]
data = "/private/data.nfs"
`
	rt.config += ".toml"
	if err := os.WriteFile(rt.config, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := rt.settings()
	if err != nil {
		t.Fatal(err)
	}
	caps, err := rt.capabilities()
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(caps)
	if strings.Contains(string(encoded), "/private") || !slices.Equal(caps["mounts"].([]string), []string{"data", "experiment", "history", "stable"}) {
		t.Fatal(caps)
	}
	if !slices.Equal(caps["writable_git"].([]string), []string{"experiment"}) {
		t.Fatal(caps)
	}
	rw := "rw"
	for _, mode := range []*string{nil, &rw} {
		var p launch
		if err := p.mount(cfg, mount{Source: "experiment", Target: "/work/test", Mode: mode}); err != nil {
			t.Fatal(err)
		}
		want := "ro"
		if mode != nil {
			want = "rw"
		}
		if !slices.Equal(p.exports, []string{"--git", "/private/repo:experiment:/work/test:" + want}) {
			t.Fatal(p)
		}
	}
	for _, m := range []mount{
		{Source: "experiment", Revision: "other", Mode: &rw}, {Source: "experiment", Type: "overlay", Mode: &rw},
		{Source: "history", Revision: "experiment", Mode: &rw},
		{Source: "stable", Revision: "other"}, {Source: "history", Revision: "HEAD:/new"},
		{Source: "stable", Mode: &rw}, {Source: "stable", Rules: []rule{}},
		{Source: "data", Type: "git"}, {Source: "history", Path: "sub"},
		{Source: "data", Mode: &rw}, {Source: "data", Revision: "HEAD"},
	} {
		var p launch
		if p.mount(cfg, m) == nil {
			t.Fatal("accepted", m)
		}
	}
	var p launch
	if err := p.mount(cfg, mount{Source: "history", Target: "/work/code", Revision: "HEAD~1", Type: "overlay"}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.exports, []string{"--git", "/private/repo:HEAD~1:/work/code:ro"}) || !slices.Equal(p.targets, []string{"overlay:/work/code"}) {
		t.Fatal(p)
	}
}

func TestSnapshotWorkspace(t *testing.T) {
	if os.Getenv("NANOAGENT_INTEGRATION") == "" {
		t.Skip("requires bundled runner")
	}
	rt, dir := fixture(t)
	repo := t.TempDir()
	image := filepath.Join(t.TempDir(), "extra.nfs")
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", name, err, out)
		}
	}
	write := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0644); err != nil {
			t.Fatal(err)
		}
	}
	// Span multiple overlay LIST pages with names that sort differently
	// in signed and unsigned byte order.
	for _, name := range []string{"a", "b", "c", "d", "e", "z", "é"} {
		file := name + strings.Repeat("x", 200)
		write(filepath.Join(dir, file), name)
		write(filepath.Join(repo, file), name)
	}
	write(filepath.Join(dir, "value"), "image")
	run("../../tools/nanofs", "pack", dir, image)
	run("git", "init", "-q", "-b", "base", repo)
	write(filepath.Join(repo, "value"), "committed")
	run("git", "-C", repo, "add", ".")
	run("git", "-C", repo, "-c", "user.name=Test", "-c", "user.email=test@example.org", "-c", "commit.gpgsign=false", "commit", "-qm", "snapshot")
	write(filepath.Join(repo, "value"), "dirty")
	run("git", "-C", repo, "config", "user.name", "Test")
	run("git", "-C", repo, "config", "user.email", "test@example.org")
	run("git", "-C", repo, "branch", "exp")
	cfg, _ := json.Marshal(object{"git": object{"code": gitSource{Path: repo, Revision: "base"}, "exp": gitSource{Path: repo, Revision: "exp", Writable: true}}, "nanofs": object{"data": image}})
	write(rt.config, string(cfg))
	driver, _, _ := strings.Cut(bridge, `if __name__ == "__main__":`)
	rt.driver = driver + `
mount_root(sys.argv[2:])
rpc("list")
for name, original in (("code","committed"), ("data","image")):
    path = "/work/" + name + "/value"
    copy = "/work/" + name + "-edit/value"
    assert open(path).read() == open(copy).read() == original
    try:
        open(path,"w")
    except OSError:
        pass
    else:
        raise AssertionError("writable snapshot")
    with open(copy,"w") as out:
        out.write("private")
    parent = os.path.dirname(copy)
    with open(parent + "/cc", "w") as out:
        out.write("upper")
    expected = ["value", "cc"] + [letter + "x"*200 for letter in "abcdezé"]
    assert sorted(os.listdir(parent)) == sorted(expected)
    assert open(copy).read() == "private"
    assert open(path).read() == original
with open("/work/experiment/value", "w") as out:
    out.write("experiment")
assert open("/work/code/value").read()=="committed"
rpc("next")
rpc("message",text="ok")
assert rpc("next")["finish"]
`
	rw := "rw"
	in := startRequest{Profile: "probe", NetworkPolicy: "offline", Tools: []definition{}, Mounts: []mount{
		{Source: "exp", Type: "git", Target: "/work/experiment", Mode: &rw},
		{Source: "code", Type: "git", Target: "/work/code"},
		{Source: "code", Type: "overlay", Target: "/work/code-edit"},
		{Source: "data", Type: "nanofs", Target: "/work/data"},
		{Source: "data", Type: "overlay", Target: "/work/data-edit"},
	}}
	h := newHost(t.Context(), rt)
	defer h.close()
	started, err := h.start(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	event, err := h.wait(t.Context(), WAIT_SECONDS*time.Second)
	if err != nil || event["text"] != "ok" {
		t.Fatal(event, err)
	}
	run("git", "-C", repo, "diff", "--exit-code", "base", "exp")
	id := started["agent_id"].(string)
	if _, err := h.finish(id); err != nil {
		t.Fatal(err)
	}
	if _, err := h.send(id, "late"); err == nil {
		t.Fatal("accepted turn after finish")
	}
	event, err = h.wait(t.Context(), WAIT_SECONDS*time.Second)
	if err != nil || event["type"] != "exited" || event["status"] != 0 {
		t.Fatal(event, err)
	}
	value, err := exec.Command("git", "-C", repo, "show", "exp:value").Output()
	if err != nil || string(value) != "experiment" {
		t.Fatal(string(value), err)
	}
	run("git", "-C", repo, "diff", "--exit-code", "base", "exp^")
}
