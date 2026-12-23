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
	if strings.Contains(string(encoded), "/private") || !slices.Equal(caps["mounts"].([]string), []string{"data", "history", "stable"}) {
		t.Fatal(caps)
	}
	rw := "rw"
	for _, m := range []mount{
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
	if !slices.Equal(p.exports, []string{"--git", "/private/repo:HEAD~1:/mnt/code:ro"}) || !slices.Equal(p.targets, []string{"overlay:/mnt/code"}) {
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
	write(filepath.Join(dir, "value"), "image")
	run("../../tools/nanofs", "pack", dir, image)
	run("git", "init", "-q", "-b", "base", repo)
	write(filepath.Join(repo, "value"), "committed")
	run("git", "-C", repo, "add", "value")
	run("git", "-C", repo, "-c", "user.name=Test", "-c", "user.email=test@example.org", "-c", "commit.gpgsign=false", "commit", "-qm", "snapshot")
	write(filepath.Join(repo, "value"), "dirty")
	cfg, _ := json.Marshal(object{"git": object{"code": gitSource{repo, "base"}}, "nanofs": object{"data": image}})
	write(rt.config, string(cfg))
	driver, _, _ := strings.Cut(bridge, `if __name__ == "__main__":`)
	rt.driver = driver + `
mount_root(sys.argv[2:])
rpc("list")
for name, original in (("code","committed"), ("data","image")):
    path = "/mnt/" + name + "/value"
    copy = "/mnt/" + name + "-edit/value"
    assert open(path).read() == open(copy).read() == original
    try:
        open(path,"w")
    except OSError:
        pass
    else:
        raise AssertionError("writable snapshot")
    with open(copy,"w") as out:
        out.write("private")
    assert open(copy).read() == "private"
    assert open(path).read() == original
rpc("message",text="ok")
`
	in := startRequest{Profile: "probe", NetworkPolicy: "offline", Tools: []definition{}, Mounts: []mount{
		{Source: "code", Type: "git", Target: "/work/code"},
		{Source: "code", Type: "overlay", Target: "/work/code-edit"},
		{Source: "data", Type: "nanofs", Target: "/work/data"},
		{Source: "data", Type: "overlay", Target: "/work/data-edit"},
	}}
	h := newHost(t.Context(), rt)
	defer h.close()
	if _, err := h.start(t.Context(), in); err != nil {
		t.Fatal(err)
	}
	event, err := h.wait(t.Context(), WAIT_SECONDS*time.Second)
	if err != nil || event["text"] != "ok" {
		t.Fatal(event, err)
	}
}
