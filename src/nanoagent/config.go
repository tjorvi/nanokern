package main

import (
	_ "embed"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"
)

//go:embed guest/bridge.py
var bridge string

// Set at link time for distribution. Never infer trust paths from a directory name.
var layout = "development"

type runtimePaths struct {
	overlays                                         string
	cache                                            *imageCache
	runner, provider, data, config, upstream, driver string
	replyTimeout, lifetime                           time.Duration
}

func paths(exe, upstream string) runtimePaths {
	prefix := filepath.Dir(filepath.Dir(exe))
	rt := runtimePaths{data: prefix, config: os.Getenv("NANOAGENT_CONFIG"), upstream: upstream, driver: bridge, replyTimeout: REPLY_SECONDS * time.Second, lifetime: VM_SECONDS * time.Second}
	rt.provider = filepath.Join(prefix, "borderguard/release/nano-borderguard")
	rt.runner = filepath.Join(prefix, "nanokern")
	if layout == "installed" {
		home, _ := os.UserHomeDir()
		rt.provider = filepath.Join(prefix, "libexec/nano-borderguard")
		rt.runner = filepath.Join(prefix, "bin/nanokern")
		rt.data = os.Getenv("NANOKERN_DATA_HOME")
		if rt.data == "" {
			rt.data = filepath.Join(home, ".local/share/nanokern")
		}
		rt.data, _ = filepath.Abs(rt.data)
		if rt.config == "" {
			file := filepath.Join(home, ".config/nanoagent/config.toml")
			if _, err := os.Stat(file); err == nil {
				rt.config = file
			}
		}
	}
	return rt
}

type settings struct {
	Network map[string]struct {
		Agent  string
		Layers map[string]string
	}
	Mounts map[string]string
}

func (rt runtimePaths) settings() (settings, error) {
	var cfg settings
	if rt.config == "" {
		return cfg, nil
	}
	data, err := os.ReadFile(rt.config)
	if err != nil || toml.Unmarshal(data, &cfg) != nil {
		return cfg, errors.New("cannot load nanoagent config")
	}
	return cfg, nil
}
func (rt runtimePaths) capabilities() (object, error) {
	cfg, err := rt.settings()
	if err != nil {
		return nil, err
	}
	policies := map[string]string{}
	for name, p := range cfg.Network {
		policies[name] = p.Agent
	}
	policies["offline"] = "probe"
	mounts := slices.Sorted(maps.Keys(cfg.Mounts))
	if mounts == nil {
		mounts = []string{}
	}
	return object{"network": policies, "mounts": mounts}, nil
}

type launch struct {
	image                     string
	profile                   string
	options, exports, targets []string
}

// The bridge moves each export under the overlaid root before pivot_root.
func (p *launch) export(source, target string) {
	p.exports = append(p.exports, "--mount", source+":"+target+":ro")
	p.targets = append(p.targets, target)
}

var targetName = regexp.MustCompile(`^/work/[a-zA-Z0-9_][a-zA-Z0-9_.-]*$`)

func (rt runtimePaths) plan(in startRequest) (launch, error) {
	p := launch{profile: in.Profile}
	cfg, err := rt.settings()
	if err != nil {
		return p, err
	}
	switch in.Profile {
	case "probe":
		if in.NetworkPolicy != "offline" {
			return p, errors.New("probe requires offline policy")
		}
	case "claude", "codex":
		policy := cfg.Network[in.NetworkPolicy]
		if in.NetworkPolicy == "offline" || policy.Agent != in.Profile {
			return p, errors.New("network policy unavailable for this profile")
		}
		p.options = []string{"--agent", in.Profile}
		for _, name := range slices.Sorted(maps.Keys(policy.Layers)) {
			path, err := filepath.EvalSymlinks(policy.Layers[name])
			if err != nil || !filepath.IsAbs(path) || name == "" || name == "default" || strings.Contains(name, "=") {
				return p, errors.New("invalid network layer")
			}
			p.options = append(p.options, "--policy", name+"="+path)
		}
		if rt.upstream != "" {
			p.options = append(p.options, "--stand-in", rt.upstream)
		}
	default:
		return p, errors.New("unknown profile")
	}
	seen := map[string]bool{}
	for _, m := range in.Mounts {
		src := cfg.Mounts[m.Source]
		if !filepath.IsAbs(src) || !targetName.MatchString(m.Target) || seen[m.Target] || (m.Mode != nil && *m.Mode != "ro") {
			return p, errors.New("expected a named read-only mount at a unique /work/<name> target")
		}
		path, err := filepath.EvalSymlinks(src)
		if err != nil || strings.Contains(path, ":") {
			return p, errors.New("invalid source directory")
		}
		if info, err := os.Stat(path); err != nil || !info.IsDir() {
			return p, errors.New("invalid source directory")
		}
		seen[m.Target] = true
		p.export(path, "/mnt/"+filepath.Base(m.Target))
	}
	slices.Sort(p.targets)
	if rt.cache != nil {
		p.image = filepath.Join(rt.cache.root, "probe", "agent.nfs")
		if in.Profile != "probe" {
			p.export(filepath.Join(rt.cache.root, in.Profile), "/opt/"+in.Profile)
		}
		return p, nil
	}
	return rt.guestFiles(p)
}

func (rt runtimePaths) guestFiles(p launch) (launch, error) {
	p.image = filepath.Join(rt.data, "agent.nfs")
	files := []string{"agent.nfs"}
	// Minimal images link /usr/bin/claude to the read-only Linux CLI.
	// Older images have Claude installed inside the image instead.
	if p.profile == "claude" {
		dir := filepath.Join(rt.data, "claude-linux")
		if info, err := os.Lstat(filepath.Join(dir, "claude")); !os.IsNotExist(err) {
			if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 || info.Size() == 0 {
				return p, errors.New("invalid Linux Claude executable")
			}
			p.export(dir, "/opt/claude")
		}
	}
	if p.profile == "codex" {
		files = append(files, "nanoagent/codex", "nanoagent/codex-code-mode-host")
		p.export(rt.data+"/nanoagent", "/opt/codex")
	}
	for _, file := range files {
		if info, err := os.Stat(filepath.Join(rt.data, file)); err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			hint := "run 'just setup-agents' from the nanokern checkout"
			if layout == "installed" {
				hint = "check NANOKERN_DATA_HOME or run 'just setup-agents' then './packaging/install-agent-data' from the nanokern checkout"
			}
			return p, errors.New("missing or empty guest file " + file + ". On the host, " + hint)
		}
	}
	return p, nil
}
