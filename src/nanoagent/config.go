package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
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
			for _, name := range []string{"config.json", "config.toml"} {
				file := filepath.Join(home, ".config/nanoagent", name)
				if _, err := os.Stat(file); !os.IsNotExist(err) {
					rt.config = file
					break
				}
			}
		}
	}
	return rt
}

// Each name grants a complete snapshot. Only an explicit "*" lets a
// session select another revision, including commits outside the current branch.
type gitSource struct {
	Path     string
	Revision string
	Writable bool
}

type settings struct {
	Network map[string]struct {
		Agent    string
		Bedrock  *struct{ Region, Model string }
		Layers   map[string]string
		Catalogs []string
		Egress   []string
	}
	Mounts     map[string]string
	Git        map[string]gitSource
	NanoFS     map[string]string
	Filesystem map[string]rootPolicy
	MCP        *layer
}

func (rt runtimePaths) settings() (settings, error) {
	var cfg settings
	if rt.config == "" {
		return cfg, nil
	}
	data, err := os.ReadFile(rt.config)
	if err == nil {
		if strings.HasSuffix(rt.config, ".json") || bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) {
			dec := json.NewDecoder(bytes.NewReader(data))
			dec.DisallowUnknownFields()
			err = dec.Decode(&cfg)
			if err == nil && dec.Decode(new(any)) != io.EOF {
				err = errors.New("trailing data")
			}
		} else {
			err = toml.Unmarshal(data, &cfg)
		}
	}
	if err != nil {
		return cfg, errors.New("cannot load nanoagent config")
	}
	names := map[string]bool{}
	for name := range cfg.Mounts {
		names[name] = true
	}
	for name := range cfg.Filesystem {
		names[name] = true
	}
	valid := func(name, path string) bool {
		if names[name] || !toolName.MatchString(name) || !filepath.IsAbs(path) || strings.ContainsAny(path, ":\x00") {
			return false
		}
		names[name] = true
		return true
	}
	for name, source := range cfg.Git {
		if !valid(name, source.Path) || strings.ContainsAny(source.Revision, ":\x00") ||
			source.Writable && (source.revision() == "HEAD" || source.Revision == "*") {
			return cfg, errors.New("invalid Git source")
		}
	}
	for name, path := range cfg.NanoFS {
		if !valid(name, path) {
			return cfg, errors.New("invalid NanoFS source")
		}
	}
	for name, root := range cfg.Filesystem {
		if _, exists := cfg.Mounts[name]; exists || !toolName.MatchString(name) || !filepath.IsAbs(root.Path) || !validRules(root.Rules) {
			return cfg, errors.New("invalid filesystem root or rules")
		}
	}
	return cfg, nil
}

// Never offer a shortcut around a host's model pin or Bedrock policy layers.
func (cfg settings) builtinBedrock() bool {
	if strings.TrimSpace(os.Getenv("AWS_PROFILE")) == "" {
		return false
	}
	for name, policy := range cfg.Network {
		if name == "bedrock" || policy.Bedrock != nil {
			return false
		}
	}
	return true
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
	if cfg.builtinBedrock() && rt.upstream == "" {
		policies["bedrock"] = "claude"
	}
	mounts := slices.Sorted(maps.Keys(cfg.Mounts))
	for name := range cfg.Filesystem {
		mounts = append(mounts, name)
	}
	git := map[string]string{}
	writable := []string{}
	for name, source := range cfg.Git {
		mounts = append(mounts, name)
		git[name] = source.revision()
		if source.Writable {
			writable = append(writable, name)
		}
	}
	slices.Sort(writable)
	images := slices.Sorted(maps.Keys(cfg.NanoFS))
	if images == nil {
		images = []string{}
	}
	mounts = append(mounts, images...)
	slices.Sort(mounts)
	if mounts == nil {
		mounts = []string{}
	}
	roots := slices.Sorted(maps.Keys(cfg.Filesystem))
	if roots == nil {
		roots = []string{}
	}
	return object{"network": policies, "mounts": mounts, "roots": roots, "git": git, "writable_git": writable, "nanofs": images, "mount_types": []string{"bind", "git", "nanofs", "overlay", "tmpfs"}}, nil
}

type launch struct {
	bedrock                   bool
	directories               map[string]directoryPolicy
	restrictions              restrictions
	image                     string
	profile                   string
	model                     string
	options, exports, targets []string
}

// The bridge moves each export under the overlaid root before pivot_root.
func (p *launch) export(source, target string) {
	p.exports = append(p.exports, "--mount", source+":"+target+":ro")
	p.targets = append(p.targets, target)
}

var targetName = regexp.MustCompile(`^/work/[a-zA-Z0-9_][a-zA-Z0-9_.-]*$`)
var modelName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:/+\[\]-]*$`)
var awsRegion = regexp.MustCompile(`^[a-z]+(-[a-z]+)+-[0-9]+$`)
var claudeModel = regexp.MustCompile(`^([a-z]+\.)?anthropic\.claude-[a-zA-Z0-9.:-]+$`)

func (rt runtimePaths) plan(in startRequest) (launch, error) {
	p := launch{profile: in.Profile, model: in.Model}
	if in.Model != "" && (in.Profile == "probe" || !modelName.MatchString(in.Model)) {
		return p, errors.New("expected a Claude or Codex model identifier")
	}
	cfg, err := rt.settings()
	if err != nil {
		return p, err
	}
	p.restrictions = restrictions{Host: cfg.MCP, Session: in.MCP, Network: in.Network, Tools: in.Tools}
	for _, l := range []*layer{cfg.MCP, in.MCP} {
		if l != nil && strings.TrimSpace(l.Mappings) == "" {
			return p, errors.New("MCP layer requires mappings")
		}
	}
	for _, l := range []*layer{cfg.MCP, in.MCP, in.Network} {
		if l != nil && strings.TrimSpace(l.Policy) == "" {
			return p, errors.New("policy text required for each supplied layer")
		}
	}
	switch in.Profile {
	case "probe":
		if in.NetworkPolicy != "offline" || in.Network != nil {
			return p, errors.New("probe requires offline policy")
		}
	case "claude", "codex":
		if in.NetworkPolicy == "bedrock" && in.Profile == "claude" && cfg.builtinBedrock() && rt.upstream == "" {
			if !claudeModel.MatchString(in.Model) {
				return p, errors.New("built-in bedrock requires a Claude Bedrock model ID in model")
			}
			p.bedrock = true
			p.model = ""
			p.options = []string{"--bedrock", "auto:" + in.Model}
			break
		}
		policy := cfg.Network[in.NetworkPolicy]
		if in.NetworkPolicy == "offline" || policy.Agent != in.Profile {
			return p, errors.New("network policy unavailable for this profile")
		}
		p.options = []string{"--agent", in.Profile}
		if b := policy.Bedrock; b != nil {
			if in.Profile != "claude" || !awsRegion.MatchString(b.Region) || !claudeModel.MatchString(b.Model) {
				return p, errors.New("Bedrock requires Claude, an AWS region and a Claude model ID")
			}
			if in.Model != "" && in.Model != b.Model {
				return p, errors.New("Bedrock model is fixed by the host network policy")
			}
			p.model = "" // The provider selects the configured Bedrock model.
			p.bedrock = true
			p.options = []string{"--bedrock", b.Region + ":" + b.Model}
		}
		for _, catalog := range policy.Catalogs {
			if !filepath.IsAbs(catalog) {
				return p, errors.New("expected absolute catalog path")
			}
			p.options = append(p.options, "--catalog", catalog)
		}
		for _, path := range policy.Egress {
			if !filepath.IsAbs(path) {
				return p, errors.New("expected absolute egress path")
			}
			p.options = append(p.options, "--egress", path)
		}
		for _, name := range slices.Sorted(maps.Keys(policy.Layers)) {
			path, err := filepath.EvalSymlinks(policy.Layers[name])
			if err != nil || !filepath.IsAbs(path) || name == "" || name == "default" || name == "host" || name == "session" || strings.Contains(name, "=") {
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
		if !targetName.MatchString(m.Target) || seen[m.Target] {
			return p, errors.New("expected a unique /work/<name> target")
		}
		seen[m.Target] = true
		if err := p.mount(cfg, m); err != nil {
			return p, err
		}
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
