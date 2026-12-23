package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type layer struct {
	Policy   string `json:"policy" jsonschema:"Borderguard allow and expect-denial rules (.egress.bg)."`
	Mappings string `json:"mappings,omitempty" jsonschema:"Inline .mapping.bg or mcp parent { tool ... } source."`
	Actions  string `json:"actions,omitempty" jsonschema:"Inline .actions.json document for explicit mappings."`
}

type restrictions struct {
	Host    *layer       `json:"host,omitempty"`
	Session *layer       `json:"session,omitempty"`
	Network *layer       `json:"network,omitempty"`
	Tools   []definition `json:"tools"`
}

type rule struct {
	Pattern string   `json:"pattern" jsonschema:"Relative glob. * matches within components and ** matches zero or more components."`
	Allow   []string `json:"allow,omitempty" jsonschema:"see, read, write, create, delete. Create and delete independently imply write, read and see."`
	Deny    []string `json:"deny,omitempty" jsonschema:"Deny overrides allow, including stronger permissions."`
}
type rootPolicy struct {
	Path  string
	Rules []rule
}
type directoryPolicy struct {
	Target  string `json:"target"`
	Prefix  string `json:"prefix"`
	Host    []rule `json:"host"`
	Session []rule `json:"session"`
}

func validRules(rules []rule) bool {
	for _, r := range rules {
		if !fs.ValidPath(r.Pattern) || r.Pattern == "." || strings.ContainsAny(r.Pattern, "[]?\\\x00") || len(r.Allow)+len(r.Deny) == 0 {
			return false
		}
		for _, c := range strings.Split(r.Pattern, "/") {
			if c != "**" && strings.Contains(c, "**") {
				return false
			}
		}
		for _, op := range slices.Concat(r.Allow, r.Deny) {
			if !slices.Contains([]string{"see", "read", "write", "create", "delete"}, op) {
				return false
			}
		}
	}
	return true
}

func (p *launch) mount(cfg settings, m mount) error {
	target := "/mnt/" + filepath.Base(m.Target)
	if m.Type == "tmpfs" {
		if m.Source != "" || m.Path != "" || m.Mode != nil || m.Rules != nil {
			return errors.New("tmpfs takes only a target")
		}
		p.targets = append(p.targets, "tmpfs:"+target)
		return nil
	}
	mode := "ro"
	if m.Mode != nil {
		mode = *m.Mode
	}
	if (m.Type != "" && m.Type != "bind" && m.Type != "overlay") || (mode != "ro" && (mode != "rw" || m.Type == "overlay")) || !validRules(m.Rules) {
		return errors.New("invalid mount type, mode or rules")
	}
	root, ok := cfg.Filesystem[m.Source]
	if !ok {
		if mode != "ro" || m.Path != "" || cfg.Mounts[m.Source] == "" {
			return errors.New("host policy denies mount source or mode at " + m.Target)
		}
		root = rootPolicy{cfg.Mounts[m.Source], []rule{{Pattern: "**", Allow: []string{"read"}}}}
	}
	if m.Path != "" && (!fs.ValidPath(m.Path) || m.Path == "." || strings.ContainsAny(m.Path, ":\x00")) {
		return errors.New("expected a clean relative directory")
	}
	base, err := filepath.EvalSymlinks(root.Path)
	if err != nil || !filepath.IsAbs(base) || strings.Contains(base, ":") {
		return errors.New("invalid host root")
	}
	path := filepath.Join(base, m.Path)
	// The runner checks visibility before opening the selected suffix.
	// Never probe a caller-supplied path using host symlink resolution.
	if info, e := os.Stat(base); e != nil || !info.IsDir() {
		return fmt.Errorf("invalid host directory for %s", m.Target)
	}
	if ok || m.Rules != nil {
		if p.directories == nil {
			p.directories = map[string]directoryPolicy{}
		}
		rules := m.Rules
		if rules == nil {
			rules = []rule{{Pattern: "**", Allow: []string{"create", "delete"}}}
		}
		if len(root.Rules) == 0 || len(rules) == 0 {
			return fmt.Errorf("empty filesystem grant at %s", m.Target)
		}
		p.directories[target] = directoryPolicy{m.Target, m.Path, root.Rules, rules}
	}
	p.exports = append(p.exports, "--mount", path+":"+target+":"+mode)
	if m.Type == "overlay" {
		target = "overlay:" + target
	}
	p.targets = append(p.targets, target)
	return nil
}
