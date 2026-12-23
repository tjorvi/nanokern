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

func (source gitSource) revision() string {
	if source.Revision == "" {
		return "HEAD"
	}
	return source.Revision
}

func (p *launch) mount(cfg settings, m mount) error {
	target := "/mnt/" + filepath.Base(m.Target)
	source, git := cfg.Git[m.Source]
	image, nano := cfg.NanoFS[m.Source]
	if !git && m.Revision != "" {
		return errors.New("revision requires a Git source")
	}
	if git || nano {
		kind, path := "nanofs", image
		if git {
			kind = "git"
			rev := source.revision()
			if rev == "*" {
				rev = m.Revision
				if rev == "" {
					rev = "HEAD"
				}
			}
			if (m.Revision != "" && m.Revision != rev) || strings.ContainsAny(rev, ":\x00") || strings.HasPrefix(rev, "-") {
				return errors.New("host policy denies Git revision")
			}
			path = source.Path + ":" + rev
		}
		if (m.Type != "" && m.Type != "bind" && m.Type != kind && m.Type != "overlay") ||
			m.Path != "" || m.Rules != nil {
			return errors.New("expected a complete named source")
		}
		mode := "ro"
		if m.Mode != nil && *m.Mode != "ro" {
			if *m.Mode != "rw" || !git || !source.Writable || source.revision() == "*" || source.revision() == "HEAD" || m.Type == "overlay" {
				return errors.New("host policy denies snapshot write")
			}
			mode = "rw"
		}
		p.exports = append(p.exports, "--"+kind, path+":"+target+":"+mode)
		if m.Type == "overlay" {
			target = "overlay:" + target
		}
		p.targets = append(p.targets, target)
		return nil
	}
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
