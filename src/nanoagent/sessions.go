package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

type host struct {
	ctx context.Context
	rt  runtimePaths
	// One lock covers registration, event selection and pending reply ownership.
	// Never block on a mailbox or process while holding it.
	mu       sync.Mutex
	sessions []*session
	nextName uint64
	changed  chan struct{}
}
type session struct {
	host         *host
	id           string
	name         string
	profile      string
	ctx          context.Context
	stop         context.CancelFunc
	done, booted chan struct{}
	boot         sync.Once
	events       chan object
	inbox        chan string
	pending      map[string]chan object
	definitions  []definition
	schemas      map[string]*jsonschema.Schema
	stopped      bool
	finishing    bool
}

func newHost(ctx context.Context, rt runtimePaths) *host {
	return &host{ctx: ctx, rt: rt, changed: make(chan struct{})}
}

func checkSize(v any) error {
	data, err := json.Marshal(v)
	if err != nil || len(data) > MESSAGE_BYTES {
		return errors.New("message too large or invalid")
	}
	return nil
}

func inline(v any) bool {
	switch x := v.(type) {
	case object:
		for k, c := range x {
			switch k {
			case "$ref", "$dynamicRef", "$recursiveRef", "$schema":
				return false
			}
			if !inline(c) {
				return false
			}
		}
	case []any:
		for _, c := range x {
			if !inline(c) {
				return false
			}
		}
	}
	return true
}

var toolName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_-]*$`)

func compileTools(tools []definition) (map[string]*jsonschema.Schema, error) {
	schemas := make(map[string]*jsonschema.Schema)
	for _, t := range tools {
		if !toolName.MatchString(t.Name) || schemas[t.Name] != nil {
			return nil, errors.New("invalid or duplicate tool name")
		}
		if t.InputSchema["type"] != "object" || !inline(t.InputSchema) {
			return nil, errors.New("expected inline object schema without references or external dialects")
		}
		c := jsonschema.NewCompiler()
		c.DefaultDraft(jsonschema.Draft2020)
		const url = "https://nanoagent.invalid/input"
		if err := c.AddResource(url, t.InputSchema); err != nil {
			return nil, err
		}
		schema, err := c.Compile(url)
		if err != nil {
			return nil, err
		}
		schemas[t.Name] = schema
	}
	return schemas, nil
}

var sessionName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

func overlayRoot(dir string) (string, error) {
	if dir == "" {
		base := os.Getenv("XDG_DATA_HOME")
		if !filepath.IsAbs(base) {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", err
			}
			base = filepath.Join(home, ".local/share")
		}
		dir = filepath.Join(base, "nanoagent/overlays")
	}
	dir, err := filepath.Abs(dir)
	if err != nil || strings.Contains(dir, ":") {
		return "", errors.New("invalid overlay directory")
	}
	return dir, nil
}

// Mkdir reserves names across servers, including on case-insensitive volumes.
func (h *host) reserveName(in startRequest) (string, error) {
	if err := os.MkdirAll(h.rt.overlays, 0700); err != nil {
		return "", errors.New("cannot create overlay parent")
	}
	for {
		var name string
		if in.Name != nil {
			name = *in.Name
		} else {
			h.nextName++
			name = fmt.Sprintf("%s-%d", in.Profile, h.nextName)
		}
		if !slices.ContainsFunc(h.sessions, func(a *session) bool { return a.name == name }) {
			err := os.Mkdir(filepath.Join(h.rt.overlays, name), 0700)
			if err == nil {
				return name, nil
			}
			if !os.IsExist(err) {
				return "", errors.New("cannot create agent overlay directory")
			}
		}
		if in.Name != nil {
			return "", errors.New("session name or overlay directory already in use")
		}
	}
}

func (h *host) list() object {
	h.mu.Lock()
	defer h.mu.Unlock()
	items := make([]object, 0, len(h.sessions))
	for _, a := range h.sessions {
		items = append(items, object{"agent_id": a.id, "name": a.name, "profile": a.profile, "stopped": a.stopped})
	}
	return object{"sessions": items}
}

func (h *host) start(ctx context.Context, in startRequest) (object, error) {
	if in.Name != nil && (len(*in.Name) > SESSION_NAME_BYTES || !sessionName.MatchString(*in.Name)) {
		return nil, fmt.Errorf("session name must start with an ASCII letter or digit and contain at most %d letters, digits, underscores or hyphens", SESSION_NAME_BYTES)
	}
	if in.Mounts == nil || in.Tools == nil {
		return nil, errors.New("mounts and tools must be arrays")
	}
	if err := checkSize(in); err != nil {
		return nil, err
	}
	plan, err := h.rt.plan(in)
	if err != nil {
		return nil, err
	}
	schemas, err := compileTools(in.Tools)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	if len(h.sessions) >= SESSIONS {
		h.mu.Unlock()
		return nil, errors.New("session limit reached")
	}
	name, err := h.reserveName(in)
	if err != nil {
		h.mu.Unlock()
		return nil, err
	}
	life, stop := context.WithCancel(h.ctx)
	a := &session{
		host: h, id: rand.Text(), name: name, profile: in.Profile, ctx: life, stop: stop,
		done: make(chan struct{}), booted: make(chan struct{}),
		events: make(chan object, BACKLOG), inbox: make(chan string, BACKLOG),
		pending: make(map[string]chan object), definitions: in.Tools, schemas: schemas,
	}
	a.inbox <- in.Task
	h.sessions = append(h.sessions, a)
	h.mu.Unlock()
	// Validate policy, tools and admission before fetching anything. Only
	// guest startup counts against the VM handshake deadline below.
	cancelPreparation := context.AfterFunc(ctx, stop)
	if plan.bedrock {
		if strings.TrimSpace(os.Getenv("AWS_BEARER_TOKEN_BEDROCK")) == "" && strings.TrimSpace(os.Getenv("AWS_PROFILE")) == "" {
			err = errors.New("set AWS_PROFILE or AWS_BEARER_TOKEN_BEDROCK on the nanoagent host")
		} else if h.rt.upstream != "" && os.Getenv("AWS_BEARER_TOKEN_BEDROCK") == "" {
			err = errors.New("AWS profiles cannot be used with a stand-in")
		}
	} else if h.rt.upstream == "" && in.Profile != "probe" {
		err = checkGrant(life, in.Profile)
	}
	if err == nil && h.rt.cache != nil {
		err = h.rt.ensure(life, in.Profile)
	}
	cancelPreparation()
	if err != nil {
		// No VM has started. Release only the empty reservation.
		os.Remove(filepath.Join(h.rt.overlays, name))
		close(a.done)
		h.cancel(a.id)
		return nil, err
	}
	go func() {
		defer close(a.done)
		event := h.rt.run(a, plan)
		h.mu.Lock()
		a.stopped = true
		clear(a.pending)
		h.mu.Unlock()
		a.emit(life, event)
	}()
	startup, finish := context.WithTimeout(ctx, START_SECONDS*time.Second)
	defer finish()
	select {
	case <-a.booted:
		if startup.Err() == nil {
			// Legacy clients pass the full unnamed result back to send/cancel.
			result := object{"agent_id": a.id}
			if in.Name != nil {
				result["name"] = a.name
			}
			return result, nil
		}
	case <-a.done:
	case <-startup.Done():
	}
	h.cancel(a.id)
	if startup.Err() != nil {
		return nil, startup.Err()
	}
	// A rejected mount can fail before the bridge announces readiness.
	// Report the guest path and authorities even when no session survives.
	for len(a.events) > 0 {
		event := <-a.events
		if event["type"] == "policy_error" {
			return nil, fmt.Errorf("invalid %v %v policy or mappings", event["layer"], event["scope"])
		}
		if event["type"] == "access_denied" {
			return nil, fmt.Errorf("%v denied at %v by %v", event["operation"], event["path"], event["denied_by"])
		}
	}
	return nil, errors.New("VM failed to start, check host grants and Borderguard logs")
}

func (h *host) find(id string) *session {
	for _, a := range h.sessions {
		if a.id == id {
			return a
		}
	}
	return nil
}
func (h *host) cancel(id string) bool {
	h.mu.Lock()
	a := h.find(id)
	if a != nil {
		a.stop()
	}
	h.mu.Unlock()
	if a == nil {
		return false
	}
	<-a.done
	h.mu.Lock()
	h.sessions = slices.DeleteFunc(h.sessions, func(s *session) bool { return s == a })
	h.mu.Unlock()
	return true
}
func (h *host) close() {
	h.mu.Lock()
	agents := slices.Clone(h.sessions)
	for _, a := range agents {
		a.stop()
	}
	h.mu.Unlock()
	for _, a := range agents {
		<-a.done
	}
}

func (a *session) emit(ctx context.Context, e object) bool {
	e["agent_id"] = a.id
	e["name"] = a.name
	select {
	case a.events <- e:
		h := a.host
		h.mu.Lock()
		close(h.changed)
		h.changed = make(chan struct{})
		h.mu.Unlock()
		return true
	case <-ctx.Done():
		return false
	}
}

func (h *host) wait(ctx context.Context, d time.Duration) (object, error) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	for {
		h.mu.Lock()
		// Cancellation and a mailbox notification can wake the same poll.
		// Leave queued events for the next caller if this one has gone away.
		if err := ctx.Err(); err != nil {
			h.mu.Unlock()
			return nil, err
		}
		for i, a := range h.sessions {
			if a.ctx.Err() != nil {
				continue
			}
			for len(a.events) > 0 {
				e := <-a.events
				if id, ok := e["call_id"].(string); ok && a.pending[id] == nil {
					continue
				}
				// Rotate busy agents behind other ready agents.
				copy(h.sessions[i:], h.sessions[i+1:])
				h.sessions[len(h.sessions)-1] = a
				h.mu.Unlock()
				return e, nil
			}
		}
		changed := h.changed
		h.mu.Unlock()
		select {
		case <-changed:
		case <-timer.C:
			return object{"type": "idle"}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (h *host) finish(id string) (object, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	a := h.find(id)
	if a == nil || a.stopped || a.ctx.Err() != nil {
		return nil, errors.New("agent unavailable")
	}
	if !a.finishing {
		a.finishing = true
		close(a.inbox)
	}
	return object{"accepted": true}, nil
}

func (h *host) send(id, text string) (object, error) {
	if err := checkSize(text); err != nil {
		return nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if a := h.find(id); a != nil && !a.stopped && !a.finishing && a.ctx.Err() == nil {
		select {
		case a.inbox <- text:
			return object{"accepted": true}, nil
		default:
		}
	}
	return nil, errors.New("agent unavailable or inbox full")
}

func reply(text string, failed bool) object {
	return object{"content": []object{{"type": "text", "text": text}}, "isError": failed}
}
func (h *host) respond(_ context.Context, in response) (object, error) {
	if err := checkSize(in.Result); err != nil {
		return nil, err
	}
	text, ok := in.Result.(string)
	if !ok {
		data, _ := json.Marshal(in.Result)
		text = string(data)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if a := h.find(in.AgentID); a != nil && a.ctx.Err() == nil {
		if ch := a.pending[in.CallID]; ch != nil {
			delete(a.pending, in.CallID)
			ch <- reply(text, in.IsError)
			return object{"accepted": true}, nil
		}
	}
	return nil, errors.New("unknown or completed call")
}

func (a *session) invoke(ctx context.Context, name string, args object) object {
	invalid := reply("invalid or expired parent call", true)
	schema := a.schemas[name]
	if schema == nil || args == nil || checkSize(args) != nil || schema.Validate(args) != nil {
		return invalid
	}
	h := a.host
	ctx, cancel := context.WithTimeout(ctx, h.rt.replyTimeout)
	defer cancel()
	id := rand.Text()
	ch := make(chan object, 1)
	h.mu.Lock()
	if len(a.pending) >= BACKLOG {
		h.mu.Unlock()
		return invalid
	}
	a.pending[id] = ch
	h.mu.Unlock()
	if a.emit(ctx, object{"type": "tool_call", "tool": name, "arguments": args, "call_id": id}) {
		select {
		case result := <-ch:
			return result
		case <-ctx.Done():
		}
	}
	// Serialize expiry with respond. If it already accepted the reply,
	// deliver it even when the deadline and the channel were both ready.
	h.mu.Lock()
	delete(a.pending, id)
	h.mu.Unlock()
	select {
	case result := <-ch:
		return result
	default:
		return invalid
	}
}
