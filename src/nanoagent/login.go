package main

// Host-only port of Borderguard integrations/gondolin/src/agents/{codex,claude,oauth}.ts.
// No login or provider endpoint is selectable through the MCP transport.
import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

type provider struct {
	name, port, path string
	config           oauth2.Config
	sso              bool
	email            string
}

func loginProvider(name string) (provider, error) {
	p := provider{name: name}
	c := &p.config
	c.Endpoint.AuthStyle = oauth2.AuthStyleInParams
	switch name {
	case "codex":
		p.port, p.path = "1455", "/auth/callback"
		c.ClientID = "app_EMoamEEZ73f0CkXaXp7hrann"
		c.Endpoint.AuthURL = "https://auth.openai.com/oauth/authorize"
		c.Endpoint.TokenURL = "https://auth.openai.com/oauth/token"
		c.Scopes = strings.Fields("openid profile email offline_access api.connectors.read api.connectors.invoke")
	case "claude":
		p.port, p.path = "0", "/callback"
		c.ClientID = "9d1c250a-e61b-44d9-88ed-5944d1962f5e"
		c.Endpoint.AuthURL = "https://claude.com/cai/oauth/authorize"
		c.Endpoint.TokenURL = "https://platform.claude.com/v1/oauth/token"
		c.Scopes = strings.Fields("user:profile user:inference user:sessions:claude_code user:mcp_servers")
	default:
		return p, errors.New("expected codex or claude")
	}
	return p, nil
}

func tokenClient() *http.Client {
	return &http.Client{Timeout: START_SECONDS * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func openBrowser(ctx context.Context, link string) error {
	if err := exec.CommandContext(ctx, "/usr/bin/open", link).Run(); err != nil {
		return errors.New("could not open the sign-in page in the default browser")
	}
	return nil
}

func (p provider) authorize(ctx context.Context, open func(context.Context, string) error) (*oauth2.Token, error) {
	ctx, cancel := context.WithTimeout(ctx, LOGIN_SECONDS*time.Second)
	defer cancel()
	l, err := net.Listen("tcp4", "127.0.0.1:"+p.port)
	if err != nil {
		return nil, fmt.Errorf("cannot listen for %s login callback: %w", p.name, err)
	}
	defer l.Close()
	host := fmt.Sprintf("localhost:%d", l.Addr().(*net.TCPAddr).Port)
	p.config.RedirectURL = "http://" + host + p.path
	// Claude expects state in the same unpadded base64url format as the
	// PKCE verifier. Generate them independently so the verifier stays private.
	state, verifier := oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
	options := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier)}
	if p.name == "codex" {
		options = append(options, oauth2.SetAuthURLParam("id_token_add_organizations", "true"), oauth2.SetAuthURLParam("codex_cli_simplified_flow", "true"), oauth2.SetAuthURLParam("originator", "codex_cli_rs"))
	} else {
		options = append(options, oauth2.SetAuthURLParam("code", "true"))
		if p.sso {
			options = append(options, oauth2.SetAuthURLParam("login_method", "sso"))
		}
		if p.email != "" {
			options = append(options, oauth2.SetAuthURLParam("login_hint", p.email))
		}
	}
	result := make(chan string, 1)
	server := &http.Server{ReadTimeout: START_SECONDS * time.Second, WriteTimeout: START_SECONDS * time.Second, MaxHeaderBytes: FRAME_BYTES, ErrorLog: log.New(io.Discard, "", 0)}
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		q := r.URL.Query()
		if r.Method != "GET" || r.Host != host || r.URL.Path != p.path || len(q["state"]) != 1 || q.Get("state") != state {
			http.Error(w, "Invalid login callback.", http.StatusBadRequest)
			return
		}
		code := q.Get("code")
		if len(q["code"]) != 1 || q.Has("error") {
			code = ""
		}
		fmt.Fprintln(w, "Return to nanoagent in your terminal to check the sign-in result.")
		_ = http.NewResponseController(w).Flush()
		select {
		case result <- code:
		default:
		}
	})
	done := make(chan struct{})
	go func() { defer close(done); _ = server.Serve(l) }()
	defer server.Close()
	fmt.Fprintf(os.Stderr, "Opening %s sign-in in your browser…\n", p.name)
	if err := open(ctx, p.config.AuthCodeURL(state, options...)); err != nil {
		return nil, err
	}
	var code string
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("login stopped: %w", ctx.Err())
	case <-done:
		return nil, errors.New("login callback listener stopped")
	case code = <-result:
	}
	if code == "" {
		return nil, errors.New("sign-in declined or missing authorization code")
	}
	if p.name == "claude" {
		return p.exchangeClaude(ctx, code, state, verifier)
	}
	ctx = context.WithValue(ctx, oauth2.HTTPClient, tokenClient())
	token, err := p.config.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil || token.AccessToken == "" || token.RefreshToken == "" {
		return nil, errors.New("sign-in failed during token exchange, please retry")
	}
	return token, nil
}

// Claude Code binds the JSON exchange to the callback state. Never echo a response body.
func (p provider) exchangeClaude(ctx context.Context, code, state, verifier string) (*oauth2.Token, error) {
	data, err := json.Marshal(map[string]string{
		"grant_type": "authorization_code", "code": code, "state": state,
		"redirect_uri": p.config.RedirectURL, "client_id": p.config.ClientID,
		"code_verifier": verifier,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.config.Endpoint.TokenURL, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := tokenClient().Do(req)
	if err != nil {
		return nil, errors.New("could not reach Claude token service")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Claude token exchange failed (HTTP %d)", res.StatusCode)
	}
	var reply struct {
		Access   string `json:"access_token"`
		Refresh  string `json:"refresh_token"`
		Lifetime int64  `json:"expires_in"`
		Scope    string `json:"scope"`
	}
	if json.NewDecoder(io.LimitReader(res.Body, FRAME_BYTES)).Decode(&reply) != nil || reply.Access == "" || reply.Refresh == "" {
		return nil, errors.New("Claude token service returned an invalid grant")
	}
	token := &oauth2.Token{AccessToken: reply.Access, RefreshToken: reply.Refresh}
	if reply.Lifetime > 0 {
		token.Expiry = time.Now().Add(time.Duration(reply.Lifetime) * time.Second)
	}
	return token.WithExtra(object{"scope": reply.Scope}), nil
}

const loginUsage = "nanoagent login codex [--force]\n       nanoagent login claude [--force] [--sso] [--email ADDRESS]"

func login(ctx context.Context, args []string) error {
	usage := errors.New("usage: " + loginUsage)
	if len(args) == 0 {
		return usage
	}
	p, err := loginProvider(args[0])
	if err != nil {
		return err
	}
	flags := flag.NewFlagSet("login", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	force := flags.Bool("force", false, "replace existing grant")
	if p.name == "claude" {
		flags.BoolVar(&p.sso, "sso", false, "use work SSO")
		flags.StringVar(&p.email, "email", "", "sign-in email")
	}
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || strings.HasPrefix(p.email, "-") {
		return usage
	}
	return p.login(ctx, *force, openBrowser)
}
