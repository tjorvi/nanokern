package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/oauth2"
)

func fakeJWT(payload string) string {
	return "test." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".test"
}

func TestBrokerLogin(t *testing.T) {
	for _, name := range []string{"codex", "claude"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("BORDERGUARD_AGENTS_DIR", root)
			p, err := loginProvider(name)
			if err != nil {
				t.Fatal(err)
			}
			if name == "codex" && p.port != "1455" {
				t.Fatal("wrong Codex callback port")
			}
			if name == "claude" {
				p.sso = true
				p.email = "work+test@example.com"
			}
			p.port = "0"
			auth := make(chan url.Values, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				q := <-auth
				if name == "claude" {
					var fields map[string]string
					if r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&fields) != nil {
						t.Error("expected JSON exchange")
					}
					r.Form = url.Values{}
					for k, v := range fields {
						r.Form.Set(k, v)
					}
				}
				if r.Method != "POST" || r.FormValue("grant_type") != "authorization_code" || r.FormValue("code") != "approved" || r.FormValue("redirect_uri") != q.Get("redirect_uri") || r.FormValue("client_id") != p.config.ClientID || oauth2.S256ChallengeFromVerifier(r.FormValue("code_verifier")) != q.Get("code_challenge") {
					t.Error("wrong token exchange")
				}
				if name == "claude" && r.FormValue("state") != q.Get("state") {
					t.Error("missing Claude state")
				}
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(object{"access_token": "stand-in-access", "refresh_token": "stand-in-refresh", "expires_in": 3600, "id_token": fakeJWT(`{"https://api.openai.com/auth":{"chatgpt_account_id":"account"}}`)})
			}))
			defer server.Close()
			p.config.Endpoint.TokenURL = server.URL
			browser := func(ctx context.Context, link string) error {
				u, err := url.Parse(link)
				if err != nil {
					return err
				}
				q := u.Query()
				if !strings.HasPrefix(link, p.config.Endpoint.AuthURL+"?") || q.Get("state") == "" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || !strings.HasSuffix(q.Get("redirect_uri"), p.path) {
					t.Fatal("bad authorize URL")
				}
				if name == "claude" && (q.Get("login_method") != "sso" || q.Get("login_hint") != p.email || len(q.Get("state")) != base64.RawURLEncoding.EncodedLen(sha256.Size) || q.Get("state") == q.Get("code_challenge")) {
					t.Error("incorrect Claude SSO parameters")
				}
				auth <- q
				for _, s := range []string{"", "wrong", q.Get("state")} {
					r, err := http.Get(q.Get("redirect_uri") + "?code=approved&state=" + s)
					if err != nil {
						return err
					}
					r.Body.Close()
					if (r.StatusCode == http.StatusOK) != (s == q.Get("state")) {
						t.Fatal("callback state check failed")
					}
				}
				return nil
			}
			if err := p.login(t.Context(), false, browser); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(root, name, "auth.json")
			info, err := os.Stat(path)
			if err != nil || info.Mode().Perm() != 0600 {
				t.Fatal("grant permissions")
			}
			data, err := os.ReadFile(path)
			var grant object
			if err != nil || json.Unmarshal(data, &grant) != nil {
				t.Fatal("grant missing")
			}
			tokens := grant
			if name == "codex" {
				tokens = grant["tokens"].(object)
				if tokens["account_id"] != "account" || grant["auth_mode"] != "chatgpt" {
					t.Fatal("invalid Codex metadata")
				}
			} else if grant["expires_at"].(float64) <= float64(time.Now().UnixMilli()) {
				t.Fatal("invalid Claude expiry")
			}
			if tokens["access_token"] != "stand-in-access" || tokens["refresh_token"] != "stand-in-refresh" {
				t.Fatal("unexpected grant format")
			}
			never := func(context.Context, string) error { t.Fatal("opened browser for existing grant"); return nil }
			if err = p.login(t.Context(), false, never); err != nil {
				t.Fatal(err)
			}
			p.config.Endpoint.TokenURL = server.URL + "/denied"
			decline := func(_ context.Context, link string) error {
				u, _ := url.Parse(link)
				q := u.Query()
				r, err := http.Get(q.Get("redirect_uri") + "?error=access_denied&state=" + q.Get("state"))
				if err == nil {
					r.Body.Close()
				}
				return err
			}
			if err = p.login(t.Context(), true, decline); err == nil {
				t.Fatal("denial accepted")
			}
			after, err := os.ReadFile(path)
			if err != nil || string(after) != string(data) {
				t.Fatal("failed login damaged prior grant")
			}
		})
	}
}

func TestConcurrentCodexStartup(t *testing.T) {
	base := t.TempDir()
	t.Setenv("BORDERGUARD_AGENTS_DIR", base)
	dir := filepath.Join(base, "codex")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "auth.json")
	if err := saveGrant(path, object{"tokens": object{"access_token": "expired", "refresh_token": "old"}}); err != nil {
		t.Fatal(err)
	}
	// Stand in for another process rotating the grant during launch.
	lock, err := os.Create(filepath.Join(dir, ".nanoagent-refresh"))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		if err := checkGrant(t.Context(), "codex"); err != errGrantBusy {
			t.Fatalf("expected busy grant after timeout, got %v", err)
		}
		result := make(chan error, 1)
		ctx, cancel := context.WithCancel(t.Context())
		go func() { result <- checkGrant(ctx, "codex") }()
		synctest.Wait()
		cancel()
		if err := <-result; err != context.Canceled {
			t.Fatalf("expected canceled wait, got %v", err)
		}

		go func() { result <- checkGrant(t.Context(), "codex") }()
		synctest.Wait()
		select {
		case err := <-result:
			t.Fatalf("startup returned while rotation held the lock: %v", err)
		default:
		}
		access := fakeJWT(fmt.Sprintf(`{"exp":%d}`, time.Now().Add(time.Hour).Unix()))
		if err := saveGrant(path, object{"tokens": object{"access_token": access, "refresh_token": "new"}}); err != nil {
			t.Fatal(err)
		}
		if err := lock.Close(); err != nil {
			t.Fatal(err)
		}
		if err := <-result; err != nil {
			t.Fatal(err)
		}
	})
}

func TestCodexRotation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BORDERGUARD_AGENTS_DIR", dir)
	t.Setenv("PATH", "")
	path := filepath.Join(dir, "codex", "auth.json")
	if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := saveGrant(path, object{"tokens": object{"access_token": "expired", "refresh_token": "old", "account_id": "account"}}); err != nil {
		t.Fatal(err)
	}
	p, _ := loginProvider("codex")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req object
		if json.NewDecoder(r.Body).Decode(&req) != nil || req["refresh_token"] != "old" || req["grant_type"] != "refresh_token" {
			t.Error("invalid refresh")
		}
		access := fakeJWT(fmt.Sprintf(`{"exp":%d}`, time.Now().Add(time.Hour).Unix()))
		json.NewEncoder(w).Encode(object{"access_token": access, "refresh_token": "new"})
	}))
	p.config.Endpoint.TokenURL = server.URL
	defer server.Close()
	if err := p.refreshCodex(t.Context()); err != nil {
		t.Fatal(err)
	}
	server.Close()
	if err := p.refreshCodex(t.Context()); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	var grant object
	if err := json.Unmarshal(data, &grant); err != nil {
		t.Fatal(err)
	}
	tokens := grant["tokens"].(object)
	if tokens["refresh_token"] != "new" || tokens["account_id"] != "account" {
		t.Fatal("rotation failed")
	}
	t.Setenv("CODEX_HOME", filepath.Dir(path))
	if _, err := grantDir("codex"); err == nil {
		t.Fatal("accepted interactive home")
	}
}

func TestLoginArguments(t *testing.T) {
	for _, args := range [][]string{nil, {"other"}, {"codex", "--token"}, {"claude", "extra"}, {"codex", "--sso"}, {"claude", "--email"}} {
		if login(t.Context(), args) == nil {
			t.Fatal("unexpected login arguments accepted")
		}
	}
}
