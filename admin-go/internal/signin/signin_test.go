package signin

// Spike S3, the console's half: does sign-in let only a person with a second factor in?
//
// The engine decides who signed in and whether their session proved a second factor, and
// answers GET /admin/me accordingly; the console's part is to ask for a second factor,
// to bind the code to the request with PKCE and state, and to let nobody in that the
// engine does not name as a person with a role. These tests run the console's client
// against a fake engine that behaves as the real one does at those points. The other
// half, a real engine refusing a password-only session and admitting a passkey one, runs
// against the engine itself in Phase 1.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// engine is a fake Signari: discovery, a token endpoint that checks PKCE, and /admin/me
// answering for whichever session the code was issued to.
type engine struct {
	srv       *httptest.Server
	challenge string // the code_challenge the authorization request carried
	session   string // what the session behind the code proved: "second-factor", "password", "service" or "no-role"
}

func newEngine(t *testing.T) *engine {
	t.Helper()
	e := &engine{session: "second-factor"}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 e.srv.URL,
			"authorization_endpoint": e.srv.URL + "/authorize",
			"token_endpoint":         e.srv.URL + "/token",
		})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		id, secret, ok := r.BasicAuth()
		if !ok || id != "console" || secret != "s3cret" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_client"})
			return
		}
		sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
		if r.PostFormValue("code") != "the-code" || base64.RawURLEncoding.EncodeToString(sum[:]) != e.challenge {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "token-for-" + e.session, "expires_in": 300})
	})
	mux.HandleFunc("GET /admin/me", func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer token-for-second-factor":
			_, _ = w.Write([]byte(`{"kind":"person","user":{"id":"u1"},"scopes":["users:read"]}`))
		case "Bearer token-for-password":
			// The engine's answer for a session that proved no second factor.
			w.WriteHeader(http.StatusForbidden)
		case "Bearer token-for-service":
			_, _ = w.Write([]byte(`{"kind":"service","scopes":["users:read"]}`))
		case "Bearer token-for-no-role":
			_, _ = w.Write([]byte(`{"kind":"person","user":{"id":"u2"},"scopes":[]}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	})
	e.srv = httptest.NewServer(mux)
	t.Cleanup(e.srv.Close)

	return e
}

func (e *engine) client() *Client {
	return &Client{Issuer: e.srv.URL, ClientID: "console", ClientSecret: "s3cret",
		RedirectURI: "https://console.example.test/signari/callback", AdminURL: e.srv.URL, HTTP: e.srv.Client()}
}

// begin starts a sign-in and records, as the engine would, the challenge it carried.
func (e *engine) begin(t *testing.T, c *Client) (url.Values, Pending) {
	t.Helper()
	to, pending, err := c.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(to)
	if err != nil {
		t.Fatal(err)
	}
	e.challenge = u.Query().Get("code_challenge")

	return u.Query(), pending
}

func TestSignInAsksForASecondFactorWithPKCE(t *testing.T) {
	e := newEngine(t)
	q, pending := e.begin(t, e.client())
	for name, want := range map[string]string{
		"response_type":         "code",
		"client_id":             "console",
		"scope":                 "openid offline_access",
		"acr_values":            "2",
		"code_challenge_method": "S256",
		"resource":              e.srv.URL + "/admin",
		"state":                 pending.State,
	} {
		if got := q.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	sum := sha256.Sum256([]byte(pending.Verifier))
	if q.Get("code_challenge") != base64.RawURLEncoding.EncodeToString(sum[:]) {
		t.Error("code_challenge is not the S256 of the verifier kept")
	}
	if len(pending.State) < 32 || len(pending.Verifier) < 43 {
		t.Errorf("state %d and verifier %d characters: too short to be unguessable", len(pending.State), len(pending.Verifier))
	}
}

func TestOnlyAPersonWithASecondFactorAndARoleGetsIn(t *testing.T) {
	for _, tc := range []struct {
		session string
		admit   bool
	}{
		{"second-factor", true},
		{"password", false},
		{"service", false},
		{"no-role", false},
	} {
		t.Run(tc.session, func(t *testing.T) {
			e := newEngine(t)
			e.session = tc.session
			c := e.client()
			_, pending := e.begin(t, c)
			me, _, err := c.Complete(context.Background(), pending, pending.State, "the-code")
			if tc.admit {
				if err != nil || me.User.ID != "u1" {
					t.Fatalf("a person with a second factor was refused: %v", err)
				}
				return
			}
			var refused *Refused
			if !errors.As(err, &refused) {
				t.Fatalf("a %s session was let in (%+v, %v)", tc.session, me, err)
			}
		})
	}
}

func TestACallbackNotStartedHereIsRefused(t *testing.T) {
	e := newEngine(t)
	c := e.client()
	_, pending := e.begin(t, c)
	for name, try := range map[string]func() error{
		"another state": func() error {
			_, _, err := c.Complete(context.Background(), pending, "forged", "the-code")
			return err
		},
		"nothing pending": func() error {
			_, _, err := c.Complete(context.Background(), Pending{}, "", "the-code")
			return err
		},
		"another verifier": func() error {
			_, _, err := c.Complete(context.Background(), Pending{State: pending.State, Verifier: "stolen-code-no-verifier"}, pending.State, "the-code")
			return err
		},
	} {
		var refused *Refused
		if err := try(); !errors.As(err, &refused) {
			t.Errorf("%s: not refused (%v)", name, err)
		}
	}
}

// A server that answers discovery with another issuer's document is not that issuer.
func TestADiscoveryDocumentForAnotherIssuerIsRefused(t *testing.T) {
	e := newEngine(t)
	impostor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 e.srv.URL,
			"authorization_endpoint": e.srv.URL + "/authorize",
		})
	}))
	t.Cleanup(impostor.Close)
	c := e.client()
	c.Issuer, c.HTTP = impostor.URL, impostor.Client()
	if _, _, err := c.Begin(context.Background()); err == nil {
		t.Fatal("a discovery document naming another issuer was used")
	}
}
