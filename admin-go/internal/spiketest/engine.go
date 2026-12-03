package spiketest

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// Person is someone the fake engine signs in: their answer to GET /admin/me.
type Person struct {
	ID          string
	Email       string
	DisplayName string
	// OrgID is the organisation the engine says they administer; empty for none.
	OrgID     string
	Scopes    []string
	Delegated map[string][]string
	// Kind is "person" unless set: the engine names a service's token "client".
	Kind string
}

// Engine is a Signari engine as far as the console sees one: discovery, the token and
// revocation endpoints, and GET /admin/me. It checks what the real one checks of the
// console's requests (the client's credentials, the PKCE verifier against the challenge,
// the redirect URI, a second factor asked for, the Admin API's audience) and records what
// the console did, so a test can say it happened.
type Engine struct {
	*httptest.Server
	ClientID, ClientSecret, RedirectURI string
	// ExpiresIn is the lifetime of the access tokens it issues, in seconds.
	ExpiresIn int

	mu      sync.Mutex
	people  map[string]Person
	codes   map[string]grant
	access  map[string]string // access token -> person
	refresh map[string]string // refresh token -> person
	ended   map[string]bool   // people whose Signari session has ended
	revoked []string
	grants  []string // the grant type of each token request it answered
	issued  []string // every token it issued
}

// Issued lists every access and refresh token the engine issued.
func (e *Engine) Issued() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.issued...)
}

type grant struct {
	person, challenge, redirect string
}

// NewEngine starts a fake engine, stopped when the test ends.
func NewEngine(t testing.TB) *Engine {
	t.Helper()
	e := &Engine{
		ClientID:     "console-" + tag(),
		ClientSecret: "secret-" + tag(),
		RedirectURI:  "http://localhost/signari/callback",
		ExpiresIn:    300,
		people:       map[string]Person{},
		codes:        map[string]grant{},
		access:       map[string]string{},
		refresh:      map[string]string{},
		ended:        map[string]bool{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", e.discovery)
	mux.HandleFunc("POST /token", e.token)
	mux.HandleFunc("POST /revoke", e.revoke)
	mux.HandleFunc("GET /admin/me", e.me)
	e.Server = httptest.NewServer(mux)
	t.Cleanup(e.Close)

	return e
}

// Env is what points a console at this engine.
func (e *Engine) Env() map[string]string {
	return map[string]string{
		"SIGNARI_ISSUER":                e.URL,
		"SIGNARI_CONSOLE_CLIENT_ID":     e.ClientID,
		"SIGNARI_CONSOLE_CLIENT_SECRET": e.ClientSecret,
		"SIGNARI_CONSOLE_REDIRECT_URI":  e.RedirectURI,
		"SIGNARI_ADMIN_URL":             e.URL,
	}
}

// Admit makes p someone the engine signs in, or changes what it says of them.
func (e *Engine) Admit(p Person) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if p.Kind == "" {
		p.Kind = "person"
	}
	e.people[p.ID] = p
}

// End ends the person's Signari session: their tokens answer for nobody from now on.
func (e *Engine) End(person string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ended[person] = true
}

// Revoked lists the refresh tokens the console gave up.
func (e *Engine) Revoked() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.revoked...)
}

// Grants lists the grant type of every token request the engine answered, in order.
func (e *Engine) Grants() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.grants...)
}

// Authorize is the person signing in at the engine: it checks the authorization request
// the console sent the browser to (location) and returns where the engine sends the
// browser back, as a path on the console.
func (e *Engine) Authorize(t testing.TB, location, person string) string {
	t.Helper()
	u, err := url.Parse(location)
	if err != nil {
		t.Fatalf("the console sent the browser to %q: %v", location, err)
	}
	q := u.Query()
	for name, want := range map[string]string{
		"response_type":         "code",
		"client_id":             e.ClientID,
		"redirect_uri":          e.RedirectURI,
		"code_challenge_method": "S256",
		"acr_values":            "2",
		"resource":              e.URL + "/admin",
	} {
		if got := q.Get(name); got != want {
			t.Fatalf("the authorization request's %s is %q, want %q (%s)", name, got, want, location)
		}
	}
	if q.Get("state") == "" || q.Get("code_challenge") == "" {
		t.Fatalf("the authorization request has no state or no PKCE challenge: %s", location)
	}
	code := "code-" + tag()
	e.mu.Lock()
	e.codes[code] = grant{person: person, challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri")}
	e.mu.Unlock()

	return "/signari/callback?" + url.Values{"code": {code}, "state": {q.Get("state")}}.Encode()
}

func (e *Engine) discovery(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"issuer":                 e.URL,
		"authorization_endpoint": e.URL + "/authorize",
		"token_endpoint":         e.URL + "/token",
		"revocation_endpoint":    e.URL + "/revoke",
	})
}

func (e *Engine) authenticated(r *http.Request) bool {
	id, secret, ok := r.BasicAuth()
	if !ok {
		return false
	}
	id, _ = url.QueryUnescape(id)
	secret, _ = url.QueryUnescape(secret)
	return id == e.ClientID && secret == e.ClientSecret
}

func (e *Engine) token(w http.ResponseWriter, r *http.Request) {
	if !e.authenticated(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	_ = r.ParseForm()
	e.mu.Lock()
	defer e.mu.Unlock()
	e.grants = append(e.grants, r.PostForm.Get("grant_type"))
	var person string
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		g, ok := e.codes[r.PostForm.Get("code")]
		delete(e.codes, r.PostForm.Get("code"))
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge || r.PostForm.Get("redirect_uri") != g.redirect {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
			return
		}
		person = g.person
	case "refresh_token":
		p, ok := e.refresh[r.PostForm.Get("refresh_token")]
		delete(e.refresh, r.PostForm.Get("refresh_token"))
		if !ok || e.ended[p] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
			return
		}
		person = p
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
		return
	}
	access, refresh := "at-"+tag(), "rt-"+tag()
	e.access[access] = person
	e.refresh[refresh] = person
	e.issued = append(e.issued, access, refresh)
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": access, "refresh_token": refresh, "token_type": "Bearer", "expires_in": e.ExpiresIn,
	})
}

func (e *Engine) revoke(w http.ResponseWriter, r *http.Request) {
	if !e.authenticated(r) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	_ = r.ParseForm()
	e.mu.Lock()
	defer e.mu.Unlock()
	token := r.PostForm.Get("token")
	delete(e.refresh, token)
	e.revoked = append(e.revoked, token)
	w.WriteHeader(http.StatusOK)
}

func (e *Engine) me(w http.ResponseWriter, r *http.Request) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	e.mu.Lock()
	person, known := e.access[token]
	p, admitted := e.people[person]
	ended := e.ended[person]
	e.mu.Unlock()
	if !ok || !known || !admitted || ended {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var org *string
	if p.OrgID != "" {
		org = &p.OrgID
	}
	scopes := p.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"kind": p.Kind, "name": p.DisplayName, "org_id": org, "scopes": scopes, "delegated": p.Delegated,
		"user": map[string]string{"id": p.ID, "email": p.Email, "display_name": p.DisplayName},
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// NewID is a random identifier shaped as a UUID, for a person the engine knows of.
func NewID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-4" + h[13:16] + "-a" + h[17:20] + "-" + h[20:32]
}
