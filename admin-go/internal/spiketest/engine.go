package spiketest

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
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
	// All is the deployment's own token, SIGNARI_ADMIN_TOKEN: every scope, as the real
	// engine's break-glass principal holds them (ScopeAll).
	All bool
}

// holds reports whether p's token holds scope.
func (p Person) holds(scope string) bool { return p.All || slices.Contains(p.Scopes, scope) }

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
	// AdminToken is the deployment's own Admin API token, which Env names as
	// SIGNARI_ADMIN_TOKEN: the break-glass account writes with it.
	AdminToken string
	// EndSession is the end_session_endpoint its discovery names, its own /oauth2/logout
	// unless a test says otherwise; empty, discovery names none.
	EndSession string

	mu sync.Mutex
	// paths is what it answers to GET /admin/organizations/{orgID}/sign-in-flow/paths, the
	// org_id put in: the built-in journeys of the PHP console's test unless SetJourneys
	// says otherwise.
	paths   map[string]any
	people  map[string]Person
	codes   map[string]grant
	access  map[string]string // access token -> person
	refresh map[string]string // refresh token -> person
	ended   map[string]bool   // people whose Signari session has ended
	revoked []string
	hints   []string // the token_type_hint of each revocation
	// refusals are the answers Refuse set, by method and path.
	refusals map[string]refusal
	bearers  []string          // the access token of each GET /admin/me
	grants   []string          // the grant type of each token request it answered
	issued   []string          // every token it issued
	ids      map[string]string // person -> the ID token their sign-in was given
	writes   []Write
	reads    []Write
	sent     []string
	db       *sql.DB
}

// Write is one write the console asked of the Admin API, as the engine received it, and
// the status it answered.
type Write struct {
	Method, Path, IfMatch, Operator string
	// Person is whose token made the request, "" for a token the engine did not issue.
	Person string
	Status int
}

// Sent lists what each write the console asked for sent, as it was sent, in the order
// Writes lists them.
func (e *Engine) Sent() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.sent...)
}

// Writes lists the writes the console asked for, in order.
func (e *Engine) Writes() []Write {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]Write(nil), e.writes...)
}

// Writable lets the engine make the Admin API's writes in m, the suite database, as the
// real engine makes them in its own (engine/internal/adminapi): the configuration
// version's row locked first, the write held to If-Match, the row checked against the
// token's organisation, and the version moved on. Without it, every write answers 503.
func (e *Engine) Writable(m *sql.DB) { e.db = m }

// Issued lists every access and refresh token the engine issued.
func (e *Engine) Issued() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.issued...)
}

type grant struct {
	person, challenge, redirect string
	// offline is whether the sign-in asked for offline_access, without which the engine
	// issues no refresh token.
	offline bool
}

// NewEngine starts a fake engine, stopped when the test ends.
func NewEngine(t testing.TB) *Engine {
	t.Helper()
	e := &Engine{
		ClientID:     "console-" + tag(),
		ClientSecret: "secret-" + tag(),
		RedirectURI:  "http://localhost/signari/callback",
		ExpiresIn:    300,
		AdminToken:   "deployment-" + tag(),
		paths: map[string]any{"applied": false, "flows": []map[string]any{
			{"name": "login", "on": "authentication", "paths": []map[string]any{
				{"stages": []string{"password", "totp"}, "when": []string{"has_totp"}},
				{"stages": []string{"password"}, "when": []string{}},
			}},
		}},
		people:  map[string]Person{},
		codes:   map[string]grant{},
		access:  map[string]string{},
		refresh: map[string]string{},
		ended:   map[string]bool{},
		ids:     map[string]string{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", e.discovery)
	mux.HandleFunc("POST /token", e.token)
	mux.HandleFunc("POST /revoke", e.revoke)
	mux.HandleFunc("GET /admin/me", e.me)
	mux.HandleFunc("DELETE /admin/sessions/{sid}", e.recorded(e.endSession))
	mux.HandleFunc("PUT /admin/groups/{groupID}/members/{userID}", e.recorded(e.addMember))
	mux.HandleFunc("DELETE /admin/groups/{groupID}/members/{userID}", e.recorded(e.removeMember))
	mux.HandleFunc("PUT /admin/organizations/{orgID}/messages/{locale}/{key}", e.recorded(e.putMessage))
	mux.HandleFunc("DELETE /admin/organizations/{orgID}/messages/{locale}/{key}", e.recorded(e.removeMessage))
	mux.HandleFunc("PUT /admin/organizations/{orgID}/brand", e.recorded(e.putBrand))
	mux.HandleFunc("DELETE /admin/organizations/{orgID}/brand", e.recorded(e.removeBrand))
	mux.HandleFunc("GET /admin/organizations/{orgID}/sign-in-flow/paths", e.reading(e.journeys))
	mux.HandleFunc("POST /admin/clients", e.recorded(e.createClient))
	mux.HandleFunc("PATCH /admin/clients/{clientID}", e.recorded(e.patchClient))
	mux.HandleFunc("POST /admin/clients/{clientID}/rotate-secret", e.recorded(e.rotateSecret))
	mux.HandleFunc("POST /admin/users", e.recorded(e.createUser))
	mux.HandleFunc("PATCH /admin/users/{userID}", e.recorded(e.patchUser))
	mux.HandleFunc("GET /admin/users/{userID}/factors", e.reading(e.userFactors))
	mux.HandleFunc("DELETE /admin/users/{userID}/factors/{kind}", e.recorded(e.removeFactor))
	mux.HandleFunc("DELETE /admin/users/{userID}/factors/{kind}/{factorID}", e.recorded(e.removeFactor))
	mux.HandleFunc("POST /admin/users/{userID}/passkey-link", e.recorded(e.passkeyLink))
	mux.HandleFunc("POST /admin/subjects/{subjectID}/erase", e.recorded(e.erase))
	mux.HandleFunc("GET /admin/subjects/{subjectID}/export", e.reading(e.export))
	e.Server = httptest.NewServer(mux)
	t.Cleanup(e.Close)
	e.EndSession = e.URL + "/oauth2/logout"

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
		"SIGNARI_ADMIN_TOKEN":           e.AdminToken,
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
	// The engine's own authorization endpoint, as its discovery names it: the right query
	// sent anywhere else signs nobody in.
	if at := u.Scheme + "://" + u.Host + u.Path; at != e.URL+"/authorize" {
		t.Fatalf("the console sent the browser to %s, want the engine's %s/authorize", at, e.URL)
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
	e.codes[code] = grant{person: person, challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri"),
		offline: slices.Contains(strings.Fields(q.Get("scope")), "offline_access")}
	e.mu.Unlock()

	return "/signari/callback?" + url.Values{"code": {code}, "state": {q.Get("state")}}.Encode()
}

// IDToken is the ID token person's sign-in was given, "" for none.
func (e *Engine) IDToken(person string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.ids[person]
}

// SignOut is the browser arriving at the engine's end-session endpoint from the console's
// Sign out: it checks the request as the real engine reads one (engine/internal/httpapi,
// endSession), the hint being the ID token person's sign-in was given, and returns where
// the engine sends the browser back, as a path on the console.
func (e *Engine) SignOut(t testing.TB, location, person string) string {
	t.Helper()
	u, err := url.Parse(location)
	if err != nil {
		t.Fatalf("Sign out sent the browser to %q: %v", location, err)
	}
	if at := u.Scheme + "://" + u.Host + u.Path; at != e.URL+"/oauth2/logout" {
		t.Fatalf("Sign out sent the browser to %s, want the engine's %s/oauth2/logout", at, e.URL)
	}
	q := u.Query()
	for name, want := range map[string]string{
		"client_id":                e.ClientID,
		"id_token_hint":            e.IDToken(person),
		"post_logout_redirect_uri": strings.TrimSuffix(e.RedirectURI, "/signari/callback") + "/sign-in",
	} {
		if got := q.Get(name); want == "" || got != want {
			t.Fatalf("the end-session request's %s is %q, want %q (%s)", name, got, want, location)
		}
	}
	e.End(person)

	return "/sign-in"
}

func (e *Engine) discovery(w http.ResponseWriter, r *http.Request) {
	doc := map[string]string{
		"issuer":                 e.URL,
		"authorization_endpoint": e.URL + "/authorize",
		"token_endpoint":         e.URL + "/token",
		"revocation_endpoint":    e.URL + "/revoke",
	}
	if e.EndSession != "" {
		doc["end_session_endpoint"] = e.EndSession
	}
	writeJSON(w, http.StatusOK, doc)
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
	person, offline := "", true
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		g, ok := e.codes[r.PostForm.Get("code")]
		delete(e.codes, r.PostForm.Get("code"))
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge || r.PostForm.Get("redirect_uri") != g.redirect {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
			return
		}
		person, offline = g.person, g.offline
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
	access := "at-" + tag()
	e.access[access] = person
	e.issued = append(e.issued, access)
	answer := map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": e.ExpiresIn}
	// As the engine's mintSet: a refresh token only for a sign-in that asked for
	// offline_access, and a refresh goes on giving one.
	if offline {
		refresh := "rt-" + tag()
		e.refresh[refresh] = person
		e.issued = append(e.issued, refresh)
		answer["refresh_token"] = refresh
	}
	// An ID token for the sign-in, the console asking for openid, and none for a refresh:
	// the console keeps the sign-in's to sign out with.
	if r.PostForm.Get("grant_type") == "authorization_code" {
		id := "idt-" + tag()
		e.ids[person] = id
		answer["id_token"] = id
	}
	writeJSON(w, http.StatusOK, answer)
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
	e.hints = append(e.hints, r.PostForm.Get("token_type_hint"))
	w.WriteHeader(http.StatusOK)
}

// Hints are the token_type_hint of each revocation, in the order of Revoked.
func (e *Engine) Hints() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.hints...)
}

// Bearers are the access tokens GET /admin/me was asked with, in order.
func (e *Engine) Bearers() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.bearers...)
}

func (e *Engine) me(w http.ResponseWriter, r *http.Request) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	e.mu.Lock()
	e.bearers = append(e.bearers, token)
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

// Refuse makes the engine answer method on path, as the console sends it, with status and
// body in place of what it would do, from now until the test ends: a refusal or a failure
// the test could not otherwise bring about. The request is recorded as any other, with the
// status answered. A status of 0 answers nothing: the connection is dropped once the
// request has arrived, as an engine that fell over would, and nothing is recorded.
func (e *Engine) Refuse(method, path string, status int, body map[string]string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.refusals == nil {
		e.refusals = map[string]refusal{}
	}
	e.refusals[method+" "+path] = refusal{status: status, body: body}
}

type refusal struct {
	status int
	body   map[string]string
}

// serve answers the request with h, or with the refusal Refuse set for it.
func (e *Engine) serve(h func(http.ResponseWriter, *http.Request, Person, bool), w http.ResponseWriter, r *http.Request, p Person, ok bool) {
	e.mu.Lock()
	f, refused := e.refusals[r.Method+" "+r.URL.EscapedPath()]
	e.mu.Unlock()
	switch {
	case refused && f.status == 0:
		panic(http.ErrAbortHandler)
	case refused:
		writeJSON(w, f.status, f.body)
	default:
		h(w, r, p, ok)
	}
}

// answered keeps the status a handler answered.
type answered struct {
	http.ResponseWriter
	code int
}

func (s *answered) WriteHeader(code int) {
	s.code = code
	s.ResponseWriter.WriteHeader(code)
}

// recorded keeps each write the console asks for, and what the engine answered.
func (e *Engine) recorded(h func(http.ResponseWriter, *http.Request, Person, bool)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := e.bearer(r)

		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		s := &answered{ResponseWriter: w, code: http.StatusOK}
		e.serve(h, s, r, p, ok)
		e.mu.Lock()
		e.writes = append(e.writes, Write{
			Method: r.Method, Path: r.URL.EscapedPath(), IfMatch: r.Header.Get("If-Match"),
			Operator: r.Header.Get("Signari-Operator"), Person: p.ID, Status: s.code,
		})
		e.sent = append(e.sent, string(body))
		e.mu.Unlock()
	}
}

var ifMatch = regexp.MustCompile(`^"([0-9]+)"$`)

// allowed is the real engine's auth, before any handler runs: the bearer, then the scope.
// It answers the request itself when one of them refuses.
func (e *Engine) allowed(w http.ResponseWriter, p Person, ok bool, scope string) bool {
	switch {
	case !ok:
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return false
	case !p.holds(scope):
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient_scope", "detail": "this token does not hold " + scope})
		return false
	case e.db == nil:
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "no_database"})
		return false
	}
	return true
}

// begin starts a write as the real engine's auth and mutateIf start one: the bearer, then
// the scope, then the If-Match, then the precondition under the version's lock. It
// answers the request itself and returns no transaction when one of them refuses.
func (e *Engine) begin(w http.ResponseWriter, r *http.Request, p Person, ok bool, scope string) *sql.Tx {
	if !e.allowed(w, p, ok, scope) {
		return nil
	}
	var expected int64
	present := r.Header.Get("If-Match") != ""
	if present {
		m := ifMatch.FindStringSubmatch(r.Header.Get("If-Match"))
		if m == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_if_match"})
			return nil
		}
		expected, _ = strconv.ParseInt(m[1], 10, 64)
	}
	ctx := r.Context()
	tx, err := e.db.BeginTx(ctx, nil)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return nil
	}
	var current int64
	if err := tx.QueryRowContext(ctx, `select version from core.config_version where id = true for update`).Scan(&current); err != nil {
		_ = tx.Rollback()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return nil
	}
	if present && expected != current {
		_ = tx.Rollback()
		w.Header().Set("ETag", `"`+strconv.FormatInt(current, 10)+`"`)
		writeJSON(w, http.StatusPreconditionFailed, map[string]any{
			"error":            "precondition_failed",
			"detail":           fmt.Sprintf("the configuration was at version %d, not the expected %d", current, expected),
			"expected_version": expected, "current_version": current,
		})
		return nil
	}
	return tx
}

// commit moves the version on and commits, as mutateIf does, and sets the ETag; it answers
// the request itself when it cannot.
func commit(w http.ResponseWriter, r *http.Request, tx *sql.Tx) (int64, bool) {
	var version int64
	if err := tx.QueryRowContext(r.Context(), `update core.config_version set version = version + 1, bumped_at = now() where id = true returning version`).Scan(&version); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return 0, false
	}
	if err := tx.Commit(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return 0, false
	}
	w.Header().Set("ETag", `"`+strconv.FormatInt(version, 10)+`"`)
	return version, true
}

// endSession is DELETE /admin/sessions/{sid}: the scope, then the precondition under the
// version's lock, then the session (404 for none, 403 outside the token's organisation),
// as the real engine's revokeSession checks them, in that order.
func (e *Engine) endSession(w http.ResponseWriter, r *http.Request, p Person, ok bool) {
	tx := e.begin(w, r, p, ok, "users:write")
	if tx == nil {
		return
	}
	defer func() { _ = tx.Rollback() }()
	ctx := r.Context()
	sid := r.PathValue("sid")
	var org, user string
	err := tx.QueryRowContext(ctx, `select org_id::text, user_id::text from core.sessions where sid = $1`, sid).Scan(&org, &user)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "session_not_found"})
		return
	case err != nil:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	case org != p.OrgID:
		outsideOrg(w, p)
		return
	}
	res, err := tx.ExecContext(ctx, `update core.sessions set revoked_at = now(), revocation_reason = 'admin_revoke'
		where sid = $1 and revoked_at is null`, sid)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	ended, _ := res.RowsAffected()
	version, committed := commit(w, r, tx)
	if !committed {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sid": sid, "user_id": user, "sessions_ended": ended, "notices_queued": 0, "config_version": version,
	})
}

// addMember and removeMember are PUT and DELETE /admin/groups/{groupID}/members/{userID}:
// the scope, then the precondition under the version's lock, then the group (404 for none,
// 403 outside the token's organisation), then the person (404 for none, 400 in another
// organisation than the group), as the real engine's changeMembership checks them, in that
// order. One already so is answered as done, with changed false.
func (e *Engine) addMember(w http.ResponseWriter, r *http.Request, p Person, ok bool) {
	e.changeMembership(w, r, p, ok, true)
}

func (e *Engine) removeMember(w http.ResponseWriter, r *http.Request, p Person, ok bool) {
	e.changeMembership(w, r, p, ok, false)
}

func (e *Engine) changeMembership(w http.ResponseWriter, r *http.Request, p Person, ok, add bool) {
	tx := e.begin(w, r, p, ok, "groups:write")
	if tx == nil {
		return
	}
	defer func() { _ = tx.Rollback() }()
	ctx := r.Context()
	group, user := r.PathValue("groupID"), r.PathValue("userID")
	notFound := map[string]string{"error": "group_or_user_not_found"}
	var groupOrg, userOrg string
	err := tx.QueryRowContext(ctx, `select org_id::text from core.groups where id::text = $1`, group).Scan(&groupOrg)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		writeJSON(w, http.StatusNotFound, notFound)
		return
	case err != nil:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	case groupOrg != p.OrgID:
		outsideOrg(w, p)
		return
	}
	err = tx.QueryRowContext(ctx, `select org_id::text from core.users where id::text = $1`, user).Scan(&userOrg)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		writeJSON(w, http.StatusNotFound, notFound)
		return
	case err != nil:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	case userOrg != groupOrg:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "cross_organisation_membership",
			"detail": "the user and the group belong to different organisations; a group decides application access, so this would cross a tenant boundary"})
		return
	}
	var res sql.Result
	if add {
		res, err = tx.ExecContext(ctx, `insert into core.group_members (group_id, user_id, org_id)
			values ($1::uuid, $2::uuid, $3::uuid) on conflict (group_id, user_id) do nothing`, group, user, groupOrg)
	} else {
		res, err = tx.ExecContext(ctx, `delete from core.group_members where group_id = $1::uuid and user_id = $2::uuid`, group, user)
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	changed, _ := res.RowsAffected()
	version, committed := commit(w, r, tx)
	if !committed {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"group_id": group, "user_id": user, "member": add, "changed": changed > 0, "config_version": version,
	})
}

// word is a message of the stand-in's catalogue: the placeholders it is given, and whether
// it counts something, with a form per number.
type word struct {
	given  []string
	counts bool
}

// catalogue is three of the engine's own English messages (engine/internal/i18n/locales):
// one plain, one given {Name}, one with a form per number. Enough for every refusal of
// i18n.Bundle.CheckWords to reach the console in the engine's words.
var catalogue = map[string]word{
	"common.continue":    {},
	"login.continuewith": {given: []string{"Name"}},
	"signup.passwordmin": {given: []string{"n"}, counts: true},
}

var placeholder = regexp.MustCompile(`\{([^{}]*)\}`)

// checkWords is i18n.Bundle.CheckWords over the stand-in's catalogue, in its words: a
// language nothing is rendered in, a key nothing renders, a message that counts, a length
// outside 1 to 2,000 characters, and a placeholder the message is never given.
func checkWords(lang, key, text string) error {
	if lang != "ar" && lang != "en" {
		return fmt.Errorf("no catalogue for %q: there are ar, en", lang)
	}
	w, ok := catalogue[key]
	switch {
	case !ok:
		return fmt.Errorf("%q is not a message this server renders; `signari i18n keys` prints every key", key)
	case w.counts:
		return fmt.Errorf("%s counts something and has a form for each number, so it cannot be one line of text", key)
	case text == "" || utf8.RuneCountInString(text) > 2000:
		return fmt.Errorf("a message is 1 to %d characters", 2000)
	}
	for _, m := range placeholder.FindAllStringSubmatch(text, -1) {
		if !slices.Contains(w.given, m[1]) {
			return fmt.Errorf("%s is never given {%s}", key, m[1])
		}
	}
	return nil
}

var canonicalUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// namedOrg is the engine's requireNamedOrg: the organisation a path names must be a uuid in
// its canonical form, one the token reaches (a token of no organisation reaches every one),
// and one that exists, checked in that order and answered in its words. It answers the
// request itself when it refuses.
func namedOrg(w http.ResponseWriter, r *http.Request, tx *sql.Tx, p Person, org string) bool {
	switch {
	case !canonicalUUID.MatchString(org):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request",
			"detail": "org_id must be a uuid in its canonical form, lower case 8-4-4-4-12"})
		return false
	case p.OrgID != "" && org != p.OrgID:
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "outside_token_organisation",
			"detail": "outside this token's organisation: this token may only act on organisation " + p.OrgID})
		return false
	}
	var exists bool
	err := tx.QueryRowContext(r.Context(), `select true from core.organizations where id = $1::uuid`, org).Scan(&exists)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "organization_not_found", "detail": "no organisation has that id"})
		return false
	case err != nil:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return false
	}
	return true
}

// putMessage is PUT /admin/organizations/{orgID}/messages/{locale}/{key}: the scope, then
// the body, then the words checked before the version is taken, then the precondition
// under the version's lock, then the organisation, as the real engine's putOrgMessage
// takes them, in that order. Rewording a message again replaces its words.
func (e *Engine) putMessage(w http.ResponseWriter, r *http.Request, p Person, ok bool) {
	if !e.allowed(w, p, ok, "organizations:write") {
		return
	}
	var req struct {
		Text string `json:"text"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json", "detail": err.Error()})
		return
	}
	org, lang, key := r.PathValue("orgID"), r.PathValue("locale"), r.PathValue("key")
	if err := checkWords(lang, key, req.Text); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_message", "detail": err.Error()})
		return
	}
	tx := e.begin(w, r, p, ok, "organizations:write")
	if tx == nil {
		return
	}
	defer func() { _ = tx.Rollback() }()
	if !namedOrg(w, r, tx, p, org) {
		return
	}
	if _, err := tx.ExecContext(r.Context(), `insert into core.org_messages (org_id, locale, key, body)
		values ($1::uuid, $2, $3, $4)
		on conflict (org_id, locale, key) do update set body = excluded.body, updated_at = now()`, org, lang, key, req.Text); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	version, committed := commit(w, r, tx)
	if !committed {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"locale": lang, "key": key, "text": req.Text, "config_version": version})
}

// removeMessage is DELETE /admin/organizations/{orgID}/messages/{locale}/{key}: the scope,
// then the precondition under the version's lock, then the organisation, then the message
// (404 when the organisation has no words of its own for it, and the version stays), as
// the real engine's deleteOrgMessage checks them, in that order.
func (e *Engine) removeMessage(w http.ResponseWriter, r *http.Request, p Person, ok bool) {
	tx := e.begin(w, r, p, ok, "organizations:write")
	if tx == nil {
		return
	}
	defer func() { _ = tx.Rollback() }()
	org, lang, key := r.PathValue("orgID"), r.PathValue("locale"), r.PathValue("key")
	if !namedOrg(w, r, tx, p, org) {
		return
	}
	res, err := tx.ExecContext(r.Context(), `delete from core.org_messages where org_id = $1::uuid and locale = $2 and key = $3`, org, lang, key)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	if removed, _ := res.RowsAffected(); removed == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "message_not_found"})
		return
	}
	version, committed := commit(w, r, tx)
	if !committed {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"removed": true, "config_version": version})
}

// uuidShaped is the engine's clients.ValidateClientID: a client_id the client_credentials
// grant would put in sub, where it would read as a person's.
var uuidShaped = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// redirectURI is the first of the engine's clients.ValidateRedirectURI checks, in its
// words: no wildcard, absolute, and http only on a loopback address.
func redirectURI(raw string) error {
	if strings.Contains(raw, "*") {
		return fmt.Errorf("%q contains a wildcard; redirect URIs are compared by exact string match (OAuth 2.1, "+
			"RFC 9700 section 4.1.3), so register each URI in full", raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("that redirect URI does not parse: %w", err)
	}
	if !u.IsAbs() {
		return fmt.Errorf("%q must be an absolute URI", raw)
	}
	if host := u.Hostname(); u.Scheme == "http" && host != "localhost" && host != "127.0.0.1" && host != "::1" {
		return fmt.Errorf("%q uses http on a non-loopback host; the authorization code would cross the network in "+
			"the clear. Use https, or http on a loopback address for local development", raw)
	}
	return nil
}

// newSecret is a client secret as the engine makes one, and what it keeps of it.
func newSecret(plain string) (secret, hash string) {
	if plain == "" {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			panic(err)
		}
		plain = base64.RawURLEncoding.EncodeToString(b)
	}
	sum := sha256.Sum256([]byte(plain))
	return plain, hex.EncodeToString(sum[:])
}

// SecretHash is what the stand-in keeps of a client secret, for a test that the one the
// console was shown is the one the engine holds.
func SecretHash(secret string) string {
	_, hash := newSecret(secret)
	return hash
}

// createClient is POST /admin/clients: the scope, then the body, a client_id and an
// organisation, a client_id not shaped like a UUID, the token's organisation, a redirect
// URI and each one valid, then the precondition under the version's lock, then the
// organisation, then the client_id free, as the real engine's createClient takes them, in
// that order. A confidential client gets the secret it brought, or one made for it; the
// answer is the only place the engine says it.
func (e *Engine) createClient(w http.ResponseWriter, r *http.Request, p Person, ok bool) {
	if !e.allowed(w, p, ok, "clients:write") {
		return
	}
	var req struct {
		ClientID     string   `json:"client_id"`
		DisplayName  string   `json:"display_name"`
		OrgID        string   `json:"org_id"`
		Public       bool     `json:"public"`
		RedirectURIs []string `json:"redirect_uris"`
		Secret       string   `json:"secret"`
		RequirePKCE  *bool    `json:"require_pkce"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	req.ClientID = strings.TrimSpace(req.ClientID)
	refuse := func(status int, code, detail string) {
		writeJSON(w, status, map[string]string{"error": code, "detail": detail})
	}
	switch {
	case req.ClientID == "" || req.OrgID == "":
		refuse(http.StatusBadRequest, "invalid_request", "client_id and org_id are required")
		return
	case uuidShaped.MatchString(req.ClientID):
		refuse(http.StatusBadRequest, "invalid_request", fmt.Sprintf("%q is shaped like a UUID, and a user's subject identifier "+
			"is a UUID. The client_credentials grant puts the client_id in `sub`, so this client's tokens would be "+
			"indistinguishable from that user's at any resource server that reads `sub` (RFC 9700 section 2.6). Choose a name "+
			"rather than an identifier", req.ClientID))
		return
	case p.OrgID != "" && !strings.EqualFold(p.OrgID, req.OrgID):
		refuse(http.StatusForbidden, "outside_token_organisation",
			"outside this token's organisation: this token may only act on organisation "+p.OrgID)
		return
	}
	if req.DisplayName == "" {
		req.DisplayName = req.ClientID
	}
	if len(req.RedirectURIs) == 0 {
		refuse(http.StatusBadRequest, "redirect_uri_required", "a client with no registered redirect_uri can never complete a "+
			"flow, so registering one now beats discovering it during an integration")
		return
	}
	for _, u := range req.RedirectURIs {
		if err := redirectURI(u); err != nil {
			refuse(http.StatusBadRequest, "invalid_redirect_uri", err.Error())
			return
		}
	}
	kind, secret, hash := "public", "", ""
	if !req.Public {
		kind = "confidential"
		secret, hash = newSecret(req.Secret)
	}
	requirePKCE := req.RequirePKCE == nil || *req.RequirePKCE
	if req.Public && !requirePKCE {
		refuse(http.StatusBadRequest, "pkce_required", "a public client must require PKCE: it holds no secret, so the "+
			"challenge is the only proof the code reached the application that asked for it")
		return
	}
	tx := e.begin(w, r, p, ok, "clients:write")
	if tx == nil {
		return
	}
	defer func() { _ = tx.Rollback() }()
	if !namedOrg(w, r, tx, p, req.OrgID) {
		return
	}
	ctx := r.Context()
	var taken bool
	err := tx.QueryRowContext(ctx, `select true from core.clients where client_id = $1`, req.ClientID).Scan(&taken)
	switch {
	case err == nil:
		refuse(http.StatusConflict, "already_exists", "a client with that id already exists")
		return
	case !errors.Is(err, sql.ErrNoRows):
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	if _, err := tx.ExecContext(ctx, `insert into core.clients (client_id, org_id, display_name, client_type,
			client_secret_hash, enabled, grant_types, scopes, require_pkce, token_endpoint_auth_method)
		values ($1, $2::uuid, $3, $4, nullif($5, ''), true, array['authorization_code','refresh_token'],
			array['openid','profile','email'], $6, case when $4 = 'public' then 'none' else 'client_secret_post' end)`,
		req.ClientID, req.OrgID, req.DisplayName, kind, hash, requirePKCE); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	for _, u := range req.RedirectURIs {
		if _, err := tx.ExecContext(ctx, `insert into core.client_redirect_uris (client_id, redirect_uri) values ($1, $2)`,
			req.ClientID, u); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
			return
		}
	}
	version, committed := commit(w, r, tx)
	if !committed {
		return
	}
	answer := map[string]any{"client_id": req.ClientID, "type": kind, "require_pkce": requirePKCE, "config_version": version}
	if secret != "" {
		answer["client_secret"] = secret
		answer["notice"] = "This secret is shown once and is not recoverable. Copy it now."
	}
	writeJSON(w, http.StatusCreated, answer)
}

// privileged is the engine's requirePrivileged for a client, before its handler: a client
// designated for the Admin API is where administrators sign in, so changing it needs
// privileged-users:write besides the route's scope. A client not found, not designated,
// or in another organisation than the token's is left to the handler to answer. It
// answers the request itself when it refuses.
func (e *Engine) privileged(w http.ResponseWriter, r *http.Request, p Person) bool {
	if p.holds("privileged-users:write") {
		return true
	}
	var org string
	var adminAPI bool
	err := e.db.QueryRowContext(r.Context(), `select org_id::text, admin_api from core.clients where client_id = $1`,
		r.PathValue("clientID")).Scan(&org, &adminAPI)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return true
	case err != nil:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return false
	case !adminAPI || (p.OrgID != "" && !strings.EqualFold(p.OrgID, org)):
		return true
	}
	writeJSON(w, http.StatusForbidden, map[string]string{"error": "privileged_target",
		"detail": "this application is where administrators sign in to the Admin API; changing it needs privileged-users:write"})
	return false
}

// client is the client the path names, found under the version's lock as the engine finds
// it before a change: its organisation, which must be the token's (403), and its type; 404
// for none. It answers the request itself when it refuses.
func client(w http.ResponseWriter, r *http.Request, tx *sql.Tx, p Person) (kind string, ok bool) {
	var org string
	err := tx.QueryRowContext(r.Context(), `select org_id::text, client_type from core.clients where client_id = $1`,
		r.PathValue("clientID")).Scan(&org, &kind)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "client_not_found"})
		return "", false
	case err != nil:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return "", false
	case p.OrgID != "" && !strings.EqualFold(p.OrgID, org):
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "outside_token_organisation",
			"detail": "outside this token's organisation: this token may only act on organisation " + p.OrgID})
		return "", false
	}
	return kind, true
}

// patchClient is PATCH /admin/clients/{clientID}, for enabled: the scope, then the
// privileged check, then the body (a field it cannot set is refused by name, none at all
// is nothing to change), then the precondition under the version's lock, then the client,
// as the real engine's patchClient takes them, in that order.
func (e *Engine) patchClient(w http.ResponseWriter, r *http.Request, p Person, ok bool) {
	if !e.allowed(w, p, ok, "clients:write") || !e.privileged(w, r, p) {
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json", "detail": err.Error()})
		return
	}
	if req.Enabled == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "nothing_to_change", "detail": "no supported field present"})
		return
	}
	tx := e.begin(w, r, p, ok, "clients:write")
	if tx == nil {
		return
	}
	defer func() { _ = tx.Rollback() }()
	if _, found := client(w, r, tx, p); !found {
		return
	}
	var enabled, requirePKCE bool
	if err := tx.QueryRowContext(r.Context(), `update core.clients set enabled = $2, updated_at = now() where client_id = $1
		returning enabled, require_pkce`, r.PathValue("clientID"), *req.Enabled).Scan(&enabled, &requirePKCE); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	version, committed := commit(w, r, tx)
	if !committed {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"client_id": r.PathValue("clientID"), "enabled": enabled,
		"require_pkce": requirePKCE, "config_version": version})
}

// rotateSecret is POST /admin/clients/{clientID}/rotate-secret: the scope, then the
// privileged check, then the precondition under the version's lock, then the client, which
// must be confidential (a public one has no secret to rotate), as the real engine's
// rotateClientSecret takes them, in that order. The old secret stops working at once.
func (e *Engine) rotateSecret(w http.ResponseWriter, r *http.Request, p Person, ok bool) {
	if !e.allowed(w, p, ok, "clients:write") || !e.privileged(w, r, p) {
		return
	}
	secret, hash := newSecret("")
	tx := e.begin(w, r, p, ok, "clients:write")
	if tx == nil {
		return
	}
	defer func() { _ = tx.Rollback() }()
	id := r.PathValue("clientID")
	kind, found := client(w, r, tx, p)
	switch {
	case !found:
		return
	case kind != "confidential":
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "public_client",
			"detail": fmt.Sprintf("client %s is public and has no secret", id)})
		return
	}
	if _, err := tx.ExecContext(r.Context(), `update core.clients set client_secret_hash = $2, updated_at = now()
		where client_id = $1`, id, hash); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	version, committed := commit(w, r, tx)
	if !committed {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"client_id": id, "client_secret": secret, "config_version": version,
		"notice": "The previous secret stopped working immediately. This one is shown once."})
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
