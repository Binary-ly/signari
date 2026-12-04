package spiketest

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
	writes  []Write
	db      *sql.DB
}

// Write is one write the console asked of the Admin API, as the engine received it, and
// the status it answered.
type Write struct {
	Method, Path, IfMatch, Operator string
	// Person is whose token made the request, "" for a token the engine did not issue.
	Person string
	Status int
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
	mux.HandleFunc("DELETE /admin/sessions/{sid}", e.recorded(e.endSession))
	mux.HandleFunc("PUT /admin/groups/{groupID}/members/{userID}", e.recorded(e.addMember))
	mux.HandleFunc("DELETE /admin/groups/{groupID}/members/{userID}", e.recorded(e.removeMember))
	mux.HandleFunc("PUT /admin/organizations/{orgID}/messages/{locale}/{key}", e.recorded(e.putMessage))
	mux.HandleFunc("DELETE /admin/organizations/{orgID}/messages/{locale}/{key}", e.recorded(e.removeMessage))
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
		token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		e.mu.Lock()
		person, known := e.access[token]
		p, admitted := e.people[person]
		ok := known && admitted && !e.ended[person]
		e.mu.Unlock()

		s := &answered{ResponseWriter: w, code: http.StatusOK}
		h(s, r, p, ok)
		e.mu.Lock()
		e.writes = append(e.writes, Write{
			Method: r.Method, Path: r.URL.EscapedPath(), IfMatch: r.Header.Get("If-Match"),
			Operator: r.Header.Get("Signari-Operator"), Person: p.ID, Status: s.code,
		})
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
	case !slices.Contains(p.Scopes, scope):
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

// outside is the engine's answer to a record in another organisation than the token's.
func outside(w http.ResponseWriter) {
	writeJSON(w, http.StatusForbidden, map[string]string{"error": "outside_token_organisation", "detail": "the record is outside this token's organisation"})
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
		outside(w)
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
		outside(w)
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
