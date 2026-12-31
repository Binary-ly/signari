package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// fedoutRedirect is where the fake target sends a person back after they agree.
const fedoutRedirect = "https://console.example.test/scim/callback"

// fedoutSCIM is a SCIM service provider, and the OAuth token endpoint in front of
// it, held in memory: the accounts and groups it was sent, and every request it
// answered, so a test can say what reached it and what did not.
type fedoutSCIM struct {
	srv *httptest.Server

	mu         sync.Mutex
	tokens     map[string]bool // bearer tokens its SCIM endpoints take
	users      map[string]*fedoutAccount
	groups     map[string]*fedoutGroup
	next       int
	requests   []string // "METHOD /path", the SCIM ones only
	omitStatus bool
	// challenge is the PKCE challenge of the authorization a person agreed to,
	// which the code must be redeemed with the verifier of, and redirect where
	// it sent them back to, which the redemption must name again.
	challenge, redirect string
	// refreshes counts the refresh tokens exchanged since the last code, each
	// issued once; refreshTotal counts them all.
	codes, refreshes, refreshTotal int
	tokenRequestsTotal             int
}

type fedoutAccount struct {
	UserName string
	Active   bool
}

type fedoutGroup struct {
	DisplayName string
	Members     []string
}

// newFedoutSCIM starts the fake target on loopback, trusted by the commands.
func newFedoutSCIM(t *testing.T) *fedoutSCIM {
	t.Helper()
	f := &fedoutSCIM{tokens: map[string]bool{"fedout-token": true}, users: map[string]*fedoutAccount{},
		groups: map[string]*fedoutGroup{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/scim/v2/", f.serveSCIM)
	mux.HandleFunc("/token", f.serveToken)
	f.srv = httptest.NewTLSServer(mux)
	t.Cleanup(f.srv.Close)
	fedoutTrust(t, f.srv)
	return f
}

func (f *fedoutSCIM) base() string { return f.srv.URL + "/scim/v2" }

// sent counts the SCIM requests that began with prefix, such as "POST /Users".
func (f *fedoutSCIM) sent(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, r := range f.requests {
		if strings.HasPrefix(r, prefix) {
			n++
		}
	}
	return n
}

// accounts is every account the target holds, as "userName=active", sorted.
func (f *fedoutSCIM) accounts() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, u := range f.users {
		out = append(out, fmt.Sprintf("%s=%t", u.UserName, u.Active))
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

// remoteID is the id the target gave userName, or "".
func (f *fedoutSCIM) remoteID(userName string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, u := range f.users {
		if u.UserName == userName {
			return id
		}
	}
	return ""
}

// groupNamed is the group the target holds by that display name, and its members.
func (f *fedoutSCIM) groupNamed(name string) (id string, members []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for gid, g := range f.groups {
		if g.DisplayName == name {
			return gid, append([]string(nil), g.Members...)
		}
	}
	return "", nil
}

// adopt puts an account at the target that nothing here sent, as a target's own
// administrator would.
func (f *fedoutSCIM) adopt(userName string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next++
	f.users[fmt.Sprintf("local%d", f.next)] = &fedoutAccount{UserName: userName, Active: true}
}

// expect is the authorization a person is agreeing to: its PKCE challenge and
// where they are sent back.
func (f *fedoutSCIM) expect(challenge, redirect string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.challenge, f.redirect = challenge, redirect
}

func (f *fedoutSCIM) grants() (codes, refreshes, total int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.codes, f.refreshTotal, f.tokenRequestsTotal
}

func (f *fedoutSCIM) serveSCIM(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/scim/v2")
	f.requests = append(f.requests, r.Method+" "+path)
	w.Header().Set("Content-Type", "application/scim+json")
	if !f.tokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")] {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"detail":"that token is not one this target issued"}`)
		return
	}
	var body struct {
		UserName    string `json:"userName"`
		DisplayName string `json:"displayName"`
		Active      bool   `json:"active"`
		Operations  []struct {
			Op    string          `json:"op"`
			Path  string          `json:"path"`
			Value json.RawMessage `json:"value"`
		} `json:"Operations"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	kind, id, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	missing := func() {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"detail":"no such resource"}`)
	}
	switch {
	case kind == "Users" && id == "" && r.Method == http.MethodPost:
		f.next++
		id = fmt.Sprintf("u%d", f.next)
		f.users[id] = &fedoutAccount{UserName: body.UserName, Active: body.Active}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "userName": body.UserName, "active": body.Active})
	case kind == "Users" && id == "" && r.Method == http.MethodGet:
		ids := make([]string, 0, len(f.users))
		for uid := range f.users {
			ids = append(ids, uid)
		}
		sort.Strings(ids)
		list := []map[string]any{}
		for _, uid := range ids {
			row := map[string]any{"id": uid, "userName": f.users[uid].UserName}
			if !f.omitStatus {
				row["active"] = f.users[uid].Active
			}
			list = append(list, row)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"schemas":      []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"},
			"totalResults": len(list), "itemsPerPage": len(list), "startIndex": 1, "Resources": list})
	case kind == "Users" && r.Method == http.MethodPatch:
		u := f.users[id]
		if u == nil {
			missing()
			return
		}
		for _, op := range body.Operations {
			if op.Path == "active" {
				_ = json.Unmarshal(op.Value, &u.Active)
			}
		}
		w.WriteHeader(http.StatusNoContent)
	case kind == "Users" && r.Method == http.MethodDelete:
		if f.users[id] == nil {
			missing()
			return
		}
		delete(f.users, id)
		w.WriteHeader(http.StatusNoContent)
	case kind == "Groups" && id == "" && r.Method == http.MethodPost:
		f.next++
		id = fmt.Sprintf("g%d", f.next)
		f.groups[id] = &fedoutGroup{DisplayName: body.DisplayName}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "displayName": body.DisplayName})
	case kind == "Groups" && r.Method == http.MethodGet:
		g := f.groups[id]
		if g == nil {
			missing()
			return
		}
		members := []map[string]string{}
		for _, m := range g.Members {
			members = append(members, map[string]string{"value": m})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "displayName": g.DisplayName, "members": members})
	case kind == "Groups" && r.Method == http.MethodPatch:
		g := f.groups[id]
		if g == nil {
			missing()
			return
		}
		for _, op := range body.Operations {
			switch op.Op {
			case "add":
				var added []struct {
					Value string `json:"value"`
				}
				_ = json.Unmarshal(op.Value, &added)
				for _, m := range added {
					g.Members = append(g.Members, m.Value)
				}
			case "remove":
				// members[value eq "u1"]
				_, quoted, _ := strings.Cut(op.Path, `"`)
				gone, _, _ := strings.Cut(quoted, `"`)
				var kept []string
				for _, m := range g.Members {
					if m != gone {
						kept = append(kept, m)
					}
				}
				g.Members = kept
			}
		}
		w.WriteHeader(http.StatusNoContent)
	case kind == "Groups" && r.Method == http.MethodDelete:
		if f.groups[id] == nil {
			missing()
			return
		}
		delete(f.groups, id)
		w.WriteHeader(http.StatusNoContent)
	default:
		missing()
	}
}

// serveToken is the target's token endpoint: a code redeemed once with the
// verifier of the challenge the person agreed to, and each refresh token
// exchanged for the next.
func (f *fedoutSCIM) serveToken(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokenRequestsTotal++
	w.Header().Set("Content-Type", "application/json")
	refuse := func(status int, code string) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
	}
	if err := r.ParseForm(); err != nil {
		refuse(http.StatusBadRequest, "invalid_request")
		return
	}
	if id, secret, ok := r.BasicAuth(); !ok || id != "fedout-client" || secret != "fedout-secret" {
		refuse(http.StatusUnauthorized, "invalid_client")
		return
	}
	issue := func(n int) {
		access := fmt.Sprintf("fedout-access-%d", n)
		f.tokens[access] = true
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": access, "token_type": "Bearer",
			"expires_in": 3600, "refresh_token": fmt.Sprintf("fedout-refresh-%d", n)})
	}
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if r.PostForm.Get("code") != "fedout-code" || f.redirect == "" ||
			r.PostForm.Get("redirect_uri") != f.redirect || f.challenge == "" ||
			base64.RawURLEncoding.EncodeToString(sum[:]) != f.challenge {
			refuse(http.StatusBadRequest, "invalid_grant")
			return
		}
		f.challenge, f.redirect = "", "" // spent
		f.codes++
		f.refreshes = 0
		issue(1)
	case "refresh_token":
		if r.PostForm.Get("refresh_token") != fmt.Sprintf("fedout-refresh-%d", f.refreshes+1) {
			refuse(http.StatusBadRequest, "invalid_grant")
			return
		}
		f.refreshes++
		f.refreshTotal++
		issue(f.refreshes + 1)
	default:
		refuse(http.StatusBadRequest, "unsupported_grant_type")
	}
}

// fedoutTerminal is scim authorize's terminal: it keeps what the command printed
// and hands over the authorization URL in it, once.
type fedoutTerminal struct {
	mu    sync.Mutex
	text  strings.Builder
	found chan string
	sent  bool
}

func newFedoutTerminal() *fedoutTerminal { return &fedoutTerminal{found: make(chan string, 1)} }

func (w *fedoutTerminal) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.text.Write(p)
	if !w.sent {
		for _, field := range strings.Fields(w.text.String()) {
			if strings.HasPrefix(field, "https://auth.example.test/") {
				w.sent = true
				w.found <- field
				break
			}
		}
	}
	return len(p), nil
}

func (w *fedoutTerminal) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.text.String()
}

// A SCIM target from registration to removal of what was sent: checked when it
// is added, previewed before anything is sent, synced, verified against what
// the target really holds (a deactivation that did not arrive is an error and
// one that did is not), limited to a group, sent that group and its members,
// and switched off and on, against a SCIM server that records every request.
func TestASCIMTargetIsSyncedVerifiedScopedAndSwitchedOff(t *testing.T) {
	e := fedoutSetup(t)
	f := newFedoutSCIM(t)
	stamp := time.Now().UnixNano()
	slug := fmt.Sprintf("fedout-%d", stamp)
	aliceEmail := fmt.Sprintf("alice-%d@example.test", stamp)
	bobEmail := fmt.Sprintf("bob-%d@example.test", stamp)
	alice := e.user(t, e.org, aliceEmail)
	bob := e.user(t, e.org, bobEmail)
	target := []string{"-org", e.org, "-slug", slug}
	add := func(flags ...string) []string {
		return append([]string{"-org", e.org, "-slug", slug, "-base-url", f.base(), "-token", "fedout-token"}, flags...)
	}

	e.refused(t, "give -org", "scim add", "-slug", slug, "-base-url", f.base(), "-token", "fedout-token")
	e.refused(t, "give -slug", "scim add", "-org", e.org, "-base-url", f.base(), "-token", "fedout-token")
	e.refused(t, "give -base-url", "scim add", "-org", e.org, "-slug", slug, "-token", "fedout-token")
	e.refused(t, "give -token", "scim add", "-org", e.org, "-slug", slug, "-base-url", f.base())
	e.refused(t, "the base URL must be https", "scim add", "-org", e.org, "-slug", slug,
		"-base-url", "http://scim.example.test/v2", "-token", "fedout-token")
	e.refused(t, "deactivate, delete or nothing", "scim add", add("-on-deactivate", "archive")...)
	e.refused(t, "both the token URL and the client id", "scim add", add("-oauth-token-url", f.srv.URL+"/token")...)
	e.refused(t, "the token URL must be https", "scim add", add("-oauth-token-url", "http://scim.example.test/token",
		"-oauth-client-id", "fedout-client")...)
	if n := e.count(t, `SELECT count(*) FROM core.scim_targets WHERE org_id = $1::uuid`, e.org); n != 0 {
		t.Fatalf("refused registrations left %d targets", n)
	}

	out := e.must(t, "scim add", add("-name", "Fake SCIM")...)
	fedoutWant(t, "scim add", out, "registered Fake SCIM", "base URL      : "+f.base(), "on deactivate : deactivate",
		"dry run       : false", "Nothing is sent until you run `signari scim sync`")
	if strings.Contains(out, "scim authorize") {
		t.Errorf("a bearer-token target was told to authorize:\n%s", out)
	}
	if n := e.count(t, `SELECT count(*) FROM core.scim_targets WHERE org_id = $1::uuid AND slug = $2
		AND position(convert_to('fedout-token', 'UTF8') in token) = 0`, e.org, slug); n != 1 {
		t.Errorf("the target's token is not stored sealed")
	}
	e.refused(t, "is already registered", "scim add", add()...)

	listed := func() map[string]any {
		t.Helper()
		r := fedoutRow(fedoutRows(t, e.must(t, "scim list", "-o", "json")), "slug", slug)
		if r == nil {
			t.Fatalf("scim list -o json does not show %s", slug)
		}
		return r
	}
	if r := listed(); r["base_url"] != f.base() || r["on_deactivate"] != "deactivate" || r["dry_run"] != false ||
		r["enabled"] != true || r["linked"] != float64(0) || r["should_be_gone"] != float64(0) {
		t.Errorf("scim list -o json shows the new target as %v", r)
	} else if _, has := r["authorized_at"]; has {
		t.Errorf("a bearer-token target is listed with an authorization: %v", r)
	}
	fedoutWant(t, "scim list", e.must(t, "scim list"), slug, "SHOULD BE GONE")

	out = e.must(t, "scim sync", target...)
	fedoutWant(t, "scim sync", out, slug+": would create 2 (0 recreated), deactivate 0, delete 0, failed 0",
		"Nothing was sent")
	if n := f.sent("POST"); n != 0 {
		t.Errorf("a preview sent %d creates", n)
	}

	out = e.must(t, "scim sync", append(target, "-apply")...)
	fedoutWant(t, "scim sync -apply", out, slug+": did create 2 (0 recreated), deactivate 0, delete 0, failed 0",
		"Run `signari scim verify`")
	if got, want := f.accounts(), fmt.Sprintf("%s=true %s=true", aliceEmail, bobEmail); got != want {
		t.Errorf("the target holds %s, want %s", got, want)
	}
	links := func() string {
		t.Helper()
		return e.joined(t, `SELECT CASE user_id WHEN $2::uuid THEN 'alice' ELSE 'bob' END || '=' || remote_id || ':' ||
			       should_be_active || ':' || (last_synced_at IS NOT NULL)
			  FROM core.scim_links WHERE org_id = $1::uuid ORDER BY 1`, e.org, alice)
	}
	if got, want := links(), fmt.Sprintf("alice=%s:true:true, bob=%s:true:true", f.remoteID(aliceEmail),
		f.remoteID(bobEmail)); got != want {
		t.Errorf("links stored as %s, want %s", got, want)
	}

	out = e.must(t, "scim verify", target...)
	fedoutWant(t, "scim verify", out, slug+": 2 checked, no drift", "All checked account links agree with this directory")

	// Bob leaves. Until a sync tells the target, he still has an account there,
	// and verify says so with an error, which is what a cron job notices.
	e.exec(t, `UPDATE core.users SET status = 'deactivated' WHERE id = $1::uuid`, bob)
	out, err := e.run(t, "scim verify", target...)
	if err == nil || !strings.Contains(err.Error(), "1 user(s) retain access at a target after being deactivated here") {
		t.Errorf("verify with a deactivation not yet sent answered %v", err)
	}
	fedoutWant(t, "scim verify after a deactivation", out, "CRITICAL", bobEmail, "STILL ACTIVE at the target")

	out = e.must(t, "scim sync", target...)
	fedoutWant(t, "scim sync after a deactivation", out, "would create 0 (0 recreated), deactivate 1")
	if got := f.accounts(); !strings.Contains(got, bobEmail+"=true") {
		t.Errorf("a preview deactivated somebody at the target: %s", got)
	}
	out = e.must(t, "scim sync", append(target, "-apply")...)
	fedoutWant(t, "scim sync -apply after a deactivation", out, "did create 0 (0 recreated), deactivate 1")
	if got, want := f.accounts(), fmt.Sprintf("%s=true %s=false", aliceEmail, bobEmail); got != want {
		t.Errorf("after the deactivation the target holds %s, want %s", got, want)
	}
	if got, want := links(), fmt.Sprintf("alice=%s:true:true, bob=%s:false:true", f.remoteID(aliceEmail),
		f.remoteID(bobEmail)); got != want {
		t.Errorf("after the deactivation links are %s, want %s", got, want)
	}
	if r := listed(); r["linked"] != float64(2) || r["should_be_gone"] != float64(1) {
		t.Errorf("scim list shows %v linked and %v that should be gone, want 2 and 1", r["linked"], r["should_be_gone"])
	}
	out = e.must(t, "scim verify", target...)
	fedoutWant(t, "scim verify after the deactivation arrived", out, "All checked account links agree with this directory")

	// An account somebody made at the target is reported and left alone.
	f.adopt("service-account")
	out = e.must(t, "scim verify", target...)
	fedoutWant(t, "scim verify with an account made at the target", out, "service-account",
		"active at the target and not provisioned by Signari", "1 finding(s), no linked account due for deactivation was reported active")
	if got := f.accounts(); !strings.Contains(got, "service-account=true") {
		t.Errorf("verify touched an account it did not make: %s", got)
	}

	// A target nobody can reach is not one that agrees.
	down := fmt.Sprintf("fedout-down-%d", stamp)
	e.must(t, "scim add", "-org", e.org, "-slug", down, "-base-url", "https://127.0.0.1:1/scim/v2", "-token", "x")
	out, err = e.run(t, "scim verify", "-org", e.org, "-slug", down)
	if err == nil || !strings.Contains(err.Error(), "could not be reached") {
		t.Errorf("verify of an unreachable target answered %v", err)
	}
	fedoutWant(t, "scim verify of an unreachable target", out, down+": UNREACHABLE")

	// Limited to a group, and the group sent there with its members.
	e.exec(t, `INSERT INTO core.groups (org_id, name, display_name) VALUES ($1::uuid, 'fedout-eng', 'Engineering')`, e.org)
	e.exec(t, `INSERT INTO core.group_members (group_id, user_id, org_id)
		SELECT id, $2::uuid, org_id FROM core.groups WHERE org_id = $1::uuid AND name = 'fedout-eng'`, e.org, alice)
	scoped := func() string {
		t.Helper()
		return e.joined(t, `SELECT g.name FROM core.scim_target_scope_groups s JOIN core.groups g ON g.id = s.group_id
			JOIN core.scim_targets t ON t.id = s.target_id WHERE t.org_id = $1::uuid AND t.slug = $2`, e.org, slug)
	}
	e.refused(t, "give -slug", "scim scope", "-org", e.org, "-group", "fedout-eng")
	e.refused(t, "fedout-nosuch", "scim scope", append(target, "-group", "fedout-nosuch")...)
	e.refused(t, `no SCIM target "fedout-nosuch" in that organisation`, "scim scope", "-org", e.org,
		"-slug", "fedout-nosuch", "-group", "fedout-eng")
	out = e.must(t, "scim scope", append(target, "-group", "fedout-eng")...)
	fedoutWant(t, "scim scope", out, slug+" now provisions only members of fedout-eng")
	if got := scoped(); got != "fedout-eng" {
		t.Errorf("the target is scoped to %q", got)
	}

	e.refused(t, "give -slug (the SCIM target) and -group", "scim provision-group", target...)
	e.refused(t, `no group named "fedout-nosuch"`, "scim provision-group", append(target, "-group", "fedout-nosuch")...)
	out = e.must(t, "scim provision-group", append(target, "-group", "fedout-eng")...)
	remoteGroup, members := f.groupNamed("Engineering")
	if remoteGroup == "" || len(members) != 0 {
		t.Fatalf("the target holds the group as %q with %v", remoteGroup, members)
	}
	fedoutWant(t, "scim provision-group", out, fmt.Sprintf(`created "fedout-eng" at %s as %s`, slug, remoteGroup),
		"It has no members yet")
	e.refused(t, "already exists at "+slug+" as "+remoteGroup, "scim provision-group",
		append(target, "-group", "fedout-eng")...)

	out = e.must(t, "scim sync", append(target, "-apply")...)
	fedoutWant(t, "scim sync -apply with a group", out, slug+`: group "Engineering" -- 1 to add, 0 to remove`)
	if _, members := f.groupNamed("Engineering"); len(members) != 1 || members[0] != f.remoteID(aliceEmail) {
		t.Errorf("the group's members at the target are %v, want alice's account %s", members, f.remoteID(aliceEmail))
	}
	if n := e.count(t, `SELECT count(*) FROM core.scim_group_links WHERE org_id = $1::uuid AND remote_id = $2
		AND last_synced_at IS NOT NULL`, e.org, remoteGroup); n != 1 {
		t.Errorf("the group's sync was not recorded")
	}

	e.refused(t, "give -slug (the SCIM target) and -group", "scim deprovision-group", target...)
	out = e.must(t, "scim deprovision-group", append(target, "-group", "fedout-eng")...)
	fedoutWant(t, "scim deprovision-group", out, fmt.Sprintf(`deleted %s ("fedout-eng") at %s`, remoteGroup, slug),
		"The local group is untouched")
	if id, _ := f.groupNamed("Engineering"); id != "" {
		t.Errorf("the group is still at the target as %s", id)
	}
	if n := e.count(t, `SELECT count(*) FROM core.groups WHERE org_id = $1::uuid AND name = 'fedout-eng'`, e.org); n != 1 {
		t.Errorf("deprovisioning took the local group")
	}
	e.refused(t, `"fedout-eng" is not provisioned to `+slug, "scim deprovision-group",
		append(target, "-group", "fedout-eng")...)

	// Switched off, it is skipped and refuses group work; switched on, it is back.
	sent := f.sent("")
	e.refused(t, `no SCIM target "fedout-nosuch" in that organisation`, "scim disable", "-org", e.org,
		"-slug", "fedout-nosuch")
	e.refused(t, "give -slug", "scim enable", "-org", e.org)
	out = e.must(t, "scim disable", target...)
	fedoutWant(t, "scim disable", out, slug+" is disabled; syncs skip it and its links are kept", "Nothing is deprovisioned")
	e.refused(t, slug+" is disabled", "scim provision-group", append(target, "-group", "fedout-eng")...)
	e.must(t, "scim sync", append(target, "-apply")...)
	out = e.must(t, "scim verify", target...)
	fedoutWant(t, "scim verify of a disabled target", out, "no enabled provisioning targets")
	if n := f.sent(""); n != sent {
		t.Errorf("a disabled target was sent %d requests", n-sent)
	}
	if r := listed(); r["enabled"] != false || r["linked"] != float64(2) {
		t.Errorf("a disabled target is listed as %v; its links should be kept", r)
	}
	out = e.must(t, "scim enable", target...)
	fedoutWant(t, "scim enable", out, slug+" is enabled; the next sync includes it")
	if r := listed(); r["enabled"] != true {
		t.Errorf("an enabled target is listed as %v", r)
	}

	out = e.must(t, "scim scope", target...)
	fedoutWant(t, "scim scope with no group", out, slug+" is no longer scoped", "does NOT deprovision anybody")
	if got := scoped(); got != "" {
		t.Errorf("an unscoped target is still scoped to %q", got)
	}

	// A dry-run target records and never sends, so a group cannot be made there.
	dry := fmt.Sprintf("fedout-dry-%d", stamp)
	out = e.must(t, "scim add", "-org", e.org, "-slug", dry, "-base-url", f.base(), "-token", "fedout-token",
		"-scim-dry-run", "-on-deactivate", "delete")
	fedoutWant(t, "scim add -scim-dry-run", out, "dry run       : true", "on deactivate : delete")
	e.refused(t, "is in dry-run mode", "scim provision-group", "-org", e.org, "-slug", dry, "-group", "fedout-eng")
}

// A target that takes the authorization code grant syncs nothing until somebody
// has signed in at it. scim authorize sends them there with PKCE, takes the
// address they come back to, refuses one from another authorization, and keeps
// the refresh token; each sync after that asks for an access token with it and
// keeps the one it is given back.
func TestASCIMTargetIsAuthorizedOnceAndSyncsWithTheRefreshToken(t *testing.T) {
	e := fedoutSetup(t)
	f := newFedoutSCIM(t)
	stamp := time.Now().UnixNano()
	slug := fmt.Sprintf("fedout-auth-%d", stamp)
	plain := fmt.Sprintf("fedout-plain-%d", stamp)
	email := fmt.Sprintf("carol-%d@example.test", stamp)
	e.user(t, e.org, email)
	target := []string{"-org", e.org, "-slug", slug}

	e.refused(t, "give -org", "scim authorize", "-slug", slug)
	e.refused(t, "give -slug", "scim authorize", "-org", e.org)
	e.must(t, "scim add", "-org", e.org, "-slug", plain, "-base-url", f.base(), "-token", "fedout-token")
	if err := scimAuthorize(e.ctx, e.db, e.org, plain, fedoutRedirect, strings.NewReader(""), io.Discard); err == nil ||
		!strings.Contains(err.Error(), "takes no authorization code grant") {
		t.Errorf("authorizing a bearer-token target answered %v", err)
	}

	out := e.must(t, "scim add", "-org", e.org, "-slug", slug, "-base-url", f.base(), "-token", "fedout-secret",
		"-oauth-token-url", f.srv.URL+"/token", "-oauth-client-id", "fedout-client", "-oauth-scope", "scim offline_access",
		"-oauth-authorize-url", "https://auth.example.test/authorize?prompt=consent")
	fedoutWant(t, "scim add with the authorization code grant", out, "authorization code grant",
		"`signari scim authorize`")
	if err := scimAuthorize(e.ctx, e.db, e.org, slug, "http://console.example.test/cb", strings.NewReader(""),
		io.Discard); err == nil || !strings.Contains(err.Error(), "must be https, or http to 127.0.0.1") {
		t.Errorf("a redirect in the clear to another host answered %v", err)
	}

	listed := func() map[string]any {
		t.Helper()
		r := fedoutRow(fedoutRows(t, e.must(t, "scim list", "-o", "json")), "slug", slug)
		if r == nil {
			t.Fatalf("scim list -o json does not show %s", slug)
		}
		return r
	}
	if r := listed(); r["authorized_at"] != nil {
		t.Errorf("a target nobody authorized is listed as authorized: %v", r)
	} else if _, has := r["authorized_at"]; !has {
		t.Errorf("a target that takes the authorization code grant is listed without saying it is not authorized: %v", r)
	}
	fedoutWant(t, "scim list", e.must(t, "scim list"), "not authorized: nothing syncs until `signari scim authorize`")

	out, syncErr := e.run(t, "scim sync", append(target, "-apply")...)
	if syncErr == nil {
		t.Fatal("sync before authorization reported success")
	}
	fedoutWant(t, "scim sync before authorizing", out, "nobody has authorized this target yet", "failed 1")
	if n := f.sent("POST /Users"); n != 0 {
		t.Errorf("an unauthorized target was sent %d creates", n)
	}

	// authorize runs the command as an operator would, with redirect as -redirect,
	// and has the person agree and come back as answer says; it answers what the
	// command printed, the URL it sent them to, and how it ended.
	authorize := func(redirect string, answer func(link *url.URL, paste io.Writer)) (*fedoutTerminal, *url.URL, error) {
		t.Helper()
		in, paste := io.Pipe()
		defer func() { _ = paste.Close() }()
		term := newFedoutTerminal()
		done := make(chan error, 1)
		go func() { done <- scimAuthorize(e.ctx, e.db, e.org, slug, redirect, in, term) }()
		var link *url.URL
		select {
		case found := <-term.found:
			u, err := url.Parse(found)
			if err != nil {
				t.Fatal(err)
			}
			link = u
		case err := <-done:
			t.Fatalf("scim authorize ended before sending anybody to sign in: %v\n%s", err, term)
		case <-time.After(30 * time.Second):
			t.Fatalf("scim authorize printed no address to sign in at:\n%s", term)
		}
		f.expect(link.Query().Get("code_challenge"), link.Query().Get("redirect_uri"))
		answer(link, paste)
		select {
		case err := <-done:
			return term, link, err
		case <-time.After(30 * time.Second):
			t.Fatalf("scim authorize did not finish after the person came back:\n%s", term)
		}
		return nil, nil, nil
	}
	// pasteBack pastes the address the browser arrived at, with state, or with
	// the authorization's own when state is empty.
	pasteBack := func(state string) func(*url.URL, io.Writer) {
		return func(link *url.URL, paste io.Writer) {
			if state == "" {
				state = link.Query().Get("state")
			}
			if _, err := io.WriteString(paste, fedoutRedirect+"?code=fedout-code&state="+url.QueryEscape(state)+"\n"); err != nil {
				t.Error(err)
			}
		}
	}

	// The address from some other authorization is refused, and nothing is redeemed.
	_, _, asked := f.grants()
	_, _, err := authorize(fedoutRedirect, pasteBack("another"))
	if !errors.Is(err, errStrayRequest) {
		t.Errorf("an address with another authorization's state answered %v", err)
	}
	if codes, _, total := f.grants(); codes != 0 || total != asked {
		t.Errorf("a refused address reached the token endpoint %d times", total-asked)
	}

	term, link, err := authorize(fedoutRedirect, pasteBack(""))
	if err != nil {
		t.Fatalf("scim authorize: %v\n%s", err, term)
	}
	q := link.Query()
	if link.Host != "auth.example.test" || q.Get("prompt") != "consent" || q.Get("response_type") != "code" ||
		q.Get("client_id") != "fedout-client" || q.Get("redirect_uri") != fedoutRedirect ||
		q.Get("code_challenge_method") != "S256" || q.Get("scope") != "scim offline_access" || q.Get("state") == "" {
		t.Errorf("the person was sent to %s", link)
	}
	fedoutWant(t, "scim authorize", term.String(), "Paste the address your browser shows",
		"authorized "+slug+" at ")
	if codes, _, _ := f.grants(); codes != 1 {
		t.Errorf("the code was redeemed %d times", codes)
	}
	if n := e.count(t, `SELECT count(*) FROM core.scim_targets WHERE org_id = $1::uuid AND slug = $2
		AND oauth_authorized_at IS NOT NULL AND oauth_refresh_token IS NOT NULL AND oauth_pending_state IS NULL
		AND position(convert_to('fedout-refresh-1', 'UTF8') in oauth_refresh_token) = 0`, e.org, slug); n != 1 {
		t.Errorf("the authorization is not kept, sealed, with nothing left waiting")
	}
	if r := listed(); r["authorized_at"] == nil {
		t.Errorf("an authorized target is listed as %v", r)
	}
	fedoutWant(t, "scim list after authorizing", e.must(t, "scim list"), "authorized 20")

	out = e.must(t, "scim sync", append(target, "-apply")...)
	fedoutWant(t, "scim sync after authorizing", out, slug+": did create 1 (0 recreated), deactivate 0, delete 0, failed 0")
	if got := f.accounts(); got != email+"=true" {
		t.Errorf("the target holds %s", got)
	}
	// verify is a second pass, and the target issues each refresh token once:
	// it works only if the sync kept the one it was given back.
	out = e.must(t, "scim verify", target...)
	fedoutWant(t, "scim verify after authorizing", out, "All checked account links agree with this directory")
	if _, refreshes, _ := f.grants(); refreshes != 2 {
		t.Errorf("two passes asked for %d access tokens, want 2", refreshes)
	}

	// Without -redirect the command opens a loopback port for the one request,
	// and the browser coming back to it ends the wait. The new grant replaces the
	// old, and the next pass refreshes with what it left.
	term, link, err = authorize("", func(link *url.URL, _ io.Writer) {
		back := link.Query().Get("redirect_uri") + "?code=fedout-code&state=" + url.QueryEscape(link.Query().Get("state"))
		resp, err := http.Get(back)
		if err != nil {
			t.Errorf("coming back to %s: %v", back, err)
			return
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Done") {
			t.Errorf("the loopback callback answered %d %q", resp.StatusCode, body)
		}
	})
	if err != nil {
		t.Fatalf("scim authorize on loopback: %v\n%s", err, term)
	}
	if back, _ := url.Parse(link.Query().Get("redirect_uri")); back == nil || back.Scheme != "http" ||
		back.Hostname() != "127.0.0.1" || back.Path != "/callback" {
		t.Errorf("the person was sent back to %q", link.Query().Get("redirect_uri"))
	}
	fedoutWant(t, "scim authorize on loopback", term.String(), "Waiting for the target to send you back to http://127.0.0.1:",
		"authorized "+slug+" at ")
	if codes, _, _ := f.grants(); codes != 2 {
		t.Errorf("after two authorizations %d codes were redeemed", codes)
	}
	out = e.must(t, "scim verify", target...)
	fedoutWant(t, "scim verify after authorizing again", out, "All checked account links agree with this directory")
	if _, refreshes, _ := f.grants(); refreshes != 3 {
		t.Errorf("three passes asked for %d access tokens, want 3", refreshes)
	}
}

func TestSCIMReturnRequiresTheLinkedAccountToBeEnabled(t *testing.T) {
	e := fedoutSetup(t)
	f := newFedoutSCIM(t)
	const email = "return@example.test"
	id := e.user(t, e.org, email)
	target := []string{"-org", e.org, "-slug", "return"}
	e.must(t, "scim add", append(target, "-base-url", f.base(), "-token", "fedout-token")...)
	e.exec(t, `INSERT INTO core.groups (org_id, name, display_name)
		VALUES ($1::uuid, 'app', 'App'), ($1::uuid, 'team', 'Team')`, e.org)
	add := func(name string) {
		t.Helper()
		e.exec(t, `INSERT INTO core.group_members (group_id, user_id, org_id)
			SELECT id, $2::uuid, org_id FROM core.groups WHERE org_id = $1::uuid AND name = $3`, e.org, id, name)
	}
	add("app")
	add("team")
	e.must(t, "scim scope", append(target, "-group", "app")...)
	e.must(t, "scim provision-group", append(target, "-group", "team")...)
	apply := func() string {
		t.Helper()
		return e.must(t, "scim sync", append(target, "-apply")...)
	}
	apply()
	remote := f.remoteID(email)
	check := func(enabled, member, intent bool) {
		t.Helper()
		_, members := f.groupNamed("Team")
		if (member && (len(members) != 1 || members[0] != remote)) || (!member && len(members) != 0) {
			t.Errorf("group members %v, want membership %t for %s", members, member, remote)
		}
		if got := f.accounts(); got != fmt.Sprintf("%s=%t", email, enabled) {
			t.Errorf("target holds %q, want enabled %t", got, enabled)
		}
		if n := e.count(t, `SELECT count(*) FROM core.scim_links WHERE org_id=$1::uuid
			AND remote_id=$2 AND should_be_active=$3`, e.org, remote, intent); n != 1 {
			t.Errorf("want original link with active intent %t", intent)
		}
	}
	check(true, true, true)
	// The team membership outlasts access to this application.
	e.exec(t, `DELETE FROM core.group_members WHERE user_id=$1::uuid AND group_id IN
		(SELECT id FROM core.groups WHERE org_id=$2::uuid AND name='app')`, id, e.org)
	fedoutWant(t, "preview", e.must(t, "scim sync", target...), "0 to add, 1 to remove")
	check(true, true, true)
	apply()
	check(false, false, false)
	f.mu.Lock()
	f.omitStatus = true
	f.mu.Unlock()
	out, err := e.run(t, "scim verify", target...)
	if err == nil || !strings.Contains(out, "UNKNOWN") || strings.Contains(out, "no drift") {
		t.Errorf("missing account status reported as %q, %v", out, err)
	}
	add("app")
	hold := func() string {
		t.Helper()
		out, err := e.run(t, "scim sync", append(target, "-apply")...)
		if err == nil {
			t.Fatal("unconfirmed return reported success")
		}
		return out
	}
	fedoutWant(t, "unknown status on return", hold(), "failed 1")
	check(false, false, false)
	f.mu.Lock()
	f.omitStatus = false
	f.mu.Unlock()
	fedoutWant(t, "suspension on return", hold(), "review", "failed 1")
	check(false, false, false)
	fedoutWant(t, "verify suspended return", e.must(t, "scim verify", target...), "warning", "deactivated at the target")
	// Only the downstream operator restores this account.
	f.mu.Lock()
	f.users[remote].Active = true
	f.mu.Unlock()
	fedoutWant(t, "preview restored account", e.must(t, "scim sync", target...), "1 to add, 0 to remove")
	check(true, false, false)
	apply()
	check(true, true, true)
	apply()
	if f.sent("POST /Users") != 1 || f.sent("PATCH /Users") != 1 || f.sent("PATCH /Groups") != 3 {
		t.Error("sync recreated or enabled an account, or repeated a group change")
	}
	e.exec(t, `UPDATE core.users SET status='deactivated' WHERE id=$1::uuid`, id)
	apply()
	check(false, false, false)

	// A new account with the same email is not the one we suspended.
	// Even automatic recovery must not hand over this person's memberships.
	e.exec(t, `UPDATE core.scim_targets SET recreate_missing=true WHERE org_id=$1::uuid`, e.org)
	e.exec(t, `UPDATE core.users SET status='active' WHERE id=$1::uuid`, id)
	f.mu.Lock()
	delete(f.users, remote)
	f.mu.Unlock()
	f.adopt(email)
	fedoutWant(t, "reused address", hold(), "review", "failed 1")
	check(true, false, false)
	if f.sent("POST /Users") != 1 || f.sent("PATCH /Users") != 2 {
		t.Error("sync tried to create or change an account after the address was reused")
	}
}

// Google Workspace and Entra targets are registered from their credentials,
// sealed, and checked before anything is stored: the kind, the administrator a
// Google key acts as, the domain new accounts go in, the shape of each file.
// Verification must fail if the native credentials cannot read the directory.
func TestNativeProvisioningTargetsAreRegisteredFromTheirCredentials(t *testing.T) {
	e := fedoutSetup(t)
	stamp := time.Now().UnixNano()
	google := fmt.Sprintf("fedout-google-%d", stamp)
	entra := fmt.Sprintf("fedout-entra-%d", stamp)
	googleKey := fedoutFile(t, "google.json", `{"type":"service_account",`+
		`"client_email":"sync@fedout.iam.gserviceaccount.test",`+
		`"private_key":"-----BEGIN PRIVATE KEY-----\nnot a key\n-----END PRIVATE KEY-----\n"}`)
	oauthClient := fedoutFile(t, "client.json", `{"type":"authorized_user","client_id":"x","client_secret":"y"}`)
	entraKey := fedoutFile(t, "entra.json",
		`{"tenant_id":"00000000-0000-0000-0000-000000000000","client_id":"fedout-app","client_secret":"fedout-shh"}`)
	asGoogle := []string{"-org", e.org, "-slug", google, "-kind-outpost", "google", "-credentials", googleKey}

	e.refused(t, "give -org", "provision add", "-slug", google, "-kind-outpost", "google", "-credentials", googleKey)
	e.refused(t, "give -slug", "provision add", "-org", e.org, "-kind-outpost", "google", "-credentials", googleKey)
	e.refused(t, "give -credentials", "provision add", "-org", e.org, "-slug", google, "-kind-outpost", "google")
	e.refused(t, "give -impersonate", "provision add", asGoogle...)
	e.refused(t, "give -target-domain", "provision add", append(asGoogle, "-impersonate", "admin@corp.example.test")...)
	e.refused(t, "For a SCIM server use `signari scim add`", "provision add", "-org", e.org, "-slug", google,
		"-kind-outpost", "scim", "-credentials", googleKey)
	e.refused(t, "reading the credentials", "provision add", "-org", e.org, "-slug", entra, "-kind-outpost", "entra",
		"-credentials", filepath.Join(t.TempDir(), "missing.json"))
	e.refused(t, "expected a service_account key", "provision add", "-org", e.org, "-slug", google,
		"-kind-outpost", "google", "-credentials", oauthClient, "-impersonate", "admin@corp.example.test",
		"-target-domain", "corp.example.test")
	e.refused(t, "needs tenant_id, client_id and", "provision add", "-org", e.org, "-slug", entra,
		"-kind-outpost", "entra", "-credentials", googleKey)
	e.refused(t, "deactivate, delete or nothing", "provision add", "-org", e.org, "-slug", entra,
		"-kind-outpost", "entra", "-credentials", entraKey, "-on-deactivate", "archive")
	if n := e.count(t, `SELECT count(*) FROM core.scim_targets WHERE org_id = $1::uuid`, e.org); n != 0 {
		t.Fatalf("refused registrations left %d targets", n)
	}

	out := e.must(t, "provision add", append(asGoogle, "-name", "Workspace", "-impersonate", "admin@corp.example.test",
		"-target-domain", "corp.example.test", "-on-deactivate", "delete")...)
	fedoutWant(t, "provision add google", out, "provisioning target "+google+" (google)",
		"acting as   admin@corp.example.test", "domain      corp.example.test", "on leave    delete",
		"It is a DRY RUN until you pass -apply")
	out = e.must(t, "provision add", "-org", e.org, "-slug", entra, "-kind-outpost", "entra", "-credentials", entraKey,
		"-scim-dry-run", "-recreate-missing")
	fedoutWant(t, "provision add entra", out, "provisioning target "+entra+" (entra)", "on leave    deactivate")
	if strings.Contains(out, "acting as") {
		t.Errorf("an Entra target was given an administrator to act as:\n%s", out)
	}
	e.refused(t, fmt.Sprintf("a target called %q already exists", entra), "provision add", "-org", e.org,
		"-slug", entra, "-kind-outpost", "entra", "-credentials", entraKey)

	stored := e.joined(t, `SELECT slug || ' ' || kind || ' ' || COALESCE(impersonate, '-') || ' ' ||
		       COALESCE(target_domain, '-') || ' ' || on_deactivate || ' ' || dry_run || ' ' || recreate_missing
		  FROM core.scim_targets WHERE org_id = $1::uuid ORDER BY kind`, e.org)
	if want := entra + " entra - - deactivate true true, " + google +
		" google admin@corp.example.test corp.example.test delete false false"; stored != want {
		t.Errorf("targets stored as\n  %s\nwant\n  %s", stored, want)
	}
	if n := e.count(t, `SELECT count(*) FROM core.scim_targets WHERE org_id = $1::uuid
		AND (position(convert_to('sync@fedout', 'UTF8') in credentials_enc) > 0
		  OR position(convert_to('fedout-shh', 'UTF8') in credentials_enc) > 0)`, e.org); n != 0 {
		t.Errorf("%d targets' credentials are stored in the clear", n)
	}

	rows := fedoutRows(t, e.must(t, "scim list", "-o", "json"))
	if r := fedoutRow(rows, "slug", google); r == nil || r["on_deactivate"] != "delete" || r["dry_run"] != false {
		t.Errorf("scim list -o json shows the Google target as %v", r)
	}
	if r := fedoutRow(rows, "slug", entra); r == nil || r["dry_run"] != true {
		t.Errorf("scim list -o json shows the Entra target as %v", r)
	}

	// The synthetic key fails locally before any token request.
	out, err := e.run(t, "scim verify", "-org", e.org, "-slug", google)
	if err == nil {
		t.Error("an unreadable Google directory passed verification")
	}
	fedoutWant(t, "scim verify of a Google target", out, google+": UNREACHABLE")
	if strings.Contains(out, "agrees") {
		t.Errorf("scim verify said a target it never read agrees:\n%s", out)
	}

	// A target in dry-run mode is previewed even when a sync is applied. The Entra
	// target is never reached: a create would have asked Microsoft for a token.
	e.user(t, e.org, fmt.Sprintf("fedout-entra-%d@corp.example.test", stamp))
	out = e.must(t, "scim sync", "-org", e.org, "-slug", entra, "-apply")
	fedoutWant(t, "scim sync -apply of a dry-run Entra target", out,
		entra+": would create 1 (0 recreated), deactivate 0, delete 0, failed 0",
		entra+" is in dry-run mode, so nothing was sent to it.")
	if strings.Contains(out, "scim verify") {
		t.Errorf("a sync that sent nothing asked for a verify:\n%s", out)
	}
	if n := e.count(t, `SELECT count(*) FROM core.scim_links l JOIN core.scim_targets t ON t.id = l.target_id
		WHERE t.org_id = $1::uuid`, e.org); n != 0 {
		t.Errorf("a dry-run sync recorded %d links", n)
	}
}

// A single target, reached through the public command and a real TLS
// connection. The confirmation flag must never turn a preview into a write
// or authorize a bulk removal at every target with the same slug.
func TestSCIMBulkRemovalIsConfirmedForOneTarget(t *testing.T) {
	e := fedoutSetup(t)
	f := newFedoutSCIM(t)
	const slug = "office"
	var ids []string
	for i := range 20 {
		ids = append(ids, e.user(t, e.org, fmt.Sprintf("p%d-%d@example.test", i, time.Now().UnixNano())))
	}
	target := []string{"-org", e.org, "-slug", slug}
	e.must(t, "scim add", append(target, "-base-url", f.base(), "-token", "fedout-token")...)
	e.must(t, "scim sync", append(target, "-apply")...)
	if got := f.sent("POST /Users"); got != 20 {
		t.Fatalf("created %d accounts", got)
	}
	e.exec(t, `UPDATE core.users SET status='deactivated' WHERE id=ANY($1::uuid[])`, ids[:5])
	out := e.must(t, "scim sync", target...)
	fedoutWant(t, "preview", out, "deactivate 5")
	if strings.Contains(out, "confirmation") {
		t.Error("exactly 25% should not require confirmation")
	}
	e.exec(t, `UPDATE core.users SET status='deactivated' WHERE id=$1::uuid`, ids[5])
	e.refused(t, "-force requires", "scim sync", "-force", "-apply", "-slug", slug)
	e.refused(t, "-force requires", "scim sync", "-force", "-apply", "-org", e.org)
	e.refused(t, "-force requires", "scim sync", append(target, "-force")...)
	out = e.must(t, "scim sync", target...)
	fedoutWant(t, "preview", out, "deactivate 6", "confirmation", "6 of 20")
	e.refused(t, "6 of 20", "scim sync", append(target, "-apply")...)
	if f.sent("PATCH /Users") != 0 || f.sent("DELETE /Users") != 0 || strings.Count(f.accounts(), "=true") != 20 {
		t.Fatal("preview or refusal changed accounts")
	}
	e.must(t, "scim sync", append(target, "-apply", "-force")...)
	if f.sent("PATCH /Users") != 6 || strings.Count(f.accounts(), "=false") != 6 {
		t.Fatal("wrong accounts changed after confirmation")
	}
}
