package tests

// Users' writes, every action the PHP screen offers (EngineUserResource and its table): New
// user, Deactivate, Approve, Reactivate, Set password, Remove a sign-in method, Email a
// passkey link, Export their data and Erase, the Go twin of what admin/tests/Feature asks of
// them. The engine here (spiketest.Engine, made Writable) makes each change in the suite
// database as the real one does: its checks in the real one's order, under the
// configuration version's lock, held to If-Match, in the token's own organisation, moving
// the version on.

import (
	"database/sql"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.laravel.com/laraveltest"
	"go.laravel.com/webtest"

	"signari.dev/console/handlers/lists"
	"signari.dev/console/handlers/users"
	"signari.dev/console/internal/engine"
	"signari.dev/console/internal/kit"
	"signari.dev/console/internal/locale"
	"signari.dev/console/internal/spiketest"
)

// newUser is where New user posts.
const newUser = "/users/create"

// acting is where the action key posts for the person id.
func acting(id, key string) string { return "/users/" + url.PathEscape(id) + "/" + key }

// rowActions are the keys of every action a person's row may offer.
var rowActions = []string{"deactivate", "approve", "reactivate", "set-password", "remove-factor", "passkey-link", "export", "erase"}

// usersScene is an organisation with an active person, and an operator with scopes signed
// in to the console.
type usersScene struct {
	m                  *sql.DB
	org, person, email string
	engine             *spiketest.Engine
	operator           spiketest.Person
	client             *laraveltest.Client
}

func newUsersScene(t *testing.T, scopes ...string) usersScene {
	t.Helper()
	s := usersScene{m: spiketest.Maintenance(t)}
	s.org = spiketest.PlantOrganisation(t, s.m)
	var username string
	s.person, username = spiketest.PlantPerson(t, s.m, s.org, "active")
	s.email = username + "@example.test"
	s.engine = spiketest.NewEngine(t)
	s.engine.Writable(s.m)
	s.operator = admit(s.engine, s.org, scopes...)
	s.client = console(t, s.engine, nil)
	signIn(t, s.client, s.engine, s.operator.ID).AssertOK()
	return s
}

// modal is what the page asks before it posts to href: from the heading to the buttons.
func modal(t *testing.T, page *webtest.Response, href string) string {
	t.Helper()
	at := strings.Index(page.Body, `action="`+href+`"`)
	if at < 0 {
		t.Fatalf("the page offers nothing that posts to %s", href)
	}
	start := strings.LastIndex(page.Body[:at], `<h2 id="`)
	end := strings.Index(page.Body[at:], "</form>")
	if start < 0 || end < 0 {
		t.Fatalf("what posts to %s has no heading or no end", href)
	}
	return page.Body[start : at+end]
}

// contains fails the test for each of want that markup does not hold.
func contains(t *testing.T, markup string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(markup, w) {
			t.Errorf("%q is not in:\n%s", w, markup)
		}
	}
}

// offers reports whether page offers the action key for the person id.
func offers(page *webtest.Response, id, key string) bool {
	href := acting(id, key)
	return strings.Contains(page.Body, `action="`+href+`"`) || strings.Contains(page.Body, `href="`+href+`?`)
}

// kept is a person as the engine keeps them: whether they are there at all, their status,
// and what it keeps of their password.
type kept struct {
	there        bool
	status, hash string
}

func keptAs(t *testing.T, m *sql.DB, id string) kept {
	t.Helper()
	k := kept{there: true}
	var hash sql.NullString
	err := m.QueryRow(`select u.status, p.hash from core.users u left join core.password_credentials p on p.user_id = u.id
		where u.id = $1::uuid`, id).Scan(&k.status, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return kept{}
	}
	if err != nil {
		t.Fatal(err)
	}
	k.hash = hash.String
	return k
}

// count is what query counts.
func count(t *testing.T, m *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := m.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// reason is why the session sid ended, "" while it is live.
func reason(t *testing.T, m *sql.DB, sid string) string {
	t.Helper()
	var why sql.NullString
	if err := m.QueryRow(`select revocation_reason from core.sessions where sid = $1`, sid).Scan(&why); err != nil {
		t.Fatal(err)
	}
	return why.String
}

// heldTo is the If-Match of a write held to version at.
func heldTo(at int64) string { return `"` + strconv.FormatInt(at, 10) + `"` }

// bump moves the configuration version on, as somebody else's change does.
func bump(t *testing.T, m *sql.DB) {
	t.Helper()
	if _, err := m.Exec(`update core.config_version set version = version + 1, bumped_at = now() where id = true`); err != nil {
		t.Fatal(err)
	}
}

// The journey of inviting somebody: New user asks for an address, a username and an
// optional password, in that order, with Submit as Filament's form says; an address alone
// invites them, with no password made up for them, in the operator's own organisation, held
// to the version the page was shown at. One given a password keeps the engine's hash of it.
func TestAnOperatorCreatesAUser(t *testing.T) {
	s := newUsersScene(t, users.Scope, lists.UsersWrite)
	at := version(t, s.m)

	page := s.client.Get("/users").AssertOK().
		AssertSee(`<button type="button" class="btn" popovertarget="head-create">New user</button>`)
	asked := modal(t, page, newUser)
	contains(t, asked, `<h2 id="head-create-h">New user</h2>`,
		`<input class="field" type="email" name="email" id="head-create-email" autocomplete="off" dir="ltr" aria-describedby="head-create-email-help">`,
		`<span class="help" id="head-create-email-help">Email or username is required.</span>`,
		`<input class="field" type="text" name="username" id="head-create-username" autocomplete="off">`,
		`<label for="head-create-password">Password (optional)</label>`,
		`<input class="field" type="password" name="password" id="head-create-password" autocomplete="new-password" minlength="8" dir="ltr" aria-describedby="head-create-password-help">`,
		`<span class="help" id="head-create-password-help">Leave blank to invite them: they set their own via recovery.</span>`,
		`<button type="submit" class="btn">Submit</button>`)
	if strings.Contains(asked, "Are you sure") || strings.Index(asked, `name="email"`) > strings.Index(asked, `name="username"`) {
		t.Errorf("New user asks:\n%s", asked)
	}

	invited := "console-go-invited-" + spiketest.NewID()[:8] + "@example.test"
	form := confirmation(t, page, newUser)
	form.Set("email", invited)
	s.client.Post(newUser, form).AssertRedirect("/users").AssertOK().
		AssertSee(`<div class="notice ok" role="status">`).AssertSee("<strong>User created</strong>").AssertSee(invited)
	var id, org, status string
	if err := s.m.QueryRow(`select id::text, org_id::text, status from core.users where email = $1`, invited).Scan(&id, &org, &status); err != nil {
		t.Fatalf("the person was not created: %v", err)
	}
	if org != s.org || status != "active" || keptAs(t, s.m, id).hash != "" {
		t.Fatalf("the person is in %s, %s, with %+v; want the operator's organisation, active, and no password", org, status, keptAs(t, s.m, id))
	}
	if body := sent(t, s.engine, 0); len(body) != 2 || body["org_id"] != s.org || body["email"] != invited {
		t.Errorf("the engine was sent %v, want the operator's organisation and the address alone", body)
	}
	want := spiketest.Write{Method: "POST", Path: "/admin/users", IfMatch: heldTo(at), Operator: "signari-user:" + s.operator.ID,
		Person: s.operator.ID, Status: 201}
	if w := s.engine.Writes(); len(w) != 1 || w[0] != want {
		t.Fatalf("the engine was asked %+v, want %+v", w, want)
	}

	named, chosen := "console-go-named-"+spiketest.NewID()[:8], "violet harbour lantern quietly"
	form = confirmation(t, s.client.Get("/users").AssertOK(), newUser)
	form.Set("username", named)
	form.Set("password", chosen)
	s.client.Post(newUser, form).AssertRedirect("/users").AssertOK().AssertSee("<strong>User created</strong>").AssertSee(named)
	if err := s.m.QueryRow(`select id::text from core.users where username = $1`, named).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if k := keptAs(t, s.m, id); k.hash != spiketest.SecretHash(chosen) {
		t.Errorf("the engine keeps %+v, want the hash of the password given", k)
	}
	if body := sent(t, s.engine, 1); len(body) != 3 || body["username"] != named || body["password"] != chosen {
		t.Errorf("the engine was sent %v, want the organisation, the username and the password", body)
	}
	if w := s.engine.Writes(); len(w) != 2 || w[1].IfMatch != heldTo(at+1) {
		t.Fatalf("the engine was asked %+v, want the second held to version %d", w, at+1)
	}
}

// What the console refuses before the engine is asked, and what the engine refuses, are
// each said under User not created or Nothing was changed, and nobody is created.
func TestANewUserTheEngineOrTheConsoleRefuses(t *testing.T) {
	s := newUsersScene(t, users.Scope, lists.UsersWrite)
	for _, c := range []struct {
		name  string
		set   map[string]string
		title string
		says  string
		asked bool
	}{
		{"nothing to know them by", nil, "User not created", "email or username is required", true},
		{"an address that is not one", map[string]string{"email": "not an address"}, engine.MsgNothingChanged,
			"The email field must be a valid email address.", false},
		{"a password under the console's eight", map[string]string{"username": "console-go-short", "password": "seven c"},
			engine.MsgNothingChanged, "The password (optional) field must be at least 8 characters.", false},
		{"a password under the engine's fifteen", map[string]string{"username": "console-go-short", "password": "twelve chars"},
			"User not created", spiketest.PasswordTooShort, true},
		{"an address somebody has", map[string]string{"email": strings.ToUpper(s.email[:1]) + s.email[1:]},
			"User not created", "that email or username is taken in this organisation", true},
	} {
		before, asked := count(t, s.m, `select count(*) from core.users where org_id = $1::uuid`, s.org), len(s.engine.Writes())
		form := confirmation(t, s.client.Get("/users").AssertOK(), newUser)
		for name, value := range c.set {
			form.Set(name, value)
		}
		s.client.Post(newUser, form).AssertRedirect("/users").AssertOK().
			AssertSee(`<div class="notice bad" role="alert">`).AssertSee("<strong>" + c.title + "</strong>").AssertSee(esc(c.says))
		if n := count(t, s.m, `select count(*) from core.users where org_id = $1::uuid`, s.org); n != before {
			t.Errorf("%s: %d people now, want %d", c.name, n, before)
		}
		if w := s.engine.Writes(); (len(w) == asked+1) != c.asked {
			t.Errorf("%s: the engine was asked %+v, asked before %d", c.name, w, asked)
		}
	}
}

// The journey of somebody leaving: Deactivate, red, asks whether to go on and says they are
// signed out everywhere; confirmed, they are, and the operator reads how many sessions ended.
// The row then offers Reactivate, which lets them sign in again with nothing to end.
func TestAnOperatorDeactivatesAndReactivatesAPerson(t *testing.T) {
	s := newUsersScene(t, users.Scope, lists.UsersWrite)
	first := spiketest.PlantSession(t, s.m, s.org, s.person, "", "pwd")
	second := spiketest.PlantSession(t, s.m, s.org, s.person, "", "pwd")
	at := version(t, s.m)

	page := s.client.Get("/users").AssertOK().
		AssertSee(`<button type="button" class="act bad" popovertarget="act-0-deactivate">Deactivate</button>`)
	contains(t, modal(t, page, acting(s.person, "deactivate")), `<h2 id="act-0-deactivate-h">Deactivate</h2>`,
		"<p>They will be signed out of every application immediately, not just prevented from signing in again.</p>",
		`<button type="submit" class="btn btn-bad">Confirm</button>`)
	if offers(page, s.person, "approve") || offers(page, s.person, "reactivate") {
		t.Error("an active person is offered Approve or Reactivate")
	}
	s.client.Post(acting(s.person, "deactivate"), confirmation(t, page, acting(s.person, "deactivate"))).
		AssertRedirect("/users").AssertOK().
		AssertSee(`<div class="notice ok" role="status">`).AssertSee("<strong>User deactivated</strong>").
		AssertSee("<p>2 sessions ended.</p>")
	if k := keptAs(t, s.m, s.person); k.status != "deactivated" {
		t.Fatalf("the person is %+v, want deactivated", k)
	}
	for _, sid := range []string{first, second} {
		if why := reason(t, s.m, sid); why != "user_deactivated" {
			t.Errorf("session %s ended for %q, want user_deactivated", sid, why)
		}
	}
	if body := sent(t, s.engine, 0); len(body) != 1 || body["active"] != false {
		t.Errorf("the engine was sent %v, want active false alone", body)
	}

	page = s.client.Get("/users").AssertOK().AssertSee(`<span class="badge bad"><bdi>Deactivated</bdi></span>`).
		AssertSee(`<button type="button" class="act ok" popovertarget="act-0-reactivate">Reactivate</button>`)
	if offers(page, s.person, "deactivate") || offers(page, s.person, "passkey-link") {
		t.Error("a deactivated person is offered Deactivate or a passkey link")
	}
	contains(t, modal(t, page, acting(s.person, "reactivate")),
		"<p>They will be able to sign in again. Existing sessions were already ended and do not come back.</p>",
		`<button type="submit" class="btn btn-ok">Confirm</button>`)
	s.client.Post(acting(s.person, "reactivate"), confirmation(t, page, acting(s.person, "reactivate"))).
		AssertRedirect("/users").AssertOK().AssertSee("<strong>User reactivated</strong>").AssertSee("<p>No sessions were open.</p>")
	if k := keptAs(t, s.m, s.person); k.status != "active" || live(t, s.m, first) {
		t.Fatalf("the person is %+v, and their session live %v; want active, and it still ended", k, live(t, s.m, first))
	}
	if body := sent(t, s.engine, 1); len(body) != 1 || body["active"] != true {
		t.Errorf("the engine was sent %v, want active true alone", body)
	}
	path := "/admin/users/" + s.person
	if w := s.engine.Writes(); len(w) != 2 || w[0].Method != "PATCH" || w[0].Path != path || w[0].IfMatch != heldTo(at) ||
		w[1].Path != path || w[1].IfMatch != heldTo(at+1) || w[0].Status != 200 || w[1].Status != 200 {
		t.Fatalf("the engine was asked %+v, want two PATCHes of %s held to %d and %d", w, path, at, at+1)
	}
}

// Each status is offered the one change that applies to it: an active person Deactivate,
// a self-sign-up waiting Approve, and anyone else Reactivate. Approved, they can sign in.
func TestAnOperatorApprovesASelfSignUp(t *testing.T) {
	s := newUsersScene(t, users.Scope, lists.UsersWrite)
	waiting, _ := spiketest.PlantPerson(t, s.m, s.org, "pending")
	locked, _ := spiketest.PlantPerson(t, s.m, s.org, "locked")
	page := s.client.Get("/users").AssertOK()
	for id, offered := range map[string][]string{
		s.person: {"deactivate", "set-password", "remove-factor", "passkey-link"},
		waiting:  {"approve", "set-password", "remove-factor"},
		locked:   {"reactivate", "set-password", "remove-factor"},
	} {
		for _, key := range rowActions {
			if offers(page, id, key) != slices.Contains(offered, key) {
				t.Errorf("a %s person is offered %s: %v, want %v", keptAs(t, s.m, id).status, key, offers(page, id, key), slices.Contains(offered, key))
			}
		}
	}
	contains(t, modal(t, page, acting(waiting, "approve")),
		"<p>They signed up themselves. Approved, they can sign in, and they are told so by email.</p>",
		`<button type="submit" class="btn btn-ok">Confirm</button>`)
	s.client.Post(acting(waiting, "approve"), confirmation(t, page, acting(waiting, "approve"))).
		AssertRedirect("/users").AssertOK().AssertSee("<strong>User approved</strong>")
	page = s.client.Get("/users").AssertOK()
	s.client.Post(acting(locked, "reactivate"), confirmation(t, page, acting(locked, "reactivate"))).
		AssertRedirect("/users").AssertOK().AssertSee("<strong>User reactivated</strong>")
	for _, id := range []string{waiting, locked} {
		if k := keptAs(t, s.m, id); k.status != "active" {
			t.Errorf("%s is %+v, want active", id, k)
		}
	}
}

// Set password asks for one, at least eight characters as PHP's form asks, and whether to
// go on; the engine holds it to its own policy and says why it will not take one. Taken, it
// is what the engine keeps, and every session the person held is ended.
func TestAnOperatorSetsAPassword(t *testing.T) {
	s := newUsersScene(t, users.Scope, lists.UsersWrite)
	sid := spiketest.PlantSession(t, s.m, s.org, s.person, "", "pwd")
	href := acting(s.person, "set-password")
	at := version(t, s.m)

	page := s.client.Get("/users").AssertOK()
	contains(t, modal(t, page, href), `<h2 id="act-0-set-password-h">Set password</h2>`,
		"<p>Every existing session is ended: they all predate this credential.</p>",
		`<input class="field" type="password" name="password" id="act-0-set-password-password" required autocomplete="new-password" minlength="8" dir="ltr">`,
		`<button type="submit" class="btn">Confirm</button>`)
	local, _, _ := strings.Cut(s.email, "@")
	for _, c := range []struct {
		password, title, says string
		asked                 bool
	}{
		{"", engine.MsgNothingChanged, "The password field is required.", false},
		{"seven c", engine.MsgNothingChanged, "The password field must be at least 8 characters.", false},
		{"twelve chars", "Password not changed", spiketest.PasswordTooShort, true},
		{"violet harbour " + local, "Password not changed",
			"that password contains your username, which makes it guessable by anyone who knows who you are", true},
	} {
		asked := len(s.engine.Writes())
		form := confirmation(t, page, href)
		form.Set("password", c.password)
		s.client.Post(href, form).AssertRedirect("/users").AssertOK().
			AssertSee(`<div class="notice bad" role="alert">`).AssertSee("<strong>" + c.title + "</strong>").AssertSee(esc(c.says))
		if w := s.engine.Writes(); (len(w) == asked+1) != c.asked {
			t.Errorf("%q: the engine was asked %+v", c.password, w)
		}
	}
	if k := keptAs(t, s.m, s.person); k.hash != "" || !live(t, s.m, sid) {
		t.Fatalf("a refused password changed something: %+v, session live %v", k, live(t, s.m, sid))
	}

	chosen := "violet harbour lantern quietly"
	form := confirmation(t, page, href)
	form.Set("password", chosen)
	s.client.Post(href, form).AssertRedirect("/users").AssertOK().
		AssertSee(`<div class="notice ok" role="status">`).AssertSee("<strong>Password set</strong>").AssertSee("<p>1 session ended.</p>")
	if k := keptAs(t, s.m, s.person); k.hash != spiketest.SecretHash(chosen) {
		t.Errorf("the engine keeps %+v, want the hash of the password set", k)
	}
	if why := reason(t, s.m, sid); why != "password_change" {
		t.Errorf("the session ended for %q, want password_change", why)
	}
	w := s.engine.Writes()
	// Held, as every write, to the version the page was shown at: the refusals before it
	// moved nothing.
	if last := w[len(w)-1]; last.Method != "PATCH" || last.Path != "/admin/users/"+s.person || last.Status != 200 ||
		last.IfMatch != heldTo(at) {
		t.Fatalf("the engine was last asked %+v, want a PATCH held to %s", last, heldTo(at))
	}
	if body := sent(t, s.engine, len(w)-1); len(body) != 1 || body["password"] != chosen {
		t.Errorf("the engine was sent %v, want the password alone", body)
	}
}

// The journey of a lost phone: Remove a sign-in method is a link to a page of its own,
// since its choices are the engine's listing of the person's methods, read when it is
// opened, not for every row of the list. It offers each by what it is, a passkey by its name
// and its id, and recovery codes while any is unused; a pick not among them is refused
// before the engine is asked. Removing one ends every session the person holds.
func TestAnOperatorRemovesASignInMethodSomebodyLost(t *testing.T) {
	s := newUsersScene(t, users.Scope, lists.UsersWrite)
	spiketest.PlantAuthenticator(t, s.m, s.org, s.person, false)
	laptop := spiketest.PlantPasskey(t, s.m, s.org, s.person, "Work laptop")
	key := spiketest.PlantPasskey(t, s.m, s.org, s.person, "")
	spiketest.PlantRecoveryCodes(t, s.m, s.org, s.person, 3)
	sid := spiketest.PlantSession(t, s.m, s.org, s.person, "", "pwd", "otp")
	href := acting(s.person, "remove-factor")
	at := version(t, s.m)

	list := s.client.Get("/users?status=active").AssertOK().
		AssertSee(`<a class="act bad" href="` + href + `?back=%2Fusers%3Fstatus%3Dactive">Remove a sign-in method</a>`)
	if strings.Contains(list.Body, `action="`+href+`"`) || len(s.engine.Reads()) != 0 {
		t.Fatalf("the list asked the engine %+v, or carries the form itself", s.engine.Reads())
	}
	asking := s.client.Get(href + "?back=%2Fusers%3Fstatus%3Dactive").AssertOK()
	contains(t, asking.Body, "<h1>Users</h1>\n    <p><bdi>"+s.email+"</bdi></p>",
		`<h2 id="ask-remove-factor-h">Remove a sign-in method</h2>`,
		"<p>Every session they hold is ended, and they are told by email and a verified number.</p>",
		`<select class="field" name="factor" id="ask-remove-factor-factor" required>`,
		`<option value="">Select an option</option>`,
		`<option value="totp">Authenticator app</option>`,
		`<option value="webauthn:`+laptop+`">Passkey or security key — Work laptop</option>`,
		`<option value="webauthn:`+key+`">Passkey or security key</option>`,
		`<option value="recovery">Recovery codes</option>`,
		`<a class="btn btn-quiet" href="/users?status=active">Cancel</a>`,
		`<button type="submit" class="btn btn-bad">Confirm</button>`)
	read := spiketest.Write{Method: "GET", Path: "/admin/users/" + s.person + "/factors", Operator: "signari-user:" + s.operator.ID,
		Person: s.operator.ID, Status: 200}
	if r := s.engine.Reads(); len(r) != 1 || r[0] != read {
		t.Fatalf("the engine was read %+v, want %+v", r, read)
	}

	form := confirmation(t, asking, href)
	if form.Get("back") != "/users?status=active" {
		t.Errorf("the page goes back to %q, want the list as it was", form.Get("back"))
	}
	form.Set("factor", "webauthn:"+laptop)
	s.client.Post(href, form).AssertRedirect("/users?status=active").AssertOK().
		AssertSee(`<div class="notice ok" role="status">`).AssertSee("<strong>Sign-in method removed</strong>").
		AssertSee("<p>1 session ended.</p>")
	if n := count(t, s.m, `select count(*) from core.webauthn_credentials where user_id = $1::uuid and id = $2::uuid`, s.person, key); n != 1 ||
		count(t, s.m, `select count(*) from core.webauthn_credentials where user_id = $1::uuid`, s.person) != 1 {
		t.Fatal("removing one passkey did not leave the other alone")
	}
	if why := reason(t, s.m, sid); why != "mfa_reset" {
		t.Errorf("the session ended for %q, want mfa_reset", why)
	}
	want := spiketest.Write{Method: "DELETE", Path: "/admin/users/" + s.person + "/factors/webauthn/" + laptop, IfMatch: heldTo(at),
		Operator: "signari-user:" + s.operator.ID, Person: s.operator.ID, Status: 200}
	if w := s.engine.Writes(); len(w) != 1 || w[0] != want {
		t.Fatalf("the engine was asked %+v, want %+v", w, want)
	}
	if r := s.engine.Reads(); len(r) != 2 {
		t.Errorf("the engine was read %+v, want the choices read again before the write", r)
	}

	// Gone, the laptop is not offered, and naming it, or anything not offered, is refused.
	asking = s.client.Get(href).AssertOK().AssertDontSee(laptop)
	form = confirmation(t, asking, href)
	for _, pick := range []string{"webauthn:" + laptop, "webauthn", "password"} {
		form.Set("factor", pick)
		s.client.Post(href, form).AssertRedirect("/users").AssertOK().
			AssertSee("<strong>Nothing was changed</strong>").AssertSee("The selected sign-in method is invalid.")
	}
	if w := s.engine.Writes(); len(w) != 1 {
		t.Fatalf("the engine was asked %+v, want nothing more", w)
	}

	// The authenticator app, then the recovery codes, each from a page opened afresh.
	for _, c := range []struct{ pick, table string }{{"totp", "totp_credentials"}, {"recovery", "recovery_codes"}} {
		form = confirmation(t, s.client.Get(href).AssertOK(), href)
		before := version(t, s.m)
		form.Set("factor", c.pick)
		s.client.Post(href, form).AssertRedirect("/users").AssertOK().
			AssertSee("<strong>Sign-in method removed</strong>").AssertSee("<p>No sessions were open.</p>")
		if w := s.engine.Writes(); w[len(w)-1].IfMatch != heldTo(before) {
			t.Errorf("%s: the removal was held to %s, want the page's %s", c.pick, w[len(w)-1].IfMatch, heldTo(before))
		}
		if n := count(t, s.m, `select count(*) from core.`+c.table+` where user_id = $1::uuid`, s.person); n != 0 {
			t.Errorf("%s: %d left", c.pick, n)
		}
		w := s.engine.Writes()
		if last := w[len(w)-1]; last.Path != "/admin/users/"+s.person+"/factors/"+c.pick || last.Status != 200 {
			t.Errorf("%s: the engine was asked %+v", c.pick, last)
		}
	}
	contains(t, s.client.Get(href).AssertOK().Body, `<option value="webauthn:`+key+`">`)

	// An authenticator app switched off after too many wrong codes is said to be, and
	// somebody with no address is named by their username.
	other, name := spiketest.PlantPerson(t, s.m, s.org, "active")
	if _, err := s.m.Exec(`update core.users set email = null where id = $1::uuid`, other); err != nil {
		t.Fatal(err)
	}
	spiketest.PlantAuthenticator(t, s.m, s.org, other, true)
	s.client.Get(acting(other, "remove-factor")).AssertOK().AssertSee("<p><bdi>" + name + "</bdi></p>").
		AssertSee(`<option value="totp">Authenticator app (switched off)</option>`).AssertDontSee(`value="recovery"`)
}

// The journey of somebody invited without a password: Email a passkey link asks whether to
// go on and says what the link does; sent, the operator reads until when it works, in UTC
// and in digits. A second link ends the first. Nobody without an address, or who may not
// sign in, is offered one.
func TestAnOperatorEmailsAPasskeyLink(t *testing.T) {
	s := newUsersScene(t, users.Scope, lists.UsersWrite)
	silent, _ := spiketest.PlantPerson(t, s.m, s.org, "active")
	if _, err := s.m.Exec(`update core.users set email = null where id = $1::uuid`, silent); err != nil {
		t.Fatal(err)
	}
	href := acting(s.person, "passkey-link")
	at := version(t, s.m)

	page := s.client.Get("/users").AssertOK()
	contains(t, modal(t, page, href), ">Email a passkey link</h2>",
		"<p>They are emailed a link that adds one passkey to their account. It works once, for a day, and any earlier link stops working.</p>",
		`<button type="submit" class="btn">Confirm</button>`)
	if offers(page, silent, "passkey-link") {
		t.Error("somebody with no address is offered a passkey link")
	}
	var links []string
	for i := range 2 {
		done := s.client.Post(href, confirmation(t, s.client.Get("/users").AssertOK(), href)).AssertRedirect("/users").AssertOK().
			AssertSee(`<div class="notice ok" role="status">`).AssertSee("<strong>Passkey link on its way</strong>")
		var link, until string
		var lifetime float64
		if err := s.m.QueryRow(`select id::text, to_char(expires_at at time zone 'UTC', 'YYYY-MM-DD HH24:MI'),
			extract(epoch from expires_at - created_at) from core.passkey_links where user_id = $1::uuid and used_at is null`, s.person).
			Scan(&link, &until, &lifetime); err != nil {
			t.Fatalf("link %d: %v", i, err)
		}
		done.AssertSee("<p>It works until " + until + " UTC.</p>")
		if lifetime != 86400 {
			t.Errorf("link %d lasts %v seconds, want the engine's day", i, lifetime)
		}
		if body := sent(t, s.engine, i); len(body) != 1 || body["ttl_seconds"] != float64(0) {
			t.Errorf("link %d: the engine was sent %v, want ttl_seconds 0, its own lifetime", i, body)
		}
		links = append(links, link)
	}
	if links[0] == links[1] || count(t, s.m, `select count(*) from core.passkey_links where user_id = $1::uuid`, s.person) != 1 {
		t.Fatalf("the second link did not end the first: %v", links)
	}
	if w := s.engine.Writes(); len(w) != 2 || w[0].Method != "POST" || w[0].Path != "/admin/users/"+s.person+"/passkey-link" ||
		w[0].IfMatch != heldTo(at) || w[1].IfMatch != heldTo(at+1) || w[1].Status != 200 {
		t.Fatalf("the engine was asked %+v", w)
	}
}

// Export their data is offered to an operator who may export people, and to nobody else for
// holding users:write; confirmed, the browser is handed the engine's document as the engine
// wrote it, named by the person's id and kept by nothing between. It is a read, so a page
// shown before somebody else's change still downloads it, as the PHP console's does.
func TestAnOperatorExportsAPersonsData(t *testing.T) {
	s := newUsersScene(t, users.Scope, lists.SubjectsExport)
	href := acting(s.person, "export")
	page := s.client.Get("/users").AssertOK().AssertDontSee("New user")
	for _, key := range rowActions {
		if offers(page, s.person, key) != (key == "export") {
			t.Errorf("an operator who may export people is offered %s: %v", key, offers(page, s.person, key))
		}
	}
	contains(t, modal(t, page, href), ">Export their data</h2>",
		"<p>A file of everything kept about them is downloaded to this computer, every password and secret left out. The engine records that you took it.</p>",
		`<button type="submit" class="btn">Confirm</button>`)
	form := confirmation(t, page, href)
	for i := range 2 {
		got := s.client.WithoutRedirects().Post(href, form).AssertOK().AssertDownload("subject-"+s.person+".json").
			AssertHeader("Content-Type", "application/json").AssertHeader("Cache-Control", "no-store")
		if want := spiketest.SubjectExport(s.person, s.email); got.Body != want {
			t.Fatalf("export %d handed over\n%s\nwant the engine's own bytes\n%s", i, got.Body, want)
		}
		bump(t, s.m)
	}
	read := spiketest.Write{Method: "GET", Path: "/admin/subjects/" + s.person + "/export", Operator: "signari-user:" + s.operator.ID,
		Person: s.operator.ID, Status: 200}
	if r := s.engine.Reads(); len(r) != 2 || r[0] != read || r[1] != read {
		t.Fatalf("the engine was read %+v, want %+v twice", r, read)
	}
	if w := s.engine.Writes(); len(w) != 0 {
		t.Fatalf("the engine was asked to write %+v", w)
	}
}

// The twins of admin/tests/Feature/UserAdministrationTest.php's
// test_a_refused_removal_is_reported, test_a_refused_passkey_link_is_reported and
// test_a_refused_export_is_reported_and_downloads_nothing: each refusal is said under the
// action's own heading with the engine's reason, never a success over a failure, and a
// refused export hands the browser no file.
func TestARefusedUsersActionIsSaidUnderItsOwnHeading(t *testing.T) {
	s := newUsersScene(t, users.Scope, lists.UsersWrite, lists.SubjectsExport)
	spiketest.PlantAuthenticator(t, s.m, s.org, s.person, false)

	remove := acting(s.person, "remove-factor")
	s.engine.Refuse("DELETE", "/admin/users/"+s.person+"/factors/totp", 404, map[string]string{"error": "factor_not_found"})
	form := confirmation(t, s.client.Get(remove).AssertOK(), remove)
	form.Set("factor", "totp")
	s.client.Post(remove, form).AssertRedirect("/users").AssertOK().
		AssertSee(`<div class="notice bad" role="alert">`).AssertSee("<strong>Nothing was removed</strong>").
		AssertSee(esc(engine.MsgUnknown)).AssertDontSee("Sign-in method removed")

	// An answer that does not say whether the removal was made is not said as one that
	// was not: the engine may have removed it before it failed.
	s.engine.Refuse("DELETE", "/admin/users/"+s.person+"/factors/totp", 500, map[string]string{"error": "server_error"})
	form = confirmation(t, s.client.Get(remove).AssertOK(), remove)
	form.Set("factor", "totp")
	s.client.Post(remove, form).AssertRedirect("/users").AssertOK().
		AssertSee("<strong>" + esc(engine.MsgUnconfirmed) + "</strong>").
		AssertDontSee("Nothing was removed").AssertDontSee("Sign-in method removed")

	link := acting(s.person, "passkey-link")
	s.engine.Refuse("POST", "/admin/users/"+s.person+"/passkey-link", 409,
		map[string]string{"error": "cannot_send_link", "detail": "the account has no email address to send the link to"})
	s.client.Post(link, confirmation(t, s.client.Get("/users").AssertOK(), link)).AssertRedirect("/users").AssertOK().
		AssertSee("<strong>No link was sent</strong>").AssertSee("the account has no email address to send the link to").
		AssertDontSee("Passkey link on its way")

	export := acting(s.person, "export")
	s.engine.Refuse("GET", "/admin/subjects/"+s.person+"/export", 403,
		map[string]string{"error": "forbidden", "detail": "this token lacks subjects:export"})
	res := s.client.WithoutRedirects().Post(export, confirmation(t, s.client.Get("/users").AssertOK(), export)).AssertRedirect("/users")
	if got := res.Header.Get("Content-Disposition"); got != "" || strings.Contains(res.Body, `"format"`) {
		t.Fatalf("a refused export handed over a file: %q", got)
	}
	s.client.Get("/users").AssertOK().AssertSee("<strong>Nothing was exported</strong>").AssertSee("this token lacks subjects:export")

	writes, reads := s.engine.Writes(), s.engine.Reads()
	if len(writes) != 3 || writes[0].Status != 404 || writes[1].Status != 500 || writes[2].Status != 409 {
		t.Fatalf("the engine was asked %+v, want the removal twice and the link, each refused", writes)
	}
	if last := reads[len(reads)-1]; last.Path != "/admin/subjects/"+s.person+"/export" || last.Status != 403 {
		t.Fatalf("the engine was last read %+v, want the export it refused", last)
	}
	if on := count(t, s.m, `select count(*) from core.totp_credentials where user_id = $1::uuid`, s.person); on != 1 {
		t.Fatalf("a refused removal took the authenticator app away: %d left", on)
	}
}

// Erase is offered once the person is no longer active, since the engine does not end an
// active account by omission, and asks for their address as well as a yes, as the PHP
// console does; with both, the person is gone, their key destroyed, and their row with
// them. Nothing else erases anybody.
func TestAnOperatorErasesAPerson(t *testing.T) {
	s := newUsersScene(t, users.Scope, lists.UsersWrite, lists.SubjectsErase)
	// The record that a key is gone outlives the person, as the engine keeps it, so the
	// test removes its own.
	t.Cleanup(func() {
		if _, err := s.m.Exec(`delete from core.subject_keys where subject_id = $1::uuid`, s.person); err != nil {
			t.Errorf("removing the erased key's record: %v", err)
		}
	})
	href := acting(s.person, "erase")
	at := version(t, s.m)

	// Active, they are not offered Erase, and an erasure sent anyway asks nothing of the
	// engine.
	page := s.client.Get("/users").AssertOK().AssertDontSee(`popovertarget="act-0-erase"`)
	stale := confirmation(t, page, acting(s.person, "deactivate"))
	stale.Set("confirm", s.email)
	s.client.Post(href, stale).AssertRedirect("/users").AssertOK().
		AssertSee("<strong>Nothing was changed</strong>").AssertSee(esc(kit.MsgGone))
	if w := s.engine.Writes(); len(w) != 0 {
		t.Fatalf("the engine was asked %+v to erase an active person", w)
	}
	s.client.Post(acting(s.person, "deactivate"), confirmation(t, page, acting(s.person, "deactivate"))).AssertOK().
		AssertSee("<strong>User deactivated</strong>")

	page = s.client.Get("/users").AssertOK().
		AssertSee(`<button type="button" class="act bad" popovertarget="act-0-erase">Erase</button>`)
	contains(t, modal(t, page, href), `<h2 id="act-0-erase-h">Erase</h2>`,
		"<p>Their key is destroyed, their sessions end and their account goes. This cannot be undone. The audit trail stays, naming them only by id.</p>",
		`<label for="act-0-erase-confirm">Type their email to confirm<span class="req" aria-hidden="true">*</span></label>`,
		`<input class="field" type="text" name="confirm" id="act-0-erase-confirm" required autocomplete="off">`,
		`<button type="submit" class="btn btn-bad">Submit</button>`)
	for _, typed := range []string{"someone-else@example.test", strings.ToUpper(s.email)} {
		form := confirmation(t, page, href)
		form.Set("confirm", typed)
		s.client.Post(href, form).AssertRedirect("/users").AssertOK().
			AssertSee(`<div class="notice bad" role="alert">`).AssertSee("<strong>Nothing was changed</strong>").
			AssertSee("That is not their address.")
	}
	if w := s.engine.Writes(); len(w) != 1 {
		t.Fatalf("the engine was asked %+v for an erasure confirmed with another address", w[1:])
	}

	form := confirmation(t, page, href)
	form.Set("confirm", s.email)
	s.client.Post(href, form).AssertRedirect("/users").AssertOK().
		AssertSee(`<div class="notice ok" role="status">`).AssertSee("<strong>Person erased</strong>").
		AssertSee("<h2>No users in scope</h2>")
	if k := keptAs(t, s.m, s.person); k.there {
		t.Fatalf("the person is still there: %+v", k)
	}
	if n := count(t, s.m, `select count(*) from core.subject_keys where subject_id = $1::uuid and erased_at is not null and wrapped_dek is null`,
		s.person); n != 1 {
		t.Fatal("the erasure left no record that the key is gone")
	}
	w := s.engine.Writes()
	erase := "/admin/subjects/" + s.person + "/erase"
	if len(w) != 2 || w[0].IfMatch != heldTo(at) ||
		w[1].Method != "POST" || w[1].Path != erase || w[1].Status != 200 || w[1].IfMatch != heldTo(at+1) {
		t.Fatalf("the engine was asked %+v", w)
	}
	if body := sent(t, s.engine, 1); len(body) != 1 || body["confirm_subject_id"] != s.person {
		t.Errorf("the engine was sent %v, want the person's id alone", body)
	}

	// Erased, they are not found, and nothing is asked of the engine.
	s.client.Post(href, form).AssertNotFound()
	if len(s.engine.Writes()) != 2 {
		t.Fatal("the engine was asked about somebody erased")
	}
}

// A form opened before somebody else's change cannot overwrite it: each write is refused
// with both versions under its own title, and nothing is written. One that no longer applies
// to the person, as Deactivate after somebody else deactivated them, is not sent at all.
func TestAStaleUsersFormIsRefused(t *testing.T) {
	s := newUsersScene(t, users.Scope, lists.UsersWrite, lists.SubjectsErase)
	laptop := spiketest.PlantPasskey(t, s.m, s.org, s.person, "Work laptop")
	// Erase is offered for somebody no longer active.
	gone, goneName := spiketest.PlantPerson(t, s.m, s.org, "deactivated")
	page := s.client.Get("/users").AssertOK()
	asking := s.client.Get(acting(s.person, "remove-factor")).AssertOK()
	late := "console-go-late-" + spiketest.NewID()[:8]
	type stale struct {
		href  string
		form  url.Values
		title string
	}
	stales := []stale{
		{newUser, confirmation(t, page, newUser), "User not created"},
		{acting(s.person, "deactivate"), confirmation(t, page, acting(s.person, "deactivate")), "Nothing was changed"},
		{acting(s.person, "set-password"), confirmation(t, page, acting(s.person, "set-password")), "Password not changed"},
		{acting(s.person, "remove-factor"), confirmation(t, asking, acting(s.person, "remove-factor")), "Nothing was removed"},
		{acting(s.person, "passkey-link"), confirmation(t, page, acting(s.person, "passkey-link")), "No link was sent"},
		{acting(gone, "erase"), confirmation(t, page, acting(gone, "erase")), "Nothing was changed"},
	}
	stales[0].form.Set("username", late)
	stales[2].form.Set("password", "violet harbour lantern quietly")
	stales[3].form.Set("factor", "webauthn:"+laptop)
	stales[5].form.Set("confirm", goneName+"@example.test")
	at := version(t, s.m)
	bump(t, s.m)

	moved := "it moved from version " + strconv.FormatInt(at, 10) + " to " + strconv.FormatInt(at+1, 10)
	for _, c := range stales {
		s.client.Post(c.href, c.form).AssertRedirect("/users").AssertOK().
			AssertSee(`<div class="notice bad" role="alert">`).AssertSee("<strong>" + c.title + "</strong>").AssertSee(moved)
	}
	if k := keptAs(t, s.m, s.person); k.status != "active" || k.hash != "" {
		t.Fatalf("a stale form changed the person: %+v", k)
	}
	if k := keptAs(t, s.m, gone); !k.there {
		t.Fatal("a stale form erased somebody")
	}
	if count(t, s.m, `select count(*) from core.webauthn_credentials where id = $1::uuid`, laptop) != 1 ||
		count(t, s.m, `select count(*) from core.passkey_links where user_id = $1::uuid`, s.person) != 0 ||
		count(t, s.m, `select count(*) from core.users where username = $1`, late) != 0 {
		t.Fatal("a stale form removed the passkey, sent a link or created somebody")
	}
	w := s.engine.Writes()
	if len(w) != len(stales) {
		t.Fatalf("the engine was asked %+v, want %d writes", w, len(stales))
	}
	for _, write := range w {
		if write.Status != 412 || write.IfMatch != heldTo(at) {
			t.Errorf("the engine answered %+v, want 412 to a write held to %d", write, at)
		}
	}

	if _, err := s.m.Exec(`update core.users set status = 'deactivated' where id = $1::uuid`, s.person); err != nil {
		t.Fatal(err)
	}
	s.client.Post(stales[1].href, stales[1].form).AssertRedirect("/users").AssertOK().
		AssertSee("<strong>Nothing was changed</strong>").AssertSee(kit.MsgGone)
	if len(s.engine.Writes()) != len(stales) {
		t.Fatal("Deactivate was sent for somebody already deactivated")
	}
}

// Each write is offered to an operator holding the role the engine asks for it, and only
// they can post it or open it: users:write for New user and the changes to a person,
// subjects:export for Export and subjects:erase for Erase, each besides users:read, which
// the screen itself needs.
func TestOnlyAnOperatorWhoMayManagePeopleIsOffered(t *testing.T) {
	changes := []string{"deactivate", "set-password", "remove-factor", "passkey-link"}
	for _, c := range []struct {
		scopes  []string
		offered []string
	}{
		{[]string{users.Scope}, nil},
		{[]string{users.Scope, lists.SubjectsExport}, []string{"export"}},
		{[]string{users.Scope, lists.SubjectsErase}, []string{"erase"}},
		{[]string{users.Scope, lists.UsersWrite}, changes},
		{[]string{lists.UsersWrite, lists.SubjectsExport, lists.SubjectsErase}, nil},
	} {
		s := newUsersScene(t, c.scopes...)
		// Erase is offered for somebody no longer active.
		gone, _ := spiketest.PlantPerson(t, s.m, s.org, "deactivated")
		reads := slices.Contains(c.scopes, users.Scope)
		if reads {
			page := s.client.Get("/users").AssertOK().AssertSee(s.email)
			if strings.Contains(page.Body, "New user") != slices.Contains(c.scopes, lists.UsersWrite) {
				t.Errorf("%v: New user offered %v", c.scopes, strings.Contains(page.Body, "New user"))
			}
			for _, key := range rowActions {
				on := s.person
				if key == "erase" {
					on = gone
				}
				if offers(page, on, key) != slices.Contains(c.offered, key) {
					t.Errorf("%v: %s offered %v", c.scopes, key, offers(page, on, key))
				}
			}
		} else {
			s.client.Get("/users").AssertForbidden()
		}
		form := url.Values{"back": {"/users"}, "email": {"sneaked@example.test"}, "password": {"violet harbour lantern quietly"},
			"confirm": {s.email}, "factor": {"totp"}}
		if !slices.Contains(c.scopes, lists.UsersWrite) || !reads {
			s.client.WithoutRedirects().Post(newUser, form).AssertForbidden()
		}
		for _, key := range rowActions {
			if !slices.Contains(c.offered, key) && key != "approve" && key != "reactivate" {
				s.client.WithoutRedirects().Post(acting(s.person, key), form).AssertForbidden()
			}
		}
		if !slices.Contains(c.offered, "remove-factor") {
			s.client.Get(acting(s.person, "remove-factor")).AssertForbidden()
		}
		if w, r := s.engine.Writes(), s.engine.Reads(); len(w) != 0 || len(r) != 0 {
			t.Fatalf("%v: the engine was asked %+v and read %+v, want nothing", c.scopes, w, r)
		}
		if k := keptAs(t, s.m, s.person); k.status != "active" || k.hash != "" {
			t.Fatalf("%v: the person was changed: %+v", c.scopes, k)
		}
	}
}

// Another organisation's person is not this operator's: not found, the engine neither asked
// nor read; nor is somebody whose id is not one.
func TestAnotherOrganisationsPersonCannotBeChanged(t *testing.T) {
	s := newUsersScene(t, users.Scope, lists.UsersWrite, lists.SubjectsErase, lists.SubjectsExport)
	other := spiketest.PlantOrganisation(t, s.m)
	theirs, _ := spiketest.PlantPerson(t, s.m, other, "active")
	page := s.client.Get("/users").AssertOK().AssertDontSee(theirs)
	form := confirmation(t, page, acting(s.person, "deactivate"))
	form.Set("confirm", s.email)
	form.Set("password", "violet harbour lantern quietly")
	for _, key := range rowActions {
		s.client.Post(acting(theirs, key), form).AssertNotFound()
	}
	s.client.Get(acting(theirs, "remove-factor")).AssertNotFound()
	s.client.Post(acting("not-a-person", "deactivate"), form).AssertNotFound()
	if w, r := s.engine.Writes(), s.engine.Reads(); len(w) != 0 || len(r) != 0 {
		t.Fatalf("the engine was asked %+v and read %+v, want nothing", w, r)
	}
	if k := keptAs(t, s.m, theirs); k.status != "active" {
		t.Fatalf("another organisation's person was changed: %+v", k)
	}
}

// An operator the engine names no organisation for is told so, as the PHP console tells
// them, and the engine is not asked to create somebody in no organisation.
func TestAnOperatorInNoOrganisationCannotCreateAUser(t *testing.T) {
	m := spiketest.Maintenance(t)
	e := spiketest.NewEngine(t)
	e.Writable(m)
	unplaced := admit(e, "", users.Scope, lists.UsersWrite)
	client := console(t, e, nil)
	signIn(t, client, e, unplaced.ID).AssertOK()
	form := confirmation(t, client.Get("/users").AssertOK().AssertSee("<h2>No users in scope</h2>"), newUser)
	form.Set("email", "console-go-nowhere-"+spiketest.NewID()[:8]+"@example.test")
	client.Post(newUser, form).AssertRedirect("/users").AssertOK().
		AssertSee(`<div class="notice bad" role="alert">`).AssertSee("<strong>You are not assigned to an organisation</strong>").
		AssertSee("An operator with no organisation cannot create users in one.")
	if w := e.Writes(); len(w) != 0 {
		t.Fatalf("the engine was asked %+v, want nothing", w)
	}
}

// The actions, their questions and what came of them, in Arabic: the sign-in methods named
// in Arabic around a passkey's own name, two sessions in Arabic's form for two, the link's
// time in digits, and the console's own refusal.
func TestUsersActionsInArabic(t *testing.T) {
	s := newUsersScene(t, users.Scope, lists.UsersWrite, lists.SubjectsErase, lists.SubjectsExport)
	spiketest.PlantSession(t, s.m, s.org, s.person, "", "pwd")
	spiketest.PlantSession(t, s.m, s.org, s.person, "", "pwd")
	spiketest.PlantPasskey(t, s.m, s.org, s.person, "Work laptop")
	spiketest.PlantAuthenticator(t, s.m, s.org, s.person, true)
	// Somebody deactivated, whom Erase is offered for.
	spiketest.PlantPerson(t, s.m, s.org, "deactivated")
	client := s.client.WithHeader("Accept-Language", "ar")
	ar := func(key string) string {
		t.Helper()
		text, err := locale.Translate("ar", key)
		if err != nil {
			t.Fatal(err)
		}
		return text
	}

	page := client.Get("/users").AssertOK().AssertSee(`<html lang="ar" dir="rtl">`)
	for _, key := range []string{
		"New user", "Email", "Username", "Password (optional)", "Email or username is required.",
		"Leave blank to invite them: they set their own via recovery.", "Deactivate", "Set password", "Password",
		"Remove a sign-in method", "Email a passkey link", "Export their data", "Erase", "Type their email to confirm",
		"They will be signed out of every application immediately, not just prevented from signing in again.",
		"Every existing session is ended: they all predate this credential.",
		"Their key is destroyed, their sessions end and their account goes. This cannot be undone. The audit trail stays, naming them only by id.",
		"Confirm", "Submit", "Cancel",
	} {
		page.AssertSee(esc(ar(key)))
	}
	client.Get(acting(s.person, "remove-factor")).AssertOK().
		AssertSee(esc(ar("Select an option"))).
		AssertSee(esc(ar("Authenticator app")) + " (" + esc(ar("switched off")) + ")").
		AssertSee(esc(ar("Passkey or security key")) + " — Work laptop")

	done := client.Post(acting(s.person, "passkey-link"), confirmation(t, page, acting(s.person, "passkey-link"))).AssertOK().
		AssertSee(esc(ar("Passkey link on its way")))
	var until string
	if err := s.m.QueryRow(`select to_char(expires_at at time zone 'UTC', 'YYYY-MM-DD HH24:MI') from core.passkey_links
		where user_id = $1::uuid`, s.person).Scan(&until); err != nil {
		t.Fatal(err)
	}
	done.AssertSee(esc(strings.ReplaceAll(ar("It works until :when UTC."), ":when", until)))

	page = client.Get("/users").AssertOK()
	client.Post(acting(s.person, "deactivate"), confirmation(t, page, acting(s.person, "deactivate"))).AssertOK().
		AssertSee(esc(ar("User deactivated"))).AssertSee("أُنهيت جلستان.")

	form := confirmation(t, client.Get("/users").AssertOK(), acting(s.person, "set-password"))
	form.Set("password", "seven c")
	client.Post(acting(s.person, "set-password"), form).AssertOK().
		AssertSee(esc(ar(engine.MsgNothingChanged))).
		AssertSee(esc(strings.NewReplacer(":attribute", ar("Password"), ":min", "8").Replace(ar(kit.MsgMin))))
}
