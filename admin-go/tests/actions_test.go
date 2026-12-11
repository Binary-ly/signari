package tests

// Sessions' End session, the console's first write: the Go twin of what
// admin/tests/Feature asks of SessionResource's action and of EngineAdminApi. The engine
// here (spiketest.Engine, made Writable) ends the session in the suite database as the real
// one does: under the configuration version's lock, held to If-Match, inside the token's
// organisation, moving the version on.

import (
	"database/sql"
	"html"
	"net/url"
	"regexp"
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

// ending is where the confirmation to end sid posts.
func ending(sid string) string { return "/sessions/" + url.PathEscape(sid) + "/end" }

// confirmation is the form the page offers to confirm posting to href, with what it
// carries: the version the page was shown at, and where to come back to.
func confirmation(t *testing.T, page *webtest.Response, href string) url.Values {
	t.Helper()
	m := regexp.MustCompile(`(?s)<form method="post" action="` + regexp.QuoteMeta(href) + `">(.*?)</form>`).FindStringSubmatch(page.Body)
	if m == nil {
		t.Fatalf("the page offers no confirmation that posts to %s", href)
	}
	form := url.Values{}
	for _, f := range regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`).FindAllStringSubmatch(m[1], -1) {
		form.Set(f[1], html.UnescapeString(f[2]))
	}
	if form.Get("version") == "" || form.Get("back") == "" {
		t.Fatalf("the confirmation carries %v, want the version and the way back", form)
	}
	return form
}

// version is the configuration's version now.
func version(t *testing.T, m *sql.DB) int64 {
	t.Helper()
	var v int64
	if err := m.QueryRow(`select version from core.config_version where id = true`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// live reports whether sid is still live, as the engine and the list read it.
func live(t *testing.T, m *sql.DB, sid string) bool {
	t.Helper()
	var ended bool
	if err := m.QueryRow(`select revoked_at is not null from core.sessions where sid = $1`, sid).Scan(&ended); err != nil {
		t.Fatal(err)
	}
	return !ended
}

// sessionsScene is an organisation with a person signed in, and an operator with scopes
// signed in to the console.
type sessionsScene struct {
	m                *sql.DB
	org, person, sid string
	engine           *spiketest.Engine
	operator         spiketest.Person
	client           *laraveltest.Client
}

func newSessionsScene(t *testing.T, scopes ...string) sessionsScene {
	t.Helper()
	s := sessionsScene{m: spiketest.Maintenance(t)}
	s.org = spiketest.PlantOrganisation(t, s.m)
	s.person, _ = spiketest.PlantPerson(t, s.m, s.org, "active")
	s.sid = spiketest.PlantSession(t, s.m, s.org, s.person, "", "pwd")
	s.engine = spiketest.NewEngine(t)
	s.engine.Writable(s.m)
	s.operator = admit(s.engine, s.org, scopes...)
	s.client = console(t, s.engine, nil)
	signIn(t, s.client, s.engine, s.operator.ID).AssertOK()
	return s
}

// The journey: the operator is offered End session on a live session, confirms it, and is
// back on the list told it is done, with the session over. The write went to the engine as
// them, held to the version the page was shown at.
func TestAnOperatorEndsASession(t *testing.T) {
	s := newSessionsScene(t, users.Scope, lists.UsersWrite)
	at := version(t, s.m)

	// Red, as color('danger') is, and a question, not a field.
	page := s.client.Get("/sessions?direction=asc").AssertOK().
		AssertSee(`<button type="button" class="act bad" popovertarget="act-0-end">End session</button>`).
		AssertSee("Are you sure you would like to do this?").AssertSee(`<button type="submit" class="btn btn-bad">Confirm</button>`).
		AssertSee("Cancel").AssertDontSee(`required autocomplete="off"`)
	form := confirmation(t, page, ending(s.sid))
	if form.Get("back") != "/sessions?direction=asc" {
		t.Errorf("the confirmation comes back to %q, want the list as it was shown", form.Get("back"))
	}
	// Sealed, so the browser cannot move the version its own write is held to.
	if form.Get("version") == strconv.FormatInt(at, 10) {
		t.Errorf("the version is carried in the clear: %q", form.Get("version"))
	}

	done := s.client.Post(ending(s.sid), form).AssertRedirect("/sessions?direction=asc").AssertOK()
	done.AssertSee(`<div class="notice ok" role="status">`).AssertSee("<strong>Session ended</strong>")
	if live(t, s.m, s.sid) {
		t.Fatal("the session is still live")
	}
	writes := s.engine.Writes()
	want := spiketest.Write{
		Method: "DELETE", Path: "/admin/sessions/" + url.PathEscape(s.sid), IfMatch: `"` + strconv.FormatInt(at, 10) + `"`,
		Operator: "signari-user:" + s.operator.ID, Person: s.operator.ID, Status: 200,
	}
	if len(writes) != 1 || writes[0] != want {
		t.Fatalf("the engine was asked %+v, want %+v", writes, want)
	}
	// Ended, it is offered nothing more, and the notice was said once.
	s.client.Get("/sessions").AssertOK().AssertSee(s.person).AssertDontSee(ending(s.sid)).AssertDontSee("Session ended")
}

// The last part of admin/tests/Feature/SignariSignInTest.php's
// test_an_operator_writes_with_their_own_token_and_break_glass_with_the_environments: an
// operator whose Signari sign-in has gone writes nothing, rather than with the
// deployment's token, which this console holds for its break-glass account. The form they
// had open is sent to sign in, and the engine is asked for nothing.
func TestAnOperatorWhoseSignInIsGoneWritesNothing(t *testing.T) {
	s := newSessionsScene(t, users.Scope, lists.UsersWrite)
	form := confirmation(t, s.client.Get("/sessions").AssertOK(), ending(s.sid))

	s.engine.End(s.operator.ID)
	s.client.WithoutRedirects().Post(ending(s.sid), form).AssertRedirect("/sign-in")
	if writes := s.engine.Writes(); len(writes) != 0 {
		t.Fatalf("the engine was asked %+v by an operator whose sign-in had ended", writes)
	}
	if !live(t, s.m, s.sid) {
		t.Fatal("the session was ended by an operator whose sign-in had ended")
	}
}

// A form opened before somebody else's change cannot overwrite it: the engine refuses the
// stale version, the operator reads both versions and that nothing was written, and the
// session is still live.
func TestAStaleFormIsRefused(t *testing.T) {
	s := newSessionsScene(t, users.Scope, lists.UsersWrite)
	form := confirmation(t, s.client.Get("/sessions").AssertOK(), ending(s.sid))
	at := version(t, s.m)
	if _, err := s.m.Exec(`update core.config_version set version = version + 1, bumped_at = now() where id = true`); err != nil {
		t.Fatal(err)
	}

	s.client.Post(ending(s.sid), form).AssertRedirect("/sessions").AssertOK().
		AssertSee(`<div class="notice bad" role="alert">`).AssertSee("<strong>Nothing was changed</strong>").
		AssertSee("Somebody else changed the configuration while you were working (it moved from version " +
			strconv.FormatInt(at, 10) + " to " + strconv.FormatInt(at+1, 10) + "). Nothing was written. Reload and try again.")
	if !live(t, s.m, s.sid) {
		t.Fatal("a stale form ended the session")
	}
	if w := s.engine.Writes(); len(w) != 1 || w[0].Status != 412 {
		t.Fatalf("the engine was asked %+v, want one write it refused with 412", w)
	}
}

// A write that does not carry the version its page was shown at, or carries one the
// console did not seal, is not sent: there is nothing to hold it to.
func TestAWriteWithoutItsPagesVersionIsNotSent(t *testing.T) {
	s := newSessionsScene(t, users.Scope, lists.UsersWrite)
	at := strconv.FormatInt(version(t, s.m), 10)
	for _, carried := range []string{"", at, "not-a-sealed-version"} {
		s.client.Post(ending(s.sid), url.Values{"version": {carried}, "back": {"/sessions"}}).AssertRedirect("/sessions").AssertOK().
			AssertSee("<strong>Nothing was changed</strong>").
			// The whole sentence: that nothing was written is what keeps the operator from
			// going looking for half a change.
			AssertSee(esc(engine.MsgNoVersion))
	}
	if w := s.engine.Writes(); len(w) != 0 {
		t.Fatalf("the engine was asked %+v, want nothing", w)
	}
	if !live(t, s.m, s.sid) {
		t.Fatal("the session ended")
	}
}

// Only an operator who may write users is offered the action, and only they can post it.
func TestOnlyAnOperatorWhoMayEndSessionsIsOffered(t *testing.T) {
	s := newSessionsScene(t, users.Scope)
	s.client.Get("/sessions").AssertOK().AssertSee(s.person).AssertDontSee("End session").AssertDontSee("Actions")
	s.client.WithoutRedirects().Post(ending(s.sid), url.Values{"back": {"/sessions"}}).AssertForbidden()
	if w := s.engine.Writes(); len(w) != 0 {
		t.Fatalf("the engine was asked %+v, want nothing", w)
	}
}

// A session that has ended offers nothing; one that ends after the page was shown is
// refused when confirmed, without asking the engine.
func TestAnEndedSessionIsNotEndedAgain(t *testing.T) {
	s := newSessionsScene(t, users.Scope, lists.UsersWrite)
	form := confirmation(t, s.client.Get("/sessions").AssertOK(), ending(s.sid))
	if _, err := s.m.Exec(`update core.sessions set revoked_at = now(), revocation_reason = 'admin_revoke' where sid = $1`, s.sid); err != nil {
		t.Fatal(err)
	}

	s.client.Get("/sessions").AssertOK().AssertDontSee(ending(s.sid))
	s.client.Post(ending(s.sid), form).AssertRedirect("/sessions").AssertOK().
		AssertSee("<strong>Nothing was changed</strong>").AssertSee(kit.MsgGone)
	if w := s.engine.Writes(); len(w) != 0 {
		t.Fatalf("the engine was asked %+v, want nothing", w)
	}
}

// Another organisation's session, and one that does not exist, are not this operator's
// to end: not found, and the engine is not asked.
func TestAnotherOrganisationsSessionCannotBeEnded(t *testing.T) {
	s := newSessionsScene(t, users.Scope, lists.UsersWrite)
	other := spiketest.PlantOrganisation(t, s.m)
	stranger, _ := spiketest.PlantPerson(t, s.m, other, "active")
	theirs := spiketest.PlantSession(t, s.m, other, stranger, "")
	form := confirmation(t, s.client.Get("/sessions").AssertOK(), ending(s.sid))

	s.client.Post(ending(theirs), form).AssertNotFound()
	s.client.Post(ending("console-go-test-nobody"), form).AssertNotFound()
	if w := s.engine.Writes(); len(w) != 0 {
		t.Fatalf("the engine was asked %+v, want nothing", w)
	}
	if !live(t, s.m, theirs) {
		t.Fatal("another organisation's session ended")
	}
}

// A user manager delegated over groups ends their members' sessions and no one else's.
func TestADelegatedUserManagerEndsOnlyTheirGroupsSessions(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	inGroup, _ := spiketest.PlantPerson(t, m, org, "active")
	outside, _ := spiketest.PlantPerson(t, m, org, "active")
	group := spiketest.PlantGroup(t, m, org, inGroup)
	theirs := spiketest.PlantSession(t, m, org, inGroup, "")
	notTheirs := spiketest.PlantSession(t, m, org, outside, "")
	e := spiketest.NewEngine(t)
	e.Writable(m)
	manager := admit(e, org, users.Scope, lists.UsersWrite)
	manager.Delegated = map[string][]string{users.Scope: {group}, lists.UsersWrite: {group}}
	e.Admit(manager)
	client := console(t, e, nil)
	signIn(t, client, e, manager.ID).AssertOK()

	form := confirmation(t, client.Get("/sessions").AssertOK(), ending(theirs))
	client.Post(ending(notTheirs), form).AssertNotFound()
	client.Post(ending(theirs), form).AssertRedirect("/sessions").AssertOK().AssertSee("Session ended")
	if live(t, m, theirs) || !live(t, m, notTheirs) {
		t.Fatal("the manager ended a session outside their groups, or not their member's")
	}
}

// The way back is the list, never anywhere else.
func TestAnActionComesBackOnlyToItsList(t *testing.T) {
	s := newSessionsScene(t, users.Scope, lists.UsersWrite)
	form := confirmation(t, s.client.Get("/sessions").AssertOK(), ending(s.sid))
	for _, c := range []struct{ carried, want string }{
		{"https://elsewhere.example/", "/sessions"},
		{"//elsewhere.example/", "/sessions"},
		{"/sessions-elsewhere", "/sessions"},
		{"/users", "/sessions"},
		{"", "/sessions"},
		// The session is ended by the first; the rest are told it no longer applies.
		{"/sessions?direction=asc", "/sessions?direction=asc"},
	} {
		form.Set("back", c.carried)
		res := s.client.WithoutRedirects().Post(ending(s.sid), form)
		if got := res.Header.Get("Location"); got != c.want {
			t.Errorf("carrying %q, the action came back to %q, want %q", c.carried, got, c.want)
		}
	}
}

// The confirmation and what came of it, in Arabic.
func TestEndingASessionInArabic(t *testing.T) {
	s := newSessionsScene(t, users.Scope, lists.UsersWrite)
	client := s.client.WithHeader("Accept-Language", "ar")
	page := client.Get("/sessions").AssertOK()
	for _, key := range []string{"End session", "Are you sure you would like to do this?", "Cancel", "Confirm", "Actions"} {
		ar, err := locale.Translate("ar", key)
		if err != nil {
			t.Fatal(err)
		}
		page.AssertSee(ar)
	}
	form := confirmation(t, page, ending(s.sid))
	if _, err := s.m.Exec(`update core.config_version set version = version + 1, bumped_at = now() where id = true`); err != nil {
		t.Fatal(err)
	}
	title, _ := locale.Translate("ar", engine.MsgNothingChanged)
	moved, _ := locale.Translate("ar", engine.MsgMoved)
	refused := client.Post(ending(s.sid), form).AssertOK().AssertSee(title)
	refused.AssertSee(strings.SplitN(moved, ":expected", 2)[0])

	form = confirmation(t, refused, ending(s.sid))
	ended, _ := locale.Translate("ar", "Session ended")
	client.Post(ending(s.sid), form).AssertOK().AssertSee(ended)
}
