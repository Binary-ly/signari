package tests

// Messages and its two writes, Reword a message and Use the catalogue's: the Go twin of
// what admin/tests/Feature asks of OrgMessageResource and OrgMessagesTable. The engine here
// (spiketest.Engine, made Writable) rewords and restores a message in the suite database as
// the real one does: its words checked against the catalogue before the version is taken,
// then under the configuration version's lock, held to If-Match, in the token's own
// organisation, moving the version on.

import (
	"database/sql"
	"errors"
	"html"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/webtest"

	"signari.dev/console/handlers/lists"
	"signari.dev/console/internal/engine"
	"signari.dev/console/internal/kit"
	"signari.dev/console/internal/locale"
	"signari.dev/console/internal/operator"
	"signari.dev/console/internal/spiketest"
	"signari.dev/console/internal/tenancy"
	"signari.dev/console/routes"
)

// rewording is where Reword a message posts; restoring is where Use the catalogue's posts
// for the message id, which is its language and key.
const rewording = "/org-messages/reword"

func restoring(id string) string { return "/org-messages/" + url.PathEscape(id) + "/remove" }

// reworded is what the organisation's own words for key in lang are, and whether it has any.
func reworded(t *testing.T, m *sql.DB, org, lang, key string) (string, bool) {
	t.Helper()
	var body string
	err := m.QueryRow(`select body from core.org_messages where org_id = $1::uuid and locale = $2 and key = $3`, org, lang, key).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	return body, true
}

// typed is the Reword a message modal the page offers, with lang, key and text typed into
// it.
func typed(t *testing.T, page *webtest.Response, lang, key, text string) url.Values {
	t.Helper()
	form := confirmation(t, page, rewording)
	form.Set("locale", lang)
	form.Set("key", key)
	form.Set("text", text)
	return form
}

// esc is s as a page shows it.
func esc(s string) string { return html.EscapeString(s) }

// messagesScene is an organisation that has reworded nothing, and an operator with scopes
// signed in to the console.
type messagesScene struct {
	m        *sql.DB
	org      string
	engine   *spiketest.Engine
	operator spiketest.Person
	client   *laraveltest.Client
}

func newMessagesScene(t *testing.T, scopes ...string) messagesScene {
	t.Helper()
	s := messagesScene{m: spiketest.Maintenance(t)}
	s.org = spiketest.PlantOrganisation(t, s.m)
	s.engine = spiketest.NewEngine(t)
	s.engine.Writable(s.m)
	s.operator = admit(s.engine, s.org, scopes...)
	s.client = console(t, s.engine, nil)
	signIn(t, s.client, s.engine, s.operator.ID).AssertOK()
	return s
}

// The list is OrgMessagesTable's: the language as a badge, the key, and what it says cut
// at 80 characters; ordered by key, turned around on Message, ordered by Language on
// request; searched in the key and the words; the organisation's own messages only.
func TestMessagesShowsWhatThePHPScreenShows(t *testing.T) {
	m := spiketest.Maintenance(t)
	org, other := spiketest.PlantOrganisation(t, m), spiketest.PlantOrganisation(t, m)
	long := "Continue to the next step of signing in, where you will be asked for the second factor you chose."
	spiketest.PlantMessage(t, m, org, "en", "login.continuewith", "Carry on with {Name}")
	spiketest.PlantMessage(t, m, org, "ar", "login.continuewith", "تابِع باستخدام {Name}")
	spiketest.PlantMessage(t, m, org, "ar", "common.continue", "تابِع")
	spiketest.PlantMessage(t, m, org, "en", "common.continue", long)
	theirs := "Their words " + spiketest.NewID()
	spiketest.PlantMessage(t, m, other, "en", "common.continue", theirs)
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, lists.ConfigRead)
	client := console(t, engine, nil)
	signIn(t, client, engine, ada.ID).AssertOK()

	cut := strings.TrimSpace(string([]rune(long)[:80])) + "…"
	page := client.Get("/org-messages").AssertOK().
		AssertSeeInOrder("<h1>", "Messages", "</h1>").
		AssertSeeInOrder("<th", "Language", "Message", "Says").AssertDontSee(theirs).
		AssertSeeInOrder("<td", `<span class="badge"><bdi>ar</bdi></span>`, "common.continue", "تابِع",
			`<span class="badge"><bdi>en</bdi></span>`, "common.continue", `title="`+esc(long)+`"`, cut,
			`<span class="badge"><bdi>ar</bdi></span>`, "login.continuewith", "تابِع باستخدام {Name}",
			`<span class="badge"><bdi>en</bdi></span>`, "login.continuewith", "Carry on with {Name}")
	// Only an operator who may write the organisation is offered the actions.
	page.AssertDontSee("Reword a message").AssertDontSee(esc("Use the catalogue's")).AssertDontSee("Actions")

	// Turned around on Message, and ordered by Language, which is not the same order: the
	// two languages alternate by key, and come together by language.
	client.Get("/org-messages?direction=desc").AssertOK().
		AssertSeeInOrder("<td", "<bdi>en</bdi>", "login.continuewith", "<bdi>ar</bdi>", "login.continuewith",
			"<bdi>en</bdi>", "common.continue", "<bdi>ar</bdi>", "common.continue")
	client.Get("/org-messages?sort=0&direction=desc").AssertOK().
		AssertSeeInOrder("<td", "<bdi>en</bdi>", "<bdi>en</bdi>", "<bdi>ar</bdi>", "<bdi>ar</bdi>")
	client.Get("/org-messages?sort=0").AssertOK().
		AssertSeeInOrder("<td", "<bdi>ar</bdi>", "<bdi>ar</bdi>", "<bdi>en</bdi>", "<bdi>en</bdi>")
	client.Get("/org-messages?q=Carry").AssertOK().AssertSee("login.continuewith").AssertDontSee("common.continue")
	client.Get("/org-messages?q=login.").AssertOK().AssertSee("login.continuewith").AssertDontSee("common.continue")
}

// The journey, the whole of it: an organisation that has reworded nothing is told so and
// offered Reword a message; the operator rewords one, rewords it again, and gives it back
// to the catalogue, each time back on the list as they left it, told what was done. Each
// write went to the engine as the operator, held to the version its page was shown at.
func TestAnOperatorRewordsAMessageAndRestoresIt(t *testing.T) {
	s := newMessagesScene(t, lists.ConfigRead, lists.OrganizationsWrite)
	at := version(t, s.m)

	page := s.client.Get("/org-messages").AssertOK().
		AssertSee("<h2>Nothing has been reworded</h2>").AssertSee("Your pages and mail say what the catalogue says.").
		AssertSee(`<button type="button" class="btn" popovertarget="head-reword">Reword a message</button>`).
		AssertSeeInOrder(`<div class="confirm" id="head-reword"`, "Reword a message",
			`<label for="head-reword-locale">Language`,
			`<input class="field" type="text" name="locale" id="head-reword-locale" value="en" required autocomplete="off" aria-describedby="head-reword-locale-help">`,
			`<span class="help" id="head-reword-locale-help">A language this deployment renders, such as en or ar.</span>`,
			`<label for="head-reword-key">Message`,
			`<input class="field" type="text" name="key" id="head-reword-key" required autocomplete="off" aria-describedby="head-reword-key-help">`,
			`<span class="help" id="head-reword-key-help">Its key: `+"`signari i18n keys`"+` prints every one.</span>`,
			`<label for="head-reword-text">Says`,
			`<textarea class="field" name="text" id="head-reword-text" rows="4" required maxlength="2000" aria-describedby="head-reword-text-help"></textarea>`,
			`<span class="help" id="head-reword-text-help">Plain text. Markup is shown as text.</span>`,
			`<button type="submit" class="btn">Submit</button>`).
		AssertDontSee("Are you sure you would like to do this?")
	s.client.Post(rewording, typed(t, page, "en", "login.continuewith", "  Carry on with {Name}  ")).
		AssertRedirect("/org-messages").AssertOK().
		AssertSee(`<div class="notice ok" role="status">`).AssertSee("<strong>Message reworded</strong>").
		AssertSeeInOrder("<td", "<bdi>en</bdi>", "login.continuewith", "Carry on with {Name}")
	if body, ok := reworded(t, s.m, s.org, "en", "login.continuewith"); !ok || body != "Carry on with {Name}" {
		t.Fatalf("the message says %q (%v), want the words typed, trimmed", body, ok)
	}

	// Rewording it again, from the list as searched, replaces its words and comes back to
	// the search.
	page = s.client.Get("/org-messages?q=login").AssertOK()
	s.client.Post(rewording, typed(t, page, "en", "login.continuewith", "Go on with {Name}")).
		AssertRedirect("/org-messages?q=login").AssertOK().AssertSee("<strong>Message reworded</strong>").
		AssertSee("Go on with {Name}").AssertDontSee("Carry on with")
	if body, _ := reworded(t, s.m, s.org, "en", "login.continuewith"); body != "Go on with {Name}" {
		t.Fatalf("the message says %q after it was reworded again", body)
	}

	id := "en/login.continuewith"
	page = s.client.Get("/org-messages").AssertOK().
		AssertSee(`<button type="button" class="act gray" popovertarget="act-0-remove">` + esc("Use the catalogue's") + `</button>`).
		AssertSee(`<form method="post" action="` + restoring(id) + `">`).
		AssertSee("Are you sure you would like to do this?").
		AssertSee(`<button type="submit" class="btn">Confirm</button>`).AssertDontSee("btn-bad")
	s.client.Post(restoring(id), confirmation(t, page, restoring(id))).AssertRedirect("/org-messages").AssertOK().
		AssertSee(`<div class="notice ok" role="status">`).AssertSee("<strong>Message restored</strong>").
		AssertSee("<h2>Nothing has been reworded</h2>")
	if _, ok := reworded(t, s.m, s.org, "en", "login.continuewith"); ok {
		t.Fatal("the message still has the organisation's words")
	}

	path := "/admin/organizations/" + s.org + "/messages/en/login.continuewith"
	operator := "signari-user:" + s.operator.ID
	want := []spiketest.Write{
		{Method: "PUT", Path: path, IfMatch: `"` + strconv.FormatInt(at, 10) + `"`, Operator: operator, Person: s.operator.ID, Status: 200},
		{Method: "PUT", Path: path, IfMatch: `"` + strconv.FormatInt(at+1, 10) + `"`, Operator: operator, Person: s.operator.ID, Status: 200},
		{Method: "DELETE", Path: path, IfMatch: `"` + strconv.FormatInt(at+2, 10) + `"`, Operator: operator, Person: s.operator.ID, Status: 200},
	}
	writes := s.engine.Writes()
	if len(writes) != len(want) {
		t.Fatalf("the engine was asked %+v, want %+v", writes, want)
	}
	for i := range want {
		if writes[i] != want[i] {
			t.Errorf("write %d was %+v, want %+v", i, writes[i], want[i])
		}
	}
}

// A screen whose operator may use a header action and no row action still carries the
// version its page was shown at, so the header action's write is held to it: Messages
// without Use the catalogue's, on a console with that screen beside its own.
func TestAHeaderActionAloneCarriesTheVersion(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	engine := spiketest.NewEngine(t)
	engine.Writable(m)
	ada := admit(engine, org, lists.ConfigRead, lists.OrganizationsWrite)
	only := lists.OrgMessages
	only.Key, only.Actions = "messages-header-only", nil
	client := spiketest.App(t, func(route *routing.Router) {
		routes.Web(route, nil)
		route.Middleware(operator.Require{}, tenancy.Scope{Organisation: operator.Organisation}).Group(only.Routes)
	}, engine.Env())
	signIn(t, client, engine, ada.ID).AssertOK()
	at := version(t, m)

	page := client.Get(only.Path()).AssertOK().AssertSee("<h2>Nothing has been reworded</h2>").AssertDontSee("Actions")
	form := confirmation(t, page, only.Path()+"/reword")
	form.Set("locale", "en")
	form.Set("key", "common.continue")
	form.Set("text", "Onwards")
	client.Post(only.Path()+"/reword", form).AssertRedirect(only.Path()).AssertOK().
		AssertSee("<strong>Message reworded</strong>").AssertSee("Onwards")
	w := engine.Writes()
	if len(w) != 1 || w[0].IfMatch != `"`+strconv.FormatInt(at, 10)+`"` || w[0].Status != 200 {
		t.Fatalf("the engine was asked %+v, want one write held to version %d", w, at)
	}
}

// Words the engine will not store are refused in its words, which name what is wrong: a
// language nothing is rendered in, a key nothing renders, a message that counts, and a
// placeholder the message is never given. Nothing is stored.
func TestTheEngineSaysWhyAMessageCannotBeReworded(t *testing.T) {
	s := newMessagesScene(t, lists.ConfigRead, lists.OrganizationsWrite)
	at := version(t, s.m)
	page := s.client.Get("/org-messages").AssertOK()
	for _, c := range []struct{ lang, key, text, says string }{
		{"fr", "common.continue", "Continuer", `no catalogue for "fr": there are ar, en`},
		{"en", "no.such.message", "Hello", `"no.such.message" is not a message this server renders; ` + "`signari i18n keys`" + ` prints every key`},
		{"en", "signup.passwordmin", "At least 8 characters.", "signup.passwordmin counts something and has a form for each number, so it cannot be one line of text"},
		{"en", "login.continuewith", "Hello {Who}", "login.continuewith is never given {Who}"},
	} {
		s.client.Post(rewording, typed(t, page, c.lang, c.key, c.text)).AssertRedirect("/org-messages").AssertOK().
			AssertSee(`<div class="notice bad" role="alert">`).AssertSee("<strong>Nothing was changed</strong>").AssertSee(esc(c.says))
		if _, ok := reworded(t, s.m, s.org, c.lang, c.key); ok {
			t.Errorf("%s/%s was stored", c.lang, c.key)
		}
	}
	for _, w := range s.engine.Writes() {
		if w.Method != "PUT" || w.Status != 400 {
			t.Errorf("the engine was asked %+v, want a PUT it refused with 400", w)
		}
	}
	if v := version(t, s.m); v != at {
		t.Errorf("the version moved from %d to %d", at, v)
	}
}

// What the operator typed is checked before the engine is asked, as Filament's rules
// check it: each field required, and at most 2,000 characters said, counted as characters.
func TestWhatWasTypedIntoAMessageIsChecked(t *testing.T) {
	s := newMessagesScene(t, lists.ConfigRead, lists.OrganizationsWrite)
	page := s.client.Get("/org-messages").AssertOK()
	for _, c := range []struct{ lang, key, text, says string }{
		{"", "common.continue", "Go", "The language field is required."},
		{"en", " ", "Go", "The message field is required."},
		{"en", "common.continue", "   ", "The says field is required."},
		{"en", "common.continue", strings.Repeat("ب", 2001), "The says field must not be greater than 2000 characters."},
	} {
		s.client.Post(rewording, typed(t, page, c.lang, c.key, c.text)).AssertRedirect("/org-messages").AssertOK().
			AssertSee(`<div class="notice bad" role="alert">`).AssertSee("<strong>Nothing was changed</strong>").AssertSee(c.says)
	}
	if w := s.engine.Writes(); len(w) != 0 {
		t.Fatalf("the engine was asked %+v, want nothing", w)
	}
	// 2,000 characters, two bytes each, is not too long.
	s.client.Post(rewording, typed(t, page, "ar", "common.continue", strings.Repeat("ب", 2000))).AssertOK().
		AssertSee("<strong>Message reworded</strong>")
	if body, _ := reworded(t, s.m, s.org, "ar", "common.continue"); body != strings.Repeat("ب", 2000) {
		t.Fatalf("the message says %d characters, want 2000", len([]rune(body)))
	}
}

// Only an operator who may write the organisation is offered the actions, and only they
// can post them; one who may write but not read the screen cannot either.
func TestOnlyAnOperatorWhoMayWriteTheOrganisationIsOffered(t *testing.T) {
	for _, scopes := range [][]string{{lists.ConfigRead}, {lists.OrganizationsWrite}} {
		s := newMessagesScene(t, scopes...)
		id := spiketest.PlantMessage(t, s.m, s.org, "en", "common.continue", "Onwards")
		if scopes[0] == lists.ConfigRead {
			s.client.Get("/org-messages").AssertOK().AssertSee("Onwards").
				AssertDontSee("Reword a message").AssertDontSee(esc("Use the catalogue's")).AssertDontSee("Actions")
		} else {
			s.client.Get("/org-messages").AssertForbidden()
		}
		// The action itself refuses, rather than sending them back to a list that does.
		form := url.Values{"back": {"/org-messages"}, "locale": {"en"}, "key": {"common.continue"}, "text": {"Forwards"}}
		s.client.WithoutRedirects().Post(rewording, form).AssertForbidden()
		s.client.WithoutRedirects().Post(restoring(id), form).AssertForbidden()
		if w := s.engine.Writes(); len(w) != 0 {
			t.Fatalf("%v: the engine was asked %+v, want nothing", scopes, w)
		}
		if body, _ := reworded(t, s.m, s.org, "en", "common.continue"); body != "Onwards" {
			t.Fatalf("%v: the message says %q", scopes, body)
		}
	}
}

// A modal opened before somebody else's change cannot overwrite it, nor take the
// organisation's words away.
func TestAStaleMessageFormIsRefused(t *testing.T) {
	s := newMessagesScene(t, lists.ConfigRead, lists.OrganizationsWrite)
	id := spiketest.PlantMessage(t, s.m, s.org, "en", "common.continue", "Onwards")
	page := s.client.Get("/org-messages").AssertOK()
	reword, restore := typed(t, page, "en", "common.continue", "Forwards"), confirmation(t, page, restoring(id))
	at := version(t, s.m)
	if _, err := s.m.Exec(`update core.config_version set version = version + 1, bumped_at = now() where id = true`); err != nil {
		t.Fatal(err)
	}
	moved := "it moved from version " + strconv.FormatInt(at, 10) + " to " + strconv.FormatInt(at+1, 10)
	s.client.Post(rewording, reword).AssertRedirect("/org-messages").AssertOK().
		AssertSee("<strong>Nothing was changed</strong>").AssertSee(moved)
	s.client.Post(restoring(id), restore).AssertRedirect("/org-messages").AssertOK().
		AssertSee("<strong>Nothing was changed</strong>").AssertSee(moved)
	if body, ok := reworded(t, s.m, s.org, "en", "common.continue"); !ok || body != "Onwards" {
		t.Fatalf("a stale modal left the message saying %q (%v)", body, ok)
	}
	w := s.engine.Writes()
	if len(w) != 2 || w[0].Status != 412 || w[1].Status != 412 {
		t.Fatalf("the engine was asked %+v, want two writes it refused with 412", w)
	}
}

// Another organisation's message is not this operator's, though it has the same id here:
// not found, and the engine is not asked; nor is a message somebody has given back already,
// or none at all.
func TestAnotherOrganisationsMessageCannotBeRestored(t *testing.T) {
	s := newMessagesScene(t, lists.ConfigRead, lists.OrganizationsWrite)
	other := spiketest.PlantOrganisation(t, s.m)
	theirs := spiketest.PlantMessage(t, s.m, other, "en", "common.continue", "Their words")
	mine := spiketest.PlantMessage(t, s.m, s.org, "ar", "common.continue", "كلماتنا")
	page := s.client.Get("/org-messages").AssertOK()
	form := confirmation(t, page, restoring(mine))
	s.client.Post(restoring(theirs), form).AssertNotFound()
	s.client.Post(restoring("en/no.such.message"), form).AssertNotFound()
	if _, err := s.m.Exec(`delete from core.org_messages where org_id = $1::uuid`, s.org); err != nil {
		t.Fatal(err)
	}
	s.client.Post(restoring(mine), form).AssertNotFound()
	if w := s.engine.Writes(); len(w) != 0 {
		t.Fatalf("the engine was asked %+v, want nothing", w)
	}
	if body, ok := reworded(t, s.m, other, "en", "common.continue"); !ok || body != "Their words" {
		t.Fatalf("another organisation's message says %q (%v)", body, ok)
	}
}

// An operator the engine names no organisation for is told so, as the PHP console tells
// them, and the engine is not asked: there is no organisation to name in its path. One it
// names something other than an organisation's id for is told the same, rather than having
// that put into the path.
func TestAnOperatorInNoOrganisationIsToldSo(t *testing.T) {
	m := spiketest.Maintenance(t)
	engine := spiketest.NewEngine(t)
	engine.Writable(m)
	for _, org := range []string{"", "not-an-organisation"} {
		unplaced := admit(engine, org, lists.ConfigRead, lists.OrganizationsWrite)
		client := console(t, engine, nil)
		signIn(t, client, engine, unplaced.ID).AssertOK()
		page := client.Get("/org-messages").AssertOK().AssertSee("<h2>Nothing has been reworded</h2>")
		client.Post(rewording, typed(t, page, "en", "common.continue", "Onwards")).AssertRedirect("/org-messages").AssertOK().
			AssertSee(`<div class="notice bad" role="alert">`).AssertSee("<strong>You are not assigned to an organisation</strong>")
		if w := engine.Writes(); len(w) != 0 {
			t.Fatalf("%q: the engine was asked %+v, want nothing", org, w)
		}
	}
}

// The screen, its modals and what came of them, in Arabic.
func TestRewordingAMessageInArabic(t *testing.T) {
	s := newMessagesScene(t, lists.ConfigRead, lists.OrganizationsWrite)
	spiketest.PlantMessage(t, s.m, s.org, "en", "common.continue", "Onwards")
	client := s.client.WithHeader("Accept-Language", "ar")
	ar := func(key string) string {
		t.Helper()
		text, err := locale.Translate("ar", key)
		if err != nil {
			t.Fatal(err)
		}
		return text
	}
	page := client.Get("/org-messages").AssertOK().AssertSee(`<html lang="ar" dir="rtl">`)
	for _, key := range []string{
		"Messages", "Language", "Message", "Says", "Reword a message", "Use the catalogue's", "Submit", "Cancel", "Confirm",
		"A language this deployment renders, such as en or ar.", "Its key: `signari i18n keys` prints every one.",
		"Plain text. Markup is shown as text.",
	} {
		page.AssertSee(esc(ar(key)))
	}
	says := ar("Says")
	required := strings.ReplaceAll(ar(kit.MsgRequired), ":attribute", says)
	long := strings.NewReplacer(":attribute", says, ":max", "2000").Replace(ar(kit.MsgMax))
	client.Post(rewording, typed(t, page, "en", "common.continue", "")).AssertOK().
		AssertSee(ar(engine.MsgNothingChanged)).AssertSee(required)
	client.Post(rewording, typed(t, page, "en", "common.continue", strings.Repeat("x", 2001))).AssertOK().
		AssertSee(long)
	client.Post(rewording, typed(t, page, "en", "common.continue", "Forwards")).AssertOK().AssertSee(ar("Message reworded"))
	page = client.Get("/org-messages").AssertOK()
	client.Post(restoring("en/common.continue"), confirmation(t, page, restoring("en/common.continue"))).AssertOK().
		AssertSee(ar("Message restored"))
}
