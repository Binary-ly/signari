package tests

// Groups and its two writes, Add a member and Remove a member: the Go twin of what
// admin/tests/Feature asks of GroupResource and GroupsTable's memberAction. The engine here
// (spiketest.Engine, made Writable) changes a membership in the suite database as the real
// one does: under the configuration version's lock, held to If-Match, the group and the
// person inside the token's organisation, moving the version on.

import (
	"database/sql"
	"html"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"go.laravel.com/laraveltest"
	"go.laravel.com/webtest"

	"signari.dev/console/handlers/lists"
	"signari.dev/console/internal/engine"
	"signari.dev/console/internal/locale"
	"signari.dev/console/internal/spiketest"
)

// adding and removing are where the modals that add a member to group, or take one out of
// it, post.
func adding(group string) string   { return "/groups/" + url.PathEscape(group) + "/add-member" }
func removing(group string) string { return "/groups/" + url.PathEscape(group) + "/remove-member" }

// groupName is the group's name, which the list shows under its display name.
func groupName(t *testing.T, m *sql.DB, group string) string {
	t.Helper()
	var name string
	if err := m.QueryRow(`select name from core.groups where id = $1::uuid`, group).Scan(&name); err != nil {
		t.Fatal(err)
	}
	return name
}

// isMember reports whether person is in group, as the engine and the list read it.
func isMember(t *testing.T, m *sql.DB, group, person string) bool {
	t.Helper()
	var in bool
	if err := m.QueryRow(`select exists (select 1 from core.group_members where group_id = $1::uuid and user_id = $2::uuid)`,
		group, person).Scan(&in); err != nil {
		t.Fatal(err)
	}
	return in
}

// filled is the modal the page offers that posts to href, with email typed into it.
func filled(t *testing.T, page *webtest.Response, href, email string) url.Values {
	t.Helper()
	form := confirmation(t, page, href)
	form.Set("email", email)
	return form
}

// groupsScene is an organisation with a person and an empty group, and an operator with
// scopes signed in to the console.
type groupsScene struct {
	m                               *sql.DB
	org, group, name, person, email string
	engine                          *spiketest.Engine
	operator                        spiketest.Person
	client                          *laraveltest.Client
}

func newGroupsScene(t *testing.T, scopes ...string) groupsScene {
	t.Helper()
	s := groupsScene{m: spiketest.Maintenance(t)}
	s.org = spiketest.PlantOrganisation(t, s.m)
	var username string
	s.person, username = spiketest.PlantPerson(t, s.m, s.org, "active")
	s.email = username + "@example.test"
	s.group = spiketest.PlantGroup(t, s.m, s.org)
	s.name = groupName(t, s.m, s.group)
	s.engine = spiketest.NewEngine(t)
	s.engine.Writable(s.m)
	s.operator = admit(s.engine, s.org, scopes...)
	s.client = console(t, s.engine, nil)
	signIn(t, s.client, s.engine, s.operator.ID).AssertOK()
	return s
}

// The list is GroupsTable's: the display name over the name, the members counted, the two
// release counts with what they mean on hover, the description cut at 50 characters, and
// Created hidden; the fullest group first, the order turned around on Members; the
// organisation's own groups only.
func TestGroupsShowsWhatThePHPScreenShows(t *testing.T) {
	m := spiketest.Maintenance(t)
	org, other := spiketest.PlantOrganisation(t, m), spiketest.PlantOrganisation(t, m)
	ann, _ := spiketest.PlantPerson(t, m, org, "active")
	bob, _ := spiketest.PlantPerson(t, m, org, "active")
	full := spiketest.PlantGroup(t, m, org, ann, bob)
	empty := spiketest.PlantGroup(t, m, org)
	stranger, _ := spiketest.PlantPerson(t, m, other, "active")
	theirs := groupName(t, m, spiketest.PlantGroup(t, m, other, stranger))
	description := "Everybody who may sign in to the staff applications, and nobody who may not."
	if _, err := m.Exec(`update core.groups set display_name = 'Staff', description = $2 where id = $1::uuid`, full, description); err != nil {
		t.Fatal(err)
	}
	fullName, emptyName := groupName(t, m, full), groupName(t, m, empty)
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, lists.GroupsRead)
	client := console(t, engine, nil)
	signIn(t, client, engine, ada.ID).AssertOK()

	cut := strings.TrimSpace(string([]rune(description)[:50])) + "…"
	page := client.Get("/groups").AssertOK().
		AssertSeeInOrder("<th", "Group", "Members", "OIDC clients", "SAML providers", "Description").
		AssertDontSee(">Created<").AssertDontSee(theirs).
		AssertSeeInOrder("<td", "Staff", fullName, "<bdi>2</bdi>", "<bdi>0</bdi>", "<bdi>0</bdi>",
			`title="`+html.EscapeString(description)+`"`, cut, emptyName).
		AssertSee(`title="Applications allowed to see this membership. Releases match on the group NAME, so renaming the group removes it from these lists"`).
		AssertSee(`title="Same, for SAML service providers"`)
	// Only an operator who may write groups is offered the actions.
	page.AssertDontSee("Add a member").AssertDontSee("Remove a member")

	client.Get("/groups?direction=asc").AssertOK().AssertSeeInOrder("<td", emptyName, fullName)
	client.Get("/groups?q=Staff").AssertOK().AssertSee(fullName).AssertDontSee(emptyName)
	client.Get("/groups?columns=all").AssertOK().AssertSee(">Created<")
}

// The journey, the whole of it: the operator opens Add a member, types an address, and is
// back on the list told the member was added, with the group counting them; adding them
// again is said to be done, as the PHP console says it; then they take them out again. Each
// write went to the engine as the operator, held to the version its page was shown at.
func TestAnOperatorAddsAMemberAndTakesThemOutAgain(t *testing.T) {
	s := newGroupsScene(t, lists.GroupsRead, lists.GroupsWrite)
	at := version(t, s.m)

	page := s.client.Get("/groups").AssertOK().
		AssertSee(`<button type="button" class="act" popovertarget="act-0-add-member">Add a member</button>`).
		AssertSee(`<button type="button" class="act" popovertarget="act-0-remove-member">Remove a member</button>`).
		AssertSee(`<input class="field" type="email" name="email" id="act-0-add-member-email" required autocomplete="off" dir="ltr">`).
		AssertSee(`<button type="submit" class="btn">Submit</button>`).AssertSee("Email").
		AssertDontSee("Are you sure you would like to do this?")
	s.client.Post(adding(s.group), filled(t, page, adding(s.group), s.email)).AssertRedirect("/groups").AssertOK().
		AssertSee(`<div class="notice ok" role="status">`).AssertSee("<strong>Member added</strong>")
	if !isMember(t, s.m, s.group, s.person) {
		t.Fatal("the person was not added")
	}

	page = s.client.Get("/groups").AssertOK().AssertSeeInOrder("<td", s.name, "<bdi>1</bdi>").AssertDontSee("Member added")
	s.client.Post(adding(s.group), filled(t, page, adding(s.group), s.email)).AssertOK().AssertSee("<strong>Member added</strong>")

	page = s.client.Get("/groups").AssertOK()
	s.client.Post(removing(s.group), filled(t, page, removing(s.group), s.email)).AssertRedirect("/groups").AssertOK().
		AssertSee(`<div class="notice ok" role="status">`).AssertSee("<strong>Member removed</strong>")
	if isMember(t, s.m, s.group, s.person) {
		t.Fatal("the person was not taken out")
	}

	path := "/admin/groups/" + s.group + "/members/" + s.person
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

// A member is found by their address whatever its case: the engine keeps addresses unique
// without it.
func TestAMemberIsFoundByTheirAddressInAnyCase(t *testing.T) {
	s := newGroupsScene(t, lists.GroupsRead, lists.GroupsWrite)
	page := s.client.Get("/groups").AssertOK()
	s.client.Post(adding(s.group), filled(t, page, adding(s.group), strings.ToUpper(s.email))).AssertOK().
		AssertSee("<strong>Member added</strong>")
	if !isMember(t, s.m, s.group, s.person) {
		t.Fatal("the person was not added")
	}
}

// An address nobody in the organisation has, another organisation's person's included, is
// refused as the PHP console refuses it, and the engine is not asked.
func TestNobodyHereHasThatAddress(t *testing.T) {
	s := newGroupsScene(t, lists.GroupsRead, lists.GroupsWrite)
	other := spiketest.PlantOrganisation(t, s.m)
	stranger, username := spiketest.PlantPerson(t, s.m, other, "active")
	page := s.client.Get("/groups").AssertOK()
	for _, email := range []string{username + "@example.test", "nobody-" + s.email} {
		s.client.Post(adding(s.group), filled(t, page, adding(s.group), email)).AssertRedirect("/groups").AssertOK().
			AssertSee(`<div class="notice bad" role="alert">`).AssertSee("<strong>Nobody here has that address</strong>")
	}
	if w := s.engine.Writes(); len(w) != 0 {
		t.Fatalf("the engine was asked %+v, want nothing", w)
	}
	if isMember(t, s.m, s.group, stranger) {
		t.Fatal("another organisation's person was added")
	}
}

// What the operator typed is checked before anybody is looked for: an empty field and
// something that is not an address are refused as Laravel's rules refuse them.
func TestWhatWasTypedIsChecked(t *testing.T) {
	s := newGroupsScene(t, lists.GroupsRead, lists.GroupsWrite)
	page := s.client.Get("/groups").AssertOK()
	for email, says := range map[string]string{
		"   ":                   "The email field is required.",
		"not-an-address":        "The email field must be a valid email address.",
		"Ann <" + s.email + ">": "The email field must be a valid email address.",
	} {
		s.client.Post(adding(s.group), filled(t, page, adding(s.group), email)).AssertRedirect("/groups").AssertOK().
			AssertSee(`<div class="notice bad" role="alert">`).AssertSee("<strong>Nothing was changed</strong>").AssertSee(says)
	}
	if w := s.engine.Writes(); len(w) != 0 {
		t.Fatalf("the engine was asked %+v, want nothing", w)
	}
}

// Only an operator who may write groups is offered the actions, and only they can post
// them; one who may write but not read the screen cannot either.
func TestOnlyAnOperatorWhoMayWriteGroupsIsOffered(t *testing.T) {
	for _, scopes := range [][]string{{lists.GroupsRead}, {lists.GroupsWrite}} {
		s := newGroupsScene(t, scopes...)
		if scopes[0] == lists.GroupsRead {
			s.client.Get("/groups").AssertOK().AssertSee(s.name).AssertDontSee("Add a member").AssertDontSee("Actions")
		} else {
			s.client.Get("/groups").AssertForbidden()
		}
		// The action itself refuses, rather than sending them back to a list that does.
		s.client.WithoutRedirects().Post(adding(s.group), url.Values{"back": {"/groups"}, "email": {s.email}}).AssertForbidden()
		s.client.WithoutRedirects().Post(removing(s.group), url.Values{"back": {"/groups"}, "email": {s.email}}).AssertForbidden()
		if w := s.engine.Writes(); len(w) != 0 {
			t.Fatalf("%v: the engine was asked %+v, want nothing", scopes, w)
		}
	}
}

// A modal opened before somebody else's change cannot overwrite it.
func TestAStaleMembershipIsRefused(t *testing.T) {
	s := newGroupsScene(t, lists.GroupsRead, lists.GroupsWrite)
	form := filled(t, s.client.Get("/groups").AssertOK(), adding(s.group), s.email)
	at := version(t, s.m)
	if _, err := s.m.Exec(`update core.config_version set version = version + 1, bumped_at = now() where id = true`); err != nil {
		t.Fatal(err)
	}
	s.client.Post(adding(s.group), form).AssertRedirect("/groups").AssertOK().
		AssertSee("<strong>Nothing was changed</strong>").
		AssertSee("it moved from version " + strconv.FormatInt(at, 10) + " to " + strconv.FormatInt(at+1, 10))
	if isMember(t, s.m, s.group, s.person) {
		t.Fatal("a stale modal added the person")
	}
	if w := s.engine.Writes(); len(w) != 1 || w[0].Status != 412 {
		t.Fatalf("the engine was asked %+v, want one write it refused with 412", w)
	}
}

// Another organisation's group, and one that does not exist, are not this operator's:
// not found, and the engine is not asked.
func TestAnotherOrganisationsGroupCannotBeChanged(t *testing.T) {
	s := newGroupsScene(t, lists.GroupsRead, lists.GroupsWrite)
	other := spiketest.PlantOrganisation(t, s.m)
	theirs := spiketest.PlantGroup(t, s.m, other)
	form := filled(t, s.client.Get("/groups").AssertOK(), adding(s.group), s.email)
	s.client.Post(adding(theirs), form).AssertNotFound()
	s.client.Post(removing(theirs), form).AssertNotFound()
	s.client.Post(adding(spiketest.NewID()), form).AssertNotFound()
	s.client.Post(adding("not-a-group"), form).AssertNotFound()
	if w := s.engine.Writes(); len(w) != 0 {
		t.Fatalf("the engine was asked %+v, want nothing", w)
	}
	if isMember(t, s.m, theirs, s.person) {
		t.Fatal("the person was added to another organisation's group")
	}
}

// The modal and what came of it, in Arabic.
func TestChangingAGroupInArabic(t *testing.T) {
	s := newGroupsScene(t, lists.GroupsRead, lists.GroupsWrite)
	client := s.client.WithHeader("Accept-Language", "ar")
	ar := func(key string) string {
		t.Helper()
		text, err := locale.Translate("ar", key)
		if err != nil {
			t.Fatal(err)
		}
		return text
	}
	page := client.Get("/groups").AssertOK()
	for _, key := range []string{"Groups", "Add a member", "Remove a member", "Email", "Submit", "Cancel", "Members"} {
		page.AssertSee(ar(key))
	}
	required := strings.ReplaceAll(ar("The :attribute field is required."), ":attribute", ar("Email"))
	client.Post(adding(s.group), filled(t, page, adding(s.group), "")).AssertOK().
		AssertSee(ar(engine.MsgNothingChanged)).AssertSee(required)
	client.Post(adding(s.group), filled(t, page, adding(s.group), "nobody-"+s.email)).AssertOK().
		AssertSee(ar("Nobody here has that address"))
	client.Post(adding(s.group), filled(t, page, adding(s.group), s.email)).AssertOK().AssertSee(ar("Member added"))
}
