package tests

// The read-only screens, the Go twins of what admin/tests/Feature/ConsoleScreensTest.php
// and ConfigurationScreensTest.php ask of the PHP console's AuditEvents, Sessions,
// Directories, ScimSources, Attributes, ClaimMappers and Scopes resources.
//
// None of them writes the audit trail: it is append-only for tests too, so the Audit
// trail screen is shown here empty and with its role, and its columns are held by
// handlers/lists' declaration test and models' view test.

import (
	"fmt"
	"html"
	"net/url"
	"slices"
	"strings"
	"testing"

	"signari.dev/console/handlers/lists"
	"signari.dev/console/handlers/users"
	"signari.dev/console/internal/kit"
	"signari.dev/console/internal/locale"
	"signari.dev/console/internal/spiketest"
)

// everyRole is each role the read-only screens need.
var everyRole = []string{lists.ConfigRead, lists.AuditRead, users.Scope, lists.TokensRead, lists.RelationsRead, lists.GroupsRead, lists.ClientsRead}

func TestEachScreenShowsThisOrganisationsRowsAndNoOthers(t *testing.T) {
	m := spiketest.Maintenance(t)
	org, other := spiketest.PlantOrganisation(t, m), spiketest.PlantOrganisation(t, m)
	mine := spiketest.PlantConfiguration(t, m, org, "")
	theirs := spiketest.PlantConfiguration(t, m, other, "other")
	me, _ := spiketest.PlantPerson(t, m, org, "active")
	them, _ := spiketest.PlantPerson(t, m, other, "active")
	spiketest.PlantSession(t, m, org, me, "")
	spiketest.PlantSession(t, m, other, them, "")
	myGroup := groupName(t, m, spiketest.PlantGroup(t, m, org, me))
	theirGroup := groupName(t, m, spiketest.PlantGroup(t, m, other, them))
	myWords, theirWords := "Our words "+spiketest.NewID(), "Their words "+spiketest.NewID()
	spiketest.PlantMessage(t, m, org, "en", "common.continue", myWords)
	spiketest.PlantMessage(t, m, other, "en", "common.continue", theirWords)
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, everyRole...)
	client := console(t, engine, nil)
	signIn(t, client, engine, ada.ID).AssertOK()

	for path, rows := range map[string][2]string{
		"/groups":        {myGroup, theirGroup},
		"/org-messages":  {myWords, theirWords},
		"/scopes":        {mine.Scope, theirs.Scope},
		"/claim-mappers": {mine.Claim, theirs.Claim},
		"/attributes":    {mine.Attribute, theirs.Attribute},
		"/directories":   {mine.Directory, theirs.Directory},
		"/scim-sources":  {mine.Scim, theirs.Scim},
		"/sessions":      {me, them},
	} {
		client.Get(path).AssertOK().AssertSee(rows[0]).AssertDontSee(rows[1])
	}
	client.Get("/audit-events").AssertOK().AssertSee("Nothing recorded yet")
}

func TestEachScreenShowsWhatThePHPScreenShows(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	c := spiketest.PlantConfiguration(t, m, org, "")
	person, _ := spiketest.PlantPerson(t, m, org, "active")
	spiketest.PlantSession(t, m, org, person, "", "pwd", "otp")
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, everyRole...)
	client := console(t, engine, nil)
	signIn(t, client, engine, ada.ID).AssertOK()

	client.Get("/directories").AssertOK().
		AssertSeeInOrder("<th", "Directory", "Kind", "Enabled", "Dry run", "Last sync", "Last error").
		AssertSeeInOrder("<td", spiketest.DirectoryName, c.Directory, "google", "Yes", "Yes", "never", "—")
	client.Get("/scim-sources").AssertOK().
		AssertSeeInOrder("<th", "Source", "Enabled", "When it deletes somebody", "Last heard from").
		AssertSeeInOrder("<td", spiketest.ScimName, c.Scim, "Yes", "deactivate", "never")
	client.Get("/attributes").AssertOK().
		AssertSeeInOrder("<th", "Attribute", "Shown as", "Type", "Personal", "They may change it", "Required").
		AssertSeeInOrder("<td", c.Attribute, "—", "string", "Yes", "No", "No")
	client.Get("/claim-mappers").AssertOK().
		AssertSeeInOrder("<th", "Claim", "From", "Attribute", "Goes into", "Needs scope", "Client").
		AssertSeeInOrder("<td", c.Claim, "attribute", c.Attribute, "id_token", "—", "every client")

	// The description is cut at 60 characters, the whole of it on hover.
	cut := strings.TrimSpace(string([]rune(c.ScopeDescription)[:60])) + "…"
	client.Get("/scopes").AssertOK().
		AssertSeeInOrder("<th", "Scope", "Shown as", "Description", "Advertised").
		AssertSeeInOrder("<td", c.Scope, "Console scope", `title="`+html.EscapeString(c.ScopeDescription)+`"`, cut, "Yes")

	client.Get("/sessions").AssertOK().
		AssertSeeInOrder("<th", "Person", "Signed in", "How", "Ends", "Live").
		AssertSeeInOrder("<td", person, "<time", "pwd", "otp", "<time", "Yes").
		AssertDontSee("Browser")
}

func TestEachScreenIsOfferedOnlyToTheRoleThatReadsIt(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	engine := spiketest.NewEngine(t)
	screens := []string{"/users"}
	for _, screen := range lists.All {
		screens = append(screens, screen.Path())
	}
	configuration := []string{
		"/access-policies", "/attributes", "/authorization-models", "/claim-mappers", "/directories", "/identity-providers",
		"/logout-deliveries", "/org-messages", "/radius-clients", "/saml-providers", "/scim-sources", "/scim-targets", "/scopes",
	}

	for _, role := range []struct {
		scope  string
		reads  []string
		groups []string
	}{
		{lists.ConfigRead, configuration, []string{"Configuration"}},
		{lists.AuditRead, []string{"/audit-events"}, []string{"Activity"}},
		{users.Scope, []string{"/users", "/sessions"}, []string{"Activity"}},
		{lists.TokensRead, []string{"/admin-tokens"}, []string{"Configuration"}},
		{lists.RelationsRead, []string{"/relations"}, []string{"Configuration"}},
		{lists.GroupsRead, []string{"/groups"}, []string{"Configuration"}},
		// Clients sits in the first group, which has no heading, under Users.
		{lists.ClientsRead, []string{"/clients"}, nil},
	} {
		t.Run(role.scope, func(t *testing.T) {
			op := admit(engine, org, role.scope)
			client := console(t, engine, nil)

			// Signing in lands on the dashboard, which every operator has.
			signIn(t, client, engine, op.ID).AssertRedirect("/").AssertOK().AssertSee(`href="/" aria-current="page"`)
			for _, path := range screens {
				if !slices.Contains(role.reads, path) {
					client.Get(path).AssertForbidden()
					continue
				}
				page := client.Get(path).AssertOK()
				for _, other := range screens {
					if slices.Contains(role.reads, other) {
						page.AssertSee(`href="` + other + `"`)
					} else {
						page.AssertDontSee(`href="` + other + `"`)
					}
				}
				for _, group := range []string{"Activity", "Configuration"} {
					if slices.Contains(role.groups, group) {
						page.AssertSee("<h2>" + group + "</h2>")
					} else {
						page.AssertDontSee("<h2>" + group + "</h2>")
					}
				}
			}
		})
	}

	// A role no screen here is read with leaves the dashboard and nothing else: one that
	// writes, without the role that reads what it writes.
	op := admit(engine, org, lists.ClientsWrite)
	client := console(t, engine, nil)
	page := signIn(t, client, engine, op.ID).AssertOK().AssertSee(`href="/" aria-current="page"`)
	for _, path := range screens {
		page.AssertDontSee(`href="` + path + `"`)
		client.Get(path).AssertForbidden()
	}
	page.AssertDontSee("<h2>Activity</h2>").AssertDontSee("<h2>Configuration</h2>")
}

func TestTheSearchMatchesWhatWasTyped(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	a := spiketest.PlantConfiguration(t, m, org, "")
	b := spiketest.PlantConfiguration(t, m, org, "")
	person, _ := spiketest.PlantPerson(t, m, org, "active")
	spiketest.PlantSession(t, m, org, person, "")
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, everyRole...)
	client := console(t, engine, nil)
	signIn(t, client, engine, ada.ID).AssertOK()

	for path, names := range map[string][2]string{
		"/scopes":        {a.Scope, b.Scope},
		"/claim-mappers": {a.Claim, b.Claim},
		"/attributes":    {a.Attribute, b.Attribute},
		"/directories":   {a.Directory, b.Directory},
		"/scim-sources":  {a.Scim, b.Scim},
	} {
		client.Get(path + "?q=" + url.QueryEscape(names[0])).AssertOK().AssertSee(names[0]).AssertDontSee(names[1]).
			AssertSee(`value="` + names[0] + `"`)
		// What the operator types matches itself: % is not a wildcard.
		client.Get(path + "?q=%25").AssertOK().AssertDontSee(names[0]).AssertDontSee(names[1])
	}
	// Directories and SCIM sources are found by their names as well as their slugs, in
	// any case.
	client.Get("/directories?q=" + url.QueryEscape("hEAD oFF")).AssertOK().AssertSee(a.Directory).AssertSee(b.Directory)
	client.Get("/scim-sources?q=" + url.QueryEscape("hr SYS")).AssertOK().AssertSee(a.Scim).AssertSee(b.Scim)
	// The trail and the sessions have no search box, as in PHP, and ignore one.
	client.Get("/sessions?q=nobody").AssertOK().AssertSee(person).AssertDontSee(`role="search"`)
	client.Get("/audit-events").AssertOK().AssertDontSee(`role="search"`)
}

func TestTheOrderTurnsAroundOnItsColumn(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	names := []string{spiketest.PlantConfiguration(t, m, org, "").Attribute, spiketest.PlantConfiguration(t, m, org, "").Attribute}
	slices.Sort(names)
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, everyRole...)
	client := console(t, engine, nil)
	signIn(t, client, engine, ada.ID).AssertOK()

	first := client.Get("/attributes").AssertOK().AssertSee(`aria-sort="ascending"`).AssertSeeInOrder(names[0], names[1])
	turned := link(t, first.Body, `class="sort"`)
	if turned != "/attributes?direction=desc" {
		t.Errorf("the column turns the order with %q", turned)
	}
	back := client.Get(turned).AssertOK().AssertSee(`aria-sort="descending"`).AssertSeeInOrder(names[1], names[0])
	if again := link(t, back.Body, `class="sort"`); again != "/attributes?direction=asc" {
		t.Errorf("the column turns the order back with %q", again)
	}

	// Turning the order keeps the search, and a search keeps the order.
	searched := client.Get("/attributes?direction=desc&q=console_attribute").AssertOK().
		AssertSeeInOrder(names[1], names[0]).AssertSee(`<input type="hidden" name="direction" value="desc">`)
	if turned := link(t, searched.Body, `class="sort"`); !strings.Contains(turned, "q=console_attribute") {
		t.Errorf("turning the order drops the search: %q", turned)
	}
	// A direction the screen does not know leaves the order as it is.
	client.Get("/attributes?direction=sideways").AssertOK().AssertSeeInOrder(names[0], names[1])
	// The sessions turn on when they began; the other screens have no column to turn.
	client.Get("/sessions?direction=asc").AssertOK()
	client.Get("/directories").AssertOK().AssertDontSee("aria-sort")
}

func TestAListPagesByCursor(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	var planted []string
	for i := range kit.PageSize + 2 {
		name := fmt.Sprintf("console.page.%02d", i)
		if _, err := m.Exec(`insert into core.scopes (org_id, name) values ($1::uuid, $2)`, org, name); err != nil {
			t.Fatal(err)
		}
		planted = append(planted, name)
	}
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, lists.ConfigRead)
	client := console(t, engine, nil)
	signIn(t, client, engine, ada.ID).AssertOK()

	first := client.Get("/scopes").AssertOK()
	second := client.Get(link(t, first.Body, `rel="next"`)).AssertOK()
	link(t, second.Body, `rel="prev"`)
	if strings.Contains(second.Body, `rel="next"`) {
		t.Error("the last page offers a next page")
	}
	for i, name := range planted {
		onFirst, onSecond := strings.Contains(first.Body, name), strings.Contains(second.Body, name)
		if onFirst == onSecond || onFirst != (i < kit.PageSize) {
			t.Errorf("%s is on the first page: %v, on the second: %v", name, onFirst, onSecond)
		}
	}
}

func TestAColumnPHPHidesIsShownOnRequest(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	person, _ := spiketest.PlantPerson(t, m, org, "active")
	agent := "Mozilla/5.0 (X11; Linux x86_64) a console test browser with a long name"
	spiketest.PlantSession(t, m, org, person, agent, "pwd")
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, users.Scope)
	client := console(t, engine, nil)
	signIn(t, client, engine, ada.ID).AssertOK()

	hidden := client.Get("/sessions").AssertOK().AssertSee(person).AssertDontSee("Browser").AssertDontSee("Mozilla")
	more := link(t, hidden.Body, `class="btn btn-quiet head-end"`)
	if more != "/sessions?columns=all" {
		t.Errorf("more columns is %q", more)
	}
	// The browser is cut at 40 characters, the whole of it on hover.
	cut := strings.TrimSpace(string([]rune(agent)[:40])) + "…"
	shown := client.Get(more).AssertOK().AssertSeeInOrder("<th", "Live", "Browser").
		AssertSee(cut).AssertSee(`title="` + agent + `"`).AssertSee("Fewer columns")
	fewer := link(t, shown.Body, `class="btn btn-quiet head-end"`)
	client.Get(fewer).AssertOK().AssertDontSee("Browser")
}

func TestADelegatedUserManagerSeesOnlyTheirGroupsSessions(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	inGroup, _ := spiketest.PlantPerson(t, m, org, "active")
	outside, _ := spiketest.PlantPerson(t, m, org, "active")
	group := spiketest.PlantGroup(t, m, org, inGroup)
	spiketest.PlantSession(t, m, org, inGroup, "")
	spiketest.PlantSession(t, m, org, outside, "")
	engine := spiketest.NewEngine(t)
	manager := admit(engine, org, users.Scope)
	manager.Delegated = map[string][]string{users.Scope: {group}}
	engine.Admit(manager)
	client := console(t, engine, nil)
	signIn(t, client, engine, manager.ID).AssertOK()

	client.Get("/sessions").AssertOK().AssertSee(inGroup).AssertDontSee(outside)

	// Delegated over a group the console cannot name: nobody's, not everybody's.
	manager.Delegated = map[string][]string{users.Scope: {"not-a-group"}}
	engine.Admit(manager)
	client.Get("/sessions").AssertOK().AssertDontSee(inGroup).AssertDontSee(outside).AssertSee("Nobody is signed in")
}

// An organisation that owns nothing, and an operator in no organisation, see each screen
// empty, saying so as the PHP screen does, and nothing of an organisation that has rows.
func TestAnOrganisationThatOwnsNothingSeesNothing(t *testing.T) {
	m := spiketest.Maintenance(t)
	other := spiketest.PlantOrganisation(t, m)
	theirs := spiketest.PlantConfiguration(t, m, other, "")
	connections := spiketest.PlantConnections(t, m, other, "")
	authorization := spiketest.PlantAuthorization(t, m, other, "")
	someone, _ := spiketest.PlantPerson(t, m, other, "active")
	spiketest.PlantSession(t, m, other, someone, "")
	theirGroup := groupName(t, m, spiketest.PlantGroup(t, m, other, someone))
	theirWords := "Their words " + spiketest.NewID()
	spiketest.PlantMessage(t, m, other, "en", "common.continue", theirWords)
	engine := spiketest.NewEngine(t)
	// A well-formed organisation that owns nothing, as the PHP test has it.
	nothing := admit(engine, spiketest.NewID(), everyRole...)
	unplaced := admit(engine, "", everyRole...)

	for _, op := range []string{nothing.ID, unplaced.ID} {
		client := console(t, engine, nil)
		signIn(t, client, engine, op).AssertOK()
		// Nothing of the other organisation's, no more columns to see, and no parked
		// notice of theirs counted in the menu.
		for _, screen := range lists.All {
			page := client.Get(screen.Path()).AssertOK().AssertDontSee("<table").
				AssertDontSee(theirs.Scope).AssertDontSee(theirs.Directory).AssertDontSee(someone).
				AssertDontSee(connections.Token).AssertDontSee(connections.Parked).AssertDontSee(connections.Radius).
				AssertDontSee(authorization.Policy).AssertDontSee(authorization.Subject).AssertDontSee(theirGroup).AssertDontSee(theirWords).
				AssertDontSee("More columns").AssertDontSee(`class="badge bad count"`)
			heading, detail := screen.Blank()
			page.AssertSee("<h2>" + heading + "</h2>")
			if detail != "" {
				page.AssertSee(detail)
			}
		}
	}
}

func TestTheScreensInArabic(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	c := spiketest.PlantConfiguration(t, m, org, "")
	person, _ := spiketest.PlantPerson(t, m, org, "active")
	spiketest.PlantSession(t, m, org, person, "", "pwd")
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, everyRole...)
	client := console(t, engine, nil).WithHeader("Accept-Language", "ar")
	signIn(t, client, engine, ada.ID).AssertOK()

	page := client.Get("/directories").AssertOK().AssertSee(`<html lang="ar" dir="rtl">`).AssertSee(c.Directory)
	keys := append([]string{lists.Directories.Title, "Activity", "Configuration", "never", "Yes"}, lists.Directories.Columns...)
	for _, key := range keys {
		ar, err := locale.Translate("ar", key)
		if err != nil {
			t.Fatal(err)
		}
		page.AssertSee(ar)
	}
	// A right-to-left page keeps a time, and an English value, in their own order:
	// "2026-12-03 08:04:05 UTC", not "UTC 08:04:05 2026-12-03".
	page.AssertSee("<bdi>" + c.Directory + "</bdi>")
	client.Get("/sessions").AssertOK().AssertSee(`" dir="ltr">`)
}
