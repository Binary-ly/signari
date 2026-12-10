package tests

// The Users screen, the Go twin of what admin/tests/Feature/ConsoleScreensTest.php and
// OrganisationScopingTest.php ask of admin/app/Filament/Resources/EngineUsers.

import (
	"encoding/base64"
	"encoding/json"
	"html"
	"net/url"
	"strings"
	"testing"

	"signari.dev/console/bootstrap"
	"signari.dev/console/handlers/users"
	"signari.dev/console/internal/kit"
	"signari.dev/console/internal/locale"
	"signari.dev/console/internal/spiketest"
)

func TestTheUsersScreenShowsWhatThePHPScreenShows(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	_, active := spiketest.PlantPerson(t, m, org, "active")
	_, locked := spiketest.PlantPerson(t, m, org, "locked")
	_, waiting := spiketest.PlantPerson(t, m, org, "pending")
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, users.Scope)
	client := console(t, engine, nil)

	signIn(t, client, engine, ada.ID).AssertOK()
	page := client.Get("/users").AssertOK()
	page.AssertSee(active + "@example.test").AssertSee(locked).AssertSee(waiting)
	page.AssertSeeInOrder("Email", "Status", "Passkeys", "TOTP", "Hash current")
	page.AssertSee("Locked").AssertSee("Waiting for approval")
	page.AssertSee(`aria-current="page"`)
	// Migration and Created are hidden until asked for, as Filament's toggled-off columns are.
	page.AssertDontSee(">Migration<").AssertSee("More columns")
	// A reader is offered no writes: each needs a role the engine asks for.
	page.AssertDontSee("New user").AssertDontSee("/deactivate").AssertDontSee("Erase")
}

func TestTheFiltersNarrowTheList(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	_, active := spiketest.PlantPerson(t, m, org, "active")
	_, deactivated := spiketest.PlantPerson(t, m, org, "deactivated")
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, users.Scope)
	client := console(t, engine, nil)
	signIn(t, client, engine, ada.ID).AssertOK()

	client.Get("/users?status=deactivated").AssertOK().AssertSee(deactivated).AssertDontSee(active)
	client.Get("/users?q=" + active[len(active)-8:]).AssertOK().AssertSee(active).AssertDontSee(deactivated)
	// What the operator types matches itself: % is not a wildcard.
	client.Get("/users?q=%25").AssertOK().AssertDontSee(active).AssertSee("No users in scope")
	// A status the screen does not offer filters nothing out, rather than everything.
	client.Get("/users?status=everyone").AssertOK().AssertSee(active).AssertSee(deactivated)

	// The two on/off filters each list only the people they name, as TableFiltersTest.php
	// holds the PHP screen's: an imported hash not yet upgraded, and two passkeys or more.
	current, currentName := spiketest.PlantPerson(t, m, org, "active")
	imported, importedName := spiketest.PlantPerson(t, m, org, "active")
	for person, upgraded := range map[string]bool{current: true, imported: false} {
		if _, err := m.Exec(`insert into core.password_credentials (user_id, org_id, hash, algorithm, is_current)
			values ($1::uuid, $2::uuid, 'fixture-not-a-real-hash', 'bcrypt', $3)`, person, org, upgraded); err != nil {
			t.Fatalf("planting a password: %v", err)
		}
	}
	oneKey, oneKeyName := spiketest.PlantPerson(t, m, org, "active")
	twoKeys, twoKeysName := spiketest.PlantPerson(t, m, org, "active")
	spiketest.PlantPasskey(t, m, org, oneKey, "")
	spiketest.PlantPasskey(t, m, org, twoKeys, "")
	spiketest.PlantPasskey(t, m, org, twoKeys, "")
	everyone := []string{active, deactivated, currentName, importedName, oneKeyName, twoKeysName}
	for filter, shown := range map[string]string{"needs_rehash": importedName, "passwordless_ready": twoKeysName} {
		page := client.Get("/users?" + filter + "=1").AssertOK()
		for _, name := range everyone {
			if name == shown {
				page.AssertSee(name)
			} else {
				page.AssertDontSee(name)
			}
		}
	}
}

func TestADelegatedUserManagerSeesOnlyTheirGroupsMembers(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	inGroup, inGroupName := spiketest.PlantPerson(t, m, org, "active")
	inChild, inChildName := spiketest.PlantPerson(t, m, org, "active")
	outsider, outside := spiketest.PlantPerson(t, m, org, "active")
	group := spiketest.PlantGroup(t, m, org, inGroup)
	child := spiketest.PlantGroup(t, m, org, inChild)
	spiketest.NestGroup(t, m, org, child, group)
	// The outsider is in a group too, one not inside the manager's: being in a group is
	// not enough, as ConfigurationScreensTest.php's elsewhere group holds.
	spiketest.PlantGroup(t, m, org, outsider)
	engine := spiketest.NewEngine(t)
	manager := admit(engine, org, users.Scope)
	manager.Delegated = map[string][]string{users.Scope: {group}}
	engine.Admit(manager)
	client := console(t, engine, nil)

	signIn(t, client, engine, manager.ID).AssertOK()
	client.Get("/users").AssertOK().AssertSee(inGroupName).AssertSee(inChildName).AssertDontSee(outside)

	// Delegated over a group the console cannot name: nobody, not everybody.
	manager.Delegated = map[string][]string{users.Scope: {"not-a-group"}}
	engine.Admit(manager)
	client.Get("/users").AssertOK().AssertDontSee(inGroupName).AssertDontSee(outside)

	// The same operator with the scope no longer narrowed sees everybody, as the engine's
	// next answer to GET /admin/me says on the next request.
	manager.Delegated = map[string][]string{}
	engine.Admit(manager)
	client.Get("/users").AssertOK().AssertSee(inGroupName).AssertSee(inChildName).AssertSee(outside)
}

func TestTheListPagesByCursor(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	planted := map[string]bool{}
	for range kit.PageSize + 2 {
		planted[spiketest.PlantUser(t, m, org)] = true
	}
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, users.Scope)
	client := console(t, engine, nil)

	signIn(t, client, engine, ada.ID).AssertOK()
	first := client.Get("/users").AssertOK()
	next := link(t, first.Body, `rel="next"`)
	second := client.Get(next).AssertOK()
	link(t, second.Body, `rel="prev"`)
	if strings.Contains(second.Body, `rel="next"`) {
		t.Error("the last page offers a next page")
	}
	seen := 0
	for username := range planted {
		in1, in2 := strings.Contains(first.Body, username), strings.Contains(second.Body, username)
		if in1 && in2 {
			t.Errorf("%s is on both pages", username)
		}
		if in1 || in2 {
			seen++
		}
	}
	if seen != len(planted) {
		t.Fatalf("the two pages show %d of the organisation's %d people", seen, len(planted))
	}
}

func TestTheUsersScreenInArabic(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	_, locked := spiketest.PlantPerson(t, m, org, "locked")
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, users.Scope)
	client := console(t, engine, nil).WithHeader("Accept-Language", "ar")

	signIn(t, client, engine, ada.ID).AssertOK()
	page := client.Get("/users").AssertOK().AssertSee(locked)
	page.AssertSee(`<html lang="ar" dir="rtl">`)
	for _, key := range []string{"Users", "Locked", "Sign out", "Status"} {
		ar, err := locale.Translate("ar", key)
		if err != nil {
			t.Fatal(err)
		}
		page.AssertSee(ar)
	}
}

func TestAnOperatorWithNoOrganisationSeesNoOnesRows(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	someone := spiketest.PlantUser(t, m, org)
	engine := spiketest.NewEngine(t)
	unplaced := admit(engine, "", users.Scope)
	client := console(t, engine, nil)

	signIn(t, client, engine, unplaced.ID).AssertOK()
	client.Get("/users").AssertOK().AssertDontSee(someone).AssertSee("No users in scope")
}

// The console keeps sessions in admin.console_sessions as signari_admin, with the Signari
// tokens encrypted, and signing out deletes them.
func TestSessionsAreKeptInTheDatabaseWithTheTokensEncrypted(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, users.Scope)
	client := console(t, engine, map[string]string{"SESSION_DRIVER": "database"})
	client.Command("migrate").AssertSuccessful()

	page := signIn(t, client, engine, ada.ID).AssertOK()
	id := page.Request.Session().ID()
	var payload string
	if err := m.QueryRow(`select payload from admin.`+bootstrap.SessionTable+` where id = $1`, id).Scan(&payload); err != nil {
		t.Fatalf("the signed-in session is not in admin.%s: %v", bootstrap.SessionTable, err)
	}
	stored := payload
	if decoded, err := base64.StdEncoding.DecodeString(payload); err == nil {
		stored = string(decoded)
	}
	// The session nests a dotted key, as PHP Laravel's does: signari.sign_in is stored as
	// {"data":{"signari":{"sign_in":{...}}}}.
	var session struct {
		Data struct {
			Signari struct {
				SignIn struct {
					AccessToken string `json:"access_token"`
				} `json:"sign_in"`
			} `json:"signari"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(stored), &session); err != nil || session.Data.Signari.SignIn.AccessToken == "" {
		t.Fatalf("the stored session does not hold the sign-in, so this checks nothing (%v):\n%s", err, stored)
	}
	idToken := engine.IDToken(ada.ID)
	if idToken == "" {
		t.Fatal("the engine gave the sign-in no ID token, so this checks only the others")
	}
	for _, token := range append(engine.Issued(), idToken) {
		if strings.Contains(stored, token) {
			t.Fatalf("the Signari token %s is stored in the clear", token)
		}
	}

	client.WithoutRedirects().Post("/sign-out", nil).AssertRedirectContains("/oauth2/logout")
	var left int
	if err := m.QueryRow(`select count(*) from admin.`+bootstrap.SessionTable+` where id = $1`, id).Scan(&left); err != nil || left != 0 {
		t.Fatalf("the signed-out session is still stored (%d, %v)", left, err)
	}
}

// link is the address of the link marked with attribute in body.
func link(t *testing.T, body, attribute string) string {
	t.Helper()
	at := strings.Index(body, attribute)
	if at < 0 {
		t.Fatalf("the page has no %s link", attribute)
	}
	start := strings.LastIndex(body[:at], `href="`)
	if start < 0 {
		t.Fatalf("the %s link has no address", attribute)
	}
	href := body[start+len(`href="`):]
	href = html.UnescapeString(href[:strings.Index(href, `"`)])
	// Relative, so no Host header a request arrives with can point it elsewhere.
	u, err := url.Parse(href)
	if err != nil || u.Scheme != "" || u.Host != "" || !strings.HasPrefix(href, "/") {
		t.Fatalf("the %s link is not a path on this console: %q", attribute, href)
	}
	return href
}
