package tests

// The nine read-only screens after the first seven, the Go twins of what
// admin/tests/Feature/ConfigurationScreensTest.php and LogoutDeliveryTest.php ask of the
// PHP console's AccessPolicies, AdminTokens, AuthorizationModels, IdentityProviders,
// LogoutDeliveries, RadiusClients, Relations, SamlProviders and ScimTargets resources,
// and what those resources' tables declare: their filters, sorts, colours, hints and
// counts. And the dashboard that signing in lands on.

import (
	"fmt"
	"net/url"
	"strings"
	"testing"

	"signari.dev/console/handlers/lists"
	"signari.dev/console/handlers/users"
	"signari.dev/console/internal/kit"
	"signari.dev/console/internal/locale"
	"signari.dev/console/internal/spiketest"
)

// shown is what each of the nine screens shows of what was planted.
func shown(c spiketest.Connections, a spiketest.Authorization) map[string]string {
	return map[string]string{
		"/access-policies":      a.Policy,
		"/authorization-models": a.Model,
		"/relations":            "user:" + a.Subject,
		"/admin-tokens":         c.Token,
		"/identity-providers":   c.Provider,
		"/saml-providers":       c.Saml,
		"/radius-clients":       c.Radius,
		"/scim-targets":         c.Target,
		"/logout-deliveries":    c.Parked,
	}
}

func TestTheNineScreensShowThisOrganisationsRowsAndNoOthers(t *testing.T) {
	m := spiketest.Maintenance(t)
	org, other := spiketest.PlantOrganisation(t, m), spiketest.PlantOrganisation(t, m)
	mine := shown(spiketest.PlantConnections(t, m, org, ""), spiketest.PlantAuthorization(t, m, org, ""))
	theirs := shown(spiketest.PlantConnections(t, m, other, "other"), spiketest.PlantAuthorization(t, m, other, "other"))
	// A deployment-wide token belongs to no organisation, so to no organisation's screen:
	// listing it would tell a tenant another tenant is reachable with it.
	deploymentWide := "console-token-deployment-wide-" + spiketest.NewID()
	if _, err := m.Exec(`insert into core.admin_tokens (name, token_hash, scopes)
		values ($1, sha256(convert_to($1, 'UTF8')), array['clients:read'])`, deploymentWide); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := m.Exec(`delete from core.admin_tokens where name = $1`, deploymentWide); err != nil {
			t.Errorf("removing what was planted: %v", err)
		}
	})
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, everyRole...)
	client := console(t, engine, nil)
	signIn(t, client, engine, ada.ID).AssertOK()

	if len(mine) != 9 {
		t.Fatalf("%d screens checked, want the nine", len(mine))
	}
	for path, row := range mine {
		client.Get(path).AssertOK().AssertSee(row).AssertDontSee(theirs[path])
	}
	client.Get("/admin-tokens").AssertOK().AssertDontSee(deploymentWide)
}

func TestTheNineScreensShowWhatThePHPScreensShow(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	c := spiketest.PlantConnections(t, m, org, "")
	a := spiketest.PlantAuthorization(t, m, org, "")
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, everyRole...)
	client := console(t, engine, nil)
	signIn(t, client, engine, ada.ID).AssertOK()

	// The policy ends with default: deny, so it denies what no rule matched: green, as
	// PHP colours it success. Its three lines are counted under when it was applied. The
	// screen has no search and no filter, so no toolbar, as in PHP.
	client.Get("/access-policies").AssertOK().
		AssertSeeInOrder("<th", "Applied", "Default", "Policy").
		AssertSeeInOrder("<td", "<time", "3 lines", `title="What happens to a request no rule matched. Absent means allow"`,
			`class="badge ok"`, "deny", a.Policy).
		AssertDontSee(`class="toolbar"`)
	client.Get("/authorization-models").AssertOK().
		AssertSeeInOrder("<th", "Set", "Model").
		AssertSeeInOrder("<td", "<time", "1 line", a.Model)
	// A relation that ran out is held no longer.
	client.Get("/relations").AssertOK().
		AssertSeeInOrder("<th", "Subject", "Relation", "Object", "Granted", "Expires").
		AssertSeeInOrder("<td", "user:"+a.Subject, "viewer", "document:42", "<time", "never").
		AssertDontSee(a.Lapsed)

	// The newer token first. The one about to expire is amber, its expiry too.
	client.Get("/admin-tokens").AssertOK().
		AssertSeeInOrder("<th", "State", "Name", "Scopes", "Last used", "Expires").
		AssertSeeInOrder("<td", `class="badge warn"`, "expiring soon", c.Expiring, "clients:read", "never", `dir="ltr" class="warn"`,
			"<td", `class="badge ok"`, "active", c.Token, "clients:read", "users:read", "never", "never")
	// A generic OIDC provider that allows sign-up without trusting the email it is told
	// is a provider whose sign-up will refuse: red.
	client.Get("/identity-providers").AssertOK().
		AssertSeeInOrder("<th", "State", "Provider", "Kind", "Sign-up", "Linking", "Trusts email").
		AssertSeeInOrder("<td", `class="badge bad"`, "sign-up will refuse: email verification not trusted",
			"Console sign-in provider", c.Provider, "oidc", "Yes", "Yes", "No")
	client.Get("/saml-providers?q="+url.QueryEscape(c.Saml)).AssertOK().
		AssertSeeInOrder("<th", "State", "Service provider", "NameID", "Signed requests", "Encrypted", "Single logout").
		AssertSeeInOrder("<td", `class="badge ok"`, "ok", "Console service provider", c.Saml,
			`title="Pairwise: this provider cannot correlate its users with any other"`, `class="badge ok"`, "persistent",
			"No", "No", "not configured").
		AssertDontSee(c.Unsigned)
	client.Get("/saml-providers?q="+url.QueryEscape(c.Unsigned)).AssertOK().
		AssertSeeInOrder("<td", `class="badge bad"`, "signing required, no certificate", "Console unsigned provider", c.Unsigned,
			"persistent", "Yes")
	client.Get("/radius-clients").AssertOK().
		AssertSeeInOrder("<th", "State", "Device", "Source range").
		AssertSeeInOrder("<td", `class="badge ok"`, "ok", c.Radius,
			`title="Requests from outside this range get no reply at all — answering would confirm a RADIUS server is here"`, c.Network)
	// One person linked, and still active at the target though they should not be: red.
	client.Get("/scim-targets").AssertOK().
		AssertSeeInOrder("<th", "State", "Target", "Users", "Still active", "On deactivate", "Last sync").
		AssertSeeInOrder("<td", `class="badge ok"`, "ok", c.Target, "https://t.test/scim/v2",
			`<td class="num"`, "<bdi>1</bdi>", `<td class="num"`, `<bdi class="bad">1</bdi>`, "deactivate", "<time")

	// The notice that gave up, in red: its eight tries, and why the last one failed.
	client.Get("/logout-deliveries?status=parked").AssertOK().
		AssertSeeInOrder("<th", "Status", "Relying party", "Wrong for", "Tries", "Last error").
		AssertSeeInOrder("<td", `class="badge bad"`, "parked", "Console relying party", c.Client,
			`<bdi class="bad">`, `<bdi class="bad">8</bdi>`, c.Parked)
	// The one delivered was wrong for no time; its relying party has no endpoint registered.
	client.Get("/logout-deliveries?status=delivered&columns=all").AssertOK().
		AssertSeeInOrder("<th", "Last error", "Endpoint", "Queued", "Delivered").
		AssertSeeInOrder("<td", `class="badge ok"`, "delivered", c.Client, `<bdi class="quiet">00:00:00</bdi>`,
			`<bdi class="quiet">1</bdi>`, "—", "not registered", "<time", "<time")
}

func TestAFilterNarrowsTheListToWhatItOffers(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	c := spiketest.PlantConnections(t, m, org, "")
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, everyRole...)
	client := console(t, engine, nil)
	signIn(t, client, engine, ada.ID).AssertOK()

	// A choice: the tokens about to expire, and the way back to all of them.
	client.Get("/admin-tokens").AssertOK().AssertSee(c.Token).AssertSee(c.Expiring).AssertDontSee("Reset filters")
	client.Get("/admin-tokens?state=" + url.QueryEscape("expiring soon")).AssertOK().
		AssertSee(c.Expiring).AssertDontSee(c.Token).
		AssertSee(`<option value="expiring soon" selected>`).AssertSee("Reset filters")
	// A value the filter does not offer is ignored, as Filament ignores one.
	client.Get("/admin-tokens?state=bogus").AssertOK().AssertSee(c.Token).AssertSee(c.Expiring).AssertDontSee("Reset filters")
	// The SAML filter is a choice of config_state, under the key state.
	client.Get("/saml-providers?state=" + url.QueryEscape("signing required, no certificate")).AssertOK().
		AssertSee(c.Unsigned).AssertDontSee(c.Saml)

	// A switch: the notices whose relying party has nowhere to be told.
	client.Get("/logout-deliveries").AssertOK().
		AssertSee(c.Pending).AssertSee(c.Parked).AssertSee(c.Waiting).AssertDontSee(" checked>")
	client.Get("/logout-deliveries?unreachable=1").AssertOK().
		AssertSee(c.Pending).AssertSee(c.Parked).AssertDontSee(c.Waiting).
		AssertSee(`name="unreachable" value="1" checked>`).AssertSee("Reset filters")
	// Only "1" turns it on, as a checkbox sends it.
	client.Get("/logout-deliveries?unreachable=yes").AssertOK().AssertSee(c.Waiting)
	// Filters together narrow together, and with the search.
	client.Get("/logout-deliveries?unreachable=1&status=pending").AssertOK().
		AssertSee(c.Pending).AssertDontSee(c.Parked).AssertDontSee(c.Waiting)
	client.Get("/logout-deliveries?status=pending&q=" + url.QueryEscape(c.Registered)).AssertOK().
		AssertSee(c.Waiting).AssertDontSee(c.Pending)

	// Ordering keeps the filter, and the filter keeps the order.
	page := client.Get("/logout-deliveries?status=pending&sort=1&direction=asc").AssertOK().
		AssertSee(`<input type="hidden" name="sort" value="1">`).AssertSee(`<option value="pending" selected>`).
		AssertSeeInOrder(c.Waiting, c.Pending) // Console registered party before Console relying party
	turned := link(t, page.Body, `class="sort">Relying party`)
	for _, want := range []string{"status=pending", "sort=1", "direction=desc"} {
		if !strings.Contains(turned, want) {
			t.Errorf("turning the order links to %q, which drops %s", turned, want)
		}
	}
	client.Get(turned).AssertOK().AssertSeeInOrder(c.Pending, c.Waiting)
}

// Ordered by a column some rows have no value in, the list pages by number, as Filament
// does, since a cursor cannot stand on a gap. Postgres puts the gaps last going up, first
// going down. Ordered by a column every row has a value in, it pages by cursor.
func TestAnOrderOnAColumnWithGapsPagesByNumber(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	tg := spiketest.NewID()[:8]
	subject := func(i int) string { return fmt.Sprintf("user:paged-%02d-%s", i, tg) }
	var lasting, forever []string
	for i := range kit.PageSize + 2 {
		// Every third holds for good; the others for i+1 days.
		if _, err := m.Exec(`insert into core.relations (org_id, subject_type, subject_id, relation, object_type, object_id, expires_at)
			values ($1::uuid, 'user', $2, 'viewer', 'document', '42',
				case when $3::int % 3 = 0 then null else now() + make_interval(days => $3::int + 1) end)`,
			org, strings.TrimPrefix(subject(i), "user:"), i); err != nil {
			t.Fatal(err)
		}
		if i%3 == 0 {
			forever = append(forever, subject(i))
		} else {
			lasting = append(lasting, subject(i))
		}
	}
	upwards := append(append([]string(nil), lasting...), forever...)
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, lists.RelationsRead)
	client := console(t, engine, nil)
	signIn(t, client, engine, ada.ID).AssertOK()

	first := client.Get("/relations?sort=4&direction=asc").AssertOK().
		AssertSee(`aria-sort="ascending"`).AssertSeeInOrder(upwards[:kit.PageSize]...)
	next := link(t, first.Body, `rel="next"`)
	if !strings.Contains(next, "page=2") || !strings.Contains(next, "sort=4") || strings.Contains(next, "cursor=") {
		t.Errorf("the next page is %q, want page 2 of the same order", next)
	}
	second := client.Get(next).AssertOK().AssertSeeInOrder(upwards[kit.PageSize:]...).AssertDontSee(upwards[0])
	if strings.Contains(second.Body, `rel="next"`) {
		t.Error("the last page offers a next page")
	}
	if back := link(t, second.Body, `rel="prev"`); !strings.Contains(back, "sort=4") {
		t.Errorf("the previous page is %q, which drops the order", back)
	}
	// Turned around, the gaps come first, the newest of them first.
	turned := link(t, first.Body, `class="sort">Expires`)
	if !strings.Contains(turned, "sort=4") || !strings.Contains(turned, "direction=desc") {
		t.Errorf("Expires turns the order with %q", turned)
	}
	client.Get(turned).AssertOK().AssertSee(`aria-sort="descending"`).
		AssertSeeInOrder(forever[len(forever)-1], forever[len(forever)-2], lasting[len(lasting)-1])
	// Granted, which every relation has, pages by cursor; another column offers its order.
	byGranted := link(t, first.Body, `class="sort">Granted`)
	if byGranted != "/relations?direction=asc&sort=3" {
		t.Errorf("Granted orders with %q", byGranted)
	}
	if next := link(t, client.Get(byGranted).AssertOK().Body, `rel="next"`); !strings.Contains(next, "cursor=") {
		t.Errorf("ordered by when they were granted, the next page is %q, want a cursor", next)
	}
	// A column the screen does not order by is ignored, and so is one past the end.
	client.Get("/relations?sort=1").AssertOK().AssertDontSee("aria-sort")
	client.Get("/relations?sort=99&direction=asc").AssertOK().AssertDontSee("aria-sort")
}

// The menu counts the logout notices that gave up, in red, as PHP's navigation badge
// does, on every page, for the roles that read them; and, in amber, the admin tokens that
// are not active and the sign-in providers and SAML providers that are half-configured,
// leaving a screen whose rows are all well, such as RADIUS clients and Provisioning here,
// without a count.
func TestTheMenuCountsTheNoticesThatGaveUp(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, lists.ConfigRead, lists.TokensRead)
	client := console(t, engine, nil)
	const badge = `href="/logout-deliveries">Logout delivery <span class="badge bad count">1</span>`

	signIn(t, client, engine, ada.ID).AssertOK().AssertSee(`href="/logout-deliveries">Logout delivery</a>`).
		AssertDontSee(`class="badge bad count"`)
	client.Get("/").AssertOK().AssertDontSee(`class="badge warn count"`)
	spiketest.PlantConnections(t, m, org, "")
	client.Get("/").AssertOK().AssertSee(badge)
	page := client.Get("/scopes").AssertOK().AssertSee(badge)
	// PlantConnections plants one token with three days left, a provider that allows
	// sign-up without trusting its email, and a SAML provider that wants signed requests
	// with no certificate: one of each that needs attention.
	for _, l := range []struct{ key, title string }{
		{lists.AdminTokens.Key, lists.AdminTokens.Title},
		{lists.IdentityProviders.Key, lists.IdentityProviders.Title},
		{lists.SamlProviders.Key, lists.SamlProviders.Title},
	} {
		page.AssertSee(`href="/` + l.key + `">` + l.title + ` <span class="badge warn count">1</span>`)
	}
	page.AssertSee(`href="/` + lists.RadiusClients.Key + `">` + lists.RadiusClients.Title + `</a>`).
		AssertSee(`href="/` + lists.ScimTargets.Key + `">` + lists.ScimTargets.Title + `</a>`)

	reader := admit(engine, org, users.Scope)
	other := console(t, engine, nil)
	signIn(t, other, engine, reader.ID).AssertOK().AssertDontSee("/logout-deliveries").AssertDontSee(`class="badge bad count"`).
		AssertDontSee(`class="badge warn count"`)
}

func TestTheDashboardGreetsTheOperator(t *testing.T) {
	org := spiketest.PlantOrganisation(t, spiketest.Maintenance(t))
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, users.Scope)
	client := console(t, engine, nil)

	signIn(t, client, engine, ada.ID).AssertRedirect("/").AssertOK().
		AssertSee("<h1>Dashboard</h1>").AssertSee(`href="/" aria-current="page">Dashboard</a>`).
		AssertSeeInOrder(`<section class="frame account">`, "<h2>Welcome</h2>", ada.DisplayName, `action="/sign-out"`)

	arabic := console(t, engine, nil).WithHeader("Accept-Language", "ar")
	page := signIn(t, arabic, engine, ada.ID).AssertOK()
	for _, key := range []string{"Dashboard", "Welcome", "Sign out"} {
		ar, err := locale.Translate("ar", key)
		if err != nil {
			t.Fatal(err)
		}
		page.AssertSee(ar)
	}
}

func TestTheNineScreensInArabic(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	c := spiketest.PlantConnections(t, m, org, "")
	a := spiketest.PlantAuthorization(t, m, org, "")
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, everyRole...)
	client := console(t, engine, nil).WithHeader("Accept-Language", "ar")
	signIn(t, client, engine, ada.ID).AssertOK()
	ar := func(key string) string {
		t.Helper()
		s, err := locale.Translate("ar", key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	// Three lines in Arabic's form for three to ten, one in its form for one.
	policy := client.Get("/access-policies").AssertOK().AssertSee(a.Policy).AssertSee("3 أسطر").AssertSee(ar("deny")).
		AssertSee(`title="` + ar(lists.AccessPolicies.Hints[1]) + `"`)
	for _, key := range append([]string{lists.AccessPolicies.Title}, lists.AccessPolicies.Columns...) {
		policy.AssertSee(ar(key))
	}
	client.Get("/authorization-models").AssertOK().AssertSee("سطر واحد")
	client.Get("/logout-deliveries?status=parked").AssertOK().AssertSee(c.Parked).
		AssertSee(ar("parked")).AssertSee(ar("Parked (gave up)")).AssertSee(ar("No endpoint registered")).
		AssertSee(`<span class="badge bad count">1</span>`)
	client.Get("/admin-tokens").AssertOK().AssertSee(ar("expiring soon")).AssertSee(ar("active")).AssertSee(ar("never"))
}
