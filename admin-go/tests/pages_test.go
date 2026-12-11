package tests

// The two pages that are not lists, an organisation's own brand and the journeys its
// sign-in can take: the Go twin of admin/tests/Feature/OrganisationBrandTest and of
// ConsoleScreensTest's journeys test. The engine here (spiketest.Engine, made Writable)
// sets and removes a brand in the suite database as the real one does: the brand checked
// in the engine's words before the version is taken, then under the version's lock, held
// to If-Match, in the token's own organisation, moving the version on.

import (
	"database/sql"
	"encoding/json"
	"errors"
	"html"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"go.laravel.com/webtest"

	"signari.dev/console/handlers/lists"
	"signari.dev/console/handlers/pages"
	"signari.dev/console/internal/engine"
	"signari.dev/console/internal/locale"
	"signari.dev/console/internal/spiketest"
)

var (
	brandForm = regexp.MustCompile(`(?s)<form class="sheet" method="post" action="/brand">(.*?)</form>`)
	anInput   = regexp.MustCompile(`<input [^>]*>`)
	itsName   = regexp.MustCompile(` name="([^"]+)"`)
	itsValue  = regexp.MustCompile(` value="([^"]*)"`)
)

// sheet is the brand page's form as the page fills it in: each field's value, and the
// version it carries.
func sheet(t *testing.T, page *webtest.Response) url.Values {
	t.Helper()
	m := brandForm.FindStringSubmatch(page.Body)
	if m == nil {
		t.Fatalf("the page has no brand form:\n%s", page.Body)
	}
	form := url.Values{}
	for _, input := range anInput.FindAllString(m[1], -1) {
		name := itsName.FindStringSubmatch(input)
		if name == nil {
			continue
		}
		value := ""
		if v := itsValue.FindStringSubmatch(input); v != nil {
			value = html.UnescapeString(v[1])
		}
		form.Set(name[1], value)
	}
	if form.Get("version") == "" {
		t.Fatal("the brand form carries no version")
	}
	return form
}

// removal is the form the page offers to give the brand back: the version it carries.
func removal(t *testing.T, page *webtest.Response) url.Values {
	t.Helper()
	m := regexp.MustCompile(`(?s)<form method="post" action="/brand/remove">(.*?)</form>`).FindStringSubmatch(page.Body)
	if m == nil {
		t.Fatalf("the page offers no way to give the brand back:\n%s", page.Body)
	}
	form := url.Values{}
	for _, input := range anInput.FindAllString(m[1], -1) {
		if name, v := itsName.FindStringSubmatch(input), itsValue.FindStringSubmatch(input); name != nil && v != nil {
			form.Set(name[1], html.UnescapeString(v[1]))
		}
	}
	if form.Get("version") == "" {
		t.Fatal("the removal carries no version")
	}
	return form
}

// brandColumns are core.org_brands' columns, in BrandFields' order.
var brandColumns = []string{"product_name", "logo_url", "support_url",
	"colour_primary", "colour_on_primary", "colour_background", "colour_text"}

// brandOf is what the organisation's brand holds, column by column, and whether it has one.
func brandOf(t *testing.T, m *sql.DB, org string) (map[string]sql.NullString, bool) {
	t.Helper()
	values := make([]sql.NullString, len(brandColumns))
	dest := make([]any, len(values))
	for i := range values {
		dest[i] = &values[i]
	}
	err := m.QueryRow(`select `+strings.Join(brandColumns, ", ")+` from core.org_brands where org_id = $1::uuid`, org).Scan(dest...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false
	}
	if err != nil {
		t.Fatal(err)
	}
	brand := map[string]sql.NullString{}
	for i, c := range brandColumns {
		brand[c] = values[i]
	}
	return brand, true
}

// plantBrand gives the organisation a name and a logo of its own, as the PHP test does.
func plantBrand(t *testing.T, m *sql.DB, org, name string) {
	t.Helper()
	if _, err := m.Exec(`insert into core.org_brands (org_id, product_name, logo_url) values ($1::uuid, $2, 'https://acme.example.test/logo.svg')`,
		org, name); err != nil {
		t.Fatalf("planting a brand: %v", err)
	}
}

// A palette the engine takes: white on a blue the contrast check passes, near-black text
// on white.
var palette = map[string]string{
	"colour_primary": "#1d4ed8", "colour_on_primary": "#ffffff", "colour_background": "#ffffff", "colour_text": "#111111",
}

// The page shows what the organisation has set, and nothing of another's: each field as
// the PHP form lays it out, read-only for an operator who may read the configuration and
// not write the organisation, with nothing to press.
func TestTheBrandPageShowsWhatTheOrganisationHasSet(t *testing.T) {
	m := spiketest.Maintenance(t)
	org, other := spiketest.PlantOrganisation(t, m), spiketest.PlantOrganisation(t, m)
	plantBrand(t, m, org, "Acme")
	plantBrand(t, m, other, "Bravo")
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, pages.ScopeRead)
	client := console(t, engine, nil)
	signIn(t, client, engine, ada.ID).AssertOK().AssertSee(`href="/brand"`).AssertSee(`href="/sign-in-journeys"`)

	client.Get("/brand").AssertOK().AssertSee(`href="/brand" aria-current="page"`).
		AssertSeeInOrder("<h1>Brand</h1>",
			`<h2 id="brand-names">Name and links</h2>`, esc("What you leave empty is the instance's."),
			`<label for="brand-product_name">Product name</label>`,
			`<input class="field" type="text" name="product_name" id="brand-product_name" value="Acme" autocomplete="off" maxlength="60" readonly>`,
			`<label for="brand-logo_url">Logo URL</label>`,
			`<input class="field" type="url" name="logo_url" id="brand-logo_url" value="https://acme.example.test/logo.svg" autocomplete="off" dir="ltr" readonly>`,
			`<label for="brand-support_url">Support URL</label>`,
			`<input class="field" type="url" name="support_url" id="brand-support_url" autocomplete="off" dir="ltr" readonly>`,
			`<h2 id="brand-colours">Colours</h2>`, "All four or none. The engine refuses a palette that cannot be read.",
			"Buttons and links", "Text on buttons", "Page background", "Page text").
		AssertDontSee("Bravo").AssertDontSee("Save brand").AssertDontSee(esc("Use the instance's brand")).
		// An empty colour shows no example a reader could take for the colour set.
		AssertDontSee("placeholder=")

	// Without the role that reads the configuration, neither page is offered or opens.
	reader := admit(engine, org, lists.AuditRead)
	other2 := console(t, engine, nil)
	signIn(t, other2, engine, reader.ID).AssertOK().AssertDontSee(`href="/brand"`).AssertDontSee(`href="/sign-in-journeys"`)
	other2.Get("/brand").AssertForbidden()
	other2.Get("/sign-in-journeys").AssertForbidden()
}

// The journey, the whole of it: the operator renames the organisation's product, keeping
// the logo, then sets a palette, then gives the brand back to the instance's, each time
// back on the page as it now is, told what was done. Each write went to the engine as the
// operator, every field sent as the form held it, held to the version the page was shown at.
func TestAnOperatorSetsTheBrandAndGivesItBack(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	plantBrand(t, m, org, "Acme")
	engine := spiketest.NewEngine(t)
	engine.Writable(m)
	ada := admit(engine, org, pages.ScopeRead, pages.ScopeWrite)
	client := console(t, engine, nil)
	signIn(t, client, engine, ada.ID).AssertOK()
	at := version(t, m)

	page := client.Get("/brand").AssertOK().AssertDontSee("readonly").AssertSee(`placeholder="#1a2b3c"`).
		AssertSeeInOrder(`<button type="submit" class="btn">Save brand</button>`,
			`<button type="button" class="btn btn-quiet" popovertarget="brand-remove">`+esc("Use the instance's brand")+`</button>`).
		AssertSeeInOrder(`<section class="confirm" id="brand-remove" popover`, "Are you sure you would like to do this?",
			`<form method="post" action="/brand/remove">`, `<button type="submit" class="btn">Confirm</button>`)
	form := sheet(t, page)
	form.Set("product_name", "  Acme Identity  ")
	form.Set("support_url", "https://help.acme.example.test")
	client.Post("/brand", form).AssertRedirect("/brand").AssertOK().
		AssertSee(`<div class="notice ok" role="status">`).AssertSee("<strong>Brand saved</strong>").
		AssertSee(`value="Acme Identity"`).AssertSee(`value="https://acme.example.test/logo.svg"`).
		AssertSee(`value="https://help.acme.example.test"`)
	brand, _ := brandOf(t, m, org)
	if brand["product_name"].String != "Acme Identity" || brand["logo_url"].String != "https://acme.example.test/logo.svg" ||
		brand["support_url"].String != "https://help.acme.example.test" || brand["colour_primary"].Valid {
		t.Fatalf("the brand holds %v after the rename", brand)
	}
	var sent map[string]*string
	if err := json.Unmarshal([]byte(engine.Sent()[0]), &sent); err != nil {
		t.Fatal(err)
	}
	for _, c := range brandColumns {
		if sent[c] == nil {
			t.Errorf("the rename did not send %s; the PHP console sends every field", c)
		}
	}
	if *sent["product_name"] != "Acme Identity" || *sent["colour_primary"] != "" {
		t.Errorf("the rename sent %s", engine.Sent()[0])
	}

	form = sheet(t, client.Get("/brand").AssertOK())
	for name, value := range palette {
		form.Set(name, value)
	}
	page = client.Post("/brand", form).AssertRedirect("/brand").AssertOK().AssertSee("<strong>Brand saved</strong>")
	for name, value := range palette {
		page.AssertSee(`name="` + name + `" id="brand-` + name + `" value="` + value + `"`).AssertSee(`fill="` + value + `"`)
	}
	brand, _ = brandOf(t, m, org)
	for name, value := range palette {
		if brand[name].String != value {
			t.Errorf("%s holds %v, want %s", name, brand[name], value)
		}
	}

	page = client.Get("/brand").AssertOK()
	client.Post("/brand/remove", removal(t, page)).AssertRedirect("/brand").AssertOK().
		AssertSee("<strong>Brand removed</strong>").AssertDontSee("Acme Identity").
		AssertDontSee(`popovertarget="brand-remove"`).AssertDontSee(`action="/brand/remove"`)
	if _, ok := brandOf(t, m, org); ok {
		t.Fatal("the organisation still has a brand of its own")
	}

	path := "/admin/organizations/" + org + "/brand"
	operator := "signari-user:" + ada.ID
	want := []spiketest.Write{
		{Method: "PUT", Path: path, IfMatch: `"` + strconv.FormatInt(at, 10) + `"`, Operator: operator, Person: ada.ID, Status: 200},
		{Method: "PUT", Path: path, IfMatch: `"` + strconv.FormatInt(at+1, 10) + `"`, Operator: operator, Person: ada.ID, Status: 200},
		{Method: "DELETE", Path: path, IfMatch: `"` + strconv.FormatInt(at+2, 10) + `"`, Operator: operator, Person: ada.ID, Status: 200},
	}
	writes := engine.Writes()
	if len(writes) != len(want) {
		t.Fatalf("the engine was asked %+v, want %+v", writes, want)
	}
	for i := range want {
		if writes[i] != want[i] {
			t.Errorf("write %d was %+v, want %+v", i, writes[i], want[i])
		}
	}
}

// What the engine refuses is what the operator reads, under Nothing was changed, with the
// form as they filled it in, so four colours are not typed again; and what the console
// itself checks, as Filament's form checks it, never reaches the engine. A form shown at a
// version that has since moved on is refused, and stays refused until the page is reloaded.
func TestARefusedBrandIsSaidAndTheFormKept(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	plantBrand(t, m, org, "Acme")
	fake := spiketest.NewEngine(t)
	fake.Writable(m)
	ada := admit(fake, org, pages.ScopeRead, pages.ScopeWrite)
	client := console(t, fake, nil)
	signIn(t, client, fake, ada.ID).AssertOK()
	at := version(t, m)

	for _, c := range []struct {
		name   string
		typed  map[string]string
		says   string
		engine bool
	}{
		{"a palette of one colour", map[string]string{"colour_primary": "#1d4ed8"},
			"1 of 4 colours are set. Set all four or none -- a custom background against a default text colour is how a page ends up unreadable", true},
		{"a logo over http", map[string]string{"logo_url": "http://acme.example.test/logo.svg"},
			`the logo URL must be https: "http://acme.example.test/logo.svg" would make every sign-in page a mixed-content warning, and on the one page where users are asked to judge whether a site is genuine`, true},
		{"grey on grey", map[string]string{"colour_primary": "#1d4ed8", "colour_on_primary": "#ffffff", "colour_background": "#888888", "colour_text": "#777777"},
			"text on the background has a contrast ratio of", true},
		{"a name too long for a heading", map[string]string{"product_name": strings.Repeat("A", 61)},
			"The product name field must not be greater than 60 characters.", false},
		{"a logo that is not a link", map[string]string{"logo_url": "acme logo"},
			"The logo URL field must be a valid URL.", false},
		{"a help desk that is not a link", map[string]string{"support_url": "the help desk"},
			"The support URL field must be a valid URL.", false},
	} {
		form := sheet(t, client.Get("/brand").AssertOK())
		for name, value := range c.typed {
			form.Set(name, value)
		}
		before := len(fake.Writes())
		page := client.Post("/brand", form).AssertStatus(422).
			AssertSee(`<div class="notice bad" role="alert">`).AssertSee("<strong>Nothing was changed</strong>").AssertSee(esc(c.says))
		for name, value := range c.typed {
			page.AssertSee(`id="brand-` + name + `" value="` + esc(value) + `"`)
		}
		if got := sheet(t, page).Get("version"); got != form.Get("version") {
			t.Errorf("%s: the form came back carrying another version", c.name)
		}
		want := 0
		if c.engine {
			want = 1
		}
		if asked := len(fake.Writes()) - before; asked != want {
			t.Errorf("%s: the engine was asked %d times, want %d", c.name, asked, want)
		}
		if brand, _ := brandOf(t, m, org); brand["product_name"].String != "Acme" || brand["colour_primary"].Valid {
			t.Fatalf("%s: the brand holds %v", c.name, brand)
		}
	}
	if now := version(t, m); now != at {
		t.Fatalf("the version moved from %d to %d with nothing changed", at, now)
	}

	// Shown, then the configuration moved on: refused for that, and the form kept as typed,
	// still carrying the version it was shown at.
	form := sheet(t, client.Get("/brand").AssertOK())
	form.Set("product_name", "Acme Stale")
	if _, err := m.Exec(`update core.config_version set version = version + 1, bumped_at = now() where id = true`); err != nil {
		t.Fatal(err)
	}
	page := client.Post("/brand", form).AssertStatus(422).AssertSee("<strong>Nothing was changed</strong>").
		AssertSee(esc(locale.Message(client.Context(), engine.MsgMoved, map[string]string{
			"expected": strconv.FormatInt(at, 10), "current": strconv.FormatInt(at+1, 10)}))).
		AssertSee(`value="Acme Stale"`)
	client.Post("/brand", sheet(t, page)).AssertStatus(422).AssertSee(esc("it moved from version"))
	client.Post("/brand", sheet(t, client.Get("/brand").AssertOK())).AssertRedirect("/brand").AssertSee("<strong>Brand saved</strong>")
}

// Changing the brand needs the role that writes the organisation, asked again on the
// write, not only by leaving the buttons off the page.
func TestTheBrandIsChangedOnlyWithTheRoleThatWritesIt(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	plantBrand(t, m, org, "Acme")
	engine := spiketest.NewEngine(t)
	engine.Writable(m)
	ada := admit(engine, org, pages.ScopeRead)
	client := console(t, engine, nil)
	signIn(t, client, engine, ada.ID).AssertOK()

	page := client.Get("/brand").AssertOK()
	form := sheet(t, page)
	form.Set("product_name", "Taken")
	client.Post("/brand", form).AssertForbidden()
	client.Post("/brand/remove", url.Values{"version": {form.Get("version")}}).AssertForbidden()

	// Writing the organisation without reading the configuration opens neither, as the PHP
	// page, which the configuration's role opens, offers its actions to nobody else.
	writer := admit(engine, org, pages.ScopeWrite)
	blind := console(t, engine, nil)
	signIn(t, blind, engine, writer.ID).AssertOK().AssertDontSee(`href="/brand"`)
	blind.Get("/brand").AssertForbidden()
	// Not followed: a write let through would redirect to the page, which refuses them too.
	blind.WithoutRedirects().Post("/brand", form).AssertForbidden()
	blind.WithoutRedirects().Post("/brand/remove", url.Values{"version": {form.Get("version")}}).AssertForbidden()
	if len(engine.Writes()) != 0 {
		t.Fatalf("the engine was asked %+v", engine.Writes())
	}
	if brand, ok := brandOf(t, m, org); !ok || brand["product_name"].String != "Acme" {
		t.Fatalf("the brand holds %v", brand)
	}
}

// Giving back a brand the organisation does not have, which the page does not offer and a
// hand-made request can still ask for, is refused in the engine's words, and the version
// stays where it was.
func TestGivingBackABrandThereIsNoneOfIsRefused(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	fake := spiketest.NewEngine(t)
	fake.Writable(m)
	ada := admit(fake, org, pages.ScopeRead, pages.ScopeWrite)
	client := console(t, fake, nil)
	signIn(t, client, fake, ada.ID).AssertOK()
	at := version(t, m)

	page := client.Get("/brand").AssertOK().AssertDontSee(`action="/brand/remove"`)
	client.Post("/brand/remove", url.Values{"version": {sheet(t, page).Get("version")}}).AssertRedirect("/brand").AssertOK().
		AssertSee(`<div class="notice bad" role="alert">`).AssertSee("<strong>Nothing was changed</strong>").
		AssertSee("<p>" + engine.MsgUnknown + "</p>")
	if w := fake.Writes(); len(w) != 1 || w[0].Status != 404 {
		t.Fatalf("the engine was asked %+v, want one removal it answered 404", w)
	}
	if now := version(t, m); now != at {
		t.Fatalf("the version moved from %d to %d with nothing removed", at, now)
	}
}

// An operator of no organisation is told so, on the write and on the journeys, rather than
// shown another's or written for none.
func TestAnOperatorOfNoOrganisationIsToldSo(t *testing.T) {
	m := spiketest.Maintenance(t)
	engine := spiketest.NewEngine(t)
	engine.Writable(m)
	unplaced := admit(engine, "", pages.ScopeRead, pages.ScopeWrite)
	client := console(t, engine, nil)
	signIn(t, client, engine, unplaced.ID).AssertOK()

	form := sheet(t, client.Get("/brand").AssertOK())
	form.Set("product_name", "Nobody's")
	client.Post("/brand", form).AssertStatus(422).AssertSee("<strong>" + pages.MsgNoOrganisation + "</strong>").
		AssertSee(`value="` + esc("Nobody's") + `"`)
	client.Post("/brand/remove", url.Values{"version": {form.Get("version")}}).AssertRedirect("/brand").AssertOK().
		AssertSee(`<div class="notice bad" role="alert">`).AssertSee("<strong>" + pages.MsgNoOrganisation + "</strong>")
	client.Get("/sign-in-journeys").AssertOK().AssertSee("<p>" + pages.MsgNoOrganisation + "</p>").AssertDontSee("password")
	if len(engine.Writes()) != 0 || len(engine.Reads()) != 0 {
		t.Fatalf("the engine was asked %+v and %+v", engine.Writes(), engine.Reads())
	}
}

// The journeys are the engine's own, read through the Admin API as the operator: every
// path a flow can take, its stages in order and the situation that takes it, and, for an
// organisation with no flow of its own, a word that these are the built-in ones.
func TestTheJourneysAreTheEnginesOwn(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, pages.ScopeRead)
	client := console(t, engine, nil)
	signIn(t, client, engine, ada.ID).AssertOK()

	client.Get("/sign-in-journeys").AssertOK().AssertSee(`href="/sign-in-journeys" aria-current="page"`).
		AssertSeeInOrder("<h1>Sign-in journeys</h1>", "<p>"+pages.MsgBuiltIn+"</p>",
			"<h2><bdi>login</bdi></h2>", "<p><bdi>authentication</bdi></p>",
			`<li><bdi dir="ltr">password → totp</bdi> <span class="muted">(when <bdi dir="ltr">has_totp</bdi>)</span></li>`,
			`<li><bdi dir="ltr">password</bdi></li>`)
	want := spiketest.Write{Method: "GET", Path: "/admin/organizations/" + org + "/sign-in-flow/paths",
		Operator: "signari-user:" + ada.ID, Person: ada.ID, Status: 200}
	if r := engine.Reads(); len(r) != 1 || r[0] != want {
		t.Fatalf("the engine was asked %+v, want %+v", r, want)
	}

	engine.SetJourneys(map[string]any{"applied": true, "flows": []map[string]any{
		{"name": "step-up", "on": "authorization", "paths": []map[string]any{
			{"stages": []string{"webauthn"}, "when": []string{"acr_requested", "new_device"}},
		}},
	}})
	client.Get("/sign-in-journeys").AssertOK().AssertDontSee(pages.MsgBuiltIn).
		AssertSee(`<li><bdi dir="ltr">webauthn</bdi> <span class="muted">(when <bdi dir="ltr">acr_requested, new_device</bdi>)</span></li>`)

	// What the engine refuses is said on the page, in its words, with no journeys.
	engine.SetJourneys(nil)
	client.Get("/sign-in-journeys").AssertOK().AssertSee("<p>" + esc(spiketest.JourneysRefused) + "</p>").
		AssertDontSee("webauthn").AssertDontSee(pages.MsgBuiltIn)
}

// Both pages render in Arabic, right to left, every string translated: a string with no
// translation fails the render.
func TestThePagesRenderInArabic(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	plantBrand(t, m, org, "Acme")
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, pages.ScopeRead, pages.ScopeWrite)
	client := console(t, engine, nil)
	signIn(t, client, engine, ada.ID).AssertOK()
	arabic := client.WithHeader("Accept-Language", "ar")

	for path, heading := range map[string]string{"/brand": "Brand", "/sign-in-journeys": "Sign-in journeys"} {
		want, err := locale.Translate("ar", heading)
		if err != nil {
			t.Fatal(err)
		}
		arabic.Get(path).AssertOK().AssertSee(`<html lang="ar" dir="rtl">`).AssertSee("<h1>" + want + "</h1>")
	}
}
