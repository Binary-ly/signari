package tests

// Clients and its writes, New client, Disable, Enable and Rotate secret: the Go twin of what
// admin/tests/Feature asks of EngineClientResource and EngineClientsTable
// (ClientAdministrationTest, ClientEnableDisableTest, StaleFormTest). The engine here
// (spiketest.Engine, made Writable) registers, switches and rotates a client in the suite
// database as the real one does: its checks in the real one's order, under the
// configuration version's lock, held to If-Match, in the token's own organisation, moving
// the version on.

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"html"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.laravel.com/laraveltest"
	"go.laravel.com/webtest"

	"signari.dev/console/bootstrap"
	"signari.dev/console/handlers/lists"
	"signari.dev/console/internal/engine"
	"signari.dev/console/internal/kit"
	"signari.dev/console/internal/locale"
	"signari.dev/console/internal/spiketest"
)

// creating is where New client posts; switching and rotating where a row's actions post.
const creating = "/clients/create"

func switching(id, key string) string { return "/clients/" + url.PathEscape(id) + "/" + key }

func rotating(id string) string { return "/clients/" + url.PathEscape(id) + "/rotate-secret" }

// clientsScene is an organisation, and an operator with scopes signed in to the console.
type clientsScene struct {
	m        *sql.DB
	org      string
	engine   *spiketest.Engine
	operator spiketest.Person
	client   *laraveltest.Client
}

func newClientsScene(t *testing.T, env map[string]string, scopes ...string) clientsScene {
	t.Helper()
	s := clientsScene{m: spiketest.Maintenance(t)}
	s.org = spiketest.PlantOrganisation(t, s.m)
	s.engine = spiketest.NewEngine(t)
	s.engine.Writable(s.m)
	s.operator = admit(s.engine, s.org, scopes...)
	s.client = console(t, s.engine, env)
	if env["SESSION_DRIVER"] == "database" {
		s.client.Command("migrate").AssertSuccessful()
	}
	signIn(t, s.client, s.engine, s.operator.ID).AssertOK()
	return s
}

// registration is the New client modal the page offers, filled in.
func registration(t *testing.T, page *webtest.Response, id, name, uris, secret string, public bool) url.Values {
	t.Helper()
	form := confirmation(t, page, creating)
	form.Set("client_id", id)
	form.Set("display_name", name)
	form.Set("redirect_uris", uris)
	form.Set("secret", secret)
	if public {
		form.Set("public", "1")
	}
	return form
}

// registered is the client as the engine keeps it: its type, display name, whether it is
// enabled, what it keeps of its secret, and its redirect URIs in order.
type registered struct {
	kind, name, hash string
	enabled          bool
	uris             []string
}

func stored(t *testing.T, m *sql.DB, id string) (registered, bool) {
	t.Helper()
	var c registered
	var hash sql.NullString
	err := m.QueryRow(`select client_type, display_name, enabled, client_secret_hash from core.clients where client_id = $1`, id).
		Scan(&c.kind, &c.name, &c.enabled, &hash)
	if err == sql.ErrNoRows {
		return c, false
	}
	if err != nil {
		t.Fatal(err)
	}
	c.hash = hash.String
	rows, err := m.Query(`select redirect_uri from core.client_redirect_uris where client_id = $1 order by redirect_uri`, id)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			t.Fatal(err)
		}
		c.uris = append(c.uris, u)
	}
	return c, true
}

var shownSecret = regexp.MustCompile(`<code class="secret" dir="ltr">([^<]*)</code>`)

// secretOn is the secret the page shows, which it must show.
func secretOn(t *testing.T, page *webtest.Response) string {
	t.Helper()
	m := shownSecret.FindStringSubmatch(page.Body)
	if m == nil || m[1] == "" {
		t.Fatalf("the page shows no secret:\n%s", page.Body)
	}
	return html.UnescapeString(m[1])
}

// sent is what the n-th write sent the engine, read as JSON.
func sent(t *testing.T, e *spiketest.Engine, n int) map[string]any {
	t.Helper()
	bodies := e.Sent()
	if n >= len(bodies) {
		t.Fatalf("the engine was sent %d writes, want a %dth", len(bodies), n+1)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(bodies[n]), &body); err != nil {
		t.Fatalf("write %d sent %q: %v", n, bodies[n], err)
	}
	return body
}

// sessionPayload is the stored session id, decoded, as the console keeps it.
func sessionPayload(t *testing.T, m *sql.DB, id string) string {
	t.Helper()
	var payload string
	if err := m.QueryRow(`select payload from admin.`+bootstrap.SessionTable+` where id = $1`, id).Scan(&payload); err != nil {
		t.Fatalf("the session is not in admin.%s: %v", bootstrap.SessionTable, err)
	}
	if decoded, err := base64.StdEncoding.DecodeString(payload); err == nil {
		return string(decoded)
	}
	return payload
}

// age makes the client older by days, so the list's order, newest first, is known.
func age(t *testing.T, m *sql.DB, id string, days int) {
	t.Helper()
	if _, err := m.Exec(`update core.clients set created_at = now() - make_interval(days => $2) where client_id = $1`, id, days); err != nil {
		t.Fatal(err)
	}
}

// The list is EngineClientsTable's: the client id over its name, its type as a coloured
// badge, enabled, PKCE, the redirect URIs (the first, and the rest on request), whether it
// can be told of a sign-out, and the algorithm and token lifetime when every column is
// shown; newest first, ordered by client id on request, searched in the client id, with its
// four filters; the organisation's own clients only, and no action for a reader.
func TestClientsShowsWhatThePHPScreenShows(t *testing.T) {
	s := newClientsScene(t, nil, lists.ClientsRead)
	other := spiketest.PlantOrganisation(t, s.m)
	theirs := spiketest.PlantClient(t, s.m, other, spiketest.Client{Name: "Their app"})
	web := spiketest.PlantClient(t, s.m, s.org, spiketest.Client{
		Name: "Web app", LogoutURI: "https://web.test/logout", IDTokenAlg: "RS256", AccessTokenTTL: 900,
		RedirectURIs: []string{"https://web.test/a", "https://web.test/b", "https://web.test/c"},
	})
	mobile := spiketest.PlantClient(t, s.m, s.org, spiketest.Client{
		Name: "Mobile app", Public: true, Disabled: true, RedirectURIs: []string{"com.example.app:/cb"},
	})
	age(t, s.m, web, 2)
	age(t, s.m, mobile, 1)

	page := s.client.Get("/clients").AssertOK().
		AssertSeeInOrder("<h1>", "Clients", "</h1>").
		AssertSeeInOrder("<th", "Client id", "Client type", "Enabled", "PKCE", "Redirect URIs", "Logout").
		AssertDontSee(`<th scope="col">Alg</th>`).AssertDontSee("AT TTL").AssertDontSee(theirs).
		// Newest first: the mobile app, then the web app.
		AssertSeeInOrder("<td", "<bdi>"+mobile+"</bdi>", `<span class="sub"><bdi>Mobile app</bdi></span>`,
			`<span class="badge info"><bdi>public</bdi></span>`,
			`title="Disabled -- rejected on the next request, not the next cache refresh"`, `<span class="faint">No</span>`,
			`<td>`, "Yes",
			`<span class="badge"><bdi>com.example.app:/cb</bdi></span>`,
			`title="No back-channel logout endpoint: this client cannot be told its user signed out"`,
			"<bdi>"+web+"</bdi>", `<span class="sub"><bdi>Web app</bdi></span>`,
			`<span class="badge ok"><bdi>confidential</bdi></span>`, `title="Enabled"`, "Yes",
			`<span class="badge"><bdi>https://web.test/a</bdi></span>`,
			`<details class="more"><summary><span class="to-open">Show 2 more</span><span class="to-close">Show 2 less</span></summary>`,
			`<span class="badge"><bdi>https://web.test/b</bdi></span>`, `<span class="badge"><bdi>https://web.test/c</bdi></span>`, `</details>`).
		AssertDontSee("com.example.app:/cb</bdi></span> <details")
	// A reader is offered nothing to change.
	page.AssertDontSee("New client").AssertDontSee(">Disable<").AssertDontSee(">Enable<").AssertDontSee("Rotate secret").
		AssertDontSee("Actions")

	s.client.Get("/clients?columns=all").AssertOK().
		AssertSeeInOrder("<th", "Logout", "Alg", "AT TTL").
		AssertSeeInOrder("<td", "<bdi>"+mobile+"</bdi>", "<bdi>ES256</bdi>", "<bdi>300s</bdi>",
			"<bdi>"+web+"</bdi>", "<bdi>RS256</bdi>", "<bdi>900s</bdi>")
	// By client id, on request, either way.
	first, second := web, mobile
	if mobile < web {
		first, second = mobile, web
	}
	s.client.Get("/clients?sort=0").AssertOK().AssertSeeInOrder("<td", "<bdi>"+first+"</bdi>", "<bdi>"+second+"</bdi>")
	s.client.Get("/clients?sort=0&direction=desc").AssertOK().AssertSeeInOrder("<td", "<bdi>"+second+"</bdi>", "<bdi>"+first+"</bdi>")
	// Searched in the client id, not the name.
	s.client.Get("/clients?q=" + url.QueryEscape(web[len(web)-8:])).AssertOK().AssertSee(web).AssertDontSee(mobile)
	s.client.Get("/clients?q=Mobile").AssertOK().AssertSee("<h2>No clients in scope</h2>")
	// The filters.
	s.client.Get("/clients?client_type=public").AssertOK().AssertSee(mobile).AssertDontSee(web)
	s.client.Get("/clients?client_type=confidential").AssertOK().AssertSee(web).AssertDontSee(mobile)
	s.client.Get("/clients?disabled=1").AssertOK().AssertSee(mobile).AssertDontSee(web)
	s.client.Get("/clients?no_logout=1").AssertOK().AssertSee(mobile).AssertDontSee(web)
	// The database refuses a public client without PKCE (0137_public_client_pkce), so the
	// filter finds none; it is there because the PHP screen has it.
	s.client.Get("/clients?no_pkce=1").AssertOK().AssertSee("<h2>No clients in scope</h2>").
		AssertSee(esc("Rows are scoped to your organisation by row-level security. An empty table means no organisation context, not an empty registry."))
}

// Each on/off filter lists only the clients it names, among four that tell them apart, as
// TableFiltersTest.php holds the PHP screen's.
func TestEachClientFilterListsOnlyTheClientsItNames(t *testing.T) {
	s := newClientsScene(t, nil, lists.ClientsRead)
	endpoint := "https://rp.example.test/logout"
	well := spiketest.PlantClient(t, s.m, s.org, spiketest.Client{Name: "Well", LogoutURI: endpoint})
	disabled := spiketest.PlantClient(t, s.m, s.org, spiketest.Client{Name: "Disabled", Disabled: true, LogoutURI: endpoint})
	public := spiketest.PlantClient(t, s.m, s.org, spiketest.Client{Name: "Public", Public: true, LogoutURI: endpoint})
	unreachable := spiketest.PlantClient(t, s.m, s.org, spiketest.Client{Name: "Unreachable"})
	all := []string{well, disabled, public, unreachable}

	page := s.client.Get("/clients").AssertOK()
	for _, id := range all {
		page.AssertSee(id)
	}
	for filter, shown := range map[string][]string{"disabled": {disabled}, "no_pkce": {}, "no_logout": {unreachable}} {
		page := s.client.Get("/clients?" + filter + "=1").AssertOK()
		for _, id := range all {
			if slices.Contains(shown, id) {
				page.AssertSee(id)
			} else {
				page.AssertDontSee(id)
			}
		}
		if len(shown) == 0 {
			page.AssertSee("<h2>No clients in scope</h2>")
		}
	}
}

// The journey: an operator registers an application, is shown its secret on the page that
// answers, once, kept by nothing (the session is in the database here, as in production),
// and a second send of the same form is refused rather than registering it twice. The
// organisation is the operator's, the redirect URIs are one per line, a blank name is the
// client id, and a blank secret is not sent.
func TestAnOperatorRegistersAClientAndIsShownItsSecretOnce(t *testing.T) {
	s := newClientsScene(t, map[string]string{"SESSION_DRIVER": "database"}, lists.ClientsRead, lists.ClientsWrite)
	at := version(t, s.m)

	page := s.client.Get("/clients").AssertOK().
		AssertSee("<h2>No clients in scope</h2>").
		AssertSee(`<button type="button" class="btn" popovertarget="head-create">New client</button>`).
		AssertSeeInOrder(`<div class="confirm" id="head-create"`, "New client",
			`<label for="head-create-client_id">Client id<span class="req" aria-hidden="true">*</span></label>`,
			`<input class="field" type="text" name="client_id" id="head-create-client_id" required autocomplete="off" aria-describedby="head-create-client_id-help">`,
			`What the application sends as client_id. Settable verbatim, so an imported app keeps its own.`,
			`<label for="head-create-display_name">Display name</label>`,
			`<input class="field" type="text" name="display_name" id="head-create-display_name" autocomplete="off">`,
			`<label class="check" for="head-create-public"><input type="checkbox" name="public" id="head-create-public" value="1" aria-describedby="head-create-public-help"> Public client (mobile or SPA)</label>`,
			`Public clients authenticate with PKCE and get no secret: a secret in a distributable binary is not a secret.`,
			`<label for="head-create-redirect_uris">Redirect URIs (one per line)<span class="req" aria-hidden="true">*</span></label>`,
			`<textarea class="field" name="redirect_uris" id="head-create-redirect_uris" rows="3" required aria-describedby="head-create-redirect_uris-help"></textarea>`,
			`Matched EXACTLY. No wildcards, no trailing-slash tolerance.`,
			`<label for="head-create-secret">Existing secret (optional)</label>`,
			`<input class="field" type="password" name="secret" id="head-create-secret" autocomplete="new-password" dir="ltr" aria-describedby="head-create-secret-help">`,
			`Only when migrating an app that already has one. Leave blank to generate.`,
			`<button type="submit" class="btn">Submit</button>`)

	id := "console-go-new-" + spiketest.NewID()[:8]
	form := registration(t, page, id, "", "  https://app.test/cb \r\n\r\n http://localhost:8080/cb  \n", "", false)
	// Whatever the form says of the organisation, the operator's is the one named.
	form.Set("org_id", spiketest.PlantOrganisation(t, s.m))
	shown := s.client.WithoutRedirects().Post(creating, form).AssertOK().
		AssertHeader("Cache-Control", "no-store").
		AssertSee(`<div class="notice ok" role="status">`).AssertSee("<strong>Client created</strong>").
		AssertSee(esc(kit.MsgSecret)).
		// The list as the operator left it, with the client in it, under the secret.
		AssertSeeInOrder("Client created", "<h1>", "<td", "<bdi>"+id+"</bdi>", `<span class="sub"><bdi>`+id+`</bdi></span>`)
	secret := secretOn(t, shown)

	c, ok := stored(t, s.m, id)
	if !ok || c.kind != "confidential" || c.name != id || !c.enabled ||
		!slices.Equal(c.uris, []string{"http://localhost:8080/cb", "https://app.test/cb"}) {
		t.Fatalf("the engine holds %+v (%v), want a confidential client named by its id with the two URIs", c, ok)
	}
	if c.hash != spiketest.SecretHash(secret) {
		t.Fatal("the secret shown is not the one the engine holds")
	}
	body := sent(t, s.engine, 0)
	if body["org_id"] != s.org || body["client_id"] != id || body["display_name"] != id || body["public"] != false {
		t.Errorf("the engine was sent %v, want the operator's organisation, the id as the name, and not public", body)
	}
	if uris, _ := body["redirect_uris"].([]any); len(uris) != 2 || uris[0] != "https://app.test/cb" || uris[1] != "http://localhost:8080/cb" {
		t.Errorf("the engine was sent the redirect URIs %v, want the two lines, trimmed, in order", body["redirect_uris"])
	}
	if _, ok := body["secret"]; ok {
		t.Errorf("a blank secret was sent: %v", body)
	}
	w := s.engine.Writes()
	if len(w) != 1 || w[0].Method != "POST" || w[0].Path != "/admin/clients" || w[0].IfMatch != `"`+strconv.FormatInt(at, 10)+`"` ||
		w[0].Status != 201 || w[0].Operator != "signari-user:"+s.operator.ID {
		t.Fatalf("the engine was asked %+v, want one POST as the operator, held to version %d", w, at)
	}

	// Nothing keeps it: not the session, and not the list the operator goes on to.
	if payload := sessionPayload(t, s.m, shown.Request.Session().ID()); strings.Contains(payload, secret) {
		t.Fatal("the secret is in the stored session")
	}
	s.client.Get("/clients").AssertOK().AssertSee(id).AssertDontSee(secret).AssertDontSee(esc(kit.MsgSecret))

	// Sending the same form again, as a reload does, is refused: its version has moved.
	s.client.Post(creating, form).AssertRedirect("/clients").AssertOK().
		AssertSee(`<div class="notice bad" role="alert">`).AssertSee("<strong>Client not created</strong>").
		AssertSee("it moved from version " + strconv.FormatInt(at, 10) + " to " + strconv.FormatInt(at+1, 10)).
		AssertDontSee(secret)
	if w := s.engine.Writes(); len(w) != 2 || w[1].Status != 412 {
		t.Fatalf("the engine was asked %+v, want the second refused with 412", w)
	}
}

// An application moving from another provider keeps the secret it has: the engine is sent
// it and keeps it, and it is shown back once. A public client is given none, so the
// operator goes back to the list, told it is done.
func TestAClientKeepsTheSecretItBringsAndAPublicOneHasNone(t *testing.T) {
	s := newClientsScene(t, nil, lists.ClientsRead, lists.ClientsWrite)

	imported, brought := "console-go-imported-"+spiketest.NewID()[:8], "brought-"+spiketest.NewID()
	page := s.client.Get("/clients").AssertOK()
	shown := s.client.WithoutRedirects().Post(creating, registration(t, page, imported, "Imported app", "https://imported.test/cb", brought, false)).
		AssertOK().AssertHeader("Cache-Control", "no-store").AssertSee("<strong>Client created</strong>")
	if got := secretOn(t, shown); got != brought {
		t.Fatalf("the page shows the secret %q, want the one brought", got)
	}
	if c, _ := stored(t, s.m, imported); c.hash != spiketest.SecretHash(brought) || c.name != "Imported app" {
		t.Fatalf("the engine holds %+v, want the secret brought and the name typed", c)
	}
	if body := sent(t, s.engine, 0); body["secret"] != brought {
		t.Errorf("the engine was sent %v, want the secret brought", body)
	}

	public := "console-go-public-" + spiketest.NewID()[:8]
	page = s.client.Get("/clients").AssertOK()
	s.client.Post(creating, registration(t, page, public, "Phone app", "com.example.phone:/cb", "", true)).
		AssertRedirect("/clients").AssertOK().
		AssertSee(`<div class="notice ok" role="status">`).AssertSee("<strong>Client created</strong>").
		AssertDontSee(esc(kit.MsgSecret)).AssertDontSee(`class="secret"`)
	if c, _ := stored(t, s.m, public); c.kind != "public" || c.hash != "" {
		t.Fatalf("the engine holds %+v, want a public client with no secret", c)
	}
	if body := sent(t, s.engine, 1); body["public"] != true {
		t.Errorf("the engine was sent %v, want a public client", body)
	}
}

// What the engine will not register is refused in its words, under "Client not created":
// a client id shaped like a person's subject, a redirect URI it would never match or would
// send a code over plain http to, and a client id already taken. Nothing is stored.
func TestTheEngineSaysWhyAClientCannotBeRegistered(t *testing.T) {
	s := newClientsScene(t, nil, lists.ClientsRead, lists.ClientsWrite)
	taken := spiketest.PlantClient(t, s.m, s.org, spiketest.Client{Name: "Taken", RedirectURIs: []string{"https://taken.test/cb"}})
	at := version(t, s.m)
	uuidID := spiketest.NewID()
	page := s.client.Get("/clients").AssertOK()
	for _, c := range []struct{ id, uris, says string }{
		{uuidID, "https://app.test/cb", `"` + uuidID + `" is shaped like a UUID, and a user's subject identifier is a UUID.`},
		{"console-go-wild", "https://*.app.test/cb", `"https://*.app.test/cb" contains a wildcard; redirect URIs are compared by exact string match`},
		{"console-go-plain", "http://app.test/cb", `"http://app.test/cb" uses http on a non-loopback host`},
		{"console-go-relative", "/cb", `"/cb" must be an absolute URI`},
		{taken, "https://app.test/cb", "a client with that id already exists"},
	} {
		s.client.Post(creating, registration(t, page, c.id, "", c.uris, "", false)).AssertRedirect("/clients").AssertOK().
			AssertSee(`<div class="notice bad" role="alert">`).AssertSee("<strong>Client not created</strong>").AssertSee(esc(c.says))
		if c.id != taken {
			if _, ok := stored(t, s.m, c.id); ok {
				t.Errorf("%s was registered", c.id)
			}
		}
	}
	if c, _ := stored(t, s.m, taken); c.name != "Taken" || !slices.Equal(c.uris, []string{"https://taken.test/cb"}) {
		t.Errorf("the client already there is now %+v", c)
	}
	if v := version(t, s.m); v != at {
		t.Errorf("the version moved from %d to %d", at, v)
	}
}

// An engine that fails after the request reached it may have registered the client all the
// same, so the operator is not told it was not: the heading says the engine did not confirm
// it, as it does for any write, rather than "Client not created".
func TestAClientTheEngineDidNotConfirmIsNotSaidToBeRefused(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	e := spiketest.NewEngine(t) // not Writable: every write fails, 503
	operator := admit(e, org, lists.ClientsRead, lists.ClientsWrite)
	client := console(t, e, nil)
	signIn(t, client, e, operator.ID).AssertOK()
	page := client.Get("/clients").AssertOK()
	client.Post(creating, registration(t, page, "console-go-unconfirmed", "", "https://app.test/cb", "", false)).
		AssertRedirect("/clients").AssertOK().
		AssertSee(`<div class="notice bad" role="alert">`).AssertSee("<strong>" + esc(engine.MsgUnconfirmed) + "</strong>").
		AssertDontSee("Client not created").AssertDontSee(`class="secret"`)
	if w := e.Writes(); len(w) != 1 || w[0].Status != 503 {
		t.Fatalf("the engine was asked %+v, want one write it failed", w)
	}
}

// What the operator typed is checked before the engine is asked, as Filament's rules check
// it: a client id and a redirect URI are required; the name and the secret are not.
func TestWhatWasTypedIntoANewClientIsChecked(t *testing.T) {
	s := newClientsScene(t, nil, lists.ClientsRead, lists.ClientsWrite)
	page := s.client.Get("/clients").AssertOK()
	for _, c := range []struct{ id, uris, says string }{
		{"  ", "https://app.test/cb", "The client id field is required."},
		{"console-go-typed", " \r\n \n", "The redirect URIs (one per line) field is required."},
	} {
		s.client.Post(creating, registration(t, page, c.id, "", c.uris, "", false)).AssertRedirect("/clients").AssertOK().
			AssertSee("<strong>Nothing was changed</strong>").AssertSee(c.says)
	}
	if w := s.engine.Writes(); len(w) != 0 {
		t.Fatalf("the engine was asked %+v, want nothing", w)
	}
}

// The journey of the emergency stop: Disable on an enabled client, red, saying what it does
// and naming the client; back on the list, told the version it took; then Enable, green, on
// the client now disabled. Each was sent to the engine as the state it sets, as the
// operator, held to the version its page was shown at.
func TestAnOperatorDisablesAClientAndEnablesItAgain(t *testing.T) {
	s := newClientsScene(t, nil, lists.ClientsRead, lists.ClientsWrite)
	id := spiketest.PlantClient(t, s.m, s.org, spiketest.Client{Name: "Web app", RedirectURIs: []string{"https://web.test/cb"}})
	at := version(t, s.m)

	page := s.client.Get("/clients?q=" + url.QueryEscape(id)).AssertOK().
		AssertSee(`<button type="button" class="act bad" popovertarget="act-0-disable">Disable</button>`).
		AssertSee(`<h2 id="act-0-disable-h">Disable <bdi>` + id + `</bdi></h2>`).
		AssertSee("<p>Every authorization and token request from this client starts failing on the next request. Sessions already issued are not revoked.</p>").
		AssertSee(`<button type="submit" class="btn btn-bad">Confirm</button>`).
		AssertDontSee("Are you sure you would like to do this?").AssertDontSee(">Enable<")
	s.client.Post(switching(id, "disable"), confirmation(t, page, switching(id, "disable"))).
		AssertRedirect("/clients?q=" + url.QueryEscape(id)).AssertOK().
		AssertSee(`<div class="notice ok" role="status">`).AssertSee("<strong>Client disabled</strong>").
		AssertSee("<p>Engine config version is now " + strconv.FormatInt(at+1, 10) + ".</p>")
	if c, _ := stored(t, s.m, id); c.enabled {
		t.Fatal("the client is still enabled")
	}

	page = s.client.Get("/clients").AssertOK().
		AssertSee(`<button type="button" class="act ok" popovertarget="act-0-enable">Enable</button>`).
		AssertSee(`<h2 id="act-0-enable-h">Enable <bdi>` + id + `</bdi></h2>`).
		AssertSee("<p>This client can request authorization and tokens again from the next request.</p>").
		AssertSee(`<button type="submit" class="btn btn-ok">Confirm</button>`).AssertDontSee(">Disable<")
	s.client.Post(switching(id, "enable"), confirmation(t, page, switching(id, "enable"))).AssertRedirect("/clients").AssertOK().
		AssertSee("<strong>Client enabled</strong>").AssertSee("<p>Engine config version is now " + strconv.FormatInt(at+2, 10) + ".</p>")
	if c, _ := stored(t, s.m, id); !c.enabled {
		t.Fatal("the client is still disabled")
	}

	path := "/admin/clients/" + id
	operator := "signari-user:" + s.operator.ID
	want := []spiketest.Write{
		{Method: "PATCH", Path: path, IfMatch: `"` + strconv.FormatInt(at, 10) + `"`, Operator: operator, Person: s.operator.ID, Status: 200},
		{Method: "PATCH", Path: path, IfMatch: `"` + strconv.FormatInt(at+1, 10) + `"`, Operator: operator, Person: s.operator.ID, Status: 200},
	}
	writes := s.engine.Writes()
	if !slices.Equal(writes, want) {
		t.Fatalf("the engine was asked %+v, want %+v", writes, want)
	}
	for i, enabled := range []bool{false, true} {
		if body := sent(t, s.engine, i); len(body) != 1 || body["enabled"] != enabled {
			t.Errorf("write %d sent %v, want enabled %v alone", i, body, enabled)
		}
	}
}

// A confirmation opened before somebody else's change cannot undo it: Disable confirmed
// after somebody else disabled the client does not apply to it any more, and is not sent;
// one confirmed after any other change is refused by the engine. Nothing is written.
func TestAStaleClientFormIsRefused(t *testing.T) {
	s := newClientsScene(t, nil, lists.ClientsRead, lists.ClientsWrite)
	id := spiketest.PlantClient(t, s.m, s.org, spiketest.Client{Name: "Web app"})
	page := s.client.Get("/clients").AssertOK()
	disable, rotate := confirmation(t, page, switching(id, "disable")), confirmation(t, page, rotating(id))
	at := version(t, s.m)

	if _, err := s.m.Exec(`update core.config_version set version = version + 1, bumped_at = now() where id = true`); err != nil {
		t.Fatal(err)
	}
	moved := "it moved from version " + strconv.FormatInt(at, 10) + " to " + strconv.FormatInt(at+1, 10)
	s.client.Post(switching(id, "disable"), disable).AssertRedirect("/clients").AssertOK().
		AssertSee("<strong>Nothing was changed</strong>").AssertSee(moved)
	s.client.Post(rotating(id), rotate).AssertRedirect("/clients").AssertOK().
		AssertSee("<strong>Nothing was rotated</strong>").AssertSee(moved).AssertDontSee(`class="secret"`)
	if c, _ := stored(t, s.m, id); !c.enabled || c.hash != spiketest.SecretHash("planted") {
		t.Fatalf("a stale form changed the client: %+v", c)
	}
	if w := s.engine.Writes(); len(w) != 2 || w[0].Status != 412 || w[1].Status != 412 {
		t.Fatalf("the engine was asked %+v, want two writes it refused with 412", w)
	}

	// Somebody else disables it; the operator's Disable, and their Enable from that old page
	// were it offered, no longer apply.
	if _, err := s.m.Exec(`update core.clients set enabled = false where client_id = $1`, id); err != nil {
		t.Fatal(err)
	}
	s.client.Post(switching(id, "disable"), disable).AssertRedirect("/clients").AssertOK().
		AssertSee("<strong>Nothing was changed</strong>").AssertSee(kit.MsgGone)
	if w := s.engine.Writes(); len(w) != 2 {
		t.Fatalf("the engine was asked %+v, want nothing more", w)
	}
}

// The journey of admin/tests/Feature/ConditionalWriteTest.php's operators, through two
// consoles: the second disables one client while the first has the list open; the first's
// Disable of another client from that list is refused, saying both versions and that
// nothing was written; from the list the refusal comes back to, the same Disable goes
// through. Each write names the operator who made it.
func TestTwoOperatorsWriteInTurnAndAStaleFormGoesThroughOnceReloaded(t *testing.T) {
	s := newClientsScene(t, nil, lists.ClientsRead, lists.ClientsWrite)
	web := spiketest.PlantClient(t, s.m, s.org, spiketest.Client{Name: "Web app"})
	mobile := spiketest.PlantClient(t, s.m, s.org, spiketest.Client{Name: "Mobile app"})
	colleague := admit(s.engine, s.org, lists.ClientsRead, lists.ClientsWrite)
	theirs := console(t, s.engine, nil)
	signIn(t, theirs, s.engine, colleague.ID).AssertOK()
	at := version(t, s.m)

	stale := confirmation(t, s.client.Get("/clients").AssertOK(), switching(web, "disable"))
	theirPage := theirs.Get("/clients").AssertOK()
	theirs.Post(switching(mobile, "disable"), confirmation(t, theirPage, switching(mobile, "disable"))).
		AssertRedirect("/clients").AssertOK().AssertSee("<strong>Client disabled</strong>")

	refused := s.client.Post(switching(web, "disable"), stale).AssertRedirect("/clients").AssertOK().
		AssertSee("<strong>Nothing was changed</strong>").
		AssertSee("it moved from version " + strconv.FormatInt(at, 10) + " to " + strconv.FormatInt(at+1, 10) + "). Nothing was written.")
	if c, _ := stored(t, s.m, web); !c.enabled {
		t.Fatal("the stale Disable disabled the client")
	}
	s.client.Post(switching(web, "disable"), confirmation(t, refused, switching(web, "disable"))).
		AssertRedirect("/clients").AssertOK().AssertSee("<strong>Client disabled</strong>")
	if c, _ := stored(t, s.m, web); c.enabled {
		t.Fatal("the Disable from the reloaded list did not disable the client")
	}

	mine, colleagues := "signari-user:"+s.operator.ID, "signari-user:"+colleague.ID
	want := []spiketest.Write{
		{Method: "PATCH", Path: "/admin/clients/" + mobile, IfMatch: heldTo(at), Operator: colleagues, Person: colleague.ID, Status: 200},
		{Method: "PATCH", Path: "/admin/clients/" + web, IfMatch: heldTo(at), Operator: mine, Person: s.operator.ID, Status: 412},
		{Method: "PATCH", Path: "/admin/clients/" + web, IfMatch: heldTo(at + 1), Operator: mine, Person: s.operator.ID, Status: 200},
	}
	if w := s.engine.Writes(); !slices.Equal(w, want) {
		t.Fatalf("the engine was asked %+v, want %+v", w, want)
	}
}

// A Disable or an Enable the engine does not confirm, an error of its own or no answer at
// all, is said to be unconfirmed rather than refused, since it may have arrived; the list
// the operator comes back to shows the client as it is, here unchanged.
func TestASwitchTheEngineDoesNotConfirmLeavesTheClientAsItWas(t *testing.T) {
	s := newClientsScene(t, nil, lists.ClientsRead, lists.ClientsWrite)
	id := spiketest.PlantClient(t, s.m, s.org, spiketest.Client{Name: "Web app"})
	off := spiketest.PlantClient(t, s.m, s.org, spiketest.Client{Name: "Old app", Disabled: true})
	for _, c := range []struct {
		name, says string
		status     int
	}{
		{"an error", "The engine Admin API answered 500 (server_error).", 500},
		{"no answer", engine.MsgUnreachable, 0},
	} {
		s.engine.Refuse("PATCH", "/admin/clients/"+id, c.status, map[string]string{"error": "server_error"})
		s.engine.Refuse("PATCH", "/admin/clients/"+off, c.status, map[string]string{"error": "server_error"})
		for _, sw := range []struct{ id, key string }{{id, "disable"}, {off, "enable"}} {
			page := s.client.Get("/clients").AssertOK()
			s.client.Post(switching(sw.id, sw.key), confirmation(t, page, switching(sw.id, sw.key))).
				AssertRedirect("/clients").AssertOK().
				AssertSee(`<div class="notice bad" role="alert">`).AssertSee("<strong>" + esc(engine.MsgUnconfirmed) + "</strong>").
				AssertSee(esc(c.says)).AssertDontSee("Client disabled").AssertDontSee("Client enabled")
		}
		if on, _ := stored(t, s.m, id); !on.enabled {
			t.Fatalf("%s: the client was disabled", c.name)
		}
		if was, _ := stored(t, s.m, off); was.enabled {
			t.Fatalf("%s: the disabled client was enabled", c.name)
		}
	}
}

// The journey of a leaked secret: Rotate secret, orange, on a confidential client, saying
// the old one stops at once; the new one is shown on the page that answers, kept by nothing,
// and it is the one the engine now holds. A public client has no secret, so is offered
// nothing, and a rotation posted for it all the same is not sent.
func TestAnOperatorRotatesAClientsSecret(t *testing.T) {
	s := newClientsScene(t, nil, lists.ClientsRead, lists.ClientsWrite)
	id := spiketest.PlantClient(t, s.m, s.org, spiketest.Client{Name: "Web app"})
	phone := spiketest.PlantClient(t, s.m, s.org, spiketest.Client{Name: "Phone app", Public: true})
	age(t, s.m, phone, 1)
	at := version(t, s.m)

	page := s.client.Get("/clients").AssertOK().
		AssertSee(`<button type="button" class="act warn" popovertarget="act-0-rotate-secret">Rotate secret</button>`).
		AssertSee(`<h2 id="act-0-rotate-secret-h">Rotate the secret for <bdi>` + id + `</bdi></h2>`).
		AssertSee("<p>The current secret stops working IMMEDIATELY. Any deployment still using it will fail to get tokens until it is updated.</p>").
		AssertSee(`<button type="submit" class="btn btn-warn">Confirm</button>`).
		AssertDontSee(`popovertarget="act-1-rotate-secret"`)
	shown := s.client.WithoutRedirects().Post(rotating(id), confirmation(t, page, rotating(id))).AssertOK().
		AssertHeader("Cache-Control", "no-store").
		AssertSee("<strong>Secret rotated</strong>").AssertSee(esc(kit.MsgSecret))
	secret := secretOn(t, shown)
	if c, _ := stored(t, s.m, id); c.hash != spiketest.SecretHash(secret) || c.hash == spiketest.SecretHash("planted") {
		t.Fatal("the engine does not hold the secret shown")
	}
	s.client.Get("/clients").AssertOK().AssertDontSee(secret)
	w := s.engine.Writes()
	if len(w) != 1 || w[0].Method != "POST" || w[0].Path != rotatingPath(id) || w[0].IfMatch != `"`+strconv.FormatInt(at, 10)+`"` || w[0].Status != 200 {
		t.Fatalf("the engine was asked %+v, want one rotation held to version %d", w, at)
	}

	page = s.client.Get("/clients").AssertOK()
	s.client.Post(rotating(phone), confirmation(t, page, rotating(id))).AssertRedirect("/clients").AssertOK().
		AssertSee("<strong>Nothing was changed</strong>").AssertSee(kit.MsgGone)
	if w := s.engine.Writes(); len(w) != 1 {
		t.Fatalf("the engine was asked %+v, want nothing more", w)
	}
}

func rotatingPath(id string) string { return "/admin/clients/" + id + "/rotate-secret" }

// A client designated for the Admin API is where administrators sign in, so changing it
// needs privileged-users:write as well: an operator without it is refused in the engine's
// words, and the client is as it was.
func TestTheClientAdministratorsSignInThroughNeedsMore(t *testing.T) {
	s := newClientsScene(t, nil, lists.ClientsRead, lists.ClientsWrite)
	id := spiketest.PlantClient(t, s.m, s.org, spiketest.Client{Name: "Admin console", AdminAPI: true})
	page := s.client.Get("/clients").AssertOK()
	says := "this application is where administrators sign in to the Admin API; changing it needs privileged-users:write"
	s.client.Post(switching(id, "disable"), confirmation(t, page, switching(id, "disable"))).AssertRedirect("/clients").AssertOK().
		AssertSee("<strong>Nothing was changed</strong>").AssertSee(says)
	s.client.Post(rotating(id), confirmation(t, page, rotating(id))).AssertRedirect("/clients").AssertOK().
		AssertSee("<strong>Nothing was rotated</strong>").AssertSee(says)
	if c, _ := stored(t, s.m, id); !c.enabled || c.hash != spiketest.SecretHash("planted") {
		t.Fatalf("the client was changed: %+v", c)
	}
	if w := s.engine.Writes(); len(w) != 2 || w[0].Status != 403 || w[1].Status != 403 {
		t.Fatalf("the engine was asked %+v, want two writes it refused with 403", w)
	}
}

// Only an operator who may change clients is offered the actions, and only they can post
// them; one who may change but not read them cannot either.
func TestOnlyAnOperatorWhoMayChangeClientsIsOffered(t *testing.T) {
	for _, scopes := range [][]string{{lists.ClientsRead}, {lists.ClientsWrite}} {
		s := newClientsScene(t, nil, scopes...)
		id := spiketest.PlantClient(t, s.m, s.org, spiketest.Client{Name: "Web app"})
		if scopes[0] == lists.ClientsRead {
			s.client.Get("/clients").AssertOK().AssertSee(id).AssertDontSee("New client").AssertDontSee("Rotate secret").
				AssertDontSee(">Disable<").AssertDontSee("Actions")
		} else {
			s.client.Get("/clients").AssertForbidden()
		}
		form := url.Values{"back": {"/clients"}, "client_id": {"console-go-sneaked"}, "redirect_uris": {"https://app.test/cb"}}
		s.client.WithoutRedirects().Post(creating, form).AssertForbidden()
		s.client.WithoutRedirects().Post(switching(id, "disable"), form).AssertForbidden()
		s.client.WithoutRedirects().Post(rotating(id), form).AssertForbidden()
		if w := s.engine.Writes(); len(w) != 0 {
			t.Fatalf("%v: the engine was asked %+v, want nothing", scopes, w)
		}
		if c, _ := stored(t, s.m, id); !c.enabled {
			t.Fatalf("%v: the client was disabled", scopes)
		}
	}
}

// Another organisation's client is not this operator's: not found, and the engine is not
// asked; nor is a client that is not there.
func TestAnotherOrganisationsClientCannotBeChanged(t *testing.T) {
	s := newClientsScene(t, nil, lists.ClientsRead, lists.ClientsWrite)
	other := spiketest.PlantOrganisation(t, s.m)
	theirs := spiketest.PlantClient(t, s.m, other, spiketest.Client{Name: "Their app"})
	mine := spiketest.PlantClient(t, s.m, s.org, spiketest.Client{Name: "Web app"})
	page := s.client.Get("/clients").AssertOK()
	form := confirmation(t, page, switching(mine, "disable"))
	s.client.Post(switching(theirs, "disable"), form).AssertNotFound()
	s.client.Post(rotating(theirs), form).AssertNotFound()
	s.client.Post(switching("console-go-no-such-client", "disable"), form).AssertNotFound()
	if w := s.engine.Writes(); len(w) != 0 {
		t.Fatalf("the engine was asked %+v, want nothing", w)
	}
	if c, _ := stored(t, s.m, theirs); !c.enabled || c.hash != spiketest.SecretHash("planted") {
		t.Fatalf("another organisation's client was changed: %+v", c)
	}
}

// An operator the engine names no organisation for is told so, as the PHP console tells
// them, and the engine is not asked to register a client in no organisation.
func TestAnOperatorInNoOrganisationCannotRegisterAClient(t *testing.T) {
	m := spiketest.Maintenance(t)
	e := spiketest.NewEngine(t)
	e.Writable(m)
	unplaced := admit(e, "", lists.ClientsRead, lists.ClientsWrite)
	client := console(t, e, nil)
	signIn(t, client, e, unplaced.ID).AssertOK()
	page := client.Get("/clients").AssertOK().AssertSee("<h2>No clients in scope</h2>")
	client.Post(creating, registration(t, page, "console-go-nowhere", "", "https://app.test/cb", "", false)).
		AssertRedirect("/clients").AssertOK().
		AssertSee(`<div class="notice bad" role="alert">`).AssertSee("<strong>You are not assigned to an organisation</strong>")
	if w := e.Writes(); len(w) != 0 {
		t.Fatalf("the engine was asked %+v, want nothing", w)
	}
}

// The screen, its modals and what came of them, in Arabic: a Latin client id set apart in
// a right-to-left heading, the count of redirect URIs in Arabic's form for two, and the
// secret's notice.
func TestClientsInArabic(t *testing.T) {
	s := newClientsScene(t, nil, lists.ClientsRead, lists.ClientsWrite)
	id := spiketest.PlantClient(t, s.m, s.org, spiketest.Client{
		Name: "Web app", RedirectURIs: []string{"https://web.test/a", "https://web.test/b", "https://web.test/c"},
	})
	client := s.client.WithHeader("Accept-Language", "ar")
	ar := func(key string) string {
		t.Helper()
		text, err := locale.Translate("ar", key)
		if err != nil {
			t.Fatal(err)
		}
		return text
	}
	page := client.Get("/clients").AssertOK().AssertSee(`<html lang="ar" dir="rtl">`).
		AssertSee(strings.ReplaceAll(esc(ar("Disable :client")), ":client", "<bdi>"+id+"</bdi>")).
		AssertSee(strings.ReplaceAll(esc(ar("Rotate the secret for :client")), ":client", "<bdi>"+id+"</bdi>")).
		AssertSee("عرض عنصرين إضافيين").AssertSee("عرض أقل بعنصرين").
		AssertSee(`<span class="badge ok"><bdi>` + ar("confidential") + `</bdi></span>`)
	for _, key := range []string{
		"Clients", "Client id", "Client type", "Enabled", "PKCE", "Redirect URIs", "Logout", "New client", "Display name",
		"Public client (mobile or SPA)", "Redirect URIs (one per line)", "Existing secret (optional)", "Disable", "Rotate secret",
		"Every authorization and token request from this client starts failing on the next request. Sessions already issued are not revoked.",
		"Disabled only", "Public clients without PKCE", "No back-channel logout endpoint",
	} {
		page.AssertSee(esc(ar(key)))
	}
	shown := client.WithoutRedirects().Post(rotating(id), confirmation(t, page, rotating(id))).AssertOK().
		AssertSee(ar("Secret rotated")).AssertSee(esc(ar(kit.MsgSecret)))
	secretOn(t, shown)
	page = client.Get("/clients").AssertOK()
	client.Post(switching(id, "disable"), confirmation(t, page, switching(id, "disable"))).AssertOK().
		AssertSee(ar("Client disabled")).
		AssertSee(strings.ReplaceAll(ar("Engine config version is now :version."), ":version", strconv.FormatInt(version(t, s.m), 10)))
	page = client.Get("/clients").AssertOK()
	client.Post(creating, registration(t, page, "  ", "", "https://app.test/cb", "", false)).AssertOK().
		AssertSee(ar(engine.MsgNothingChanged)).AssertSee(strings.ReplaceAll(ar(kit.MsgRequired), ":attribute", ar("Client id")))
}
