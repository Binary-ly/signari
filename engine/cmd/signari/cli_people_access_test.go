package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"signari.dev/engine/internal/adminapi"
)

// Who may administer an organisation, and how: role bindings, admin tokens,
// the Admin API a command can be pointed at instead of the database, and the
// Duo second factor an organisation's people are enrolled in. The helpers
// beside the tests are in cli_instance_test.go and cli_people_test.go.

// peopleField is the value after "label :" on a line of a command's output.
func peopleField(out, label string) string {
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) == 3 && f[0] == label && f[1] == ":" {
			return f[2]
		}
	}
	return ""
}

// peopleBinding is the binding id `role grant` printed.
func peopleBinding(t *testing.T, out string) string {
	t.Helper()
	_, rest, ok := strings.Cut(out, "(binding ")
	id, _, closed := strings.Cut(rest, ")")
	if !ok || !closed || id == "" {
		t.Fatalf("role grant printed %q", out)
	}
	return id
}

// peopleGroup makes a group in the organisation and returns its id.
func peopleGroup(t *testing.T, db *pgx.Conn, org, name string) string {
	t.Helper()
	var id string
	if err := db.QueryRow(context.Background(), `INSERT INTO core.groups (org_id, name, display_name)
		VALUES ($1::uuid, $2, $2) RETURNING id::text`, org, name).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// peopleClient registers a public client in the organisation.
func peopleClient(t *testing.T, db *pgx.Conn, org, clientID string) {
	t.Helper()
	if _, err := db.Exec(context.Background(), `INSERT INTO core.clients (client_id, org_id, display_name, client_type, enabled)
		VALUES ($1, $2::uuid, 'People test app', 'public', true)`, clientID, org); err != nil {
		t.Fatal(err)
	}
}

// peopleAttribute declares an attribute in the organisation.
func peopleAttribute(t *testing.T, db *pgx.Conn, org, name string) {
	t.Helper()
	if _, err := db.Exec(context.Background(), `INSERT INTO core.user_attribute_schema (org_id, name, personal)
		VALUES ($1::uuid, $2, false)`, org, name); err != nil {
		t.Fatal(err)
	}
}

// A role reaches one holder, a person or an application, in the organisation
// it is granted in: everyone there, or for user-manager the members of one
// group. Each binding is held once, listed by its id, and revoked by it.
func TestARoleIsGrantedToOnePersonOrApplicationAndRevokedByItsBinding(t *testing.T) {
	dsn, db := instDB(t)
	ctx := context.Background()
	org, slug := peopleOrg(t, db)
	email := "admin-" + slug + "@example.test"
	person := instPerson(t, db, org, email)
	support := peopleGroup(t, db, org, "support")
	app := slug + "-console"
	peopleClient(t, db, org, app)

	list := []string{"role", "list", "-dsn", dsn, "-org", org}
	instSays(t, list, "no role bindings: the organisation is administered by admin tokens alone")

	grant := []string{"role", "grant", "-dsn", dsn, "-org", org}
	if err := instRefused(t, "role grant needs -org", "role", "grant", "-dsn", dsn, "-role", "auditor",
		"-email", email); exitCode(err) != 2 {
		t.Errorf("a grant without -org exits %d, want 2", exitCode(err))
	}
	instRefused(t, "names exactly one holder", instArgs(grant, "-role", "auditor")...)
	instRefused(t, "names exactly one holder", instArgs(grant, "-role", "auditor", "-email", email, "-client-id", app)...)
	instRefused(t, "nobody in that organisation has the address", instArgs(grant, "-role", "auditor",
		"-email", "nobody-"+slug+"@example.test")...)
	instRefused(t, "no group named absent in that organisation", instArgs(grant, "-role", "user-manager",
		"-email", email, "-group", "absent")...)
	instRefused(t, "no such role", instArgs(grant, "-role", "superuser", "-email", email)...)
	instRefused(t, "only the user-manager role is narrowed to a group", instArgs(grant, "-role", "auditor",
		"-email", email, "-group", "support")...)
	instRefused(t, "is not in the binding's organisation", instArgs(grant, "-role", "app-manager",
		"-client-id", slug+"-absent")...)

	auditor := peopleBinding(t, instSays(t, instArgs(grant, "-role", "auditor", "-email", email),
		"granted auditor (binding ", "reaching everyone in the organisation", "from the holder's next request"))
	instRefused(t, "that binding exists already", instArgs(grant, "-role", "auditor", "-email", email)...)
	delegated := peopleBinding(t, instSays(t, instArgs(grant, "-role", "user-manager", "-email", email,
		"-group", "support"), "reaching the members of support"))
	appBinding := peopleBinding(t, instSays(t, instArgs(grant, "-role", "app-manager", "-client-id", app)))

	instSays(t, list, auditor+"  auditor", "user "+person, delegated+"  user-manager", "  over group "+support,
		appBinding+"  app-manager", "client "+app)
	out := instSays(t, instArgs(list, "-o", "json"))
	var listed []struct {
		ID     string `json:"id"`
		Role   string `json:"role"`
		User   string `json:"user_id"`
		Client string `json:"client_id"`
		Group  string `json:"group_id"`
	}
	if err := json.Unmarshal([]byte(out), &listed); err != nil || len(listed) != 3 {
		t.Fatalf("role list -o json: %d bindings (%v)\n%s", len(listed), err, out)
	}
	for _, b := range listed {
		if b.ID == delegated && (b.User != person || b.Group != support || b.Client != "") {
			t.Errorf("the delegated binding is listed as %+v", b)
		}
	}
	instRefused(t, "role list needs -org", "role", "list", "-dsn", dsn)

	revoke := []string{"role", "revoke", "-dsn", dsn, "-org", org}
	instRefused(t, "role revoke needs -org and -binding", revoke...)
	instRefused(t, "no such role binding", instArgs(revoke, "-binding", instNobody(t, db))...)
	instSays(t, instArgs(revoke, "-binding", auditor), "revoked auditor from "+person+".")
	instRefused(t, "no such role binding", instArgs(revoke, "-binding", auditor)...)
	instSays(t, instArgs(revoke, "-binding", appBinding), "revoked app-manager from "+app+".")
	var left int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM core.admin_role_bindings WHERE org_id = $1::uuid`, org).
		Scan(&left); err != nil || left != 1 {
		t.Errorf("%d bindings left (%v), want the delegated one", left, err)
	}

	// The organisation's trail says who was given and who lost which role, as it does
	// for a grant through the Admin API, and the command leaves no second record.
	rows, err := db.Query(ctx, `SELECT event_type, COALESCE(subject_id::text, ''), COALESCE(client_id, ''),
		detail->>'binding_id', detail->>'role', COALESCE(detail->>'group_id', ''), detail->>'via'
		FROM core.audit_events WHERE org_id = $1::uuid AND event_type IN ('admin.role_granted', 'admin.role_revoked')
		ORDER BY id`, org)
	if err != nil {
		t.Fatal(err)
	}
	var trail []string
	for rows.Next() {
		var typ, subject, client, binding, role, group, via string
		if err := rows.Scan(&typ, &subject, &client, &binding, &role, &group, &via); err != nil {
			t.Fatal(err)
		}
		trail = append(trail, strings.Join([]string{typ, subject, client, binding, role, group, via}, " "))
	}
	rows.Close()
	want := []string{
		strings.Join([]string{"admin.role_granted", person, "", auditor, "auditor", "", "cli"}, " "),
		strings.Join([]string{"admin.role_granted", person, "", delegated, "user-manager", support, "cli"}, " "),
		strings.Join([]string{"admin.role_granted", "", app, appBinding, "app-manager", "", "cli"}, " "),
		strings.Join([]string{"admin.role_revoked", person, "", auditor, "auditor", "", "cli"}, " "),
		strings.Join([]string{"admin.role_revoked", "", app, appBinding, "app-manager", "", "cli"}, " "),
	}
	if !slices.Equal(trail, want) {
		t.Errorf("the trail is\n%s\nwant\n%s", strings.Join(trail, "\n"), strings.Join(want, "\n"))
	}
	var generic int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM core.audit_events WHERE org_id = $1::uuid
		AND event_type = 'admin.cli_command' AND detail->>'command' IN ('role grant', 'role revoke')`, org).
		Scan(&generic); err != nil || generic != 0 {
		t.Errorf("%d generic records of the role commands (%v), want none beside their own", generic, err)
	}
}

// An admin token is shown once and kept as a hash, for one organisation,
// narrowed to the clients, groups and attributes named, which must exist there
// to be named at all. It lasts ninety days unless the operator says otherwise,
// forever only when asked with -expires-in 0, and the list says which are
// live, expiring, expired or revoked. Revoking says so only for a token that
// was live.
func TestAnAdminTokenIsNarrowedNamedAndRevokedOnlyOnce(t *testing.T) {
	dsn, db := instDB(t)
	ctx := context.Background()
	org, slug := peopleOrg(t, db)
	staff := peopleGroup(t, db, org, "staff")
	peopleAttribute(t, db, org, "department")
	app := slug + "-app"
	peopleClient(t, db, org, app)

	create := []string{"admin-token", "create", "-dsn", dsn}
	mine := instArgs(create, "-org", org)
	instRefused(t, "give -name", instArgs(mine, "-scopes", "users:read")...)
	instRefused(t, "give -scopes, comma separated", instArgs(mine, "-name", "nothing")...)
	instRefused(t, `unknown scope "users:everything"`, instArgs(mine, "-name", "typo", "-scopes", "users:everything")...)
	instRefused(t, "cannot be granted to a stored token", instArgs(mine, "-name", "all", "-scopes", "*")...)
	// Refused before anything is minted: a name means nothing without the
	// organisation it is a name in.
	instRefused(t, "-groups needs -org", instArgs(create, "-name", "loose", "-scopes", "groups:read", "-groups", "staff")...)
	instRefused(t, "-attributes needs -org", instArgs(create, "-name", "loose", "-scopes", "users:read",
		"-attributes", "department")...)
	instRefused(t, `no group named "absent" in that organisation`, instArgs(mine, "-name", "x", "-scopes", "groups:read",
		"-groups", "absent")...)
	instRefused(t, `no attribute named "absent" is declared in that organisation`, instArgs(mine, "-name", "x",
		"-scopes", "users:read", "-attributes", "absent")...)
	var minted int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM core.admin_tokens WHERE org_id = $1::uuid`, org).
		Scan(&minted); err != nil || minted != 0 {
		t.Fatalf("refusals minted %d tokens (%v)", minted, err)
	}

	out := instSays(t, instArgs(mine, "-name", slug+"-console", "-scopes", "users:read, groups:read",
		"-clients", app, "-groups", "staff", "-attributes", "department", "-expires-in", "48h"),
		"scopes : users:read, groups:read", "org    : "+org+" only", "clients: "+app+" only",
		"groups : 1 named group(s) only", "attributes: department only", "the only time the token is shown")
	narrow := peopleField(out, "id")
	var groups, clients, attributes []string
	var expires *time.Time
	if err := db.QueryRow(ctx, `SELECT group_ids::text[], client_ids, attribute_names, expires_at
		FROM core.admin_tokens WHERE id = $1::uuid AND org_id = $2::uuid`, narrow, org).
		Scan(&groups, &clients, &attributes, &expires); err != nil {
		t.Fatalf("the narrowed token %q: %v", narrow, err)
	}
	if strings.Join(groups, ",") != staff || strings.Join(clients, ",") != app ||
		strings.Join(attributes, ",") != "department" || expires == nil ||
		time.Until(*expires) < 47*time.Hour || time.Until(*expires) > 49*time.Hour {
		t.Errorf("the token is narrowed to %v %v %v until %v", groups, clients, attributes, expires)
	}

	forever := peopleField(instSays(t, instArgs(mine, "-name", slug+"-forever", "-scopes", "audit:read",
		"-expires-in", "0"), "expires: never, as -expires-in 0 asked"), "id")
	ninety := peopleField(instSays(t, instArgs(mine, "-name", slug+"-default", "-scopes", "audit:read"),
		"expires: "), "id")
	lapsed := peopleField(instSays(t, instArgs(mine, "-name", slug+"-lapsed", "-scopes", "audit:read",
		"-expires-in", "1h")), "id")
	if err := db.QueryRow(ctx, `SELECT expires_at FROM core.admin_tokens WHERE id = $1::uuid`, ninety).
		Scan(&expires); err != nil || expires == nil || time.Until(*expires) < 89*24*time.Hour {
		t.Errorf("a token made without -expires-in lasts until %v (%v), want ninety days", expires, err)
	}
	if _, err := db.Exec(ctx, `UPDATE core.admin_tokens SET expires_at = now() - interval '1 minute'
		WHERE id = $1::uuid`, lapsed); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `UPDATE core.admin_tokens SET last_used_at = now() WHERE id = $1::uuid`, forever); err != nil {
		t.Fatal(err)
	}

	revoke := []string{"admin-token", "revoke", "-dsn", dsn}
	instSays(t, instArgs(revoke, "-token-id", narrow), "revoked "+narrow, "stops working on the next request")
	instRefused(t, "no active token with id "+narrow, instArgs(revoke, "-token-id", narrow)...)
	instRefused(t, "give -token-id", revoke...)

	out = instSays(t, []string{"admin-token", "list", "-dsn", dsn, "-o", "json"})
	var listed []struct {
		ID     string   `json:"id"`
		Org    string   `json:"org"`
		State  string   `json:"state"`
		Scopes []string `json:"scopes"`
	}
	if err := json.Unmarshal([]byte(out), &listed); err != nil {
		t.Fatalf("admin-token list -o json: %v", err)
	}
	states := map[string]string{}
	for _, tok := range listed {
		if tok.Org == slug {
			states[tok.ID] = tok.State
		}
	}
	if len(states) != 4 || states[narrow] != "revoked" || states[forever] != "active" ||
		states[lapsed] != "expired" || !strings.HasPrefix(states[ninety], "expires 20") {
		t.Errorf("the organisation's tokens are listed as %v", states)
	}
	instSays(t, []string{"admin-token", "list", "-dsn", dsn}, "STATE", forever, "audit:read | last used ", "never used")
}

// Given -admin-url, a command makes its change through the Admin API with the
// token it holds, and needs no database at all: groups, admin tokens and role
// bindings, each refused there as it would be against the database, and
// -groups refused outright because the API takes groups by id.
func TestACommandPointedAtTheAdminAPIMakesItsChangeThere(t *testing.T) {
	dsn, db := instDB(t)
	ctx := context.Background()
	org, slug := peopleOrg(t, db)
	email := "manager-" + slug + "@example.test"
	instPerson(t, db, org, email)
	peopleAttribute(t, db, org, "department")
	app := slug + "-app"
	peopleClient(t, db, org, app)
	binding := peopleBinding(t, instSays(t, []string{"role", "grant", "-dsn", dsn, "-org", org, "-role",
		"user-manager", "-email", email}))

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	api, err := adminapi.New(pool, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})), "")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(api.Routes())
	t.Cleanup(srv.Close)
	url := srv.URL
	tokenFor(t, pool, org, "groups:write", "tokens:write", "config:read", "organizations:write", "users:write")
	t.Setenv("SIGNARI_DSN", "")

	out := instSays(t, []string{"group", "create", "-admin-url", url, "-org", org, "-group", "api-made",
		"-name", "Made through the API"}, " (api-made) through the Admin API")
	var display string
	if err := db.QueryRow(ctx, `SELECT display_name FROM core.groups WHERE org_id = $1::uuid AND name = 'api-made'`,
		org).Scan(&display); err != nil || display != "Made through the API" || !strings.Contains(out, "created group ") {
		t.Errorf("the group made through the API is %q (%v)", display, err)
	}
	instRefused(t, "give -org and -group: through the Admin API", "group", "create", "-admin-url", url, "-group", "loose")

	create := []string{"admin-token", "create", "-admin-url", url, "-org", org}
	out = instSays(t, instArgs(create, "-name", slug+"-reader", "-scopes", "groups:read"),
		"name   : "+slug+"-reader", "expires: ", "Shown once; the Admin API keeps only its hash.")
	reader := peopleField(out, "id")
	narrowed := peopleField(instSays(t, instArgs(create, "-name", slug+"-narrow", "-scopes", "users:read",
		"-clients", app, "-attributes", "department", "-expires-in", "2h")), "id")
	var clients, attributes []string
	var expires time.Time
	if err := db.QueryRow(ctx, `SELECT client_ids, attribute_names, expires_at FROM core.admin_tokens
		WHERE id = $1::uuid AND org_id = $2::uuid`, narrowed, org).Scan(&clients, &attributes, &expires); err != nil ||
		strings.Join(clients, ",") != app || strings.Join(attributes, ",") != "department" ||
		time.Until(expires) > 2*time.Hour+time.Minute {
		t.Errorf("the token minted through the API is narrowed to %v %v until %s (%v)", clients, attributes, expires, err)
	}
	instRefused(t, "-groups names groups, which the Admin API takes by id", instArgs(create, "-name", "g",
		"-scopes", "groups:read", "-groups", "staff")...)
	instRefused(t, "give -name", instArgs(create, "-scopes", "groups:read")...)
	instRefused(t, "expires_in_s is 3600 to", instArgs(create, "-name", "brief", "-scopes", "groups:read",
		"-expires-in", "30m")...)
	instRefused(t, "does not hold audit:read", instArgs(create, "-name", "wider", "-scopes", "audit:read")...)

	instSays(t, []string{"admin-token", "list", "-admin-url", url}, reader, narrowed)
	revoke := []string{"admin-token", "revoke", "-admin-url", url}
	instSays(t, instArgs(revoke, "-token-id", reader), "revoked "+reader+" through the Admin API")
	var revoked bool
	if err := db.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM core.admin_tokens WHERE id = $1::uuid`, reader).
		Scan(&revoked); err != nil || !revoked {
		t.Errorf("the token revoked through the API is still live (%v)", err)
	}
	instRefused(t, "the Admin API answered", instArgs(revoke, "-token-id", reader)...)
	instRefused(t, "give -token-id", revoke...)

	instSays(t, []string{"role", "list", "-admin-url", url, "-org", org}, binding, "user-manager")
	instRefused(t, "role list needs -org", "role", "list", "-admin-url", url)
	roleRevoke := []string{"role", "revoke", "-admin-url", url, "-org", org}
	instSays(t, instArgs(roleRevoke, "-binding", binding), "revoked role binding "+binding+" through the Admin API")
	var left int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM core.admin_role_bindings WHERE id = $1::uuid`, binding).
		Scan(&left); err != nil || left != 0 {
		t.Errorf("the binding revoked through the API is still there (%d, %v)", left, err)
	}
	instRefused(t, "the Admin API answered 404", instArgs(roleRevoke, "-binding", binding)...)
	instRefused(t, "role revoke needs -org and -binding", instArgs(roleRevoke, "-binding", " ")...)
}

// peopleDuoStandIn answers Duo's health check as Duo would: OK for the client
// id good, and a refusal naming the reason for any other.
func peopleDuoStandIn(t *testing.T, good string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost || r.URL.Path != "/oauth/v1/health_check" || r.ParseForm() != nil ||
			r.PostForm.Get("client_assertion") == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"stat":"FAIL","message":"bad request","code":40002}`))
			return
		}
		if r.PostForm.Get("client_id") != good {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"stat":"FAIL","message":"invalid client","code":40301}`))
			return
		}
		_, _ = w.Write([]byte(`{"stat":"OK"}`))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("SIGNARI_DUO_BASE_URL", srv.URL)
	t.Setenv("SIGNARI_INSECURE_ISSUER", "1")
}

// Duo keys are checked against Duo before they are kept, and kept sealed;
// keys Duo refuses are not kept at all, and fail-open is warned of each time it
// is turned on. A person is enrolled under their Duo username only in an
// organisation that has the integration.
func TestDuoKeysAreCheckedBeforeTheyAreKeptAndPeopleEnrolledOnlyAfter(t *testing.T) {
	dsn, db := instDB(t)
	ctx := context.Background()
	org, slug := peopleOrg(t, db)
	email := "duo-" + slug + "@example.test"
	person := instPerson(t, db, org, email)
	good, secret, host := "DIABCDEFGHIJKLMNOPQR", strings.Repeat("s", 40), "api-1234abcd.duosecurity.com"
	peopleDuoStandIn(t, good)

	enroll := []string{"duo", "enroll", "-dsn", dsn, "-org", org}
	instRefused(t, "that organisation has no Duo integration", instArgs(enroll, "-email", email, "-duo-username", "jdoe")...)

	set := []string{"duo", "set", "-dsn", dsn, "-org", org}
	keys := func(id, sec, h string) []string {
		return instArgs(set, "-duo-client-id", id, "-duo-secret", sec, "-duo-api-host", h)
	}
	instRefused(t, "give -org, the organisation this Duo integration belongs to", "duo", "set", "-dsn", dsn,
		"-duo-client-id", good, "-duo-secret", secret, "-duo-api-host", host)
	instRefused(t, "is 20 characters, got 5", keys("DISHO", secret, host)...)
	instRefused(t, "is 40 characters, got 6", keys(good, "secret", host)...)
	instRefused(t, "without a scheme", keys(good, secret, "https://"+host)...)
	instRefused(t, "must be a duosecurity.com or duofederal.com address", keys(good, secret, "duo.example.test")...)
	t.Setenv("SIGNARI_INSECURE_ISSUER", "")
	instRefused(t, "only available on a deployment that has already allowed an insecure issuer", keys(good, secret, host)...)
	t.Setenv("SIGNARI_INSECURE_ISSUER", "1")

	out, err := instRun(t, keys("DIBADBADBADBADBADBAD", secret, host)...)
	if err == nil || !strings.Contains(err.Error(), "the Duo API refused the health check: invalid client (code 40301)") ||
		!strings.Contains(err.Error(), "Nothing has been stored") || !strings.Contains(out, "checking these keys against Duo... failed") {
		t.Errorf("keys Duo refuses: %v\n%s", err, out)
	}
	stored := func() (client string, sealed []byte, failOpen bool) {
		t.Helper()
		err := db.QueryRow(ctx, `SELECT client_id, secret_enc, fail_open FROM core.duo_integrations
			WHERE org_id = $1::uuid`, org).Scan(&client, &sealed, &failOpen)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal(err)
		}
		return client, sealed, failOpen
	}
	if client, _, _ := stored(); client != "" {
		t.Fatalf("keys Duo refused were stored for %s", client)
	}

	instSays(t, instArgs(keys(good, secret, host), "-duo-fail-open"), "using the Duo stand-in at",
		"checking these keys against Duo... ok", "Duo configured for "+host, "<issuer>/login/duo/callback",
		"WARNING: fail-open is on")
	client, sealed, failOpen := stored()
	if client != good || !failOpen || len(sealed) == 0 || strings.Contains(string(sealed), secret) {
		t.Errorf("stored %s, fail-open %v, the secret sealed: %v", client, failOpen, !strings.Contains(string(sealed), secret))
	}
	if out := instSays(t, keys(good, secret, host), "Duo configured for "+host); strings.Contains(out, "WARNING") {
		t.Errorf("fail-open is warned of when it is off:\n%s", out)
	}
	if _, _, failOpen := stored(); failOpen {
		t.Error("setting the keys again without -duo-fail-open left it on")
	}

	instRefused(t, "give -email, the local account to enrol", instArgs(enroll, "-duo-username", "jdoe")...)
	instRefused(t, "give -duo-username", instArgs(enroll, "-email", email)...)
	instRefused(t, `no user with address "nobody-`+slug+`@example.test" in that organisation`,
		instArgs(enroll, "-email", "nobody-"+slug+"@example.test", "-duo-username", "jdoe")...)
	instSays(t, instArgs(enroll, "-email", email, "-duo-username", "jdoe"), "enrolled "+email+` as "jdoe" in Duo`,
		"require a Duo prompt after their password")
	var username string
	if err := db.QueryRow(ctx, `SELECT duo_username FROM core.duo_enrollments WHERE user_id = $1::uuid`, person).
		Scan(&username); err != nil || username != "jdoe" {
		t.Errorf("enrolled as %q (%v)", username, err)
	}

	out = instSays(t, []string{"duo", "show", "-dsn", dsn}, "FAIL OPEN", "ENROLLED")
	found := false
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) == 6 && f[0] == org {
			found = true
			if strings.Join(f[1:], " ") != good+" "+host+" false true 1" {
				t.Errorf("duo show lists the organisation as %q", line)
			}
		}
	}
	if !found {
		t.Errorf("duo show does not list the organisation:\n%s", out)
	}
}
