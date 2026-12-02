package main

import (
	"context"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"

	"signari.dev/engine/internal/store/storetest"
)

// The import commands, run as an operator moving people in from another
// system runs them: a preview first, then the import, then the same file again,
// and the refusals they can meet on the way.

// impDB is the shared test database, or a skip when there is none.
func impDB(t *testing.T) (string, *pgx.Conn) {
	t.Helper()
	dsn := os.Getenv("SIGNARI_TEST_DSN")
	if dsn == "" {
		t.Skip("SIGNARI_TEST_DSN not set")
	}
	db, err := pgx.Connect(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close(context.Background()) })
	return dsn, db
}

// impOrg makes an instance and an organisation of the test's own, removed with
// everybody imported into it when the test ends.
func impOrg(t *testing.T, db *pgx.Conn, what string) string {
	t.Helper()
	var org string
	if err := db.QueryRow(context.Background(), `
		WITH i AS (INSERT INTO core.instances (issuer, display_name)
		           VALUES ('https://cli-import-' || gen_random_uuid() || '.test', $1::text) RETURNING id)
		INSERT INTO core.organizations (instance_id, slug, display_name)
		SELECT id, 'i' || substr(gen_random_uuid()::text, 1, 8), $1::text FROM i RETURNING id::text`, what).
		Scan(&org); err != nil {
		t.Fatal(err)
	}
	storetest.Forget(t, db, org)
	return org
}

// impWrite writes a file the operator was handed, and answers where it is.
func impWrite(t *testing.T, name, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// impRun runs a command and answers what it printed.
func impRun(t *testing.T, args ...string) (string, error) {
	t.Helper()
	return captureStdout(t, func() error { return run(args) })
}

// impArgs is a command line with more flags after it, never sharing its array.
func impArgs(base []string, more ...string) []string { return slices.Concat(base, more) }

// impWant fails for each thing the output does not say.
func impWant(t *testing.T, what, out string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(out, want) {
			t.Errorf("%s does not say %q:\n%s", what, want, out)
		}
	}
}

// impCount is a count the test asks the database for.
func impCount(t *testing.T, db *pgx.Conn, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// impPeople is how many people the organisation holds.
func impPeople(t *testing.T, db *pgx.Conn, org string) int {
	t.Helper()
	return impCount(t, db, `SELECT count(*) FROM core.users WHERE org_id = $1::uuid`, org)
}

// impGroupsOf names the groups a person is in, sorted.
func impGroupsOf(t *testing.T, db *pgx.Conn, org, email string) string {
	t.Helper()
	var groups []string
	if err := db.QueryRow(context.Background(), `SELECT COALESCE(array_agg(g.name ORDER BY g.name), '{}')
		FROM core.group_members m JOIN core.groups g ON g.id = m.group_id JOIN core.users u ON u.id = m.user_id
		WHERE u.org_id = $1::uuid AND u.email = $2`, org, email).Scan(&groups); err != nil {
		t.Fatal(err)
	}
	return strings.Join(groups, ",")
}

// impPending is a person's migration state and the algorithm their imported
// password is stored under, "" for none.
func impPending(t *testing.T, db *pgx.Conn, org, email string) (state, algorithm string) {
	t.Helper()
	if err := db.QueryRow(context.Background(), `SELECT u.migration_state,
		COALESCE((SELECT p.algorithm FROM core.password_credentials p WHERE p.user_id = u.id), '')
		FROM core.users u WHERE u.org_id = $1::uuid AND u.email = $2`, org, email).Scan(&state, &algorithm); err != nil {
		t.Fatalf("%s: %v", email, err)
	}
	return state, algorithm
}

// impUnreadableRootKey sets a root key of five bytes where thirty-two are
// needed, as a mistyped variable would, and no key file beside it.
func impUnreadableRootKey(t *testing.T) {
	t.Setenv("SIGNARI_ROOT_KEY_FILE", "")
	t.Setenv("SIGNARI_ROOT_KEY", "c2hvcnQ=")
}

// impDjango is a password hash as Django writes it, which is what authentik stores.
func impDjango(t *testing.T, password, salt string, iterations int) string {
	t.Helper()
	dk, err := pbkdf2.Key(sha256.New, password, []byte(salt), iterations, 32)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("pbkdf2_sha256$%d$%s$%s", iterations, salt, base64.StdEncoding.EncodeToString(dk))
}

// An operator moving a Keycloak realm previews it with -dry-run, which reports
// what the import would do and writes nobody. The import then brings the
// enabled person, pending, with their password hash, under the id their
// applications knew them by and in the group their path names, and the
// confidential client with its secret hashed and PKCE now required, listed so
// the operator can check it. The disabled person, the person with no password,
// the client using no flow this server has, the renamed group and Keycloak's
// own client are all named. The same file again duplicates nothing, and each
// refusal says what is wrong.
func TestImportKeycloakBringsARealmAndNamesWhatItLeaves(t *testing.T) {
	dsn, db := impDB(t)
	org := impOrg(t, db, "Keycloak import")
	n := time.Now().UnixNano()
	ada, adaEmail := uuid.NewString(), fmt.Sprintf("ada-%d@kc.test", n)
	web, spa := fmt.Sprintf("web-%d", n), fmt.Sprintf("spa-%d", n)
	secret := fmt.Sprintf("s3cret-%d", n)
	pw := `{"type":"password","secretData":"{\"value\":\"aGFzaA==\",\"salt\":\"c2FsdA==\"}",` +
		`"credentialData":"{\"algorithm\":\"pbkdf2-sha256\",\"hashIterations\":27500}"}`
	realm := fmt.Sprintf(`{"realm":"acme-%[1]d",
	 "groups":[{"name":"Engineering Team","path":"/Engineering Team"}],
	 "users":[
	  {"id":%[2]q,"username":"ada","email":%[3]q,"firstName":"Ada","lastName":"Lovelace","enabled":true,
	   "emailVerified":true,"credentials":[%[4]s],"groups":["/Engineering Team"]},
	  {"username":"off","email":"off-%[1]d@kc.test","enabled":false,"credentials":[%[4]s]},
	  {"username":"bare","email":"bare-%[1]d@kc.test","enabled":true}],
	 "clients":[
	  {"clientId":"account","protocol":"openid-connect"},
	  {"clientId":%[5]q,"name":"Web","protocol":"openid-connect","enabled":true,"secret":%[7]q,
	   "standardFlowEnabled":true,"redirectUris":["https://web.kc.test/cb"]},
	  {"clientId":%[6]q,"protocol":"openid-connect","enabled":true,"publicClient":true}]}`,
		n, ada, adaEmail, pw, web, spa, secret)
	file := impWrite(t, "realm.json", realm)
	args := []string{"import", "keycloak", "-dsn", dsn, "-org", org, "-file", file}
	clientsHere := func() int {
		t.Helper()
		return impCount(t, db, `SELECT count(*) FROM core.clients WHERE org_id = $1::uuid`, org)
	}

	out, err := impRun(t, impArgs(args, "-dry-run")...)
	if err != nil {
		t.Fatalf("the dry run: %v\n%s", err, out)
	}
	impWant(t, "the dry run", out, "DRY RUN -- nothing was written.", fmt.Sprintf(`realm "acme-%d"`, n),
		"users:   1 created, 0 updated, 2 skipped", "clients: 1 created, 1 skipped",
		"groups:  1 created, 1 memberships", "subjects kept: 1",
		fmt.Sprintf("skipped user:   off-%d@kc.test (disabled in the realm)", n),
		fmt.Sprintf("skipped user:   bare-%d@kc.test (no importable password", n),
		fmt.Sprintf("skipped client: %s (uses no flow this server implements)", spa),
		"renamed:        group /Engineering Team is Engineering-Team",
		"Keycloak's own, left behind: client account",
		"These confidential clients now require PKCE", "  "+web)
	if strings.Contains(out, "Imported users are marked") {
		t.Error("the dry run said users were imported")
	}
	if impPeople(t, db, org) != 0 || clientsHere() != 0 {
		t.Fatalf("the dry run wrote %d people and %d clients", impPeople(t, db, org), clientsHere())
	}

	out, err = impRun(t, args...)
	if err != nil {
		t.Fatalf("import keycloak: %v\n%s", err, out)
	}
	impWant(t, "the import", out, "users:   1 created, 0 updated, 2 skipped",
		"Imported users are marked migration_state=pending")
	var id, given, display string
	var verified bool
	if err := db.QueryRow(context.Background(), `SELECT id::text, COALESCE(given_name, ''), COALESCE(display_name, ''),
		email_verified_at IS NOT NULL FROM core.users WHERE org_id = $1::uuid AND email = $2`, org, adaEmail).
		Scan(&id, &given, &display, &verified); err != nil {
		t.Fatal(err)
	}
	if id != ada || given != "Ada" || display != "Ada Lovelace" || !verified {
		t.Errorf("ada came across as %s %q %q verified %v; want her realm id %s, her names and her verified address",
			id, given, display, verified, ada)
	}
	if state, alg := impPending(t, db, org, adaEmail); state != "pending" || alg != "keycloak" {
		t.Errorf("ada is %s with a %q password; want pending with her Keycloak hash, upgraded at first sign-in",
			state, alg)
	}
	if got := impGroupsOf(t, db, org, adaEmail); got != "Engineering-Team" {
		t.Errorf("ada is in %q, want Engineering-Team", got)
	}
	var pkce bool
	var kind, hash string
	var grants []string
	if err := db.QueryRow(context.Background(), `SELECT require_pkce, client_type, COALESCE(client_secret_hash, ''),
		grant_types FROM core.clients WHERE client_id = $1`, web).Scan(&pkce, &kind, &hash, &grants); err != nil {
		t.Fatal(err)
	}
	if !pkce || kind != "confidential" || !slices.Contains(grants, "authorization_code") {
		t.Errorf("the web client is %s with grants %v, PKCE %v", kind, grants, pkce)
	}
	if hash == "" || strings.Contains(hash, secret) {
		t.Errorf("the web client's secret is stored as %q; it keeps its secret, hashed", hash)
	}
	if impCount(t, db, `SELECT count(*) FROM core.clients WHERE client_id = $1`, spa) != 0 {
		t.Error("the client using no flow here was created")
	}

	// The same file again: nobody and nothing twice.
	out, err = impRun(t, args...)
	if err != nil {
		t.Fatalf("the second run: %v\n%s", err, out)
	}
	impWant(t, "the second run", out, "users:   0 created, 1 updated, 2 skipped", "clients: 0 created, 1 skipped")
	if impPeople(t, db, org) != 1 || clientsHere() != 1 {
		t.Errorf("after a second run the organisation holds %d people and %d clients, want 1 and 1",
			impPeople(t, db, org), clientsHere())
	}

	if _, err := impRun(t, "import", "keycloak", "-dsn", dsn, "-org", org); err == nil ||
		!strings.Contains(err.Error(), "-file and -org are both required") {
		t.Errorf("no -file: %v", err)
	}
	if _, err := impRun(t, "import", "keycloak", "-dsn", dsn, "-file", file); err == nil ||
		!strings.Contains(err.Error(), "-file and -org are both required") {
		t.Errorf("no -org: %v", err)
	}
	if _, err := impRun(t, impArgs([]string{"import", "keycloak", "-dsn", dsn, "-org", org, "-file"},
		filepath.Join(t.TempDir(), "missing.json"))...); err == nil {
		t.Error("a file that is not there was imported")
	}
	if _, err := impRun(t, "import", "keycloak", "-dsn", dsn, "-org", org, "-file",
		impWrite(t, "other.json", `{"realm":""}`)); err == nil || !strings.Contains(err.Error(), "Keycloak realm export") {
		t.Errorf("a file that is not a realm export: %v", err)
	}
	impUnreadableRootKey(t)
	if _, err := impRun(t, args...); err == nil || !strings.Contains(err.Error(), "root key") {
		t.Errorf("an unreadable root key: %v", err)
	}
}

// An operator moving one organisation out of Zitadel previews its export,
// which counts the password formats it holds and writes nobody; the import
// brings the active person with their bcrypt hash, pending, in the group their
// project role became, and names the person inactive there. The same export
// again makes nobody twice. An export with no organisation, or with two, and a
// command with no file are refused, the last saying how to export one.
func TestImportZitadelBringsOneOrganisationAndCountsItsPasswordFormats(t *testing.T) {
	dsn, db := impDB(t)
	org := impOrg(t, db, "Zitadel import")
	n := time.Now().UnixNano()
	hash, err := bcrypt.GenerateFromPassword([]byte(fmt.Sprintf("pw-%d", n)), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	adaEmail := fmt.Sprintf("ada-%d@z.test", n)
	export := fmt.Sprintf(`{"orgs":[{"orgId":"100","org":{"name":"Acme"},
	 "projects":[{"projectId":"200","project":{"name":"Billing"}}],
	 "projectRoles":[{"projectId":"200","roleKey":"admin","displayName":"Admin"}],
	 "humanUsers":[
	  {"userId":"401","state":"USER_STATE_ACTIVE","user":{"userName":"ada","profile":{"firstName":"Ada","lastName":"L"},
	   "email":{"email":%[2]q,"isEmailVerified":true},"hashedPassword":{"value":%[3]q}}},
	  {"userId":"402","state":"USER_STATE_INACTIVE","user":{"userName":"gone","email":{"email":"gone-%[1]d@z.test"},
	   "hashedPassword":{"value":%[3]q}}}],
	 "userGrants":[{"userId":"401","projectId":"200","roleKeys":["admin"]}]}]}`, n, adaEmail, hash)
	file := impWrite(t, "zitadel.json", export)
	args := []string{"import", "zitadel", "-dsn", dsn, "-org", org, "-file", file}

	out, err := impRun(t, impArgs(args, "-dry-run")...)
	if err != nil {
		t.Fatalf("the dry run: %v\n%s", err, out)
	}
	impWant(t, "the dry run", out, "DRY RUN -- nothing was written.", "password formats found", "bcrypt (verifiable)",
		"users:   1 created, 0 updated", fmt.Sprintf("skipped user:   gone-%d@z.test (inactive in Zitadel)", n),
		"groups:  1 created, 1 memberships")
	if impPeople(t, db, org) != 0 {
		t.Fatalf("the dry run wrote %d people", impPeople(t, db, org))
	}

	out, err = impRun(t, args...)
	if err != nil {
		t.Fatalf("import zitadel: %v\n%s", err, out)
	}
	impWant(t, "the import", out, "users:   1 created, 0 updated")
	if strings.Contains(out, "DRY RUN") {
		t.Error("the import said it was a dry run")
	}
	if state, alg := impPending(t, db, org, adaEmail); state != "pending" || alg != "zitadel" {
		t.Errorf("ada is %s with a %q password; want pending with her Zitadel hash", state, alg)
	}
	var stored string
	if err := db.QueryRow(context.Background(), `SELECT p.hash FROM core.password_credentials p
		JOIN core.users u ON u.id = p.user_id WHERE u.org_id = $1::uuid AND u.email = $2`, org, adaEmail).
		Scan(&stored); err != nil || stored != string(hash) {
		t.Errorf("ada's hash is stored as %q (%v), not as it was exported", stored, err)
	}
	if got := impGroupsOf(t, db, org, adaEmail); got != "Billing.admin" {
		t.Errorf("ada is in %q, want Billing.admin, her role in the project", got)
	}
	if impCount(t, db, `SELECT count(*) FROM core.users WHERE org_id = $1::uuid AND email = $2`, org,
		fmt.Sprintf("gone-%d@z.test", n)) != 0 {
		t.Error("the person inactive in Zitadel was made active here")
	}

	out, err = impRun(t, args...)
	if err != nil {
		t.Fatalf("the second run: %v\n%s", err, out)
	}
	impWant(t, "the second run", out, "users:   0 created, 1 updated")
	if impPeople(t, db, org) != 1 {
		t.Errorf("after a second run the organisation holds %d people", impPeople(t, db, org))
	}

	if _, err := impRun(t, "import", "zitadel", "-dsn", dsn, "-org", org); err == nil ||
		!strings.Contains(err.Error(), "POST /admin/v1/export") {
		t.Errorf("no -file: %v", err)
	}
	if _, err := impRun(t, "import", "zitadel", "-dsn", dsn, "-org", org, "-file",
		impWrite(t, "empty.json", `{"orgs":[]}`)); err == nil || !strings.Contains(err.Error(), "no organisation") {
		t.Errorf("an export with no organisation: %v", err)
	}
	if _, err := impRun(t, "import", "zitadel", "-dsn", dsn, "-org", org, "-file",
		impWrite(t, "two.json", `{"orgs":[{"orgId":"1"},{"orgId":"2"}]}`)); err == nil ||
		!strings.Contains(err.Error(), "one at a time") {
		t.Errorf("an export of two organisations: %v", err)
	}
	if _, err := impRun(t, "import", "zitadel", "-dsn", dsn, "-org", org, "-file",
		filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("a file that is not there was imported")
	}
	impUnreadableRootKey(t)
	if _, err := impRun(t, args...); err == nil || !strings.Contains(err.Error(), "root key") {
		t.Errorf("an unreadable root key: %v", err)
	}
}

// `import authentik` is a preview until -apply: it counts the password formats,
// names who it would leave behind and why, and writes nobody. With -apply the
// active person comes across pending with their Django hash, under the uuid
// their applications knew them by, in their group; the group's superuser flag is
// named, not granted. The same export again makes nobody twice, and a command
// with no file says how to export one.
func TestImportAuthentikPreviewsUntilApplied(t *testing.T) {
	dsn, db := impDB(t)
	org := impOrg(t, db, "authentik import")
	n := time.Now().UnixNano()
	ada, group := uuid.NewString(), uuid.NewString()
	adaEmail := fmt.Sprintf("ada-%d@ak.test", n)
	pw := impDjango(t, fmt.Sprintf("pw-%d", n), "saltsaltsaltsalt", 1000)
	export := fmt.Sprintf(`[
	 {"model":"authentik_core.group","pk":%[2]q,"fields":{"name":"engineering","is_superuser":true}},
	 {"model":"authentik_core.user","pk":1,"fields":{"username":"ada-%[1]d","name":"Ada L","email":%[3]q,
	  "uuid":%[4]q,"password":%[5]q,"is_active":true,"ak_groups":[%[2]q]}},
	 {"model":"authentik_core.user","pk":2,"fields":{"username":"gone-%[1]d","email":"gone-%[1]d@ak.test",
	  "password":%[5]q,"is_active":false,"ak_groups":[]}},
	 {"model":"authentik_core.user","pk":3,"fields":{"username":"sso-%[1]d","email":"sso-%[1]d@ak.test",
	  "password":"!","is_active":true,"ak_groups":[]}}]`, n, group, adaEmail, ada, pw)
	file := impWrite(t, "authentik.json", export)
	args := []string{"import", "authentik", "-dsn", dsn, "-org", org, "-file", file}

	out, err := impRun(t, args...)
	if err != nil {
		t.Fatalf("the preview: %v\n%s", err, out)
	}
	impWant(t, "the preview", out, "password formats found", "pbkdf2_sha256, Django default (verifiable)",
		"unusable (federated or never set)", "users:   1 created, 0 updated, 2 skipped",
		fmt.Sprintf("skipped user:   gone-%d@ak.test (inactive in authentik)", n),
		fmt.Sprintf("skipped user:   sso-%d@ak.test", n), "superuser flag",
		"PREVIEW -- nothing was written. Re-run with -apply.")
	if impPeople(t, db, org) != 0 {
		t.Fatalf("the preview wrote %d people", impPeople(t, db, org))
	}

	out, err = impRun(t, impArgs(args, "-apply")...)
	if err != nil {
		t.Fatalf("import authentik -apply: %v\n%s", err, out)
	}
	impWant(t, "the import", out, "Imported. Everyone signs in with the password they already had")
	if state, alg := impPending(t, db, org, adaEmail); state != "pending" || alg != "django-pbkdf2" {
		t.Errorf("ada is %s with a %q password; want pending with her Django hash", state, alg)
	}
	if impCount(t, db, `SELECT count(*) FROM core.users WHERE id = $1::uuid AND org_id = $2::uuid`, ada, org) != 1 {
		t.Error("ada was not given the uuid her applications knew her by")
	}
	if got := impGroupsOf(t, db, org, adaEmail); got != "engineering" {
		t.Errorf("ada is in %q, want engineering", got)
	}
	if impCount(t, db, `SELECT count(*) FROM core.users WHERE org_id = $1::uuid AND email = $2`, org,
		fmt.Sprintf("sso-%d@ak.test", n)) != 0 {
		t.Error("a person with no usable password and no link was made, whom nobody could sign in as")
	}

	out, err = impRun(t, impArgs(args, "-apply")...)
	if err != nil {
		t.Fatalf("the second run: %v\n%s", err, out)
	}
	impWant(t, "the second run", out, "users:   0 created, 1 updated", "groups:  0 created, 0 memberships")
	if impPeople(t, db, org) != 1 {
		t.Errorf("after a second run the organisation holds %d people", impPeople(t, db, org))
	}

	if _, err := impRun(t, "import", "authentik", "-dsn", dsn, "-org", org); err == nil ||
		!strings.Contains(err.Error(), "ak dumpdata") {
		t.Errorf("no -file: %v", err)
	}
	if _, err := impRun(t, "import", "authentik", "-dsn", dsn, "-org", org, "-file",
		impWrite(t, "object.json", `{"not":"an array"}`)); err == nil || !strings.Contains(err.Error(), "authentik export") {
		t.Errorf("a file that is not an export: %v", err)
	}
	if _, err := impRun(t, "import", "authentik", "-dsn", dsn, "-org", org, "-file",
		filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("a file that is not there was imported")
	}
	impUnreadableRootKey(t)
	if _, err := impRun(t, impArgs(args, "-apply")...); err == nil || !strings.Contains(err.Error(), "root key") {
		t.Errorf("an unreadable root key: %v", err)
	}
}

// Neither Auth0 nor Okta gives out passwords, so an operator registers the
// service as a provider here and names it with -via, and each person comes
// across linked to it by their id there. Without -via nobody is made, each
// named with the reason; -via naming no provider is refused; a dry run writes
// nobody; somebody blocked or suspended there stays out. Auth0's CSV export,
// a file that is not Okta users, and a command with no file each say what to
// give instead.
func TestImportAuth0AndOktaLinkPeopleToTheServiceNamedByVia(t *testing.T) {
	dsn, db := impDB(t)
	org := impOrg(t, db, "Hosted import")
	n := time.Now().UnixNano()
	auth0Slug, oktaSlug := fmt.Sprintf("auth0-%d", n), fmt.Sprintf("okta-%d", n)
	for _, slug := range []string{auth0Slug, oktaSlug} {
		if _, err := db.Exec(context.Background(), `INSERT INTO core.identity_providers
			(org_id, slug, display_name, kind, client_id) VALUES ($1::uuid, $2, $2, 'oidc', 'c')`, org, slug); err != nil {
			t.Fatal(err)
		}
	}
	linkedAs := func(slug, email string) string {
		t.Helper()
		var subjects []string
		if err := db.QueryRow(context.Background(), `SELECT COALESCE(array_agg(f.subject ORDER BY f.subject), '{}')
			FROM core.federated_identities f JOIN core.identity_providers p ON p.id = f.provider_id
			JOIN core.users u ON u.id = f.user_id WHERE p.org_id = $1::uuid AND p.slug = $2 AND u.email = $3`,
			org, slug, email).Scan(&subjects); err != nil {
			t.Fatal(err)
		}
		return strings.Join(subjects, ",")
	}

	// Auth0: one person to a line.
	ada, carol := fmt.Sprintf("ada-%d@a0.test", n), fmt.Sprintf("carol-%d@a0.test", n)
	auth0File := impWrite(t, "auth0.json", fmt.Sprintf(
		`{"user_id":"auth0|ada1","email":%q,"email_verified":true,"given_name":"Ada","family_name":"L","name":"Ada L",`+
			`"identities":[{"connection":"Username-Password-Authentication","provider":"auth0","user_id":"ada1"}]}`+"\n"+
			`{"user_id":"auth0|carol","email":%q,"blocked":true,"identities":[{"connection":"Username-Password-Authentication",`+
			`"provider":"auth0","user_id":"carol"}]}`+"\n", ada, carol))
	auth0 := []string{"import", "auth0", "-dsn", dsn, "-org", org, "-file", auth0File}

	out, err := impRun(t, auth0...)
	if err != nil {
		t.Fatalf("import auth0 with no -via: %v\n%s", err, out)
	}
	impWant(t, "auth0 with no -via", out, "users:   0 created, 0 updated, 2 skipped",
		fmt.Sprintf("skipped user:   %s (no password comes out of Auth0", ada))
	if impPeople(t, db, org) != 0 {
		t.Fatalf("with no -via and no migration source %d people were made, who could not sign in",
			impPeople(t, db, org))
	}
	if _, err := impRun(t, impArgs(auth0, "-via", fmt.Sprintf("nobody-%d", n))...); err == nil ||
		!strings.Contains(err.Error(), "names no provider registered") {
		t.Errorf("-via naming no provider: %v", err)
	}
	out, err = impRun(t, impArgs(auth0, "-via", auth0Slug, "-dry-run")...)
	if err != nil || impPeople(t, db, org) != 0 {
		t.Fatalf("the dry run: %v, and %d people written\n%s", err, impPeople(t, db, org), out)
	}
	impWant(t, "the dry run", out, "DRY RUN -- nothing was written.", "users:   1 created")
	out, err = impRun(t, impArgs(auth0, "-via", auth0Slug)...)
	if err != nil {
		t.Fatalf("import auth0 -via: %v\n%s", err, out)
	}
	impWant(t, "auth0 -via", out, "users:   1 created, 0 updated, 1 skipped", "provider links: 1",
		fmt.Sprintf("skipped user:   %s (blocked in Auth0)", carol))
	if got := linkedAs(auth0Slug, ada); got != "auth0|ada1" {
		t.Errorf("ada is linked to %s as %q, want her Auth0 user_id", auth0Slug, got)
	}
	if _, err := impRun(t, "import", "auth0", "-dsn", dsn, "-org", org, "-file",
		impWrite(t, "users.csv", "user_id,email\nauth0|x,x@a0.test\n")); err == nil ||
		!strings.Contains(err.Error(), "export the users as JSON") {
		t.Errorf("Auth0's CSV export: %v", err)
	}
	if _, err := impRun(t, "import", "auth0", "-dsn", dsn, "-org", org); err == nil ||
		!strings.Contains(err.Error(), "Import/Export Users") {
		t.Errorf("auth0 with no -file: %v", err)
	}

	// Okta: pages of its users API, one after another.
	oAda, sus := fmt.Sprintf("ada-%d@ok.test", n), fmt.Sprintf("sus-%d@ok.test", n)
	oktaFile := impWrite(t, "okta.json", fmt.Sprintf(`[{"id":"00u1","status":"ACTIVE","profile":{"login":%[1]q,
	 "email":%[1]q,"firstName":"Ada","lastName":"L"}}]
	[{"id":"00u2","status":"SUSPENDED","profile":{"login":%[2]q,"email":%[2]q}}]`, oAda, sus))
	okta := []string{"import", "okta", "-dsn", dsn, "-org", org, "-file", oktaFile, "-via", oktaSlug}
	out, err = impRun(t, okta...)
	if err != nil {
		t.Fatalf("import okta -via: %v\n%s", err, out)
	}
	impWant(t, "okta -via", out, "users:   1 created, 0 updated, 1 skipped",
		fmt.Sprintf("skipped user:   %s (suspended in Okta)", sus))
	if got := linkedAs(oktaSlug, oAda); got != "00u1" {
		t.Errorf("ada is linked to %s as %q, want her Okta id", oktaSlug, got)
	}
	out, err = impRun(t, okta...)
	if err != nil {
		t.Fatalf("the second okta run: %v\n%s", err, out)
	}
	impWant(t, "the second okta run", out, "users:   0 created, 1 updated", "provider links: 0")
	if impPeople(t, db, org) != 2 {
		t.Errorf("the organisation holds %d people, want ada from each service", impPeople(t, db, org))
	}
	if _, err := impRun(t, "import", "okta", "-dsn", dsn, "-org", org, "-via", oktaSlug, "-file",
		impWrite(t, "bad.json", `{"id":"00u9"}`)); err == nil || !strings.Contains(err.Error(), "not an Okta User") {
		t.Errorf("a file that is not Okta users: %v", err)
	}
	if _, err := impRun(t, "import", "okta", "-dsn", dsn, "-org", org); err == nil ||
		!strings.Contains(err.Error(), "GET /api/v1/users") {
		t.Errorf("okta with no -file: %v", err)
	}
	if _, err := impRun(t, "import", "okta", "-dsn", dsn, "-org", org, "-via", oktaSlug, "-file",
		filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("a file that is not there was imported")
	}
	impUnreadableRootKey(t)
	if _, err := impRun(t, okta...); err == nil || !strings.Contains(err.Error(), "root key") {
		t.Errorf("an unreadable root key: %v", err)
	}
}

// `import shadow` previews an /etc/shadow file until -apply: it counts the hash
// formats, names every account it would leave out, the first twenty and how
// many more, and writes nobody. With -apply and -domain, the account with a
// crypt hash this server verifies comes across pending, its address made with
// the domain; the same file again updates it rather than making it twice. A
// file that is not a shadow file and a command with no file are refused.
func TestImportShadowPreviewsThenBringsAccountsWithAHashItCanVerify(t *testing.T) {
	dsn, db := impDB(t)
	org := impOrg(t, db, "shadow import")
	n := time.Now().UnixNano()
	domain := fmt.Sprintf("shadow-%d.test", n)
	lines := []string{
		"ada:$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1:19000:0:99999:7:::",
		"heavy:$6$rounds=2000000$saltsalt$hash:19000:0:99999:7:::",
		"old:abcdefghijklm:19000:0:99999:7:::",
		"# a comment, and a blank line after it",
		"",
	}
	for i := 0; i < 21; i++ {
		lines = append(lines, fmt.Sprintf("svc%d:*:19000:0:99999:7:::", i))
	}
	file := impWrite(t, "shadow", strings.Join(lines, "\n")+"\n")
	args := []string{"import", "shadow", "-dsn", dsn, "-org", org, "-file", file, "-domain", domain}

	out, err := impRun(t, args...)
	if err != nil {
		t.Fatalf("the preview: %v\n%s", err, out)
	}
	impWant(t, "the preview", out, "password formats found", "SHA-512 crypt ($6$) (verifiable)",
		"no password (locked or a system account)", "users created : 1", "skipped (23):",
		"heavy (its hash costs more than this server verifies", "old (its hash format cannot be verified here)",
		"... and 3 more", "DRY RUN -- nothing was written. Re-run with -apply.")
	if impPeople(t, db, org) != 0 {
		t.Fatalf("the preview wrote %d people", impPeople(t, db, org))
	}

	out, err = impRun(t, impArgs(args, "-apply")...)
	if err != nil {
		t.Fatalf("import shadow -apply: %v\n%s", err, out)
	}
	impWant(t, "the import", out, "users created : 1", "Imported. Each person signs in with the password")
	email := "ada@" + domain
	var username string
	if err := db.QueryRow(context.Background(), `SELECT COALESCE(username, '') FROM core.users
		WHERE org_id = $1::uuid AND email = $2`, org, email).Scan(&username); err != nil || username != "ada" {
		t.Errorf("ada came across as %q (%v), want the login name and an address at %s", username, err, domain)
	}
	if state, alg := impPending(t, db, org, email); state != "pending" || alg != "crypt" {
		t.Errorf("ada is %s with a %q password; want pending with her crypt hash", state, alg)
	}
	if impPeople(t, db, org) != 1 {
		t.Errorf("%d people were made; only ada has a password this server verifies", impPeople(t, db, org))
	}

	out, err = impRun(t, impArgs(args, "-apply")...)
	if err != nil {
		t.Fatalf("the second run: %v\n%s", err, out)
	}
	impWant(t, "the second run", out, "users created : 0", "users updated : 1")
	if impPeople(t, db, org) != 1 {
		t.Errorf("after a second run the organisation holds %d people", impPeople(t, db, org))
	}

	if _, err := impRun(t, "import", "shadow", "-dsn", dsn, "-org", org); err == nil ||
		!strings.Contains(err.Error(), "-domain makes each account's address") {
		t.Errorf("no -file: %v", err)
	}
	if _, err := impRun(t, "import", "shadow", "-dsn", dsn, "-org", org, "-file",
		impWrite(t, "passwd", "this is not a shadow file\n")); err == nil || !strings.Contains(err.Error(), "line 1") {
		t.Errorf("a file that is not a shadow file: %v", err)
	}
	if _, err := impRun(t, "import", "shadow", "-dsn", dsn, "-org", org, "-file",
		impWrite(t, "empty", "# nothing here\n")); err == nil || !strings.Contains(err.Error(), "no shadow entries") {
		t.Errorf("a file with no entries: %v", err)
	}
	if _, err := impRun(t, "import", "shadow", "-dsn", dsn, "-org", org, "-file",
		filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a file that is not there was imported")
	}
}
