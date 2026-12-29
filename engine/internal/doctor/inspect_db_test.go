package doctor

import (
	"bytes"
	"context"
	"crypto/fips140"
	"encoding/base64"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/audit"
	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/migrate"
)

// inspectRootKey is 32 zero bytes, the root key the suite's other tests seal with.
const inspectRootKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

// inspectVars is every setting Inspect reads. Each test sets all of them, so a
// variable left in the environment that runs the suite cannot add a finding.
var inspectVars = []string{
	"SIGNARI_ROOT_KEY", "SIGNARI_ROOT_KEY_FILE", "SIGNARI_ROOT_KEY_REF",
	"SIGNARI_ACCEPTED_ROOT_KEY", "SIGNARI_ACCEPTED_ROOT_KEY_FILE", "SIGNARI_PKCS11_MODULE", "SIGNARI_VAULT_ADDR",
	"SIGNARI_ADMIN_TOKEN", "SIGNARI_SMTP_HOST", "SIGNARI_MAIL_FROM",
	"SIGNARI_SMS_GATEWAY", "SIGNARI_SMS_ALLOWED_PREFIXES", "SIGNARI_SMS_NUMBER_DAILY_LIMIT",
	"SIGNARI_SMS_ORG_DAILY_LIMIT", "SIGNARI_SMS_VERIFY_URL",
	"SIGNARI_FIDO_MDS_PATH", "SIGNARI_FIDO_MDS_URL", "SIGNARI_FIDO_MDS_FETCH",
	"SIGNARI_GEOIP_DB", "SIGNARI_GEOIP_STATIC", "SIGNARI_GEOIP_ASN_DB", "SIGNARI_GEOIP_ASN_STATIC",
	"SIGNARI_TLS_CLIENT_CA", "SIGNARI_LDAP_ADDR", "SIGNARI_LDAP_ORG_ID", "SIGNARI_LDAP_POSIX", "SIGNARI_RADIUS_ADDR",
	"SIGNARI_RADIUS_ORG_ID", "SIGNARI_PASSWORD_PEPPERS", "SIGNARI_ARGON2_MEMORY_MIB",
	"SIGNARI_ARGON2_ITERATIONS", "SIGNARI_ARGON2_PARALLELISM", "SIGNARI_PASSWORD_BREACH_CHECK",
	"SIGNARI_PASSWORD_BREACH_LIST", "SIGNARI_AUDIT_HEAD_INTERVAL", "SIGNARI_THEME_DIR",
}

// inspectEnv sets every variable Inspect reads: those named in set to their
// values, the rest to nothing.
func inspectEnv(t *testing.T, set map[string]string) {
	t.Helper()
	for _, k := range inspectVars {
		t.Setenv(k, set[k])
	}
}

// inspectScratch is a database of the test's own, migrated to head and dropped
// when the test ends. Inspect reads the whole deployment, so on the shared
// database every count in a finding would include other packages' fixtures,
// and a healthy deployment could not be told from one somebody else broke.
func inspectScratch(t *testing.T) *pgx.Conn {
	t.Helper()
	dsn := os.Getenv("SIGNARI_TEST_DSN")
	if dsn == "" {
		t.Skip("SIGNARI_TEST_DSN not set")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	name := fmt.Sprintf("signari_doctortest_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Skipf("cannot create a scratch database: %v", err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(),
			`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1`, name)
		_, _ = admin.Exec(context.Background(), "DROP DATABASE IF EXISTS "+name)
	})
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	conn, err := pgx.Connect(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	for _, tier := range []migrate.Tier{migrate.TierBootstrap, migrate.TierCore} {
		if _, err := migrate.Up(ctx, conn, tier, 0, migrate.Options{}); err != nil {
			t.Fatal(err)
		}
	}
	return conn
}

// inspectNow runs doctor as `signari doctor` does and fails the test on an error.
func inspectNow(t *testing.T, conn *pgx.Conn, issuer string) *Report {
	t.Helper()
	r, err := Inspect(context.Background(), conn, issuer)
	if err != nil {
		t.Fatalf("doctor stopped with an error rather than a report: %v", err)
	}
	for i := 1; i < len(r.Findings); i++ {
		if r.Findings[i-1].Severity > r.Findings[i].Severity {
			t.Errorf("the report is not most severe first: %s before %s", r.Findings[i-1].Severity,
				r.Findings[i].Severity)
		}
	}
	return r
}

// inspectSaid says whether the report holds a finding of this severity and area
// whose summary says says.
func inspectSaid(r *Report, sev Severity, area, says string) bool {
	for _, f := range r.Findings {
		if f.Severity == sev && f.Area == area && strings.Contains(f.Summary, says) {
			return true
		}
	}
	return false
}

// inspectAbout says whether any finding of this area says says, whatever its
// severity: for a fault that must be gone.
func inspectAbout(r *Report, area, says string) bool {
	for _, f := range r.Findings {
		if f.Area == area && strings.Contains(f.Summary, says) {
			return true
		}
	}
	return false
}

// inspectSave stores a key the way a rotation publishes one.
func inspectSave(t *testing.T, conn *pgx.Conn, instanceID string, k keys.Key, root *keys.RootKey) {
	t.Helper()
	ctx := context.Background()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := keys.Save(ctx, tx, instanceID, k, root); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

// An operator runs `signari doctor` and reads what is wrong. A database nobody
// has made an instance in is told it has no signing keys, and one whose only key
// is still waiting to be promoted that none signs. A deployment set up as the
// guides set it up is told nothing it could act on, and every check says it ran.
// One with a fault of each kind this test can make -- in its keys, clients, SAML
// providers, delivery queue, policy, tokens, factors, passwords, audit trail and
// configuration -- is told each one, by name or by count; and once the
// configuration is corrected those findings are gone from the next run while the
// faults in the data stay reported. Against a database of its own, so every count
// in a finding is this test's.
func TestDoctorNamesEachFaultInADeploymentAndNothingInAHealthyOne(t *testing.T) {
	conn := inspectScratch(t)
	ctx := context.Background()
	n := time.Now().UnixNano()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%v\n%s", err, sql)
		}
	}
	healthy := map[string]string{
		"SIGNARI_ROOT_KEY":  inspectRootKey,
		"SIGNARI_SMTP_HOST": "smtp.doctor.test",
		"SIGNARI_MAIL_FROM": "id@doctor.test",
	}
	inspectEnv(t, healthy)
	host := fmt.Sprintf("doctor-%d.test", n)
	issuer := "https://" + host

	// Nothing made yet: no keys at all, and the fix names the command.
	r := inspectNow(t, conn, issuer)
	if !inspectSaid(r, Critical, "keys", "there are no signing keys") {
		t.Fatalf("a database with no signing keys was not told so: %+v", r.Findings)
	}

	var instanceID string
	if err := conn.QueryRow(ctx, `INSERT INTO core.instances (issuer, display_name) VALUES ($1, 'Doctor')
		RETURNING id::text`, issuer).Scan(&instanceID); err != nil {
		t.Fatal(err)
	}
	root, err := keys.LoadRootKeyring(os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	// A key published and not yet promoted signs nothing, and an instance with no
	// RS256 key cannot serve SAML.
	waiting, err := keys.Generate(keys.NewKID(), keys.ES256)
	if err != nil {
		t.Fatal(err)
	}
	inspectSave(t, conn, instanceID, waiting, root)
	r = &Report{}
	if err := checkSigningKeys(ctx, conn, r); err != nil {
		t.Fatal(err)
	}
	if !inspectSaid(r, Critical, "keys", "no signing key is active") || !inspectSaid(r, Info, "keys", "no active RS256 key") {
		t.Errorf("an instance whose only key waits to be promoted: %+v", r.Findings)
	}

	// As `signari instance create` leaves it: an active ES256 and RS256 key.
	if _, err := keys.Ensure(ctx, conn, instanceID, root, keys.ES256, keys.RS256); err != nil {
		t.Fatal(err)
	}
	var trail int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM core.audit_events`).Scan(&trail); err != nil {
		t.Fatal(err)
	}
	r = inspectNow(t, conn, issuer)
	for _, f := range r.Findings {
		switch {
		case f.Severity == Info && f.Area == "policy" && strings.Contains(f.Summary, "no access policy is in force"):
		case f.Area == "database":
			// The role the test DSN signs in as, the server's version and the
			// largest tables describe the cluster the suite runs on, not this
			// deployment.
		case f.Area == "fips" && fips140.Enabled():
		case f.Area == "schema" && migrate.ExpectedFingerprint == "" &&
			strings.Contains(f.Summary, "no pinned schema fingerprint"):
		case f.Area == "audit" && trail > 0:
		default:
			t.Errorf("a healthy deployment was told: %s %s: %s", f.Severity, f.Area, f.Summary)
		}
	}
	if !inspectSaid(r, Info, "policy", "no access policy is in force") {
		t.Errorf("a deployment with no access policy was not told every client is open: %+v", r.Findings)
	}
	for _, check := range []string{
		"issuer URL", "root key", "admin API token", "outbound mail", "authenticator models", "signing keys",
		"OAuth clients", "SAML certificate expiry", "SAML service providers", "external sign-in providers",
		"delivery queue", "access policy", "sign-in flows", "authorization models", "grants to groups",
		"claim mapper scopes", "provider signing", "admin API tokens", "email second factor",
		"credential lifetime against key retention", "subject erasure", "mutual-TLS clients", "extension hooks",
		"outposts", "client profiles", "approved authenticator models", "password-only binds",
		"notification channels", "schema against its ledger", "query mode", "PostgreSQL version",
		"database role", "tenant isolation", "janitor backlog", "table growth", "fips", "passwords",
		"audit chain", "schema fingerprint pinning", "page theme",
	} {
		if !slices.Contains(r.Checked, check) {
			t.Errorf("the report does not say %q ran, so a clean result is no evidence: %v", check, r.Checked)
		}
	}
	if slices.Contains(r.Checked, "text messages") {
		t.Error("the SMS check ran with no gateway configured")
	}

	// Faults in the data.
	slug := fmt.Sprintf("dr-%d", n)
	var org string
	if err := conn.QueryRow(ctx, `INSERT INTO core.organizations (instance_id, slug, display_name, password_only_binds)
		VALUES ($1::uuid, $2, 'Doctor', 'allow') RETURNING id::text`, instanceID, slug).Scan(&org); err != nil {
		t.Fatal(err)
	}

	// A key made small for a relying party that could take no more, and three
	// SAML certificates: one expired, one within ninety days, one within the year.
	small, err := keys.GenerateSized(keys.NewKID(), keys.RS256, keys.MinRSABits)
	if err != nil {
		t.Fatal(err)
	}
	inspectSave(t, conn, instanceID, small, root)
	var es, rs string
	if err := conn.QueryRow(ctx, `SELECT
		(SELECT kid FROM core.signing_keys WHERE instance_id = $1::uuid AND algorithm = 'ES256' AND state = 'active'),
		(SELECT kid FROM core.signing_keys WHERE instance_id = $1::uuid AND algorithm = 'RS256' AND state = 'active')`,
		instanceID).Scan(&es, &rs); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE core.signing_keys SET certificate_not_after = now() - interval '10 days' WHERE kid = $1`, es)
	exec(`UPDATE core.signing_keys SET certificate_not_after = now() + interval '30 days' WHERE kid = $1`, rs)
	exec(`UPDATE core.signing_keys SET certificate_not_after = now() + interval '200 days' WHERE kid = $1`, waiting.KID())

	// A client with a plaintext redirect on a real host beside a loopback one,
	// no PKCE, signing with an algorithm the instance holds no key for; and a
	// client that authenticates by certificate with no authority to check it.
	plain, mutual := fmt.Sprintf("plain-%d", n), fmt.Sprintf("mutual-%d", n)
	exec(`INSERT INTO core.clients (client_id, org_id, display_name, client_type, client_secret_hash,
		require_pkce, id_token_signed_alg) VALUES ($1, $2::uuid, 'Plain', 'confidential', 'x', false, 'PS256')`,
		plain, org)
	exec(`INSERT INTO core.client_redirect_uris (client_id, redirect_uri)
		VALUES ($1, 'http://app.doctor.test/cb'), ($1, 'http://127.0.0.1:9000/cb')`, plain)
	exec(`INSERT INTO core.clients (client_id, org_id, display_name, client_type, client_secret_hash, tls_subject_dn)
		VALUES ($1, $2::uuid, 'Mutual', 'confidential', 'x', 'CN=doctor')`, mutual, org)
	exec(`INSERT INTO core.client_redirect_uris (client_id, redirect_uri) VALUES ($1, 'https://app.doctor.test/cb')`,
		mutual)

	// A service provider that must sign its requests and has no certificate to
	// check them with, and one with a logout URL and no certificate.
	exec(`WITH signed AS (
			INSERT INTO core.saml_providers (org_id, entity_id, display_name, want_authn_requests_signed)
			VALUES ($1::uuid, $2, 'Signed', true) RETURNING id
		), logout AS (
			INSERT INTO core.saml_providers (org_id, entity_id, display_name)
			VALUES ($1::uuid, $3, 'Logout') RETURNING id
		)
		INSERT INTO core.saml_slo_urls (provider_id, url, binding)
		SELECT id, 'https://sp.doctor.test/slo', 'HTTP-Redirect' FROM logout`,
		org, "https://signed.doctor.test/"+slug, "https://logout.doctor.test/"+slug)

	// An upstream OIDC provider that lets people sign up and is not trusted to
	// have verified their address; a logout notice that ran out of retries.
	exec(`INSERT INTO core.identity_providers (org_id, slug, display_name, kind, client_id, allow_signup,
		trust_email_verification, enabled) VALUES ($1::uuid, $2, 'Upstream', 'oidc', 'c', true, false, true)`,
		org, "up-"+slug)
	exec(`INSERT INTO core.outbox (topic, payload, attempts) VALUES ('backchannel_logout', '{}', 8)`)

	// A policy that asks where an address is.
	exec(`INSERT INTO core.access_policies (org_id, document) VALUES ($1::uuid, $2)`, org, `
version: 1
policies:
  - name: only-here
    when: {client: payroll}
    require:
      from_countries: [GB]
tests:
  - name: from a listed country
    given: {client: payroll, country: GB}
    expect: allow
  - name: from another
    given: {client: payroll, country: FR}
    expect: deny
`)

	// Admin tokens: one about to lapse, one made forty days ago and never used.
	exec(`INSERT INTO core.admin_tokens (name, token_hash, scopes, created_at, expires_at, last_used_at) VALUES
		('expiring', sha256(convert_to($1::text, 'UTF8')), ARRAY['clients:read'], now(), now() + interval '7 days', now()),
		('forgotten', sha256(convert_to($2::text, 'UTF8')), ARRAY['clients:read'], now() - interval '40 days', NULL, NULL)`,
		fmt.Sprintf("expiring-%d", n), fmt.Sprintf("forgotten-%d", n))

	// Four people: one signs in with an emailed code and a password hashed with
	// no pepper; one has a verified phone and the current pepper; one an old
	// pepper still configured; one a pepper nobody configured any more.
	person := func(email, hash string) string {
		t.Helper()
		var id string
		if err := conn.QueryRow(ctx, `
			WITH u AS (
				INSERT INTO core.users (org_id, email, user_handle, status)
				VALUES ($1::uuid, $2::text, decode(md5($2::text) || md5($2::text || '.'), 'hex'), 'active')
				RETURNING id, org_id
			), p AS (
				INSERT INTO core.password_credentials (user_id, org_id, hash, algorithm)
				SELECT id, org_id, $3::text, 'argon2id' FROM u
			)
			SELECT id::text FROM u`, org, email, hash).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	const phc = "$argon2id$v=19$m=19456,t=2,p=1%s$c2FsdHNhbHQ$aGFzaGhhc2g"
	emailed := person("emailed@doctor.test", fmt.Sprintf(phc, ""))
	phoned := person("phoned@doctor.test", fmt.Sprintf(phc, ",k=cur"))
	person("older@doctor.test", fmt.Sprintf(phc, ",k=old"))
	person("lost@doctor.test", fmt.Sprintf(phc, ",k=gone"))
	exec(`INSERT INTO core.email_otp_credentials (user_id, org_id, address, verified_at)
		VALUES ($1::uuid, $2::uuid, 'emailed@doctor.test', now())`, emailed, org)
	exec(`INSERT INTO core.sms_otp_credentials (user_id, org_id, number, verified_at)
		VALUES ($1::uuid, $2::uuid, '+447700900123', now())`, phoned, org)

	// A credential issued for a month, a subject key, a provider registered
	// before providers were signed for, and a grant to a group that does not exist.
	config := fmt.Sprintf("Monthly%d", n)
	exec(`INSERT INTO core.credential_configurations (org_id, config_id, format, vct, always_claims, lifetime)
		VALUES ($1::uuid, $2, 'dc+sd-jwt', 'https://doctor.test/v', ARRAY['a'], interval '30 days')`, org, config)
	exec(`INSERT INTO core.subject_keys (subject_id, wrapped_dek, wrap_key_ref)
		VALUES ($1::uuid, decode(md5($1::uuid::text), 'hex'), 'doctor-root')`, emailed)
	exec(`INSERT INTO core.providers (org_id, name, hook, url, mode, timeout_ms)
		VALUES ($1::uuid, 'provider-authorize', 'authorize', 'https://pdp.doctor.test', 'fail_closed', 1000)`, org)
	ghost := fmt.Sprintf("ghost-%d", n)
	exec(`INSERT INTO core.relations (org_id, subject_type, subject_id, relation, object_type, object_id)
		VALUES ($1::uuid, 'group', $2, 'viewer', 'document', 'payroll')`, org, ghost)

	// Three audit entries, the second altered after it was written.
	for i := range 3 {
		tx, err := conn.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := audit.Write(ctx, tx, audit.Event{Type: "test.doctor", Detail: map[string]any{"n": i}}); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	var altered int64
	if err := conn.QueryRow(ctx, `SELECT id FROM core.audit_events WHERE event_type = 'test.doctor'
		ORDER BY id OFFSET 1 LIMIT 1`).Scan(&altered); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE core.audit_events SET detail = '{"n": 99}' WHERE id = $1`, altered)

	// Faults in the configuration.
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "root-key")
	if err := os.WriteFile(keyFile, []byte(inspectRootKey), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyFile, 0o644); err != nil {
		t.Fatal(err)
	}
	peppers := "cur:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)) +
		",old:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	inspectEnv(t, map[string]string{
		"SIGNARI_ROOT_KEY_FILE":    keyFile,
		"SIGNARI_ADMIN_TOKEN":      "short-token",
		"SIGNARI_MAIL_FROM":        "id@doctor.test",
		"SIGNARI_SMS_GATEWAY":      "webhook",
		"SIGNARI_FIDO_MDS_PATH":    filepath.Join(dir, "no-such-blob.jwt"),
		"SIGNARI_LDAP_ADDR":        ":3893",
		"SIGNARI_LDAP_ORG_ID":      org,
		"SIGNARI_RADIUS_ADDR":      ":1812",
		"SIGNARI_RADIUS_ORG_ID":    org,
		"SIGNARI_PASSWORD_PEPPERS": peppers,
		"SIGNARI_THEME_DIR":        t.TempDir(),
	})
	r = inspectNow(t, conn, "http://"+host+"/")
	for _, want := range []struct {
		sev        Severity
		area, says string
	}{
		{Critical, "issuer", "the issuer is plaintext HTTP"},
		{Warning, "issuer", "the issuer ends with a slash"},
		{Critical, "root key", "which its group or others may read"},
		{Critical, "admin API", "the admin token is 11 characters"},
		{Warning, "mail", "no SMTP is configured"},
		{Critical, "mail", "1 user(s) use email as a second factor and no SMTP is configured"},
		{Warning, "sms", "SMS is enabled for numbers in every country"},
		{Warning, "authenticator models", "SIGNARI_FIDO_MDS_PATH is set but the file cannot be read"},
		{Warning, "keys", fmt.Sprintf("RS256 key %s is 2048 bits, below the %d", small.KID(), keys.RSABits)},
		{Critical, "SAML", fmt.Sprintf("the SAML certificate for key %s expired", es)},
		{Warning, "SAML", fmt.Sprintf("the SAML certificate for key %s expires in", rs)},
		{Info, "SAML", fmt.Sprintf("the SAML certificate for key %s expires in", waiting.KID())},
		{Critical, "clients", "1 redirect URI(s) are plaintext HTTP on a non-loopback host"},
		{Warning, "clients", "1 enabled client(s) do not require PKCE"},
		{Critical, "clients", plain + " signs with PS256 and its instance holds no active PS256 key"},
		{Critical, "mutual-TLS", "1 client(s) use tls_client_auth and SIGNARI_TLS_CLIENT_CA is not set"},
		{Critical, "saml", "1 provider(s) require signed AuthnRequests but have no signing certificate"},
		{Warning, "saml", "1 provider(s) have a logout URL but no signing certificate"},
		{Info, "federation", "1 generic OIDC provider(s) allow sign-up"},
		{Critical, "logout delivery", "1 notice(s) have exhausted their retries"},
		{Warning, "policy", slug + "'s access policy asks where an address is"},
		{Warning, "admin API", "1 admin token(s) expire within 14 days"},
		{Info, "admin API", "1 admin token(s) created over 30 days ago have never been used"},
		{Info, "keys", fmt.Sprintf("1 credential configuration(s) outlive the %s key retention floor: %s (720h0m0s)",
			keys.MinPassiveBeforeRetire, config)},
		{Info, "erasure", "1 subject key(s) are stored"},
		{Warning, "providers", "organisation " + slug + ": the authorize provider is called without a Signari-Signature"},
		{Warning, "password-only binds", fmt.Sprintf("organisation %q accepts a password alone through the LDAP "+
			"listener and the RADIUS listener", slug)},
		{Info, "notifications", "3 active account(s) have only one notification channel"},
		{Warning, "authorization", fmt.Sprintf("1 relation(s) in %s are granted to groups that do not exist (%s)",
			slug, ghost)},
		{Critical, "passwords", `1 passwords were hashed with pepper "gone", which SIGNARI_PASSWORD_PEPPERS does not hold`},
		{Info, "passwords", `1 passwords are still hashed with pepper "old"`},
		{Info, "passwords", "1 passwords are still hashed with no pepper"},
		{Critical, "audit", fmt.Sprintf("the audit chain is broken at entry %d", altered)},
		{Warning, "audit", "no signed audit head exists"},
		{Warning, "theme", "no page there overrides anything"},
	} {
		if !inspectSaid(r, want.sev, want.area, want.says) {
			t.Errorf("doctor did not report %s %s: %q", want.sev, want.area, want.says)
		}
	}
	if inspectAbout(r, "policy", "no access policy is in force") {
		t.Error("a deployment with an access policy was told it has none")
	}
	if inspectAbout(r, "admin API", "no scoped tokens exist") {
		t.Error("the environment token was reported as the only way in while scoped tokens are live")
	}
	if !slices.Contains(r.Checked, "text messages") {
		t.Error("the SMS check did not say it ran with a gateway configured")
	}
	if t.Failed() {
		for _, f := range r.Findings {
			t.Logf("%s %s: %s", f.Severity, f.Area, f.Summary)
		}
	}

	// The operator corrects the configuration. What it caused is gone; what is
	// wrong in the data is still said.
	inspectEnv(t, map[string]string{
		"SIGNARI_ROOT_KEY":             inspectRootKey,
		"SIGNARI_ADMIN_TOKEN":          strings.Repeat("a", 40),
		"SIGNARI_SMTP_HOST":            "smtp.doctor.test",
		"SIGNARI_MAIL_FROM":            "id@doctor.test",
		"SIGNARI_SMS_GATEWAY":          "webhook",
		"SIGNARI_SMS_ALLOWED_PREFIXES": "+44",
		"SIGNARI_TLS_CLIENT_CA":        "/etc/signari/client-ca.pem",
		"SIGNARI_GEOIP_STATIC":         "203.0.113.0/24=GB,51.5,-0.1",
		"SIGNARI_PASSWORD_PEPPERS":     peppers,
	})
	r = inspectNow(t, conn, issuer)
	for _, gone := range []struct{ area, says string }{
		{"issuer", ""},
		{"root key", ""},
		{"admin API", "the admin token is"},
		{"mail", ""},
		{"sms", ""},
		{"authenticator models", ""},
		{"mutual-TLS", ""},
		{"policy", "asks where an address is"},
		{"password-only binds", ""},
		{"theme", ""},
	} {
		if inspectAbout(r, gone.area, gone.says) {
			t.Errorf("once corrected, doctor still reports %s %q: %+v", gone.area, gone.says, r.Findings)
		}
	}
	for _, still := range []struct {
		sev        Severity
		area, says string
	}{
		{Critical, "logout delivery", "1 notice(s) have exhausted their retries"},
		{Critical, "clients", plain + " signs with PS256"},
		{Critical, "audit", fmt.Sprintf("broken at entry %d", altered)},
	} {
		if !inspectSaid(r, still.sev, still.area, still.says) {
			t.Errorf("correcting the configuration hid a fault in the data: %s %s %q", still.sev, still.area, still.says)
		}
	}

	// Every scoped token revoked, the environment token is the only way in.
	exec(`UPDATE core.admin_tokens SET revoked_at = now()`)
	r = &Report{}
	if err := checkAdminTokens(ctx, conn, r); err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 1 || !inspectSaid(r, Warning, "admin API", "no scoped tokens exist") {
		t.Errorf("with every scoped token revoked and SIGNARI_ADMIN_TOKEN set: %+v", r.Findings)
	}

	// A pepper list serve would refuse, and a head interval it would refuse, are
	// reported as what they are rather than as the state of the data.
	t.Setenv("SIGNARI_PASSWORD_PEPPERS", "not a pepper")
	r = &Report{}
	if err := checkPasswordHashes(ctx, conn, r); err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 1 || !inspectSaid(r, Critical, "passwords", "SIGNARI_PASSWORD_PEPPERS") {
		t.Errorf("a malformed pepper list: %+v", r.Findings)
	}
	t.Setenv("SIGNARI_AUDIT_HEAD_INTERVAL", "5s")
	r = &Report{}
	if err := checkAuditChain(ctx, conn, r); err != nil {
		t.Fatal(err)
	}
	if !inspectSaid(r, Warning, "audit", "SIGNARI_AUDIT_HEAD_INTERVAL") || inspectAbout(r, "audit", "no signed audit head") {
		t.Errorf("a head interval under a minute: %+v", r.Findings)
	}
}
