package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/safedial"
	"signari.dev/engine/internal/store/storetest"
)

// The commands that bring identities in: upstream identity providers, wallet
// sign-ins, SAML upstreams, directories, realms and the source a migration
// verifies against. Each test is an operator's journey through one of them, run in
// process against the test database, and checks what the commands left there.

// fedinDB is the test database, connected, with a root key in the environment for
// the commands that seal something. It skips the test when there is no database.
func fedinDB(t *testing.T) (string, *pgx.Conn) {
	t.Helper()
	dsn := os.Getenv("SIGNARI_TEST_DSN")
	if dsn == "" {
		t.Skip("SIGNARI_TEST_DSN not set")
	}
	if os.Getenv("SIGNARI_ROOT_KEY") == "" {
		t.Setenv("SIGNARI_ROOT_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	}
	db, err := pgx.Connect(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close(context.Background()) })
	return dsn, db
}

// fedinOrg makes an instance and an organisation of the test's own, removed with
// everything in it when the test ends.
func fedinOrg(t *testing.T, db *pgx.Conn) string {
	t.Helper()
	var org string
	if err := db.QueryRow(context.Background(), `
		WITH i AS (INSERT INTO core.instances (issuer, display_name)
		           VALUES ('https://fedin-' || gen_random_uuid() || '.test', 'federation in') RETURNING id)
		INSERT INTO core.organizations (instance_id, slug, display_name)
		SELECT id, 'f' || substr(gen_random_uuid()::text, 1, 8), 'Federation in' FROM i
		RETURNING id::text`).Scan(&org); err != nil {
		t.Fatal(err)
	}
	storetest.Forget(t, db, org)
	return org
}

// fedinUser puts an active person with that address in the organisation.
func fedinUser(t *testing.T, db *pgx.Conn, org, email string) string {
	t.Helper()
	var id string
	if err := db.QueryRow(context.Background(), `
		INSERT INTO core.users (org_id, email, user_handle)
		VALUES ($1::uuid, $2, decode(repeat(md5(random()::text), 4), 'hex')) RETURNING id::text`,
		org, email).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// fedinSlug is a name no other run has used: provider slugs are unique across
// the whole database.
func fedinSlug(prefix string) string {
	return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
}

// fedinRun runs one command in process against the test database and answers
// what it printed.
func fedinRun(t *testing.T, dsn string, args ...string) (string, error) {
	t.Helper()
	full := append(append([]string{}, args...), "-dsn", dsn)
	return captureStdout(t, func() error { return run(full) })
}

// fedinMust runs a command that has to succeed.
func fedinMust(t *testing.T, dsn string, args ...string) string {
	t.Helper()
	out, err := fedinRun(t, dsn, args...)
	if err != nil {
		t.Fatalf("signari %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// fedinRefused runs a command that has to be refused with a message saying want.
func fedinRefused(t *testing.T, dsn, want string, args ...string) {
	t.Helper()
	out, err := fedinRun(t, dsn, args...)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("signari %s: want a refusal saying %q, got %v\n%s", strings.Join(args, " "), want, err, out)
	}
}

// fedinSays checks that what a command printed says each of wants.
func fedinSays(t *testing.T, out string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(out, w) {
			t.Errorf("the output does not say %q:\n%s", w, out)
		}
	}
}

// fedinRows reads a `-o json` listing.
func fedinRows(t *testing.T, out string) []map[string]any {
	t.Helper()
	start := strings.Index(out, "[")
	if start < 0 {
		t.Fatalf("no JSON array in the listing:\n%s", out)
	}
	var rows []map[string]any
	if err := json.Unmarshal([]byte(out[start:]), &rows); err != nil {
		t.Fatalf("the listing is not a JSON array: %v\n%s", err, out)
	}
	return rows
}

// fedinRow is the listed row whose key holds value, or nil.
func fedinRow(rows []map[string]any, key, value string) map[string]any {
	for _, r := range rows {
		if r[key] == value {
			return r
		}
	}
	return nil
}

// fedinFile writes content to a file of the test's own and answers its path.
func fedinFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// fedinKey is a fresh P-256 key.
func fedinKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// fedinCert is a self-signed certificate for key, a certificate authority's when
// ca, good until notAfter, as DER.
func fedinCert(t *testing.T, key *ecdsa.PrivateKey, ca bool, notAfter time.Time) []byte {
	t.Helper()
	// Valid from an hour ago, or from two days before it ends if that is earlier,
	// so a certificate meant to have expired already has.
	notBefore := time.Now().Add(-time.Hour)
	if earlier := notAfter.Add(-48 * time.Hour); earlier.Before(notBefore) {
		notBefore = earlier
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "federation in test"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	if ca {
		tmpl.IsCA = true
		tmpl.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// fedinPEM wraps DER in a PEM block of that type.
func fedinPEM(typ string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
}

// fedinPKCS8 is a private key as a PKCS#8 PEM, as a .p8 file or a client key holds one.
func fedinPKCS8(t *testing.T, key any) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return fedinPEM("PRIVATE KEY", der)
}

// fedinJWKS is a JWK Set holding key's public half, for signing.
func fedinJWKS(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	raw, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "fedin-1",
		Algorithm: string(jose.ES256), Use: "sig"}}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// fedinOutbound lets the commands reach srv: its certificate trusted, and loopback
// allowed, as an operator would for a provider on an internal network.
func fedinOutbound(t *testing.T, srv *httptest.Server) {
	t.Helper()
	bundle := fedinFile(t, "ca.pem", fedinPEM("CERTIFICATE", srv.Certificate().Raw))
	t.Setenv("SIGNARI_CA_BUNDLE", bundle)
	t.Setenv("SIGNARI_OUTBOUND_ALLOW_PRIVATE", "127.0.0.1")
	t.Cleanup(func() {
		_ = safedial.AllowPrivate("")
		_ = safedial.TrustBundle("")
	})
}

// fedinOIDC is an OpenID provider on loopback: a discovery document naming itself
// and a key set with one signing key, reachable by the commands.
func fedinOIDC(t *testing.T) *httptest.Server {
	t.Helper()
	jwks := fedinJWKS(t, fedinKey(t))
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 srv.URL,
				"authorization_endpoint": srv.URL + "/authorize",
				"token_endpoint":         srv.URL + "/token",
				"userinfo_endpoint":      srv.URL + "/userinfo",
				"jwks_uri":               srv.URL + "/jwks",
				"end_session_endpoint":   srv.URL + "/logout",
			})
		case "/jwks":
			_, _ = w.Write(jwks)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	fedinOutbound(t, srv)
	return srv
}

// An operator registers a GitHub sign-in, sees it listed, is refused the same slug
// a second time, checks it, lets its assertions in, takes it out of service and
// puts it back. The client secret is sealed at rest, and each refusal names what
// was missing.
func TestAGitHubProviderIsRegisteredListedAndTakenOutOfService(t *testing.T) {
	dsn, db := fedinDB(t)
	ctx := context.Background()
	org := fedinOrg(t, db)
	slug := fedinSlug("gh")

	fedinRefused(t, dsn, "give -org", "idp", "add", "-slug", slug, "-kind", "github", "-client-id-ext", "id")
	fedinRefused(t, dsn, "give -slug", "idp", "add", "-org", org, "-kind", "github", "-client-id-ext", "id")
	fedinRefused(t, dsn, "give -client-id-ext", "idp", "add", "-org", org, "-slug", slug, "-kind", "github")
	fedinRefused(t, dsn, "-metadata is for a SAML upstream", "idp", "add", "-org", org, "-slug", slug,
		"-kind", "github", "-client-id-ext", "id", "-metadata", "upstream.xml")
	fedinRefused(t, dsn, "needs -issuer", "idp", "add", "-org", org, "-slug", slug, "-kind", "oidc",
		"-client-id-ext", "id")
	fedinRefused(t, dsn, "is for a generic provider", "idp", "add", "-org", org, "-slug", slug, "-kind", "github",
		"-client-id-ext", "id", "-trust-email-verification")

	out := fedinMust(t, dsn, "idp", "add", "-org", org, "-slug", slug, "-kind", "github", "-name", "GitHub",
		"-client-id-ext", "gh-client", "-client-secret", "gh-secret-value")
	fedinSays(t, out, "registered GitHub (github)", "/login/with/"+slug, "/login/callback/"+slug,
		"Email verification")
	var secret []byte
	if err := db.QueryRow(ctx, `SELECT client_secret FROM core.identity_providers WHERE org_id = $1::uuid AND slug = $2`,
		org, slug).Scan(&secret); err != nil {
		t.Fatal(err)
	}
	if len(secret) == 0 || strings.Contains(string(secret), "gh-secret-value") {
		t.Errorf("the client secret is not sealed at rest: %q", secret)
	}
	fedinRefused(t, dsn, "already taken", "idp", "add", "-org", org, "-slug", slug, "-kind", "github",
		"-client-id-ext", "again")

	row := fedinRow(fedinRows(t, fedinMust(t, dsn, "idp", "list", "-o", "json")), "slug", slug)
	if row == nil || row["kind"] != "github" || row["name"] != "GitHub" || row["enabled"] != true ||
		row["allow_signup"] != true || row["allow_assertions"] != false || row["linked"] != float64(0) {
		t.Errorf("the provider is listed as %v", row)
	}
	fedinSays(t, fedinMust(t, dsn, "idp", "list"), "SLUG", slug)

	// GitHub publishes nothing to ask, and the check says so rather than failing.
	fedinSays(t, fedinMust(t, dsn, "idp", "check", "-slug", slug), "publishes no discovery document")
	fedinRefused(t, dsn, "give -slug", "idp", "check")
	fedinRefused(t, dsn, "idp list", "idp", "check", "-slug", "nobody-"+slug)

	fedinSays(t, fedinMust(t, dsn, "idp", "assertions", "-slug", slug, "-allow-assertions"), "assertions allowed")
	fedinSays(t, fedinMust(t, dsn, "idp", "disable", "-slug", slug), "is disabled", "Links to it are kept")
	fedinSays(t, fedinMust(t, dsn, "idp", "assertions", "-slug", slug, "-allow-assertions"), "currently disabled")
	row = fedinRow(fedinRows(t, fedinMust(t, dsn, "idp", "list", "-o", "json")), "slug", slug)
	if row == nil || row["enabled"] != false || row["allow_assertions"] != true {
		t.Errorf("after disabling, the provider is listed as %v", row)
	}
	fedinSays(t, fedinMust(t, dsn, "idp", "assertions", "-slug", slug, "-allow-assertions=false"), "assertions refused")
	fedinSays(t, fedinMust(t, dsn, "idp", "enable", "-slug", slug), "is enabled")
	var enabled, assertions bool
	if err := db.QueryRow(ctx, `SELECT enabled, allow_jwt_bearer FROM core.identity_providers WHERE slug = $1`, slug).
		Scan(&enabled, &assertions); err != nil {
		t.Fatal(err)
	}
	if !enabled || assertions {
		t.Errorf("enabled %v and assertions %v, want true and false", enabled, assertions)
	}

	fedinRefused(t, dsn, "give -slug", "idp", "disable")
	fedinRefused(t, dsn, "`signari idp list`", "idp", "enable", "-slug", "nobody-"+slug)
	fedinRefused(t, dsn, "-slug is required", "idp", "assertions")
	fedinRefused(t, dsn, "no identity provider with slug", "idp", "assertions", "-slug", "nobody-"+slug)
}

// The settings an operator gives a provider after registering it: the address
// domains it signs in, where a sign-out goes on to, what a sign-in passes on, the
// claim its groups arrive in and what they grant, claims routed into attributes,
// kept tokens, multi-factor claims, address trust and how this engine signs in at
// its token endpoint. Each is read back from the database, and each is refused
// where the provider cannot honour it.
func TestAProviderTakesItsSettingsAndRefusesWhatItCannotHonour(t *testing.T) {
	dsn, db := fedinDB(t)
	ctx := context.Background()
	org := fedinOrg(t, db)
	slug, apple := fedinSlug("ghs"), fedinSlug("apple")
	fedinMust(t, dsn, "idp", "add", "-org", org, "-slug", slug, "-kind", "github",
		"-client-id-ext", "gh-client", "-client-secret", "gh-secret")
	out := fedinMust(t, dsn, "idp", "add", "-org", org, "-slug", apple, "-kind", "apple",
		"-client-id-ext", "com.example.signin")
	fedinSays(t, out, "registered "+apple+" (apple)")

	// Domains, folded to lower case, one provider to a domain.
	domain := fmt.Sprintf("fedin%d.test", time.Now().UnixNano())
	fedinSays(t, fedinMust(t, dsn, "idp", "domains", "-slug", slug, "-domains", strings.ToUpper(domain)+",eng."+domain),
		"signs in addresses at "+domain)
	var domains []string
	if err := db.QueryRow(ctx, `SELECT login_domains FROM core.identity_providers WHERE slug = $1`, slug).
		Scan(&domains); err != nil {
		t.Fatal(err)
	}
	if len(domains) != 2 || domains[0] != domain {
		t.Errorf("the domains are stored as %v", domains)
	}
	fedinRefused(t, dsn, "already signs in one of those domains", "idp", "domains", "-slug", apple, "-domains", domain)
	fedinRefused(t, dsn, "is not a domain", "idp", "domains", "-slug", slug, "-domains", "not a domain")
	fedinSays(t, fedinMust(t, dsn, "idp", "domains", "-slug", slug, "-domains", ""), "nobody is sent here")
	fedinRefused(t, dsn, "give -slug", "idp", "domains", "-domains", domain)

	// A sign-out that goes on to the provider, https only.
	fedinSays(t, fedinMust(t, dsn, "idp", "logout", "-slug", slug, "-url", "https://github.example.test/logout"),
		"goes on to https://github.example.test/logout", "/logout/complete")
	fedinRefused(t, dsn, "is not an https address", "idp", "logout", "-slug", slug, "-url", "http://github.example.test/")
	var endSession string
	if err := db.QueryRow(ctx, `SELECT COALESCE(end_session_url, '') FROM core.identity_providers WHERE slug = $1`,
		slug).Scan(&endSession); err != nil {
		t.Fatal(err)
	}
	if endSession != "https://github.example.test/logout" {
		t.Errorf("the end-session URL is %q", endSession)
	}
	fedinSays(t, fedinMust(t, dsn, "idp", "logout", "-slug", slug, "-url", ""), "stops here")
	fedinRefused(t, dsn, "give -slug", "idp", "logout")

	// What a sign-in passes on.
	fedinSays(t, fedinMust(t, dsn, "idp", "forward", "-slug", slug, "-forward", "prompt, login_hint"),
		"passes on prompt, login_hint")
	var forward []string
	if err := db.QueryRow(ctx, `SELECT forward_parameters FROM core.identity_providers WHERE slug = $1`, slug).
		Scan(&forward); err != nil {
		t.Fatal(err)
	}
	if strings.Join(forward, ",") != "prompt,login_hint" {
		t.Errorf("forwarded parameters are %v", forward)
	}
	fedinRefused(t, dsn, "is not one of", "idp", "forward", "-slug", slug, "-forward", "client_secret")
	fedinSays(t, fedinMust(t, dsn, "idp", "forward", "-slug", slug, "-forward", ""), "tells it nothing")
	fedinRefused(t, dsn, "give -slug", "idp", "forward")

	// Groups: the claim they arrive in, and which of them grant a local group.
	fedinSays(t, fedinMust(t, dsn, "idp", "group-claim", "-slug", slug, "-claim", "teams"), `the "teams" claim`)
	fedinRefused(t, dsn, "the name of a claim", "idp", "group-claim", "-slug", slug, "-claim", " ")
	fedinRefused(t, dsn, "give -slug and -claim", "idp", "group-claim", "-slug", slug)
	if _, err := db.Exec(ctx, `INSERT INTO core.groups (org_id, name, display_name) VALUES ($1::uuid, 'engineering', 'Engineering')`,
		org); err != nil {
		t.Fatal(err)
	}
	fedinSays(t, fedinMust(t, dsn, "idp", "group-map", "-slug", slug, "-remote-group", "acme/eng", "-group", "engineering"),
		`"acme/eng" now grants "engineering"`)
	mapped := func() int {
		t.Helper()
		var n int
		if err := db.QueryRow(ctx, `SELECT count(*) FROM core.idp_group_map m
			JOIN core.identity_providers p ON p.id = m.provider_id WHERE p.slug = $1`, slug).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := mapped(); n != 1 {
		t.Errorf("%d group mappings after mapping one", n)
	}
	fedinRefused(t, dsn, "no group of that name", "idp", "group-map", "-slug", slug, "-remote-group", "acme/ops",
		"-group", "operations")
	fedinSays(t, fedinMust(t, dsn, "idp", "group-map", "-slug", slug, "-remote-group", "acme/eng", "-group",
		"engineering", "-remove"), "no longer grants")
	if n := mapped(); n != 0 {
		t.Errorf("%d group mappings after removing the one", n)
	}
	fedinRefused(t, dsn, "does not map", "idp", "group-map", "-slug", slug, "-remote-group", "acme/eng",
		"-group", "engineering", "-remove")
	fedinRefused(t, dsn, "give -slug, -remote-group and -group", "idp", "group-map", "-slug", slug)
	fedinRefused(t, dsn, "no identity provider with slug", "idp", "group-map", "-slug", "nobody-"+slug,
		"-remote-group", "a", "-group", "engineering")

	// A claim routed into a declared attribute, then made authoritative, then removed.
	if _, err := db.Exec(ctx, `INSERT INTO core.user_attribute_schema (org_id, name) VALUES ($1::uuid, 'department')`,
		org); err != nil {
		t.Fatal(err)
	}
	fedinSays(t, fedinMust(t, dsn, "idp", "attribute-map", "-slug", slug, "-claim", "company", "-attribute",
		"department", "-max-length", "64"), `"company" -> attribute "department" (max 64 bytes)`, "A value already present is kept")
	fedinSays(t, fedinMust(t, dsn, "idp", "attribute-map", "-slug", slug, "-claim", "company", "-attribute",
		"department", "-max-length", "64", "-overwrite"), "-overwrite is on")
	var overwrite bool
	var maxLength int
	if err := db.QueryRow(ctx, `SELECT m.overwrite, m.max_length FROM core.idp_attribute_map m
		JOIN core.identity_providers p ON p.id = m.provider_id WHERE p.slug = $1 AND m.upstream_claim = 'company'`,
		slug).Scan(&overwrite, &maxLength); err != nil {
		t.Fatal(err)
	}
	if !overwrite || maxLength != 64 {
		t.Errorf("the mapping is stored with overwrite %v and max length %d", overwrite, maxLength)
	}
	fedinRefused(t, dsn, `no attribute named "badge"`, "idp", "attribute-map", "-slug", slug, "-claim", "badge",
		"-attribute", "badge")
	fedinSays(t, fedinMust(t, dsn, "idp", "attribute-map", "-slug", slug, "-claim", "company", "-attribute",
		"department", "-remove"), "no longer maps")
	fedinRefused(t, dsn, "does not map", "idp", "attribute-map", "-slug", slug, "-claim", "company", "-attribute",
		"department", "-remove")
	fedinRefused(t, dsn, "give -slug, -claim and -attribute", "idp", "attribute-map", "-slug", slug)
	fedinRefused(t, dsn, "no identity provider with slug", "idp", "attribute-map", "-slug", "nobody-"+slug,
		"-claim", "c", "-attribute", "department")

	// Kept tokens, off and on again.
	fedinSays(t, fedinMust(t, dsn, "idp", "store-tokens", "-slug", slug, "-store-tokens=false"), "nothing is kept")
	var keep bool
	if err := db.QueryRow(ctx, `SELECT store_tokens FROM core.identity_providers WHERE slug = $1`, slug).
		Scan(&keep); err != nil {
		t.Fatal(err)
	}
	if keep {
		t.Error("tokens are still kept after -store-tokens=false")
	}
	fedinSays(t, fedinMust(t, dsn, "idp", "store-tokens", "-slug", slug), "scope broker."+slug)
	fedinRefused(t, dsn, "give -slug", "idp", "store-tokens")

	// GitHub sends no ID token, so no multi-factor claim can be read from it, and
	// its address verification is the preset's, not the operator's.
	fedinRefused(t, dsn, "sends no ID token", "idp", "trust-mfa", "-slug", slug, "-upstream-amr", "mfa")
	fedinSays(t, fedinMust(t, dsn, "idp", "trust-mfa", "-slug", slug), "no upstream claim counts as multi-factor")
	fedinRefused(t, dsn, "give -slug", "idp", "trust-mfa")
	fedinSays(t, fedinMust(t, dsn, "idp", "verified-email", "-slug", slug, "-require-verified-email=false"),
		"may be created on an unverified address")
	fedinRefused(t, dsn, "only a generic OIDC provider's", "idp", "verified-email", "-slug", slug,
		"-trust-email-verification")
	fedinRefused(t, dsn, "-require-verified-email=true|false", "idp", "verified-email", "-slug", slug)
	fedinRefused(t, dsn, "give -slug", "idp", "verified-email", "-require-verified-email=true")

	// How this engine signs in at the token endpoint: the secret, then a key, then
	// mutual TLS with that key's certificate.
	key := fedinKey(t)
	keyFile := fedinFile(t, "client.key", fedinPKCS8(t, key))
	certFile := fedinFile(t, "client.pem", fedinPEM("CERTIFICATE", fedinCert(t, key, false, time.Now().Add(24*time.Hour))))
	otherKey := fedinKey(t)
	otherCert := fedinFile(t, "other.pem", fedinPEM("CERTIFICATE", fedinCert(t, otherKey, false,
		time.Now().Add(24*time.Hour))))
	fedinSays(t, fedinMust(t, dsn, "idp", "auth", "-slug", slug, "-method", "client_secret_basic"),
		"with client_secret_basic")
	fedinRefused(t, dsn, "private_key_jwt needs a client key", "idp", "auth", "-slug", slug, "-method", "private_key_jwt")
	fedinSays(t, fedinMust(t, dsn, "idp", "auth", "-slug", slug, "-method", "private_key_jwt", "-client-key-file", keyFile),
		"with private_key_jwt")
	fedinRefused(t, dsn, "not for this key", "idp", "auth", "-slug", slug, "-method", "tls_client_auth",
		"-client-cert-file", otherCert)
	fedinSays(t, fedinMust(t, dsn, "idp", "auth", "-slug", slug, "-method", "tls_client_auth", "-client-cert-file", certFile),
		"with tls_client_auth")
	var method string
	var hasKey, hasCert bool
	if err := db.QueryRow(ctx, `SELECT token_auth_method, client_key IS NOT NULL, client_certificate IS NOT NULL
		FROM core.identity_providers WHERE slug = $1`, slug).Scan(&method, &hasKey, &hasCert); err != nil {
		t.Fatal(err)
	}
	if method != "tls_client_auth" || !hasKey || !hasCert {
		t.Errorf("token authentication is %q, key %v, certificate %v", method, hasKey, hasCert)
	}
	fedinRefused(t, dsn, "is not a token authentication method", "idp", "auth", "-slug", slug, "-method", "magic")
	fedinRefused(t, dsn, "has no client secret to send", "idp", "auth", "-slug", apple, "-method", "client_secret_basic")
	fedinRefused(t, dsn, "give -slug and -method", "idp", "auth", "-slug", slug)
	fedinRefused(t, dsn, "reading the client key", "idp", "auth", "-slug", slug, "-method", "private_key_jwt",
		"-client-key-file", filepath.Join(t.TempDir(), "missing.key"))
	fedinRefused(t, dsn, "reading the client certificate", "idp", "auth", "-slug", slug, "-method", "tls_client_auth",
		"-client-cert-file", filepath.Join(t.TempDir(), "missing.pem"))
	fedinRefused(t, dsn, "no identity provider with slug", "idp", "auth", "-slug", "nobody-"+slug, "-method",
		"client_secret_post")
}

// A generic OpenID provider is discovered when it is registered, so the endpoints
// it publishes are what is stored; a check reads them again with its keys and the
// sign-out endpoint it offers; its multi-factor and address claims are taken as
// the operator says; and when it is gone the check says where it stopped.
func TestAGenericOIDCProviderIsDiscoveredCheckedAndTrustedAsTold(t *testing.T) {
	dsn, db := fedinDB(t)
	ctx := context.Background()
	org := fedinOrg(t, db)
	srv := fedinOIDC(t)
	slug := fedinSlug("oidc")

	fedinRefused(t, dsn, "discovering", "idp", "add", "-org", org, "-slug", slug, "-kind", "oidc",
		"-issuer", srv.URL+"/elsewhere", "-client-id-ext", "c")
	out := fedinMust(t, dsn, "idp", "add", "-org", org, "-slug", slug, "-kind", "oidc", "-issuer", srv.URL,
		"-client-id-ext", "fedin-client", "-trust-email-verification")
	fedinSays(t, out, "discovered "+srv.URL, "authorize : "+srv.URL+"/authorize", "jwks      : "+srv.URL+"/jwks",
		"trusted, because you passed -trust-email-verification")
	var issuer, jwks string
	if err := db.QueryRow(ctx, `SELECT COALESCE(issuer, ''), COALESCE(jwks_url, '') FROM core.identity_providers
		WHERE org_id = $1::uuid AND slug = $2`, org, slug).Scan(&issuer, &jwks); err != nil {
		t.Fatal(err)
	}
	if issuer != srv.URL || jwks != srv.URL+"/jwks" {
		t.Errorf("stored issuer %q and key URL %q", issuer, jwks)
	}

	fedinSays(t, fedinMust(t, dsn, "idp", "check", "-slug", slug), "discovery and 1 signing keys read",
		"it publishes "+srv.URL+"/logout")

	out = fedinMust(t, dsn, "idp", "trust-mfa", "-slug", slug, "-upstream-amr", "mfa,hwk", "-upstream-acr", "urn:fedin:mfa")
	fedinSays(t, out, "amr in [mfa, hwk] or acr in [urn:fedin:mfa]")
	var amr, acr []string
	if err := db.QueryRow(ctx, `SELECT mfa_amr, mfa_acr FROM core.identity_providers WHERE slug = $1`, slug).
		Scan(&amr, &acr); err != nil {
		t.Fatal(err)
	}
	if strings.Join(amr, ",") != "mfa,hwk" || strings.Join(acr, ",") != "urn:fedin:mfa" {
		t.Errorf("multi-factor claims are stored as %v and %v", amr, acr)
	}

	out = fedinMust(t, dsn, "idp", "verified-email", "-slug", slug, "-trust-email-verification=true",
		"-require-verified-email=false")
	fedinSays(t, out, "believes the provider's email_verified claim", "may be created on an unverified address")
	out = fedinMust(t, dsn, "idp", "verified-email", "-slug", slug, "-trust-email-verification=false",
		"-require-verified-email=true")
	fedinSays(t, out, "recorded as unverified", "needs an address it verified")
	var trusted, required bool
	if err := db.QueryRow(ctx, `SELECT trust_email_verification, require_verified_email FROM core.identity_providers
		WHERE slug = $1`, slug).Scan(&trusted, &required); err != nil {
		t.Fatal(err)
	}
	if trusted || !required {
		t.Errorf("trust %v and require %v after the second change", trusted, required)
	}

	out = fedinMust(t, dsn, "idp", "assertions", "-slug", slug, "-allow-assertions")
	if strings.Contains(out, "WARNING") || strings.Contains(out, "NOTE") {
		t.Errorf("a discovered provider with keys is warned about:\n%s", out)
	}

	// The provider goes away: the check stops at discovery and says so.
	srv.Close()
	fedinRefused(t, dsn, "discovery failed", "idp", "check", "-slug", slug)
}

// A workload's issuer is registered by the keys it publishes, which are read at
// once; its assertions are let in; a subject it asserts is linked to a person,
// listed, refused a second person, and unlinked. It signs nobody in, so every
// sign-in setting is refused for it.
func TestAnAssertionIssuerIsTrustedAndItsSubjectsLinkedToPeople(t *testing.T) {
	dsn, db := fedinDB(t)
	ctx := context.Background()
	org := fedinOrg(t, db)
	srv := fedinOIDC(t)
	slug := fedinSlug("workload")
	issuer := "https://" + slug + ".example.test"

	fedinRefused(t, dsn, "give -org", "idp", "add-issuer", "-slug", slug, "-issuer", issuer, "-jwks-url", srv.URL+"/jwks")
	fedinRefused(t, dsn, "give -slug", "idp", "add-issuer", "-org", org, "-issuer", issuer, "-jwks-url", srv.URL+"/jwks")
	fedinRefused(t, dsn, "give -issuer", "idp", "add-issuer", "-org", org, "-slug", slug, "-jwks-url", srv.URL+"/jwks")
	fedinRefused(t, dsn, "give -jwks-url", "idp", "add-issuer", "-org", org, "-slug", slug, "-issuer", issuer)
	fedinRefused(t, dsn, "reading", "idp", "add-issuer", "-org", org, "-slug", slug, "-issuer", issuer,
		"-jwks-url", srv.URL+"/nothing-here")

	out := fedinMust(t, dsn, "idp", "add-issuer", "-org", org, "-slug", slug, "-name", "Build workers",
		"-issuer", issuer, "-jwks-url", srv.URL+"/jwks")
	fedinSays(t, out, "read 1 key(s)", "registered "+slug+" as an assertion issuer for "+issuer, "NOT yet accepted")
	fedinRefused(t, dsn, "already taken", "idp", "add-issuer", "-org", org, "-slug", slug, "-issuer", issuer,
		"-jwks-url", srv.URL+"/jwks")
	fedinSays(t, fedinMust(t, dsn, "idp", "assertions", "-slug", slug, "-allow-assertions"), "assertions allowed")
	row := fedinRow(fedinRows(t, fedinMust(t, dsn, "idp", "list", "-o", "json")), "slug", slug)
	if row == nil || row["kind"] != "assertion" || row["allow_assertions"] != true || row["allow_signup"] != false {
		t.Errorf("the issuer is listed as %v", row)
	}

	ada := "ada-" + slug + "@example.test"
	grace := "grace-" + slug + "@example.test"
	fedinUser(t, db, org, ada)
	fedinUser(t, db, org, grace)
	fedinSays(t, fedinMust(t, dsn, "idp", "links", "-slug", slug), "has no links")
	fedinSays(t, fedinMust(t, dsn, "idp", "link", "-slug", slug, "-subject", "build-1", "-email", ada),
		"build-1 at "+slug+" now acts as "+ada)
	fedinSays(t, fedinMust(t, dsn, "idp", "link", "-slug", slug, "-subject", "build-1", "-email", ada), "already acts as")
	fedinRefused(t, dsn, "idp links -slug "+slug, "idp", "link", "-slug", slug, "-subject", "build-1", "-email", grace)
	fedinRefused(t, dsn, "no person with the address", "idp", "link", "-slug", slug, "-subject", "build-2",
		"-email", "nobody@example.test")
	fedinRefused(t, dsn, "needs -slug, -subject and -email", "idp", "link", "-slug", slug, "-subject", "build-2")
	fedinRefused(t, dsn, "`signari idp list` shows them", "idp", "link", "-slug", "nobody-"+slug, "-subject", "s",
		"-email", ada)

	links := fedinRows(t, fedinMust(t, dsn, "idp", "links", "-slug", slug, "-o", "json"))
	if len(links) != 1 || links[0]["subject"] != "build-1" || links[0]["person"] != ada || links[0]["status"] != "active" {
		t.Errorf("the links are listed as %v", links)
	}
	fedinSays(t, fedinMust(t, dsn, "idp", "links", "-slug", slug), "build-1  "+ada)
	row = fedinRow(fedinRows(t, fedinMust(t, dsn, "idp", "list", "-o", "json")), "slug", slug)
	if row == nil || row["linked"] != float64(1) {
		t.Errorf("the issuer is listed with %v linked accounts", row)
	}
	fedinRefused(t, dsn, "needs -slug", "idp", "links")

	fedinSays(t, fedinMust(t, dsn, "idp", "unlink", "-slug", slug, "-subject", "build-1"), "is unlinked")
	var n int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM core.federated_identities f
		JOIN core.identity_providers p ON p.id = f.provider_id WHERE p.slug = $1`, slug).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("%d links are left after unlinking the one", n)
	}
	fedinRefused(t, dsn, "has no link for subject", "idp", "unlink", "-slug", slug, "-subject", "build-1")
	fedinRefused(t, dsn, "needs -slug and -subject", "idp", "unlink", "-slug", slug)
	fedinRefused(t, dsn, "`signari idp list` shows them", "idp", "unlink", "-slug", "nobody-"+slug, "-subject", "s")

	// Nobody signs in through it, so nothing about a sign-in can be set on it.
	fedinRefused(t, dsn, "signs nobody in", "idp", "domains", "-slug", slug, "-domains", "workload.example.test")
	fedinRefused(t, dsn, "has no session to end", "idp", "logout", "-slug", slug, "-url", "https://x.example.test/")
	fedinRefused(t, dsn, "takes no authorization request", "idp", "forward", "-slug", slug, "-forward", "prompt")
	fedinRefused(t, dsn, "hands over no token to keep", "idp", "store-tokens", "-slug", slug)
	fedinRefused(t, dsn, "is an assertion issuer", "idp", "verified-email", "-slug", slug,
		"-require-verified-email=true")
	fedinRefused(t, dsn, "has no token endpoint", "idp", "auth", "-slug", slug, "-method", "client_secret_post")
}

// An Apple sign-in's client secret is a JWT this side signs with the team's .p8
// key; the command mints one and stores it, and refuses another provider, a
// missing key, a key that is not PEM, a key Apple would not issue and a missing
// team id.
func TestAnAppleClientSecretIsMintedFromTheTeamKey(t *testing.T) {
	dsn, db := fedinDB(t)
	ctx := context.Background()
	org := fedinOrg(t, db)
	slug, gh := fedinSlug("apple"), fedinSlug("ghapple")
	fedinMust(t, dsn, "idp", "add", "-org", org, "-slug", slug, "-kind", "apple", "-client-id-ext", "com.example.fedin")
	fedinMust(t, dsn, "idp", "add", "-org", org, "-slug", gh, "-kind", "github", "-client-id-ext", "gh")

	appleKey := fedinKey(t)
	p8 := fedinFile(t, "AuthKey.p8", fedinPKCS8(t, appleKey))
	out := fedinMust(t, dsn, "idp", "apple-secret", "-slug", slug, "-apple-team", "TEAM123456", "-apple-key-id",
		"KEY1234567", "-apple-key", p8)
	fedinSays(t, out, "minted Apple client secret for "+slug, "services id : com.example.fedin", "six months")
	var secret []byte
	if err := db.QueryRow(ctx, `SELECT client_secret FROM core.identity_providers WHERE slug = $1`, slug).
		Scan(&secret); err != nil {
		t.Fatal(err)
	}
	// Sealed under the root key, as every provider secret is: the loader opens
	// this column with it, so a secret stored in clear left the provider unable
	// to load. What it opens to is the JWT Apple expects, signed with the team's key.
	root, err := keys.LoadRootKeyring(os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := root.Open(secret, "idp_client_secret")
	if err != nil {
		t.Fatalf("the stored client secret does not open under the root key: %v", err)
	}
	jws, err := jose.ParseSignedCompact(string(plain), []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatalf("the client secret is not a compact JWS: %v", err)
	}
	if kid := jws.Signatures[0].Header.KeyID; kid != "KEY1234567" {
		t.Errorf("the client secret names key %q, not KEY1234567", kid)
	}
	payload, err := jws.Verify(&appleKey.PublicKey)
	if err != nil {
		t.Fatalf("the client secret does not verify with the team's key: %v", err)
	}
	var claims struct {
		Iss string `json:"iss"`
		Sub string `json:"sub"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Iss != "TEAM123456" || claims.Sub != "com.example.fedin" {
		t.Errorf("the client secret claims iss %q and sub %q, not the team and the services id", claims.Iss, claims.Sub)
	}

	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fedinRefused(t, dsn, "give -slug", "idp", "apple-secret")
	fedinRefused(t, dsn, "no identity provider with slug", "idp", "apple-secret", "-slug", "nobody-"+slug)
	fedinRefused(t, dsn, "only Apple uses a signed client secret", "idp", "apple-secret", "-slug", gh, "-apple-key", p8)
	fedinRefused(t, dsn, "give -apple-key", "idp", "apple-secret", "-slug", slug, "-apple-team", "TEAM123456")
	fedinRefused(t, dsn, "reading the .p8 key", "idp", "apple-secret", "-slug", slug, "-apple-team", "TEAM123456",
		"-apple-key-id", "K", "-apple-key", filepath.Join(t.TempDir(), "missing.p8"))
	fedinRefused(t, dsn, "give the Apple team id", "idp", "apple-secret", "-slug", slug, "-apple-key-id", "K",
		"-apple-key", p8)
	fedinRefused(t, dsn, "the key is not PEM", "idp", "apple-secret", "-slug", slug, "-apple-team", "TEAM123456",
		"-apple-key-id", "K", "-apple-key", fedinFile(t, "plain.p8", "not a key"))
	fedinRefused(t, dsn, "Apple issues ECDSA P-256", "idp", "apple-secret", "-slug", slug, "-apple-team", "TEAM123456",
		"-apple-key-id", "K", "-apple-key", fedinFile(t, "ed.p8", fedinPKCS8(t, edKey)))
}
