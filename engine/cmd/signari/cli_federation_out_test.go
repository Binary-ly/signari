package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/safedial"
	"signari.dev/engine/internal/saml"
	"signari.dev/engine/internal/store/storetest"
)

// The commands that send people, and what happens to them, out to other
// systems: SAML service providers, SCIM and native provisioning targets, Shared
// Signals streams and sources, and event subscriptions. Each test is one
// operator's way through a family of commands, run in process through run() as
// the binary runs them, in an organisation of its own that is removed
// afterwards.

// fedoutEnv is a test's database and the organisation it works in.
type fedoutEnv struct {
	ctx context.Context
	db  *pgx.Conn
	dsn string
	org string
}

// fedoutSetup connects to the test database and makes an organisation, or skips
// when there is no database.
func fedoutSetup(t *testing.T) *fedoutEnv {
	t.Helper()
	dsn := os.Getenv("SIGNARI_TEST_DSN")
	if dsn == "" {
		t.Skip("SIGNARI_TEST_DSN not set")
	}
	if os.Getenv("SIGNARI_ROOT_KEY") == "" {
		t.Setenv("SIGNARI_ROOT_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	}
	ctx := context.Background()
	db, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	// Registered first, so it runs after every cleanup that deletes through it.
	t.Cleanup(func() { _ = db.Close(context.Background()) })
	e := &fedoutEnv{ctx: ctx, db: db, dsn: dsn}
	e.org = e.newOrg(t)
	return e
}

// newOrg makes an organisation in an instance of its own, removed when the test
// ends.
func (e *fedoutEnv) newOrg(t *testing.T) string {
	t.Helper()
	var org string
	if err := e.db.QueryRow(e.ctx, `
		WITH i AS (INSERT INTO core.instances (issuer, display_name)
		           VALUES ('https://fedout-' || gen_random_uuid() || '.test', 'federation out test') RETURNING id)
		INSERT INTO core.organizations (instance_id, slug, display_name)
		SELECT id, 'f' || substr(gen_random_uuid()::text, 1, 8), 'Federation out' FROM i
		RETURNING id::text`).Scan(&org); err != nil {
		t.Fatal(err)
	}
	storetest.Forget(t, e.db, org)
	return org
}

// run runs one command against the test database and answers what it printed.
func (e *fedoutEnv) run(t *testing.T, command string, flags ...string) (string, error) {
	t.Helper()
	args := slices.Concat(strings.Fields(command), []string{"-dsn", e.dsn}, flags)
	return captureStdout(t, func() error { return run(args) })
}

// must runs a command that has to succeed, and answers what it printed.
func (e *fedoutEnv) must(t *testing.T, command string, flags ...string) string {
	t.Helper()
	out, err := e.run(t, command, flags...)
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", command, strings.Join(flags, " "), err, out)
	}
	return out
}

// refused runs a command that has to fail, with an error saying want.
func (e *fedoutEnv) refused(t *testing.T, want, command string, flags ...string) {
	t.Helper()
	out, err := e.run(t, command, flags...)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("%s %s: got %v (printed %q), want an error saying %q", command, strings.Join(flags, " "),
			err, out, want)
	}
}

// count answers a query's one number.
func (e *fedoutEnv) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := e.db.QueryRow(e.ctx, query, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

// text answers a query's one value as text, "" for NULL.
func (e *fedoutEnv) text(t *testing.T, query string, args ...any) string {
	t.Helper()
	var s *string
	if err := e.db.QueryRow(e.ctx, query, args...).Scan(&s); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	if s == nil {
		return ""
	}
	return *s
}

// joined answers a query's rows of one text column, joined by ", ".
func (e *fedoutEnv) joined(t *testing.T, query string, args ...any) string {
	t.Helper()
	rows, err := e.db.Query(e.ctx, query, args...)
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return strings.Join(got, ", ")
}

// exec runs a statement the test needs, failing it if the statement does.
func (e *fedoutEnv) exec(t *testing.T, statement string, args ...any) {
	t.Helper()
	if _, err := e.db.Exec(e.ctx, statement, args...); err != nil {
		t.Fatalf("%s: %v", statement, err)
	}
}

// user adds an active person to org and answers their id.
func (e *fedoutEnv) user(t *testing.T, org, email string) string {
	t.Helper()
	var id string
	if err := e.db.QueryRow(e.ctx, `INSERT INTO core.users (org_id, email, user_handle)
		VALUES ($1::uuid, $2, decode(repeat(md5(gen_random_uuid()::text), 4), 'hex')) RETURNING id::text`,
		org, email).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// fedoutWant says which of wants the output of what does not contain.
func fedoutWant(t *testing.T, what, out string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(out, w) {
			t.Errorf("%s printed no %q:\n%s", what, w, out)
		}
	}
}

// fedoutRows decodes the JSON array `-o json` prints.
func fedoutRows(t *testing.T, printed string) []map[string]any {
	t.Helper()
	var rows []map[string]any
	if err := json.Unmarshal([]byte(printed), &rows); err != nil {
		t.Fatalf("-o json printed no JSON array: %v\n%.400s", err, printed)
	}
	return rows
}

// fedoutRow is the row whose key holds value, or nil.
func fedoutRow(rows []map[string]any, key, value string) map[string]any {
	for _, r := range rows {
		if r[key] == value {
			return r
		}
	}
	return nil
}

// fedoutFile writes content to a file of its own and answers its path.
func fedoutFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// fedoutTrust lets the commands reach srv, a TLS server on loopback, as an
// operator's SIGNARI_OUTBOUND_ALLOW_PRIVATE and SIGNARI_CA_BUNDLE would: through
// run(), which reads both, and for a handler called directly, which does not.
func fedoutTrust(t *testing.T, srv *httptest.Server) {
	t.Helper()
	// Registered before the Setenv calls, so it runs after they are undone and
	// puts back what the environment says.
	t.Cleanup(func() {
		_ = safedial.AllowPrivate(os.Getenv("SIGNARI_OUTBOUND_ALLOW_PRIVATE"))
		_ = safedial.TrustBundle(os.Getenv("SIGNARI_CA_BUNDLE"))
	})
	bundle := fedoutFile(t, "ca.pem",
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
	t.Setenv("SIGNARI_OUTBOUND_ALLOW_PRIVATE", "127.0.0.1")
	t.Setenv("SIGNARI_CA_BUNDLE", bundle)
	t.Setenv("SIGNARI_SCIM_CA_BUNDLE", "")
	if err := safedial.AllowPrivate("127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if err := safedial.TrustBundle(bundle); err != nil {
		t.Fatal(err)
	}
}

// fedoutCert is a self-signed ECDSA certificate valid for a day, as PEM and as
// the base64 DER a metadata document carries.
func fedoutCert(t *testing.T) (pemText, der64 string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "service provider"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		base64.StdEncoding.EncodeToString(der)
}

// fedoutRSACert is an RSA-2048 certificate, the kind an assertion is encrypted to.
func fedoutRSACert(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "encryption"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// fedoutSPDocument is a service provider's unsigned metadata: a signing key, an
// artifact resolution service, a logout URL and two ACS URLs, acs the default.
func fedoutSPDocument(entity, cert, acs string) string {
	return fmt.Sprintf(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="%s">
<SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
<KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>%s</X509Certificate></X509Data></KeyInfo></KeyDescriptor>
<ArtifactResolutionService index="1" Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://sp.example.test/ars"/>
<SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://sp.example.test/slo"/>
<AssertionConsumerService index="1" isDefault="true" Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="%s"/>
<AssertionConsumerService index="2" Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.test/other"/>
</SPSSODescriptor></EntityDescriptor>`, entity, cert, acs)
}

// fedoutIdPDocument is an identity provider's metadata, which declares no
// service provider.
func fedoutIdPDocument(entity, cert string) string {
	return fmt.Sprintf(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="%s">
<IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
<KeyDescriptor><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>%s</X509Certificate></X509Data></KeyInfo></KeyDescriptor>
<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/sso"/>
</IDPSSODescriptor></EntityDescriptor>`, entity, cert)
}

// A service provider typed in with flags is checked before anything is written,
// stored with every URL and key it was given, and listed. Registered again in a
// second organisation it answers at that organisation's endpoints, and the two
// trade the deployment's endpoints only when one has left them.
func TestASAMLProviderFromFlagsIsRegisteredListedAndMovedBetweenEndpoints(t *testing.T) {
	e := fedoutSetup(t)
	entity := fmt.Sprintf("https://sp-%d.example.test/saml", time.Now().UnixNano())
	signing, _ := fedoutCert(t)
	certFile := fedoutFile(t, "signing.pem", signing)
	encFile := fedoutFile(t, "encryption.pem", fedoutRSACert(t))
	missing := filepath.Join(t.TempDir(), "missing.pem")
	const acs = "https://sp.example.test/acs"
	base := []string{"-org", e.org, "-entity-id", entity, "-acs", acs}

	e.refused(t, "give -org", "saml add-sp", "-entity-id", entity, "-acs", acs)
	e.refused(t, "give -entity-id", "saml add-sp", "-org", e.org, "-acs", acs)
	e.refused(t, "give -acs", "saml add-sp", "-org", e.org, "-entity-id", entity)
	e.refused(t, "must be https", "saml add-sp", "-org", e.org, "-entity-id", entity, "-acs", "http://sp.example.test/acs")
	e.refused(t, "with no signing certificate", "saml add-sp", slices.Concat(base, []string{
		"-slo", "https://sp.example.test/slo"})...)
	e.refused(t, "takes index=URL", "saml add-sp", slices.Concat(base, []string{"-artifact-resolution", "first"})...)
	e.refused(t, "reading the service provider certificate", "saml add-sp",
		slices.Concat(base, []string{"-sp-cert", missing})...)
	e.refused(t, "reading the service provider encryption certificate", "saml add-sp",
		slices.Concat(base, []string{"-sp-encryption-cert", missing})...)
	e.refused(t, "needs RSA", "saml add-sp", slices.Concat(base, []string{"-sp-cert", certFile,
		"-sp-encryption-cert", certFile})...)
	if n := e.count(t, `SELECT count(*) FROM core.saml_providers WHERE entity_id = $1`, entity); n != 0 {
		t.Fatalf("refused registrations left %d providers", n)
	}

	out := e.must(t, "saml add-sp", slices.Concat(base, []string{"-name", "Flags SP",
		"-slo", "https://sp.example.test/slo", "-slo-binding", "HTTP-POST", "-sp-cert", certFile,
		"-sp-encryption-cert", encFile, "-want-signed-requests",
		"-artifact-acs", "https://sp.example.test/artifact", "-ecp-acs", "https://sp.example.test/ecp",
		"-artifact-resolution", "1=https://sp.example.test/ars"})...)
	fedoutWant(t, "saml add-sp", out, "registered Flags SP", "entity id : "+entity, "NameID    : persistent",
		"pairwise", "encrypted to the certificate given", "must be signed",
		"logout    : https://sp.example.test/slo on HTTP-POST")
	if strings.Contains(out, "Another organisation holds") {
		t.Errorf("the only holder of an entity id was told another holds it:\n%s", out)
	}
	var id string
	var signed, encrypted, orgEndpoint bool
	if err := e.db.QueryRow(e.ctx, `SELECT id::text, want_authn_requests_signed, sp_encryption_cert IS NOT NULL,
		       org_endpoint
		  FROM core.saml_providers WHERE org_id = $1::uuid AND entity_id = $2`, e.org, entity).
		Scan(&id, &signed, &encrypted, &orgEndpoint); err != nil {
		t.Fatal(err)
	}
	if !signed || !encrypted || orgEndpoint {
		t.Errorf("stored signed requests %v, encrypted %v, org endpoint %v; want true, true, false",
			signed, encrypted, orgEndpoint)
	}
	if got := e.joined(t, `SELECT url || ' ' || binding FROM core.saml_acs_urls WHERE provider_id = $1::uuid
		ORDER BY url`, id); got != "https://sp.example.test/acs HTTP-POST, https://sp.example.test/artifact HTTP-Artifact, "+
		"https://sp.example.test/ecp PAOS" {
		t.Errorf("ACS URLs stored as %s", got)
	}
	if got := e.joined(t, `SELECT url || ' ' || binding FROM core.saml_slo_urls WHERE provider_id = $1::uuid`,
		id); got != "https://sp.example.test/slo HTTP-POST" {
		t.Errorf("logout URLs stored as %s", got)
	}
	if got := e.joined(t, `SELECT endpoint_index::text || '=' || url FROM core.saml_artifact_resolution
		WHERE provider_id = $1::uuid`, id); got != "1=https://sp.example.test/ars" {
		t.Errorf("artifact resolution stored as %s", got)
	}

	e.refused(t, "already has a service provider with entity id", "saml add-sp", base...)
	// The assertions are encrypted, and a SAML 1.1 token would go in the clear.
	e.refused(t, "a SAML 1.1 token is not encrypted here", "saml wsfed-token", "-org", e.org, "-entity-id", entity,
		"-saml-version", "1.1")

	other := e.newOrg(t)
	out = e.must(t, "saml add-sp", "-org", other, "-entity-id", entity, "-acs", "https://other.example.test/acs",
		"-nameid-format", "emailAddress")
	fedoutWant(t, "saml add-sp in a second organisation", out, "Another organisation holds this entity id",
		"/saml/org/<slug>/metadata", "NameID    : emailAddress", "logout    : not configured")
	e.refused(t, "several organisations hold that entity id", "saml wsfed-token", "-entity-id", entity,
		"-saml-version", "2.0")
	// The deployment's endpoints are the first organisation's, so the second
	// cannot move there until the first has moved to its own.
	e.refused(t, "already registered in this deployment", "saml org-endpoint", "-org", other, "-entity-id", entity,
		"-remove")
	out = e.must(t, "saml org-endpoint", "-org", e.org, "-entity-id", entity)
	fedoutWant(t, "saml org-endpoint", out, "answers at its organisation's endpoints")
	out = e.must(t, "saml org-endpoint", "-org", other, "-entity-id", entity, "-remove")
	fedoutWant(t, "saml org-endpoint -remove", out, "answers at the deployment's endpoints")
	if got := e.joined(t, `SELECT CASE WHEN org_id = $2::uuid THEN 'first' ELSE 'second' END || ' ' || org_endpoint
		  FROM core.saml_providers WHERE entity_id = $1 ORDER BY 1`, entity, e.org); got != "first true, second false" {
		t.Errorf("after the move the providers' endpoints are %s", got)
	}
	e.refused(t, "give -entity-id", "saml org-endpoint", "-org", e.org)
	e.refused(t, "no SAML service provider with entity id", "saml org-endpoint", "-org", e.org,
		"-entity-id", "https://nobody.example.test/saml")

	var listed []map[string]any
	for _, r := range fedoutRows(t, e.must(t, "saml list", "-o", "json")) {
		if r["entity_id"] == entity {
			listed = append(listed, r)
		}
	}
	if len(listed) != 2 {
		t.Fatalf("saml list -o json shows %d providers with the entity id, want 2: %v", len(listed), listed)
	}
	byName := map[string]map[string]any{}
	for _, r := range listed {
		byName[fmt.Sprint(r["name"])] = r
	}
	if r := byName["Flags SP"]; r == nil || r["name_id_format"] != "persistent" || r["enabled"] != true ||
		r["acs"] != "https://sp.example.test/acs, https://sp.example.test/artifact, https://sp.example.test/ecp" {
		t.Errorf("the first provider is listed as %v", r)
	}
	if r := byName[entity]; r == nil || r["name_id_format"] != "emailAddress" || r["acs"] != "https://other.example.test/acs" ||
		r["idp_initiated"] != false || r["wsfed_saml_version"] != "2.0" {
		t.Errorf("the second provider, named by default for its entity id, is listed as %v", r)
	}
	fedoutWant(t, "saml list", e.must(t, "saml list"), "ENTITY ID", "PORTAL", "WSFED")
}

// A service provider registered from its metadata takes its URLs and key from
// it, refusing a document nobody vouched for. Read again it changes only when
// asked: -dry-run shows what moved and keeps it, a refresh applies it and is
// audited, and a document that stopped describing a service provider is refused.
func TestASAMLProviderFromMetadataIsReadAgainOnlyAsAsked(t *testing.T) {
	e := fedoutSetup(t)
	stamp := time.Now().UnixNano()
	entity := fmt.Sprintf("https://meta-%d.example.test/sp", stamp)
	pemText, der64 := fedoutCert(t)
	first := fmt.Sprintf("https://sp.example.test/acs-%d", stamp)
	doc := fedoutFile(t, "sp.xml", fedoutSPDocument(entity, der64, first))
	signer := fedoutFile(t, "signer.pem", pemText)
	idp := fedoutFile(t, "idp.xml", fedoutIdPDocument(entity, der64))
	at := []string{"-org", e.org, "-entity-id", entity}

	e.refused(t, "give -org", "saml add-sp", "-metadata", doc, "-metadata-unsigned")
	e.refused(t, "would be a second answer", "saml add-sp", "-org", e.org, "-metadata", doc, "-metadata-unsigned",
		"-acs", "https://sp.example.test/acs")
	e.refused(t, "say by name", "saml add-sp", "-org", e.org, "-metadata", doc)
	e.refused(t, "say by name", "saml add-sp", "-org", e.org, "-metadata", doc, "-metadata-unsigned",
		"-metadata-signer", signer)
	e.refused(t, "offers no key for encryption", "saml add-sp", "-org", e.org, "-metadata", doc,
		"-metadata-unsigned", "-metadata-encrypt")
	e.refused(t, "declares no SAML 2.0 service provider", "saml add-sp", "-org", e.org, "-metadata", idp,
		"-metadata-unsigned")
	if _, err := e.run(t, "saml add-sp", "-org", e.org, "-metadata", filepath.Join(t.TempDir(), "none.xml"),
		"-metadata-unsigned"); err == nil {
		t.Error("metadata from a file that does not exist was taken")
	}
	if n := e.count(t, `SELECT count(*) FROM core.saml_providers WHERE entity_id = $1`, entity); n != 0 {
		t.Fatalf("refused registrations left %d providers", n)
	}

	out := e.must(t, "saml add-sp", "-org", e.org, "-metadata", doc, "-metadata-unsigned", "-name", "Metadata SP")
	fedoutWant(t, "saml add-sp -metadata", out, "registered Metadata SP", "entity id : "+entity,
		"ACS       : "+first+" https://sp.example.test/other", "NameID    : persistent",
		"logout    : https://sp.example.test/slo on HTTP-Redirect", "note: read from a file")
	var id string
	var read, fromURL, keyed bool
	if err := e.db.QueryRow(e.ctx, `SELECT id::text, metadata_read_at IS NOT NULL, metadata_url IS NOT NULL,
		       sp_signing_cert IS NOT NULL
		  FROM core.saml_providers WHERE org_id = $1::uuid AND entity_id = $2`, e.org, entity).
		Scan(&id, &read, &fromURL, &keyed); err != nil {
		t.Fatal(err)
	}
	if !read || fromURL || !keyed {
		t.Errorf("stored read %v, with a URL %v, with its key %v; want true, false, true", read, fromURL, keyed)
	}
	acsOf := func() string {
		t.Helper()
		return e.joined(t, `SELECT url FROM core.saml_acs_urls WHERE provider_id = $1::uuid
			ORDER BY is_default DESC, url`, id)
	}
	if got := acsOf(); got != first+", https://sp.example.test/other" {
		t.Errorf("ACS URLs stored as %s", got)
	}
	audited := func() int {
		t.Helper()
		return e.count(t, `SELECT count(*) FROM core.audit_events WHERE org_id = $1::uuid
			AND event_type = 'admin.saml_metadata_read'`, e.org)
	}

	e.refused(t, "give -entity-id", "saml refresh-sp", "-org", e.org, "-metadata", doc, "-metadata-unsigned")
	e.refused(t, "no service provider has the entity id", "saml refresh-sp", "-org", e.org,
		"-entity-id", "https://nobody.example.test/sp", "-metadata", doc, "-metadata-unsigned")
	// Read from a file, it names nowhere to read it again from.
	e.refused(t, "nothing says where this partner's metadata comes from", "saml refresh-sp",
		slices.Concat(at, []string{"-metadata-unsigned"})...)

	out = e.must(t, "saml refresh-sp", slices.Concat(at, []string{"-metadata", doc, "-metadata-unsigned"})...)
	fedoutWant(t, "saml refresh-sp with what it said before", out, "nothing has changed")
	if n := audited(); n != 1 {
		t.Errorf("a refresh was audited %d times, want once", n)
	}

	moved := fmt.Sprintf("https://sp.example.test/acs-moved-%d", stamp)
	movedDoc := fedoutFile(t, "moved.xml", fedoutSPDocument(entity, der64, moved))
	out = e.must(t, "saml refresh-sp", slices.Concat(at, []string{"-metadata", movedDoc, "-metadata-unsigned",
		"-dry-run"})...)
	fedoutWant(t, "saml refresh-sp -dry-run", out, "acs_urls", "was : "+first+" https://sp.example.test/other",
		"now : "+moved+" https://sp.example.test/other", "-dry-run: nothing was changed")
	if got := acsOf(); got != first+", https://sp.example.test/other" {
		t.Errorf("a dry run changed the ACS URLs to %s", got)
	}
	if n := audited(); n != 1 {
		t.Errorf("a dry run was audited: %d records, want 1", n)
	}

	out = e.must(t, "saml refresh-sp", slices.Concat(at, []string{"-metadata", movedDoc, "-metadata-unsigned"})...)
	fedoutWant(t, "saml refresh-sp", out, "acs_urls", "now : "+moved)
	if strings.Contains(out, "nothing was changed") {
		t.Errorf("a refresh said it changed nothing:\n%s", out)
	}
	if got := acsOf(); got != moved+", https://sp.example.test/other" {
		t.Errorf("after the refresh the ACS URLs are %s", got)
	}
	if n := audited(); n != 2 {
		t.Errorf("after two refreshes %d are audited", n)
	}

	e.refused(t, "no longer declares a SAML 2.0 service provider", "saml refresh-sp",
		slices.Concat(at, []string{"-metadata", idp, "-metadata-unsigned"})...)
	if got := acsOf(); got != moved+", https://sp.example.test/other" {
		t.Errorf("a refused refresh left the ACS URLs as %s", got)
	}
}

// What a service provider is told, and how a sign-in to it starts, each change
// only what they name and refuse what would fail quietly later: an attribute
// nobody declared, a group that does not exist, a NameID a person could choose,
// a logout URL in the clear, a RelayState too long to carry.
func TestASAMLProvidersReleaseSettingsChangeOnlyWhatTheyName(t *testing.T) {
	e := fedoutSetup(t)
	stamp := time.Now().UnixNano()
	entity := fmt.Sprintf("https://release-%d.example.test/sp", stamp)
	transient := fmt.Sprintf("https://transient-%d.example.test/sp", stamp)
	e.must(t, "saml add-sp", "-org", e.org, "-entity-id", entity, "-acs", "https://release.example.test/acs")
	e.must(t, "saml add-sp", "-org", e.org, "-entity-id", transient, "-acs", "https://transient.example.test/acs",
		"-nameid-format", "transient")
	e.exec(t, `INSERT INTO core.user_attribute_schema (org_id, name) VALUES ($1::uuid, 'department')`, e.org)
	e.exec(t, `INSERT INTO core.user_attribute_schema (org_id, name, user_readable, user_writable)
		VALUES ($1::uuid, 'nickname', true, true)`, e.org)
	e.exec(t, `INSERT INTO core.groups (org_id, name, display_name) VALUES ($1::uuid, 'fedout-staff', 'Staff')`, e.org)
	at := []string{"-org", e.org, "-entity-id", entity}
	nobody := []string{"-org", e.org, "-entity-id", "https://nobody.example.test/sp"}
	with := func(base []string, more ...string) []string { return slices.Concat(base, more) }
	column := func(expr string) string {
		t.Helper()
		return e.text(t, `SELECT (`+expr+`)::text FROM core.saml_providers WHERE org_id = $1::uuid AND entity_id = $2`,
			e.org, entity)
	}
	const claim = "urn:oid:2.5.4.11"

	e.refused(t, "give -entity-id (the service provider) and -claim", "saml attribute-release", at...)
	e.refused(t, "no SAML service provider with entity id", "saml attribute-release",
		with(nobody, "-claim", claim, "-attribute", "department")...)
	e.refused(t, "give -attribute", "saml attribute-release", with(at, "-claim", claim)...)
	e.refused(t, "declare it before releasing it", "saml attribute-release",
		with(at, "-claim", claim, "-attribute", "costcentre")...)
	out := e.must(t, "saml attribute-release", with(at, "-claim", claim, "-attribute", "department")...)
	fedoutWant(t, "saml attribute-release", out, fmt.Sprintf("releases %q from attribute %q", claim, "department"))
	if got := column(`attributes->>'` + claim + `'`); got != "department" {
		t.Errorf("the release is stored as %q", got)
	}
	out = e.must(t, "saml attribute-release", with(at, "-claim", claim, "-remove")...)
	fedoutWant(t, "saml attribute-release -remove", out, "no longer releases")
	if got := column(`attributes->>'` + claim + `'`); got != "" {
		t.Errorf("a removed release is still stored as %q", got)
	}
	e.refused(t, "releases no attribute", "saml attribute-release", with(at, "-claim", claim, "-remove")...)

	release := func() string {
		t.Helper()
		return e.joined(t, `SELECT r.attribute_name || ':' || array_to_string(r.only_groups, ',')
			  FROM core.saml_group_release r JOIN core.saml_providers p ON p.id = r.provider_id
			 WHERE p.org_id = $1::uuid AND p.entity_id = $2`, e.org, entity)
	}
	e.refused(t, "give -entity-id", "saml group-release", "-org", e.org)
	e.refused(t, `no group named "fedout-nosuch"`, "saml group-release", with(at, "-only", "fedout-nosuch")...)
	if got := release(); got != "" {
		t.Errorf("a refused group release was stored as %s", got)
	}
	out = e.must(t, "saml group-release", with(at, "-only", "fedout-staff", "-attribute-name", "memberOf")...)
	fedoutWant(t, "saml group-release -only", out, `receives group membership as "memberOf"`,
		"releasing only: fedout-staff")
	if got := release(); got != "memberOf:fedout-staff" {
		t.Errorf("the group release is stored as %s", got)
	}
	out = e.must(t, "saml group-release", at...)
	fedoutWant(t, "saml group-release", out, `as "groups"`, "EVERY group")
	if got := release(); got != "groups:" {
		t.Errorf("an unlimited group release is stored as %s", got)
	}
	out = e.must(t, "saml group-release", with(at, "-remove")...)
	fedoutWant(t, "saml group-release -remove", out, "no longer receives group membership")
	e.refused(t, "releases no groups already", "saml group-release", with(at, "-remove")...)

	e.refused(t, `people can edit "nickname"`, "saml nameid", with(at, "-attribute", "nickname")...)
	e.refused(t, `declares no attribute "costcentre"`, "saml nameid", with(at, "-attribute", "costcentre")...)
	e.refused(t, "a transient NameID is new every session", "saml nameid", "-org", e.org, "-entity-id", transient,
		"-attribute", "department")
	e.refused(t, "no SAML service provider with entity id", "saml nameid", nobody...)
	out = e.must(t, "saml nameid", with(at, "-attribute", "department")...)
	fedoutWant(t, "saml nameid", out, "the NameID now comes from department", "look like somebody new")
	if got := column("name_id_attribute"); got != "department" {
		t.Errorf("the NameID source is stored as %q", got)
	}
	out = e.must(t, "saml nameid", with(at, "-attribute", "username")...)
	fedoutWant(t, "saml nameid -attribute username", out, "now comes from username")
	out = e.must(t, "saml nameid", at...)
	fedoutWant(t, "saml nameid with no attribute", out, "the NameID comes from its format again")
	if got := column("name_id_attribute"); got != "" {
		t.Errorf("a cleared NameID source is still %q", got)
	}

	soap := func() string {
		t.Helper()
		return e.joined(t, `SELECT s.url FROM core.saml_slo_urls s JOIN core.saml_providers p ON p.id = s.provider_id
			 WHERE p.org_id = $1::uuid AND p.entity_id = $2 AND s.binding = 'SOAP'`, e.org, entity)
	}
	e.refused(t, "must be https", "saml soap-logout", with(at, "-url", "http://release.example.test/soap")...)
	e.refused(t, "no SAML service provider with entity id", "saml soap-logout",
		with(nobody, "-url", "https://release.example.test/soap")...)
	e.refused(t, "give -entity-id", "saml soap-logout", "-org", e.org)
	out = e.must(t, "saml soap-logout", with(at, "-url", "https://release.example.test/soap")...)
	fedoutWant(t, "saml soap-logout", out, "told of every session that ends, at https://release.example.test/soap")
	if got := soap(); got != "https://release.example.test/soap" {
		t.Errorf("the SOAP logout URL is stored as %q", got)
	}
	out = e.must(t, "saml soap-logout", at...)
	fedoutWant(t, "saml soap-logout with no URL", out, "a logout reaches it only through a browser")
	if got := soap(); got != "" {
		t.Errorf("a cleared SOAP logout URL is still %q", got)
	}

	e.refused(t, "give -entity-id and -saml-version", "saml wsfed-token", at...)
	e.refused(t, `is SAML 2.0 or 1.1, not "3.0"`, "saml wsfed-token", with(at, "-saml-version", "3.0")...)
	e.refused(t, "no SAML service provider with entity id", "saml wsfed-token", with(nobody, "-saml-version", "2.0")...)
	out = e.must(t, "saml wsfed-token", with(at, "-saml-version", "1.1")...)
	fedoutWant(t, "saml wsfed-token", out, "its WS-Federation token is SAML 1.1")
	if got := column("wsfed_saml_version"); got != "1.1" {
		t.Errorf("the WS-Federation version is stored as %q", got)
	}
	e.must(t, "saml wsfed-token", with(at, "-saml-version", "2.0")...)

	e.refused(t, "give -entity-id", "saml idp-initiated", "-org", e.org)
	e.refused(t, "no SAML service provider with entity id", "saml idp-initiated", nobody...)
	e.refused(t, "a RelayState is at most", "saml idp-initiated",
		with(at, "-relay-state", strings.Repeat("r", saml.MaxRelayState+1))...)
	out = e.must(t, "saml idp-initiated", with(at, "-relay-state", "/portal/home")...)
	fedoutWant(t, "saml idp-initiated", out, "a sign-in can start at <issuer>/saml/init/", "Most refuse one until told to")
	if got := column("idp_initiated::text || ' ' || default_relay_state"); got != "true /portal/home" {
		t.Errorf("IdP-initiated sign-in is stored as %q", got)
	}
	out = e.must(t, "saml idp-initiated", with(at, "-remove")...)
	fedoutWant(t, "saml idp-initiated -remove", out, "a sign-in can no longer start here")
	// -relay-state was not given, so the one set is kept for when it is on again.
	if got := column("idp_initiated::text || ' ' || default_relay_state"); got != "false /portal/home" {
		t.Errorf("after -remove IdP-initiated sign-in is stored as %q", got)
	}

	r := fedoutRow(fedoutRows(t, e.must(t, "saml list", "-o", "json")), "entity_id", entity)
	if r == nil || r["idp_initiated"] != false || r["wsfed_saml_version"] != "2.0" || r["name_id_format"] != "persistent" {
		t.Errorf("saml list -o json shows the provider as %v", r)
	}
}
