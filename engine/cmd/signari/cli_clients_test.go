package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/clients"
	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/store"
	"signari.dev/engine/internal/store/storetest"
)

// The commands an operator configures OAuth clients with, each run as it is
// typed, against an instance and an organisation the test makes for itself.

// clientsDB connects to the test database, or skips the test without one.
func clientsDB(t *testing.T) (*pgx.Conn, string) {
	t.Helper()
	dsn := os.Getenv("SIGNARI_TEST_DSN")
	if dsn == "" {
		t.Skip("SIGNARI_TEST_DSN not set")
	}
	db, err := pgx.Connect(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	// First, so that it runs last: every cleanup after it deletes through it.
	t.Cleanup(func() { _ = db.Close(context.Background()) })
	return db, dsn
}

// clientsDeployment is an instance and one organisation in it, the test's own.
type clientsDeployment struct {
	org, instance, issuer string
}

// clientsNewDeployment makes an instance and an organisation, forgotten when the
// test ends. keyed gives the instance the ES256 and RS256 signing keys `instance
// create` makes, which a client's algorithms and an ID-JAG grant are checked
// against; without them those are refused.
func clientsNewDeployment(t *testing.T, db *pgx.Conn, keyed bool) clientsDeployment {
	t.Helper()
	ctx := context.Background()
	d := clientsDeployment{issuer: fmt.Sprintf("https://cli-clients-%d.test", time.Now().UnixNano())}
	if err := db.QueryRow(ctx, `
		WITH i AS (INSERT INTO core.instances (issuer, display_name) VALUES ($1, 'CLI clients test') RETURNING id)
		INSERT INTO core.organizations (instance_id, slug, display_name)
		SELECT id, 'c' || substr(gen_random_uuid()::text, 1, 8), 'Clients' FROM i
		RETURNING id::text, instance_id::text`, d.issuer).Scan(&d.org, &d.instance); err != nil {
		t.Fatal(err)
	}
	storetest.Forget(t, db, d.org)
	if keyed {
		clientsRootKey(t)
		root, err := rootKey()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := keys.Ensure(ctx, db, d.instance, root, keys.ES256, keys.RS256); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

// clientsRootKey gives the test a root key to seal under when the environment has none.
func clientsRootKey(t *testing.T) {
	t.Helper()
	if os.Getenv("SIGNARI_ROOT_KEY") == "" && os.Getenv("SIGNARI_ROOT_KEY_FILE") == "" {
		t.Setenv("SIGNARI_ROOT_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	}
}

// clientsCLI runs commands as an operator types them, against the test database.
type clientsCLI struct {
	t   *testing.T
	dsn string
}

// run runs command, its words ("client set-par"), with flags, and answers what it printed.
func (c clientsCLI) run(command string, flags ...string) (string, error) {
	c.t.Helper()
	args := append(strings.Fields(command), "-dsn", c.dsn)
	args = append(args, flags...)
	return captureStdout(c.t, func() error { return run(args) })
}

// must runs a command that has to succeed.
func (c clientsCLI) must(command string, flags ...string) string {
	c.t.Helper()
	out, err := c.run(command, flags...)
	if err != nil {
		c.t.Fatalf("signari %s %s: %v\n%s", command, strings.Join(flags, " "), err, out)
	}
	return out
}

// refused runs a command that has to fail, saying want.
func (c clientsCLI) refused(want, command string, flags ...string) {
	c.t.Helper()
	out, err := c.run(command, flags...)
	switch {
	case err == nil:
		c.t.Errorf("signari %s %s was accepted; want a refusal saying %q\n%s",
			command, strings.Join(flags, " "), want, out)
	case !strings.Contains(err.Error(), want):
		c.t.Errorf("signari %s %s: %v\nwant a refusal saying %q", command, strings.Join(flags, " "), err, want)
	}
}

// client registers a client in org with one redirect URI, confidential unless public.
func (c clientsCLI) client(org, id, redirect string, public bool) string {
	c.t.Helper()
	flags := []string{"-org", org, "-client-id", id, "-redirect", redirect}
	if public {
		flags = append(flags, "-public")
	}
	return c.must("client create", flags...)
}

// clientsValue is the one value query answers.
func clientsValue[T any](t *testing.T, db *pgx.Conn, query string, args ...any) T {
	t.Helper()
	var v T
	if err := db.QueryRow(context.Background(), query, args...).Scan(&v); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return v
}

// clientsColumn is one column, or expression, of a client's row.
func clientsColumn[T any](t *testing.T, db *pgx.Conn, clientID, column string) T {
	t.Helper()
	return clientsValue[T](t, db, "SELECT "+column+" FROM core.clients WHERE client_id = $1", clientID)
}

// clientsJSON reads what a command printed with -o json.
func clientsJSON[T any](t *testing.T, out string) T {
	t.Helper()
	var v T
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatalf("-o json printed something that is not JSON: %v\n%s", err, out)
	}
	return v
}

// clientsSays fails the test for each of wants that out does not say.
func clientsSays(t *testing.T, out string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(out, w) {
			t.Errorf("the output does not say %q:\n%s", w, out)
		}
	}
}

// clientsLine is what follows label on the first line of out that starts with it.
func clientsLine(out, label string) string {
	for _, line := range strings.Split(out, "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), label); ok {
			return strings.TrimSpace(rest)
		}
	}
	return ""
}

// clientsFile writes content to a file of its own and answers its path.
func clientsFile(t *testing.T, name string, content []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// clientsECKey is a fresh P-256 key.
func clientsECKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// clientsJWKS writes a key set to a file and answers its path. A key given with its
// private half is written with it, as an operator might by mistake.
func clientsJWKS(t *testing.T, set ...jose.JSONWebKey) string {
	t.Helper()
	raw, err := json.Marshal(jose.JSONWebKeySet{Keys: set})
	if err != nil {
		t.Fatal(err)
	}
	return clientsFile(t, "jwks.json", raw)
}

// clientsCertificate is a self-signed certificate, as PEM, and its DER.
func clientsCertificate(t *testing.T, cn string) ([]byte, []byte) {
	t.Helper()
	k := clientsECKey(t)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), der
}

// An operator registers a confidential client and a public one. The confidential one's
// secret is printed once and only its hash is kept; the public one gets none and keeps
// PKCE. A registration that would be unsafe, contradictory or in no organisation is
// refused with the flag to change, and leaves nothing behind.
func TestAClientIsCreatedWithItsSecretShownOnceAndUnsafeRegistrationsAreRefused(t *testing.T) {
	db, dsn := clientsDB(t)
	cli := clientsCLI{t: t, dsn: dsn}
	d := clientsNewDeployment(t, db, false)
	ctx := context.Background()
	stamp := time.Now().UnixNano()
	app, spa, bad := fmt.Sprintf("crm-%d", stamp), fmt.Sprintf("spa-%d", stamp), fmt.Sprintf("bad-%d", stamp)

	out := cli.must("client create", "-org", d.org, "-client-id", app, "-name", "Customer records",
		"-redirect", "https://crm.example/cb", "-launch-url", "https://crm.example/",
		"-logo-url", "https://crm.example/logo.png")
	clientsSays(t, out, "client "+app+" (confidential)", "redirect_uri https://crm.example/cb", "(shown once)")
	secret := clientsLine(out, "client_secret")
	if secret == "" {
		t.Fatalf("no client_secret was printed:\n%s", out)
	}
	var kind, method, display, org string
	var hash, launch, logo *string
	var pkce, hidden bool
	if err := db.QueryRow(ctx, `SELECT client_type, token_endpoint_auth_method, display_name, org_id::text,
		client_secret_hash, initiate_login_uri, logo_uri, require_pkce, portal_hidden
		FROM core.clients WHERE client_id = $1`, app).
		Scan(&kind, &method, &display, &org, &hash, &launch, &logo, &pkce, &hidden); err != nil {
		t.Fatal(err)
	}
	if kind != "confidential" || method != "client_secret_post" || display != "Customer records" || org != d.org {
		t.Errorf("stored %s, %s, %q in %s", kind, method, display, org)
	}
	if hash == nil || *hash == secret {
		t.Fatal("the secret was not kept as a hash")
	}
	if ok, err := clients.VerifyFastSecret(*hash, secret); err != nil || !ok {
		t.Errorf("the printed secret does not match the stored hash: %v %v", ok, err)
	}
	if launch == nil || *launch != "https://crm.example/" || logo == nil || *logo != "https://crm.example/logo.png" ||
		!pkce || hidden {
		t.Errorf("portal and PKCE settings stored as %v %v %v %v", launch, logo, pkce, hidden)
	}
	if n := clientsValue[int](t, db, `SELECT count(*) FROM core.client_redirect_uris
		WHERE client_id = $1 AND redirect_uri = 'https://crm.example/cb'`, app); n != 1 {
		t.Errorf("%d redirect URIs registered, want 1", n)
	}

	out = cli.must("client create", "-org", d.org, "-client-id", spa, "-redirect", "http://127.0.0.1:8400/cb",
		"-public", "-portal-hidden")
	clientsSays(t, out, "client "+spa+" (public)")
	if strings.Contains(out, "client_secret") {
		t.Errorf("a public client was given a secret:\n%s", out)
	}
	if got := clientsColumn[string](t, db, spa, "token_endpoint_auth_method"); got != "none" {
		t.Errorf("a public client authenticates by %s", got)
	}
	if clientsColumn[*string](t, db, spa, "client_secret_hash") != nil || !clientsColumn[bool](t, db, spa, "require_pkce") ||
		!clientsColumn[bool](t, db, spa, "portal_hidden") {
		t.Error("the public client holds a secret, does not require PKCE, or is not hidden from the portal")
	}
	// No name given is the client id, not an empty consent screen.
	if got := clientsColumn[string](t, db, spa, "display_name"); got != spa {
		t.Errorf("a client named nothing is called %q", got)
	}

	create := func(flags ...string) []string {
		return append([]string{"-org", d.org, "-client-id", bad}, flags...)
	}
	cli.refused("-client-id and -redirect are both required", "client create", create()...)
	cli.refused("shaped like a UUID", "client create", "-org", d.org, "-client-id",
		"0b9f6a3e-1c2d-4e5f-8a9b-0c1d2e3f4a5b", "-redirect", "https://crm.example/cb")
	cli.refused("a public client must require PKCE", "client create",
		create("-redirect", "https://crm.example/cb", "-public", "-require-pkce=false")...)
	cli.refused("uses http on a non-loopback host", "client create", create("-redirect", "http://crm.example/cb")...)
	cli.refused("contains a wildcard", "client create", create("-redirect", "https://*.crm.example/cb")...)
	cli.refused("-launch-url must be https", "client create",
		create("-redirect", "https://crm.example/cb", "-launch-url", "http://crm.example/")...)
	cli.refused("-logo-url must be https", "client create",
		create("-redirect", "https://crm.example/cb", "-logo-url", "http://crm.example/logo.png")...)
	cli.refused("contradict each other", "client create",
		create("-redirect", "https://crm.example/cb", "-portal-hidden", "-launch-url", "https://crm.example/")...)
	cli.refused("is not an organisation id", "client create", "-org", "not-a-uuid", "-client-id", bad,
		"-redirect", "https://crm.example/cb")
	cli.refused("no organisation", "client create", "-org", "6c1f0a4e-0000-4000-8000-000000000000",
		"-client-id", bad, "-redirect", "https://crm.example/cb")
	cli.refused("creating client", "client create", "-org", d.org, "-client-id", app, "-redirect", "https://crm.example/other")
	if n := clientsValue[int](t, db, `SELECT count(*) FROM core.clients WHERE client_id = $1`, bad); n != 0 {
		t.Error("a refused client was stored")
	}
	if n := clientsValue[int](t, db, `SELECT count(*) FROM core.client_redirect_uris WHERE client_id = $1`, app); n != 1 {
		t.Errorf("the refused duplicate changed the first client's redirect URIs: %d", n)
	}
}

// An operator shortens a client's access tokens, lets a refresh be retried for a moment,
// and bounds how long consent lasts. Each value given alone leaves the others, a shorter
// access lifetime is said not to reach tokens already out, and a lifetime outside what
// the server honours is refused with the range and changes nothing.
func TestAClientsTokenLifetimesAreSetAloneOrTogetherWithinTheirBounds(t *testing.T) {
	db, dsn := clientsDB(t)
	cli := clientsCLI{t: t, dsn: dsn}
	d := clientsNewDeployment(t, db, false)
	app := fmt.Sprintf("life-%d", time.Now().UnixNano())
	cli.client(d.org, app, "https://life.example/cb", false)
	seconds := func(column string) *int {
		t.Helper()
		return clientsColumn[*int](t, db, app, column)
	}

	out := cli.must("client set-lifetimes", "-client-id", app, "-access-ttl", "10m", "-refresh-ttl", "48h",
		"-refresh-grace", "5s", "-consent-ttl", "720h")
	clientsSays(t, out, "access tokens live 10m0s, refresh tokens 48h0m0s", "retried once within 5s",
		"consent to it lasts 720h0m0s")
	for column, want := range map[string]int{"access_token_ttl_s": 600, "refresh_token_ttl_s": 172800,
		"refresh_reuse_grace_s": 5, "consent_lifetime_s": 2592000} {
		if got := seconds(column); got == nil || *got != want {
			t.Errorf("%s = %v, want %d", column, got, want)
		}
	}

	out = cli.must("client set-lifetimes", "-client-id", app, "-access-ttl", "2m")
	clientsSays(t, out, "access tokens live 2m0s, refresh tokens 48h0m0s",
		"access tokens issued before now keep the 10m0s they were minted with")
	if got := seconds("refresh_token_ttl_s"); got == nil || *got != 172800 {
		t.Errorf("setting the access lifetime alone moved the refresh lifetime to %v", got)
	}

	out = cli.must("client set-lifetimes", "-client-id", app, "-consent-ttl", "never")
	clientsSays(t, out, "a person's consent to it does not expire")
	if got := seconds("consent_lifetime_s"); got != nil {
		t.Errorf("a consent that does not expire is stored as %d seconds", *got)
	}

	cli.refused("give -client-id and any of", "client set-lifetimes", "-client-id", app)
	cli.refused("-consent-ttl is a duration such as 2160h, or never", "client set-lifetimes",
		"-client-id", app, "-consent-ttl", "soon")
	cli.refused("an access token lifetime must be whole seconds from 1m0s to 1h0m0s", "client set-lifetimes",
		"-client-id", app, "-access-ttl", "30s")
	cli.refused("an access token lifetime must be whole seconds", "client set-lifetimes",
		"-client-id", app, "-access-ttl", "2h")
	cli.refused("a refresh token lifetime must be whole seconds from 5m0s", "client set-lifetimes",
		"-client-id", app, "-refresh-ttl", "1m")
	cli.refused("a refresh retry grace must be whole seconds from 0 to 30s", "client set-lifetimes",
		"-client-id", app, "-refresh-grace", "1m")
	cli.refused("a consent lifetime must be whole seconds from 1h0m0s", "client set-lifetimes",
		"-client-id", app, "-consent-ttl", "30m")
	cli.refused(`no client "`, "client set-lifetimes", "-client-id", app+"-gone", "-access-ttl", "5m")
	if got := seconds("access_token_ttl_s"); got == nil || *got != 120 {
		t.Errorf("a refused change moved the access lifetime to %v", got)
	}
}

// An operator chooses what signs a client's ID tokens, access tokens, authorization
// responses, userinfo and introspection answers, then lets each go back to its
// default. An algorithm the client's instance holds no active key for is refused
// with the command that publishes one, since every token would fail to sign.
func TestAClientSignsOnlyWithAnAlgorithmItsInstanceHoldsAKeyFor(t *testing.T) {
	db, dsn := clientsDB(t)
	cli := clientsCLI{t: t, dsn: dsn}
	keyed := clientsNewDeployment(t, db, true)
	bare := clientsNewDeployment(t, db, false)
	stamp := time.Now().UnixNano()
	app, other := fmt.Sprintf("alg-%d", stamp), fmt.Sprintf("alg-bare-%d", stamp)
	cli.client(keyed.org, app, "https://alg.example/cb", false)
	cli.client(bare.org, other, "https://alg.example/cb", false)
	algs := func() [5]*string {
		t.Helper()
		var a [5]*string
		if err := db.QueryRow(context.Background(), `SELECT id_token_signed_alg, access_token_signed_alg,
			authorization_signed_response_alg, userinfo_signed_response_alg, introspection_signed_response_alg
			FROM core.clients WHERE client_id = $1`, app).Scan(&a[0], &a[1], &a[2], &a[3], &a[4]); err != nil {
			t.Fatal(err)
		}
		return a
	}
	is := func(p *string, want string) bool { return p != nil && *p == want }

	out := cli.must("client set-alg", "-client-id", app, "-alg", "RS256", "-access-alg", "ES256",
		"-response-alg", "ES256", "-userinfo-alg", "RS256", "-introspection-alg", "ES256")
	clientsSays(t, out, "ID tokens are signed with RS256", "access tokens are signed with ES256",
		"authorization responses are signed with ES256", "userinfo answers in a JWT signed with RS256",
		"an introspection answer as a JWT is signed with ES256")
	if a := algs(); !is(a[0], "RS256") || !is(a[1], "ES256") || !is(a[2], "ES256") || !is(a[3], "RS256") ||
		!is(a[4], "ES256") {
		t.Errorf("stored %v", a)
	}

	out = cli.must("client set-alg", "-client-id", app, "-access-alg", "", "-response-alg", "",
		"-userinfo-alg", "", "-introspection-alg", "")
	clientsSays(t, out, "access tokens are signed as its ID tokens are", "authorization responses are signed when a request asks",
		"userinfo answers in JSON", "an introspection answer as a JWT is signed RS256")
	if a := algs(); !is(a[0], "RS256") || a[1] != nil || a[2] != nil || a[3] != nil || a[4] != nil {
		t.Errorf("letting go of the others left %v", a)
	}

	cli.refused("give -client-id and -alg", "client set-alg", "-client-id", app)
	cli.refused(`"HS256" is not a signing algorithm a client may use`, "client set-alg", "-client-id", app, "-alg", "HS256")
	cli.refused("holds no active PS256 signing key", "client set-alg", "-client-id", app, "-alg", "PS256")
	cli.refused("signari keys rotate -alg ES256", "client set-alg", "-client-id", other, "-alg", "ES256")
	cli.refused("holds no active RS256 signing key", "client set-alg", "-client-id", other, "-userinfo-alg", "RS256")
	cli.refused(`no client "`, "client set-alg", "-client-id", app+"-gone", "-alg", "ES256")
	if a := algs(); !is(a[0], "RS256") {
		t.Errorf("a refused change moved the ID token algorithm to %v", a[0])
	}
	if got := clientsColumn[string](t, db, other, "id_token_signed_alg"); got != "ES256" {
		t.Errorf("a refused change on a keyless instance stored %s", got)
	}
}

// An operator turns each of a client's switches on and off, sets what its tokens look
// like and whom they name, pins it to a legacy issuer, and raises the authentication it
// accepts. Every value is written to its column, and one the server could not honour
// is refused with the reason.
func TestAClientsSwitchesAreWrittenAndAValueTheServerCannotHonourIsRefused(t *testing.T) {
	db, dsn := clientsDB(t)
	cli := clientsCLI{t: t, dsn: dsn}
	d := clientsNewDeployment(t, db, false)
	ctx := context.Background()
	stamp := time.Now().UnixNano()
	app, spa, gone := fmt.Sprintf("switch-%d", stamp), fmt.Sprintf("switch-spa-%d", stamp), fmt.Sprintf("gone-%d", stamp)
	host := fmt.Sprintf("switch-%d.example", stamp)
	cli.client(d.org, app, "https://"+host+"/cb", false)
	cli.client(d.org, spa, "http://127.0.0.1:8400/cb", true)

	for _, s := range []struct{ command, flag, column, on, off string }{
		{"client set-par", "require-par", "require_pushed_authorization",
			"authorization must be pushed first", "authorization may start without pushing"},
		{"client set-signed-requests", "require-signed", "require_signed_request_object",
			"must be a signed request object", "authorization may be unsigned"},
		{"client set-state", "require-state", "require_state",
			"an authorization request must carry state", "state is the client's own choice"},
		{"client set-id-token-claims", "in-id-token", "scope_claims_in_id_token",
			"are in its ID tokens and at userinfo", "in its ID tokens only when asked for there"},
		{"client set-first-party", "first-party", "first_party",
			"the consent screen is skipped", "the consent screen is shown"},
		{"client set-admin-api", "admin-api", "admin_api",
			"may obtain tokens for the Admin API", "refused from the next request"},
		{"client set-dpop", "dpop-bound", "dpop_bound_access_tokens",
			"requires a DPoP proof on every token request", "no longer requires DPoP"},
		{"client set-exchange-containment", "exchange-audience-match", "exchange_requires_audience_match",
			"may now only exchange subject tokens it holds", "may exchange any valid subject token"},
	} {
		for _, on := range []bool{true, false} {
			out := cli.must(s.command, "-client-id", app, fmt.Sprintf("-%s=%t", s.flag, on))
			want := s.off
			if on {
				want = s.on
			}
			clientsSays(t, out, want)
			if got := clientsColumn[bool](t, db, app, s.column); got != on {
				t.Errorf("%s -%s=%t left %s %t", s.command, s.flag, on, s.column, got)
			}
		}
		cli.refused("give -client-id", s.command)
		cli.refused(`no client "`+gone+`"`, s.command, "-client-id", gone)
	}
	// None of them takes -org, and each one's record is in the client's organisation's
	// trail, naming the client: before, it was in no organisation's, and the Admin API
	// access an application was given could not be found from the organisation.
	if n := clientsValue[int](t, db, `SELECT count(*) FROM core.audit_events WHERE event_type = 'admin.cli_command'
		AND org_id = $1::uuid AND client_id = $2 AND detail->>'command' = 'client set-admin-api'`, d.org, app); n != 2 {
		t.Errorf("%d records of client set-admin-api in the organisation naming %s, want 2", n, app)
	}

	clientsSays(t, cli.must("client set-token-format", "-client-id", app, "-token-format", "opaque"),
		"its access tokens are opaque from the next one issued")
	cli.refused(`an access token is jwt or opaque, not "paseto"`, "client set-token-format",
		"-client-id", app, "-token-format", "paseto")
	if got := clientsColumn[string](t, db, app, "access_token_format"); got != "opaque" {
		t.Errorf("access_token_format = %s", got)
	}

	clientsSays(t, cli.must("client set-roles-claim", "-client-id", app, "-claim", "app_roles"),
		"its tokens carry a person's roles in app_roles")
	cli.refused("is part of the token's own structure", "client set-roles-claim", "-client-id", app, "-claim", "sub")
	if got := clientsColumn[*string](t, db, app, "roles_claim"); got == nil || *got != "app_roles" {
		t.Errorf("roles_claim = %v", got)
	}
	clientsSays(t, cli.must("client set-roles-claim", "-client-id", app, "-claim", ""), "its tokens carry no roles")
	if got := clientsColumn[*string](t, db, app, "roles_claim"); got != nil {
		t.Errorf("an empty claim left roles_claim %s", *got)
	}

	login := "https://login." + host + "/sign-in"
	clientsSays(t, cli.must("client set-login-ui", "-client-id", app, "-url", login),
		"a sign-in for it goes to "+login)
	cli.refused("a login page is https, or http on this machine", "client set-login-ui",
		"-client-id", app, "-url", "http://login."+host+"/")
	cli.refused("reserved authz", "client set-login-ui", "-client-id", app, "-url", login+"?authz=old")
	cli.refused("no user information", "client set-login-ui", "-client-id", app, "-url", "https://user@"+host+"/")
	if got := clientsColumn[*string](t, db, app, "login_ui_url"); got == nil || *got != login {
		t.Errorf("login_ui_url = %v", got)
	}
	clientsSays(t, cli.must("client set-login-ui", "-client-id", app, "-url", ""), "uses this server's page")
	if got := clientsColumn[*string](t, db, app, "login_ui_url"); got != nil {
		t.Errorf("an empty URL left login_ui_url %s", *got)
	}

	clientsSays(t, cli.must("client set-acr", "-client-id", app, "-minimum-acr", "2"), "multi-factor is required")
	cli.refused("give -minimum-acr 1, 2, 3 or 4", "client set-acr", "-client-id", app)
	cli.refused(`"5" is not an acr a client may require`, "client set-acr", "-client-id", app, "-minimum-acr", "5")
	if got := clientsColumn[string](t, db, app, "minimum_acr"); got != "2" {
		t.Errorf("minimum_acr = %s", got)
	}

	// Pairwise with no sector takes the host of the client's one redirect URI, and a
	// sector named later replaces it; going back to public keeps it for next time.
	clientsSays(t, cli.must("client set-subject-type", "-client-id", app, "-subject-type", "pairwise"),
		"its tokens name people as pairwise subjects")
	if got := clientsColumn[string](t, db, app, "sector"); got != host {
		t.Errorf("the sector is %q, not the redirect URI's host %s", got, host)
	}
	cli.must("client set-subject-type", "-client-id", app, "-subject-type", "pairwise", "-sector", "Partner.Example")
	if got := clientsColumn[string](t, db, app, "sector"); got != "partner.example" {
		t.Errorf("the sector named is stored as %q", got)
	}
	cli.must("client set-subject-type", "-client-id", app, "-subject-type", "public")
	if got := clientsColumn[string](t, db, app, "subject_type"); got != "public" {
		t.Errorf("subject_type = %s", got)
	}
	cli.refused(`a subject is public or pairwise, not "secret"`, "client set-subject-type",
		"-client-id", app, "-subject-type", "secret")
	cli.refused("a sector is a host name", "client set-subject-type", "-client-id", app,
		"-subject-type", "pairwise", "-sector", "not a host")
	cli.refused("says nothing of whose this client is", "client set-subject-type",
		"-client-id", spa, "-subject-type", "pairwise")
	if got := clientsColumn[string](t, db, spa, "subject_type"); got != "public" {
		t.Errorf("a refused pairwise change left the loopback client %s", got)
	}

	cli.refused("would not meet the fapi2 profile", "client set-profile", "-client-id", app, "-security-profile", "fapi2")
	cli.refused(`a security profile is none, fapi2 or fapi2-message-signing, not "fapi3"`, "client set-profile",
		"-client-id", app, "-security-profile", "fapi3")
	clientsSays(t, cli.must("client set-profile", "-client-id", app, "-security-profile", "none"),
		"held to the none security profile")
	if got := clientsColumn[string](t, db, app, "security_profile"); got != "none" {
		t.Errorf("a refused profile was stored: %s", got)
	}

	// The alias is registered as `instance add-alias` registers one, on this test's
	// instance rather than the one SIGNARI_ISSUER names.
	alias := fmt.Sprintf("https://legacy-%d.example", stamp)
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddIssuerAlias(ctx, tx, d.instance, alias, nil); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	clientsSays(t, cli.must("client set-issuer-alias", "-client-id", app, "-alias", alias), "tokens are minted under "+alias)
	if got := clientsColumn[*string](t, db, app, "issuer_alias"); got == nil || *got != alias {
		t.Errorf("issuer_alias = %v", got)
	}
	cli.refused("is not an alias this client's instance claims now", "client set-issuer-alias",
		"-client-id", app, "-alias", fmt.Sprintf("https://unclaimed-%d.example", stamp))
	clientsSays(t, cli.must("client set-issuer-alias", "-client-id", app, "-alias", ""),
		"tokens are minted under this instance's own issuer")
	if got := clientsColumn[*string](t, db, app, "issuer_alias"); got != nil {
		t.Errorf("an empty alias left the client pinned to %s", *got)
	}
}
