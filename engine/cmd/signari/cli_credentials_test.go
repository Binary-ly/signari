package main

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/oid4vci"
	"signari.dev/engine/internal/store"
)

// The commands an operator runs a verifiable credential issuer with, each in an
// instance and organisation of the test's own: a credential configuration in a
// shared organisation would change the issuer metadata other tests read.

// credUser adds a person to org and answers their id.
func credUser(t *testing.T, db *pgx.Conn, org, email string) string {
	t.Helper()
	return clientsValue[string](t, db, `
		INSERT INTO core.users (org_id, email, user_handle)
		VALUES ($1::uuid, $2, decode(md5(gen_random_uuid()::text)||md5(gen_random_uuid()::text)||
		        md5(gen_random_uuid()::text)||md5(gen_random_uuid()::text),'hex'))
		RETURNING id::text`, org, email)
}

// credIssue records a revocable credential as the credential endpoint does when it
// signs one, and answers the id `credential issued` shows for it.
func credIssue(t *testing.T, db *pgx.Conn, org, user, configuration string) string {
	t.Helper()
	ctx := context.Background()
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	list, idx, err := store.AllocateCredentialStatus(ctx, tx, org, user, configuration, nil)
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return clientsValue[string](t, db, `SELECT id::text FROM core.issued_credentials
		WHERE list_id = $1::uuid AND idx = $2`, list, idx)
}

// credCA is a certificate authority's certificate, as PEM.
func credCA(t *testing.T, cn string) []byte {
	t.Helper()
	k := clientsECKey(t)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(30 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// credOffer is the Credential Offer `credential offer` printed, as a wallet reads it.
func credOffer(t *testing.T, out string) oid4vci.Offer {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "{") {
			var o oid4vci.Offer
			if err := json.Unmarshal([]byte(line), &o); err != nil {
				t.Fatalf("the offer printed is not JSON: %v\n%s", err, line)
			}
			return o
		}
	}
	t.Fatalf("no offer printed:\n%s", out)
	return oid4vci.Offer{}
}

// credLine is the first line of out that starts with prefix, whole.
func credLine(out, prefix string) string {
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, prefix) {
			return line
		}
	}
	return ""
}

// An operator defines a credential with every setting, sees it listed, redefines its
// claims without losing the requirements set before, and defines a W3C one beside it.
// A configuration that would assert nothing, a claim the issuer cannot fill, a claim
// both visible and selective, and a format or type the issuer does not sign are
// refused, and nothing refused is stored.
func TestACredentialIsDefinedListedAndRedefinedWithoutLosingItsRequirements(t *testing.T) {
	db, dsn := clientsDB(t)
	cli := clientsCLI{t: t, dsn: dsn}
	d := clientsNewDeployment(t, db, false)
	stamp := time.Now().UnixNano()
	badge, w3c := fmt.Sprintf("staff_badge_%d", stamp), fmt.Sprintf("staff_w3c_%d", stamp)
	const vct = "https://issuer.example/staff_badge"
	type row struct {
		Format, VCT, Display               string
		Always, Selective                  []string
		Lifetime                           int64
		Attested, Deferred, Wallet, Status bool
	}
	stored := func(id string) row {
		t.Helper()
		var r row
		if err := db.QueryRow(context.Background(), `SELECT format, vct, COALESCE(display_name, ''),
			always_claims, selective_claims, COALESCE(EXTRACT(epoch FROM lifetime)::bigint, 0),
			require_key_attestation, deferred, wallet_initiated, revocable
			FROM core.credential_configurations WHERE org_id = $1::uuid AND config_id = $2`, d.org, id).
			Scan(&r.Format, &r.VCT, &r.Display, &r.Always, &r.Selective, &r.Lifetime,
				&r.Attested, &r.Deferred, &r.Wallet, &r.Status); err != nil {
			t.Fatal(err)
		}
		return r
	}

	out := cli.must("credential define", "-org", d.org, "-credential-configuration", badge, "-vct", vct,
		"-always", "email", "-selective", "preferred_username,email_verified", "-valid-for", "720h",
		"-brand-name", "Staff badge", "-require-key-attestation", "-deferred", "-wallet-initiated", "-revocable")
	clientsSays(t, out, "credential configuration "+badge, "vct       : "+vct, "always    : email",
		"selective : preferred_username, email_verified", "valid for : 720h0m0s", "attested only",
		"signari attester add", "waits for `signari credential decide`", "anybody who signs in here may ask",
		"`signari credential revoke` takes it back", "visible to EVERY verifier")
	r := stored(badge)
	if r.Format != oid4vci.FormatSDJWTVC || r.VCT != vct || r.Display != "Staff badge" ||
		!slices.Equal(r.Always, []string{"email"}) ||
		!slices.Equal(r.Selective, []string{"preferred_username", "email_verified"}) ||
		r.Lifetime != 30*24*3600 || !r.Attested || !r.Deferred || !r.Wallet || !r.Status {
		t.Errorf("stored %+v", r)
	}

	// Redefining the claims alone keeps every requirement somebody set; dropping
	// one is said in so many words.
	out = cli.must("credential define", "-org", d.org, "-credential-configuration", badge, "-vct", vct,
		"-always", "email,sub")
	if strings.Contains(out, "valid for") || strings.Contains(out, "selective :") {
		t.Errorf("a redefinition reported settings it was not given:\n%s", out)
	}
	clientsSays(t, out, "attested only")
	r = stored(badge)
	if !slices.Equal(r.Always, []string{"email", "sub"}) || len(r.Selective) != 0 || r.Lifetime != 0 ||
		!r.Attested || !r.Deferred || !r.Wallet || !r.Status {
		t.Errorf("redefining the claims gave %+v; the requirements should stay", r)
	}
	// The display name is replaced with the claims, not kept like a requirement.
	if r.Display != "" {
		t.Errorf("a redefinition with no -brand-name kept the name %q", r.Display)
	}
	cli.must("credential define", "-org", d.org, "-credential-configuration", badge, "-vct", vct,
		"-always", "email", "-brand-name", "Staff badge", "-require-key-attestation=false", "-deferred=false")
	if r := stored(badge); r.Attested || r.Deferred || !r.Wallet || !r.Status || r.Display != "Staff badge" {
		t.Errorf("turning two requirements off gave %+v", r)
	}

	cli.must("credential define", "-org", d.org, "-credential-configuration", w3c, "-vct", "StaffCredential",
		"-credential-format", oid4vci.FormatJWTVC, "-always", "email,preferred_username")
	if r := stored(w3c); r.Format != oid4vci.FormatJWTVC || r.VCT != "StaffCredential" {
		t.Errorf("the W3C configuration is stored as %+v", r)
	}

	type listed struct {
		ID, Format, VCT string
		Always          []string `json:"always"`
		Selective       []string `json:"selective"`
		DisplayName     string   `json:"display_name"`
	}
	found := map[string]listed{}
	for _, l := range clientsJSON[[]listed](t, cli.must("credential list", "-o", "json")) {
		if l.ID == badge || l.ID == w3c {
			found[l.ID] = l
		}
	}
	if got := found[badge]; got.Format != oid4vci.FormatSDJWTVC || got.VCT != vct || got.DisplayName != "Staff badge" ||
		!slices.Equal(got.Always, []string{"email"}) || got.Selective == nil {
		t.Errorf("listed %+v", got)
	}
	if got := found[w3c]; got.Format != oid4vci.FormatJWTVC {
		t.Errorf("listed %+v", got)
	}
	clientsSays(t, cli.must("credential list"), badge+" ("+oid4vci.FormatSDJWTVC+")", w3c+" ("+oid4vci.FormatJWTVC+")")

	bad := badge + "_bad"
	define := func(flags ...string) []string {
		return append([]string{"-org", d.org, "-credential-configuration", bad, "-vct", vct}, flags...)
	}
	cli.refused("give -org", "credential define", "-credential-configuration", bad, "-vct", vct, "-always", "email")
	cli.refused("give -credential-configuration", "credential define", "-org", d.org, "-vct", vct, "-always", "email")
	cli.refused("give -vct", "credential define", "-org", d.org, "-credential-configuration", bad, "-always", "email")
	cli.refused("give -always and/or -selective", "credential define", define()...)
	cli.refused(`"address" is not a claim this issuer can put in a credential`, "credential define",
		define("-always", "email,address")...)
	cli.refused(`"email" is both always visible and selective`, "credential define",
		define("-always", "email", "-selective", "email")...)
	cli.refused("is disclosed whole, so it cannot have selective claims", "credential define",
		define("-credential-format", oid4vci.FormatJWTVC, "-selective", "email")...)
	cli.refused(`"mso_mdoc" is not a credential format this issuer signs`, "credential define",
		define("-credential-format", "mso_mdoc", "-always", "email")...)
	cli.refused("VerifiableCredential is every credential's first type", "credential define", "-org", d.org,
		"-credential-configuration", bad, "-vct", "VerifiableCredential", "-credential-format", oid4vci.FormatJWTVC,
		"-always", "email")
	cli.refused("a credential cannot be valid for a negative time", "credential define",
		define("-always", "email", "-valid-for", "-1h")...)
	cli.refused("-o is text or json", "credential list", "-o", "yaml")
	if n := clientsValue[int](t, db, `SELECT count(*) FROM core.credential_configurations
		WHERE org_id = $1::uuid`, d.org); n != 2 {
		t.Errorf("%d configurations stored, want the two defined", n)
	}
}

// An operator offers a person a credential: first one they take up by signing in, which
// the wallet's ordinary grants allow; then, once the wallet client is registered for it,
// one by pre-authorized code guarded by a transaction code, and one fetched by
// reference. What is stored is the hash of each code the wallet is given, never the
// code. An offer that could not be redeemed, would cross organisations, or would live
// too long is refused before anything is stored.
func TestACredentialOfferIsMintedOnlyForAGrantTheWalletClientCanRedeem(t *testing.T) {
	db, dsn := clientsDB(t)
	cli := clientsCLI{t: t, dsn: dsn}
	clientsRootKey(t)
	d := clientsNewDeployment(t, db, false)
	other := clientsNewDeployment(t, db, false)
	stamp := time.Now().UnixNano()
	wallet, theirs := fmt.Sprintf("wallet-%d", stamp), fmt.Sprintf("wallet-other-%d", stamp)
	email := fmt.Sprintf("holder-%d@example.test", stamp)
	const badge = "staff_badge"
	holder := credUser(t, db, d.org, email)
	credUser(t, db, other.org, email)
	cli.client(d.org, wallet, "https://wallet.example/cb", false)
	cli.client(other.org, theirs, "https://wallet.example/cb", false)
	cli.must("credential define", "-org", d.org, "-credential-configuration", badge,
		"-vct", "https://issuer.example/staff_badge", "-always", "email")
	offer := func(flags ...string) []string {
		return append([]string{"-org", d.org, "-email", strings.ToUpper(email), "-client-id", wallet,
			"-credential-configuration", badge, "-issuer", d.issuer}, flags...)
	}
	codes := func() int {
		t.Helper()
		return clientsValue[int](t, db, `SELECT count(*) FROM core.preauthorized_codes WHERE org_id = $1::uuid`, d.org)
	}

	cli.refused("openid_credential", "credential offer", offer("-authorization-code")...)
	cli.must("rar register", "-org", d.org, "-type", "openid_credential", "-fields", "locations")
	cli.refused("signari rar allow", "credential offer", offer("-authorization-code")...)
	if codes() != 0 {
		t.Fatal("a wallet without permission left an unusable offer")
	}
	cli.must("rar allow", "-client-id", wallet, "-type", "openid_credential")
	t.Run("failed publication creates no offer", func(t *testing.T) {
		t.Setenv("SIGNARI_ROOT_KEY_FILE", "")
		t.Setenv("SIGNARI_ROOT_KEY", "invalid")
		out, err := cli.run("credential offer", offer("-authorization-code", "-by-reference")...)
		if err == nil || codes() != 0 || strings.Contains(out, "issuer_state") {
			t.Fatal("a failed publication saved or displayed a code")
		}
	})
	out := cli.must("credential offer", offer("-authorization-code")...)
	clientsSays(t, out, "credential offer for "+strings.ToUpper(email), "issuer    : "+d.issuer,
		"credential: "+badge, "expires   : 5m0s from now")
	o := credOffer(t, out)
	if o.CredentialIssuer != d.issuer || !slices.Equal(o.ConfigurationIDs, []string{badge}) ||
		o.Grants.PreAuthorized != nil || o.Grants.AuthorizationCode == nil || o.Grants.AuthorizationCode.IssuerState == "" {
		t.Fatalf("offered %+v", o)
	}
	if got := credLine(out, oid4vci.CredentialOfferURIScheme+"://"); got !=
		oid4vci.CredentialOfferURIScheme+"://?credential_offer="+url.QueryEscape(credLine(out, "{")) {
		t.Errorf("the wallet is invoked with %q, not the offer by value", got)
	}
	if strings.Contains(out, "transaction code") {
		t.Errorf("an authorization code offer printed a transaction code:\n%s", out)
	}
	if n := clientsValue[int](t, db, `SELECT count(*) FROM core.preauthorized_codes
		WHERE org_id = $1::uuid AND user_id = $2::uuid AND client_id = $3 AND code_hash = $4
		  AND configuration_ids = $5 AND tx_code_hash IS NULL`,
		d.org, holder, wallet, store.HashToken("issuer_state:"+o.Grants.AuthorizationCode.IssuerState),
		[]string{badge}); n != 1 {
		t.Error("the sign-in offer is not recorded by the hash of its issuer_state, for the holder and wallet")
	}

	cli.refused("is not registered for "+oid4vci.GrantType, "credential offer", offer()...)
	cli.refused("signari client set-grants", "credential offer", offer()...)
	if n := codes(); n != 1 {
		t.Fatalf("%d codes after a refused offer, want 1", n)
	}
	cli.must("client set-grants", "-client-id", wallet, "-grant-types",
		"authorization_code,refresh_token,"+oid4vci.GrantType)

	const elsewhere = "https://credentials.example"
	out = cli.must("credential offer", offer("-tx-code", "-tx-code-length", "8", "-offer-expires", "10m",
		"-credential-issuer", elsewhere)...)
	clientsSays(t, out, "issuer    : "+elsewhere, "expires   : 10m0s from now",
		"by a DIFFERENT channel than the offer", fmt.Sprintf("%d wrong attempts end the offer", oid4vci.MaxTxCodeAttempts))
	o = credOffer(t, out)
	pre := o.Grants.PreAuthorized
	if o.CredentialIssuer != elsewhere || pre == nil || pre.Code == "" || o.Grants.AuthorizationCode != nil ||
		pre.TxCode == nil || pre.TxCode.Length != 8 || pre.TxCode.InputMode != oid4vci.InputNumeric {
		t.Fatalf("offered %+v", o)
	}
	txCode := strings.TrimPrefix(credLine(out, "transaction code: "), "transaction code: ")
	if len(txCode) != 8 || strings.Trim(txCode, "0123456789") != "" {
		t.Fatalf("the transaction code printed is %q, not 8 digits", txCode)
	}
	if strings.Contains(credLine(out, "{"), txCode) {
		t.Error("the transaction code travels inside the offer it is meant to guard")
	}
	if n := clientsValue[int](t, db, `SELECT count(*) FROM core.preauthorized_codes
		WHERE org_id = $1::uuid AND code_hash = $2 AND tx_code_hash = $3 AND tx_code_length = 8
		  AND expires_at BETWEEN now() + interval '9 minutes' AND now() + interval '11 minutes'`,
		d.org, store.HashToken(pre.Code), store.HashToken(txCode)); n != 1 {
		t.Error("the pre-authorized code is not recorded by its hash and its transaction code's, for ten minutes")
	}

	out = cli.must("credential offer", offer("-by-reference")...)
	invocation := credLine(out, oid4vci.CredentialOfferURIScheme+"://")
	ref, ok := strings.CutPrefix(invocation, oid4vci.CredentialOfferURIScheme+"://?credential_offer_uri=")
	if !ok {
		t.Fatalf("an offer by reference invoked the wallet with %q", invocation)
	}
	where, err := url.QueryUnescape(ref)
	if err != nil {
		t.Fatal(err)
	}
	handle, ok := strings.CutPrefix(where, d.issuer+store.CredentialOfferPath)
	if !ok || handle == "" {
		t.Fatalf("the offer is fetched from %q, not this deployment's %s", where, store.CredentialOfferPath)
	}
	if n := clientsValue[int](t, db, `SELECT count(*) FROM core.credential_offers
		WHERE org_id = $1::uuid AND handle_hash = $2`, d.org, store.HashToken(handle)); n != 1 {
		t.Error("the offer by reference is not kept under the hash of its handle")
	}
	if n := codes(); n != 3 {
		t.Errorf("%d codes recorded, want one for each offer made", n)
	}

	cli.refused("-offer-expires must be between a moment and an hour", "credential offer", offer("-offer-expires", "2h")...)
	cli.refused("-tx-code-length must be 4 to 12 digits", "credential offer",
		offer("-tx-code", "-tx-code-length", "3")...)
	cli.refused("a transaction code guards a pre-authorized code", "credential offer",
		offer("-authorization-code", "-tx-code")...)
	cli.refused("no credential configuration named nope; this issuer advertises "+badge, "credential offer",
		"-org", d.org, "-email", email, "-client-id", wallet, "-credential-configuration", "nope", "-issuer", d.issuer)
	cli.refused("belongs to another organisation than the holder", "credential offer",
		"-org", d.org, "-email", email, "-client-id", theirs, "-credential-configuration", badge, "-issuer", d.issuer)
	cli.refused("this organisation issues no credentials", "credential offer", "-org", other.org, "-email", email,
		"-client-id", theirs, "-credential-configuration", badge, "-issuer", other.issuer, "-authorization-code")
	cli.refused(`no client "`+wallet+`-gone" is registered`, "credential offer", "-org", d.org, "-email", email,
		"-client-id", wallet+"-gone", "-credential-configuration", badge, "-issuer", d.issuer)
	cli.refused("must use the https scheme", "credential offer", "-org", d.org, "-email", email,
		"-client-id", wallet, "-credential-configuration", badge, "-issuer", "http://issuer.example")
	cli.refused(`no user "nobody@example.test" in that organisation`, "credential offer", "-org", d.org,
		"-email", "nobody@example.test", "-client-id", wallet, "-credential-configuration", badge, "-issuer", d.issuer)
	cli.refused("give -org", "credential offer", "-email", email)
	cli.refused("give -email", "credential offer", "-org", d.org)
	cli.refused("give -client-id", "credential offer", "-org", d.org, "-email", email)
	cli.refused("give -credential-configuration", "credential offer", "-org", d.org, "-email", email,
		"-client-id", wallet)
	if n := codes(); n != 3 {
		t.Errorf("%d codes recorded after the refusals, want 3", n)
	}
	if n := clientsValue[int](t, db, `SELECT count(*) FROM core.preauthorized_codes WHERE org_id = $1::uuid`,
		other.org); n != 0 {
		t.Errorf("%d codes recorded in an organisation that issues nothing", n)
	}
}

// An operator deals with what waits for a decision: two people's requests are listed,
// one is approved and one denied, and each decision stands. A decision on another
// organisation's request, or one already made, is refused.
func TestAWaitingCredentialRequestIsDecidedOnceInItsOwnOrganisation(t *testing.T) {
	db, dsn := clientsDB(t)
	cli := clientsCLI{t: t, dsn: dsn}
	d := clientsNewDeployment(t, db, false)
	other := clientsNewDeployment(t, db, false)
	ctx := context.Background()
	stamp := time.Now().UnixNano()
	const badge = "staff_badge"
	alice, bob := fmt.Sprintf("alice-%d@example.test", stamp), fmt.Sprintf("bob-%d@example.test", stamp)
	cli.must("credential define", "-org", d.org, "-credential-configuration", badge,
		"-vct", "https://issuer.example/staff_badge", "-always", "email", "-deferred")
	configs, err := store.CredentialConfigurations(ctx, db, d.org)
	if err != nil {
		t.Fatal(err)
	}
	park := func(email string) string {
		t.Helper()
		user := credUser(t, db, d.org, email)
		if _, err := store.NewCredentialRequest(ctx, db, d.org, user, fmt.Sprintf("jti-%s", email), configs[badge],
			[]byte("[]")); err != nil {
			t.Fatal(err)
		}
		return clientsValue[string](t, db, `SELECT id::text FROM core.credential_requests WHERE user_id = $1::uuid`, user)
	}
	state := func(id string) string {
		t.Helper()
		return clientsValue[string](t, db, `SELECT state FROM core.credential_requests WHERE id = $1::uuid`, id)
	}

	clientsSays(t, cli.must("credential requests", "-org", d.org), "nothing is waiting on a decision")
	first, second := park(alice), park(bob)
	type waiting struct {
		ID, Email, Configuration string
		CreatedAt                time.Time `json:"created_at"`
	}
	got := clientsJSON[[]waiting](t, cli.must("credential requests", "-org", d.org, "-o", "json"))
	if len(got) != 2 || got[0].ID != first || got[0].Email != alice || got[0].Configuration != badge ||
		got[1].ID != second || got[1].CreatedAt.IsZero() {
		t.Fatalf("listed %+v", got)
	}
	clientsSays(t, cli.must("credential requests", "-org", d.org), first, badge+"  "+alice)

	cli.refused("no request of that id is waiting in this organisation", "credential decide",
		"-org", other.org, "-request", first, "-decision", "approve")
	clientsSays(t, cli.must("credential decide", "-org", d.org, "-request", first, "-decision", "approve"),
		first+": approve. The wallet learns it the next time it asks")
	clientsSays(t, cli.must("credential decide", "-org", d.org, "-request", second, "-decision", "deny"),
		second+": deny")
	cli.refused("no request of that id is waiting in this organisation", "credential decide",
		"-org", d.org, "-request", second, "-decision", "approve")
	if state(first) != "approved" || state(second) != "denied" {
		t.Errorf("the requests are %s and %s; a decision should stand", state(first), state(second))
	}
	clientsSays(t, cli.must("credential requests", "-org", d.org), "nothing is waiting on a decision")
	if got := clientsJSON[[]waiting](t, cli.must("credential requests", "-org", d.org, "-o", "json")); len(got) != 0 {
		t.Errorf("decided requests are still listed: %+v", got)
	}

	cli.refused("-decision is approve or deny", "credential decide", "-org", d.org, "-request", first,
		"-decision", "maybe")
	cli.refused("-org and -request are required", "credential decide", "-org", d.org, "-decision", "approve")
	cli.refused("-org is required", "credential requests")
	cli.refused("-o is text or json", "credential requests", "-org", d.org, "-o", "yaml")
}

// An operator lists what an organisation issued, and one person's, revokes one
// credential and then everything a person holds, and sees a credential whose holder
// was removed shown as revoked. Revoking twice revokes nothing more; a credential of
// another organisation, an id that is not one, and a person who is not there are
// refused.
func TestIssuedCredentialsAreListedAndRevokedOneOrAPersonAtATime(t *testing.T) {
	db, dsn := clientsDB(t)
	cli := clientsCLI{t: t, dsn: dsn}
	d := clientsNewDeployment(t, db, false)
	other := clientsNewDeployment(t, db, false)
	ctx := context.Background()
	stamp := time.Now().UnixNano()
	const badge = "staff_badge"
	alice, bob := fmt.Sprintf("alice-%d@example.test", stamp), fmt.Sprintf("bob-%d@example.test", stamp)
	aliceID, bobID := credUser(t, db, d.org, alice), credUser(t, db, d.org, bob)
	cli.must("credential define", "-org", d.org, "-credential-configuration", badge,
		"-vct", "https://issuer.example/staff_badge", "-always", "email", "-revocable")
	clientsSays(t, cli.must("credential issued", "-org", d.org),
		"nothing that can be revoked: only a revocable configuration keeps a record")
	a1, a2, b1 := credIssue(t, db, d.org, aliceID, badge), credIssue(t, db, d.org, aliceID, badge),
		credIssue(t, db, d.org, bobID, badge)
	type issued struct {
		ID, Configuration, Email string
		UserID                   string     `json:"user_id"`
		RevokedAt                *time.Time `json:"revoked_at"`
	}
	list := func(flags ...string) map[string]issued {
		t.Helper()
		out := map[string]issued{}
		for _, c := range clientsJSON[[]issued](t, cli.must("credential issued",
			append([]string{"-org", d.org, "-o", "json"}, flags...)...)) {
			out[c.ID] = c
		}
		return out
	}

	all := list()
	if len(all) != 3 || all[a1].Email != alice || all[b1].UserID != bobID || all[a2].Configuration != badge ||
		all[a1].RevokedAt != nil {
		t.Fatalf("listed %+v", all)
	}
	if hers := list("-email", strings.ToUpper(alice)); len(hers) != 2 || hers[b1].ID != "" {
		t.Errorf("one person's credentials listed as %+v", hers)
	}

	clientsSays(t, cli.must("credential revoke", "-org", d.org, "-credential", a1), "revoked 1.", "status list says so")
	clientsSays(t, cli.must("credential revoke", "-org", d.org, "-credential", a1), "revoked 0.")
	cli.refused("no credential "+b1+" in organisation "+other.org, "credential revoke", "-org", other.org,
		"-credential", b1)
	cli.refused("no credential not-an-id in organisation", "credential revoke", "-org", d.org, "-credential", "not-an-id")
	cli.refused("credential revoke needs -org, and either -credential or -email", "credential revoke",
		"-org", d.org, "-credential", a2, "-email", alice)
	cli.refused("credential revoke needs -org, and either -credential or -email", "credential revoke", "-org", d.org)
	cli.refused(`no user with address "nobody@example.test" in that organisation`, "credential revoke",
		"-org", d.org, "-email", "nobody@example.test")
	cli.refused(`no user with address "nobody@example.test" in that organisation`, "credential issued",
		"-org", d.org, "-email", "nobody@example.test")
	cli.refused("credential issued needs -org", "credential issued")
	cli.refused("-o is text or json", "credential issued", "-org", d.org, "-o", "yaml")

	clientsSays(t, cli.must("credential revoke", "-org", d.org, "-email", alice), "revoked 1.")
	all = list()
	if all[a1].RevokedAt == nil || all[a2].RevokedAt == nil || all[b1].RevokedAt != nil {
		t.Errorf("after revoking alice's: %+v", all)
	}

	// A person removed takes their claim to the credential with them: the record stays,
	// with nobody behind it, and reads as revoked.
	if _, err := db.Exec(ctx, `DELETE FROM core.users WHERE id = $1::uuid`, bobID); err != nil {
		t.Fatal(err)
	}
	if gone := list()[b1]; gone.UserID != "" || gone.Email != "" {
		t.Errorf("a removed person's credential still names them: %+v", gone)
	}
	clientsSays(t, cli.must("credential issued", "-org", d.org), b1+"  revoked  "+badge+"  (person removed)",
		a1+"  revoked  "+badge+"  "+alice)
	if got := clientsJSON[[]issued](t, cli.must("credential issued", "-org", other.org, "-o", "json")); len(got) != 0 {
		t.Errorf("another organisation lists %+v", got)
	}
}

// An operator publishes the key wallets encrypt credential requests to, then a new one:
// the first stays to decrypt what is in flight and the second is the one published. It
// is the instance SIGNARI_ISSUER names that is changed, and with several instances and
// none named the command refuses rather than choose.
func TestTheCredentialEncryptionKeyIsRotatedOnTheNamedInstanceOnly(t *testing.T) {
	db, dsn := clientsDB(t)
	cli := clientsCLI{t: t, dsn: dsn}
	d := clientsNewDeployment(t, db, true)
	keysOf := func(state string) []string {
		t.Helper()
		return clientsValue[[]string](t, db, `SELECT COALESCE(array_agg(kid ORDER BY kid), '{}') FROM core.signing_keys
			WHERE instance_id = $1::uuid AND purpose = $2 AND state = $3`, d.instance, keys.PurposeEncryption, state)
	}
	published := func(out string) string {
		t.Helper()
		kid, ok := strings.CutPrefix(credLine(out, "encryption key "), "encryption key ")
		kid, _, _ = strings.Cut(kid, " ")
		if !ok || kid == "" {
			t.Fatalf("no key published:\n%s", out)
		}
		return kid
	}

	t.Setenv("SIGNARI_ISSUER", "")
	cli.refused("instances; set SIGNARI_ISSUER", "credential encryption-key")
	t.Setenv("SIGNARI_ISSUER", d.issuer+"/elsewhere")
	cli.refused("no instance with issuer", "credential encryption-key")
	if got := keysOf("active"); len(got) != 0 {
		t.Fatalf("a refused rotation published %v", got)
	}

	t.Setenv("SIGNARI_ISSUER", d.issuer)
	first := published(cli.must("credential encryption-key"))
	if got := keysOf("active"); !slices.Equal(got, []string{first}) {
		t.Fatalf("active encryption keys %v, want %s", got, first)
	}
	second := published(cli.must("credential encryption-key"))
	if second == first {
		t.Fatal("a rotation published the key it replaced")
	}
	if active, passive := keysOf("active"), keysOf("passive"); !slices.Equal(active, []string{second}) ||
		!slices.Equal(passive, []string{first}) {
		t.Errorf("after rotating, active %v and passive %v; want %s and %s", active, passive, second, first)
	}
	if n := clientsValue[int](t, db, `SELECT count(*) FROM core.signing_keys
		WHERE instance_id = $1::uuid AND purpose = 'oidc'`, d.instance); n != 2 {
		t.Errorf("rotating the encryption key changed the signing keys: %d of them", n)
	}
	if n := clientsValue[int](t, db, `SELECT count(*) FROM core.audit_events
		WHERE detail->>'purpose' = $1 AND detail->>'published' = ANY($2) AND detail->>'via' = 'cli'`,
		keys.PurposeEncryption, []string{first, second}); n != 2 {
		t.Errorf("%d audit records of the two rotations", n)
	}
}

// An operator trusts a wallet provider's CA for x5c key proofs and reads it back as
// JSON, and registers a client attester, re-registering it with new keys while keeping
// what it was described as. A key set holding a private key, no keys, or no JSON at all
// is refused.
func TestProofRootsAndClientAttestersAreRegisteredAndListedAsJSON(t *testing.T) {
	db, dsn := clientsDB(t)
	cli := clientsCLI{t: t, dsn: dsn}
	d := clientsNewDeployment(t, db, false)
	stamp := time.Now().UnixNano()
	root := fmt.Sprintf("wallet-ca-%d", stamp)
	attester := fmt.Sprintf("wallet-provider-%d", stamp)

	cli.must("credential trust-root", "-org", d.org, "-name", root,
		"-root-cert", clientsFile(t, "ca.pem", credCA(t, "Wallet Provider CA")))
	type rootRow struct {
		OrgID         string `json:"org_id"`
		Name, Subject string
		NotAfter      *time.Time `json:"not_after"`
	}
	var mine []rootRow
	for _, r := range clientsJSON[[]rootRow](t, cli.must("credential roots", "-o", "json")) {
		if r.Name == root && r.OrgID == d.org {
			mine = append(mine, r)
		}
	}
	if len(mine) != 1 || mine[0].Subject != "CN=Wallet Provider CA" || mine[0].NotAfter == nil ||
		mine[0].NotAfter.Before(time.Now()) {
		t.Errorf("listed %+v", mine)
	}
	cli.must("credential untrust-root", "-org", d.org, "-name", root)
	cli.refused("-o is text or json", "credential roots", "-o", "yaml")

	key := func() jose.JSONWebKey {
		k := clientsECKey(t)
		return jose.JSONWebKey{Key: &k.PublicKey, KeyID: fmt.Sprint(time.Now().UnixNano()), Use: "sig", Algorithm: "ES256"}
	}
	type attesterRow struct {
		OrgID       string `json:"org_id"`
		Name        string
		Keys        int
		Description string
	}
	listed := func() []attesterRow {
		t.Helper()
		var out []attesterRow
		for _, a := range clientsJSON[[]attesterRow](t, cli.must("attester list", "-o", "json")) {
			if a.OrgID == d.org {
				out = append(out, a)
			}
		}
		return out
	}

	clientsSays(t, cli.must("attester add", "-org", d.org, "-name", attester, "-attester-jwks", clientsJWKS(t, key()),
		"-describe", "Example wallet, release builds"), fmt.Sprintf("registered client attester %q with 1 key(s)", attester))
	cli.must("attester add", "-org", d.org, "-name", attester, "-attester-jwks", clientsJWKS(t, key(), key()))
	if got := listed(); len(got) != 1 || got[0].Name != attester || got[0].Keys != 2 ||
		got[0].Description != "Example wallet, release builds" {
		t.Errorf("listed %+v; new keys should replace the old and the description stay", got)
	}
	clientsSays(t, cli.must("attester list"), attester, "2 key(s)", "Example wallet, release builds")

	private := clientsECKey(t)
	cli.refused("key 0 is a PRIVATE key", "attester add", "-org", d.org, "-name", attester,
		"-attester-jwks", clientsJWKS(t, jose.JSONWebKey{Key: private, KeyID: "oops"}))
	cli.refused("the key set holds no keys", "attester add", "-org", d.org, "-name", attester,
		"-attester-jwks", clientsJWKS(t))
	cli.refused("the key set is not a JSON Web Key Set", "attester add", "-org", d.org, "-name", attester,
		"-attester-jwks", clientsFile(t, "notjwks.json", []byte("[")))
	cli.refused("reading the attester JWKS", "attester add", "-org", d.org, "-name", attester,
		"-attester-jwks", "/nonexistent/jwks.json")
	cli.refused("attester add needs --org, --name and --attester-jwks", "attester add", "-org", d.org, "-name", attester)
	cli.refused("-o is text or json", "attester list", "-o", "yaml")
	if got := listed(); len(got) != 1 || got[0].Keys != 2 {
		t.Errorf("a refused registration changed the attester: %+v", got)
	}
}

// An operator registers a service an external_factor stage sends people to, lists it,
// changes where it lives, and removes it. An amr that says how somebody arrived, a
// name with a space, a service not on https, and a private key are refused.
func TestAnExternalFactorIsRegisteredReplacedAndRemoved(t *testing.T) {
	db, dsn := clientsDB(t)
	cli := clientsCLI{t: t, dsn: dsn}
	d := clientsNewDeployment(t, db, false)
	signing := clientsECKey(t)
	jwks := clientsJWKS(t, jose.JSONWebKey{Key: &signing.PublicKey, KeyID: "mfa-1", Use: "sig", Algorithm: "ES256"})
	const name, issuer = "push-approve", "https://mfa.example"
	add := func(flags ...string) []string {
		return append([]string{"-org", d.org, "-name", name, "-url", "https://mfa.example/approve",
			"-issuer", issuer, "-jwks", jwks, "-amr", "hwk,face"}, flags...)
	}
	type factor struct {
		Name, URL, Issuer string
		AMR               []string `json:"amr"`
		Keys              int
	}
	list := func() []factor {
		t.Helper()
		return clientsJSON[[]factor](t, cli.must("external-factor list", "-org", d.org, "-o", "json"))
	}

	clientsSays(t, cli.must("external-factor list", "-org", d.org), "no external factors registered")
	clientsSays(t, cli.must("external-factor add", add()...),
		fmt.Sprintf("registered external factor %q with 1 key(s)", name),
		"{stage: external_factor, factor: "+name+"}")
	got := list()
	if len(got) != 1 || got[0].Name != name || got[0].URL != "https://mfa.example/approve" || got[0].Issuer != issuer ||
		!slices.Equal(got[0].AMR, []string{"hwk", "face"}) || got[0].Keys != 1 {
		t.Fatalf("listed %+v", got)
	}

	cli.must("external-factor add", "-org", d.org, "-name", name, "-url", "https://mfa2.example/approve",
		"-issuer", issuer, "-jwks", jwks, "-amr", "hwk")
	if got := list(); len(got) != 1 || got[0].URL != "https://mfa2.example/approve" ||
		!slices.Equal(got[0].AMR, []string{"hwk"}) {
		t.Errorf("registering again did not replace it: %+v", got)
	}
	clientsSays(t, cli.must("external-factor list", "-org", d.org), name, "https://mfa2.example/approve", "amr hwk")

	cli.refused(`"pwd" says how somebody arrived`, "external-factor add", "-org", d.org, "-name", "second",
		"-url", "https://mfa.example/approve", "-issuer", issuer, "-jwks", jwks, "-amr", "pwd")
	cli.refused(`"Face" is not an amr value`, "external-factor add", "-org", d.org, "-name", "second",
		"-url", "https://mfa.example/approve", "-issuer", issuer, "-jwks", jwks, "-amr", "Face")
	cli.refused("it needs a name, with no spaces, slashes or colons", "external-factor add", "-org", d.org,
		"-name", "push approve", "-url", "https://mfa.example/approve", "-issuer", issuer, "-jwks", jwks, "-amr", "hwk")
	cli.refused("its url must be https", "external-factor add", "-org", d.org, "-name", "second",
		"-url", "http://mfa.example/approve", "-issuer", issuer, "-jwks", jwks, "-amr", "hwk")
	cli.refused("key 0 is not a public key", "external-factor add", "-org", d.org, "-name", "second",
		"-url", "https://mfa.example/approve", "-issuer", issuer, "-amr", "hwk",
		"-jwks", clientsJWKS(t, jose.JSONWebKey{Key: signing, KeyID: "oops"}))
	cli.refused("reading the service's JWKS", "external-factor add", "-org", d.org, "-name", "second",
		"-url", "https://mfa.example/approve", "-issuer", issuer, "-amr", "hwk", "-jwks", "/nonexistent/jwks.json")
	cli.refused("external-factor add needs --org, --name, --url, --issuer, --jwks and --amr", "external-factor add",
		"-org", d.org, "-name", "second")
	cli.refused("external-factor list needs --org", "external-factor list")
	cli.refused("-o is text or json", "external-factor list", "-org", d.org, "-o", "yaml")
	if got := list(); len(got) != 1 {
		t.Errorf("a refused registration was stored: %+v", got)
	}

	clientsSays(t, cli.must("external-factor remove", "-org", d.org, "-name", name),
		fmt.Sprintf("removed external factor %q", name))
	if got := list(); len(got) != 0 {
		t.Errorf("a removed factor is still listed: %+v", got)
	}
	cli.refused(fmt.Sprintf("no external factor %q in this organisation", name), "external-factor remove",
		"-org", d.org, "-name", name)
	cli.refused("external-factor remove needs --org and --name", "external-factor remove", "-org", d.org)
}
