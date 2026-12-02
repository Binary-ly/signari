package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/oidfed"
	"signari.dev/engine/internal/store"
)

// The federation and Trust Mark commands pick their instance by SIGNARI_ISSUER,
// as `serve` does. The tests that act on an instance set it to one of their own.

// authzJWKS is a key set holding one P-256 key, public as a subordinate or an
// anchor hands one over, or with its private half by mistake.
func authzJWKS(t *testing.T, private bool) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var material any = &key.PublicKey
	if private {
		material = key
	}
	raw, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: material, KeyID: "k1",
		Algorithm: "ES256", Use: "sig"}}})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// authzPublicJWKS is a key set holding one public P-256 key.
func authzPublicJWKS(t *testing.T) string { return authzJWKS(t, false) }

// authzFederated makes an instance of the test's own and points the federation
// commands at it with SIGNARI_ISSUER, as an operator does on a database that
// holds several.
func authzFederated(t *testing.T) (dsn string, db *pgx.Conn, org, instance, issuer string) {
	t.Helper()
	dsn, db, org = authzOrg(t)
	if err := db.QueryRow(context.Background(), `SELECT i.id::text, i.issuer FROM core.instances i
		JOIN core.organizations o ON o.instance_id = i.id WHERE o.id = $1::uuid`, org).Scan(&instance, &issuer); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SIGNARI_ISSUER", issuer)
	if os.Getenv("SIGNARI_ROOT_KEY") == "" {
		t.Setenv("SIGNARI_ROOT_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	}
	return dsn, db, org, instance, issuer
}

// authzMark is a Trust Mark another entity signed with a key of its own,
// carrying the claims given.
func authzMark(t *testing.T, claims map[string]any) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Section 7 requires a kid, so a mark without one is refused before anything else.
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key},
		(&jose.SignerOptions{}).WithType(jose.ContentType(oidfed.TrustMarkTyp)).WithHeader("kid", "mark-issuer-key"))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// authzSignedBy fails the test unless raw is a JWS of type typ whose header
// names kid, and returns its claims.
func authzSignedBy(t *testing.T, what, raw, typ, kid string) map[string]any {
	t.Helper()
	jws, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatalf("%s is not a signed JWT: %v\n%s", what, err, raw)
	}
	h := jws.Signatures[0].Header
	if h.KeyID != kid || h.ExtraHeaders[jose.HeaderType] != typ {
		t.Errorf("%s is signed by key %q as %v, want the federation key %q as %q", what, h.KeyID,
			h.ExtraHeaders[jose.HeaderType], kid, typ)
	}
	var claims map[string]any
	if err := json.Unmarshal(jws.UnsafePayloadWithoutVerification(), &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

// authzLastLine is the last line a command printed, where `trust-mark issue`
// puts the mark itself.
func authzLastLine(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	return lines[len(lines)-1]
}

// The federation and Trust Mark commands say what is wrong with what they were
// given before they look for an instance; and with SIGNARI_ISSUER unset on a
// database holding several instances, which this test makes sure of, every one
// of them refuses, names SIGNARI_ISSUER, and writes nothing.
func TestTheFederationCommandsRefuseToGuessWhichInstanceTheyAreFor(t *testing.T) {
	dsn, db, org := authzOrg(t)
	_, _, _ = authzOrg(t)
	if os.Getenv("SIGNARI_ROOT_KEY") == "" {
		t.Setenv("SIGNARI_ROOT_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	}
	t.Setenv("SIGNARI_ISSUER", "")
	jwks := authzFile(t, "jwks.json", authzPublicJWKS(t))
	empty := authzFile(t, "empty.json", `{"keys":[]}`)
	absent := filepath.Join(t.TempDir(), "absent.json")
	marks := authzFile(t, "issuers.json", `{"https://marks.example.test/member": []}`)

	for _, c := range []struct {
		args []string
		says string
	}{
		{[]string{"federation", "enable", "-authority-hints", "https://ta.example.test", "-entity-lifetime", "1m"},
			"-entity-lifetime"},
		{[]string{"federation", "enable", "-authority-hints", "http://ta.example.test"}, "authority hint"},
		{[]string{"federation", "add-subordinate", "-entity-id", "https://leaf.example.test"},
			"-entity-id and -jwks-file are required"},
		{[]string{"federation", "add-subordinate", "-entity-id", "https://leaf.example.test", "-jwks-file", absent},
			"no such file"},
		{[]string{"federation", "add-subordinate", "-entity-id", "https://leaf.example.test", "-jwks-file", jwks,
			"-metadata-policy-file", absent}, "no such file"},
		{[]string{"federation", "add-anchor", "-entity-id", "https://ta.example.test", "-jwks-file", jwks},
			"-entity-id, -org and -jwks-file are required"},
		{[]string{"federation", "add-anchor", "-entity-id", "https://ta.example.test", "-org", org, "-jwks-file", absent},
			"no such file"},
		{[]string{"federation", "add-anchor", "-entity-id", "http://ta.example.test", "-org", org, "-jwks-file", jwks},
			"is an https URL"},
		{[]string{"federation", "add-anchor", "-entity-id", "https://ta.example.test", "-org", org, "-jwks-file", empty},
			"holds no keys"},
		{[]string{"federation", "remove-anchor"}, "-entity-id is required"},
		{[]string{"federation", "remove-subordinate"}, "-entity-id is required"},
		{[]string{"federation", "anchors", "-o", "yaml"}, "-o is text or json"},
		{[]string{"federation", "subordinates", "-o", "yaml"}, "-o is text or json"},
		{[]string{"trust-mark", "list", "-o", "yaml"}, "-o is text or json"},
	} {
		out, err := authzCLI(t, dsn, c.args...)
		authzRefused(t, strings.Join(c.args, " "), err, c.says)
		if out != "" {
			t.Errorf("%v printed %q as it was refused", c.args, out)
		}
	}

	for _, args := range [][]string{
		{"federation", "enable", "-authority-hints", "https://ta.example.test", "-organization-name", "Authz CLI",
			"-trust-anchor-hints", "https://ta.example.test", "-federation-contacts", "ops@example.test"},
		{"federation", "show"},
		{"federation", "add-subordinate", "-entity-id", "https://leaf.example.test", "-jwks-file", jwks,
			"-intermediate", "-max-path-length", "1"},
		{"federation", "add-anchor", "-entity-id", "https://ta.example.test", "-org", org, "-jwks-file", jwks,
			"-trust-marks", "https://marks.example.test/member"},
		{"federation", "anchors"},
		{"federation", "remove-anchor", "-entity-id", "https://ta.example.test"},
		{"federation", "subordinates", "-o", "json"},
		{"federation", "remove-subordinate", "-entity-id", "https://leaf.example.test"},
		{"trust-mark", "issue", "-trust-mark-type", "https://marks.example.test/member",
			"-trust-mark-sub", "https://leaf.example.test"},
		{"trust-mark", "revoke", "-trust-mark-type", "https://marks.example.test/member",
			"-trust-mark-sub", "https://leaf.example.test"},
		{"trust-mark", "list"},
		{"trust-mark", "accept", "-trust-mark-file", marks},
		{"trust-mark", "drop", "-trust-mark-type", "https://marks.example.test/member",
			"-trust-mark-issuer", "https://ta.example.test"},
		{"trust-mark", "delegate", "-trust-mark-type", "https://marks.example.test/member",
			"-trust-mark-delegate", "https://leaf.example.test"},
		{"trust-mark", "issuers", "-trust-mark-file", marks},
		{"trust-mark", "owners", "-trust-mark-file", marks},
	} {
		out, err := authzCLI(t, dsn, args...)
		authzRefused(t, strings.Join(args, " "), err, "instances; set SIGNARI_ISSUER")
		if strings.TrimSpace(out) != "" {
			t.Errorf("%v printed %q as it refused", args, out)
		}
	}

	ctx := context.Background()
	var anchors, configs int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM core.federation_trust_anchors WHERE org_id = $1::uuid`, org).
		Scan(&anchors); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `SELECT count(*) FROM core.federation_config c
		JOIN core.organizations o ON o.instance_id = c.instance_id WHERE o.id = $1::uuid`, org).Scan(&configs); err != nil {
		t.Fatal(err)
	}
	if anchors != 0 || configs != 0 {
		t.Errorf("refused commands left %d anchor(s) and %d federation configuration(s)", anchors, configs)
	}

	t.Setenv("SIGNARI_ISSUER", "https://no-such-instance.example.test")
	_, err := authzCLI(t, dsn, "federation", "show")
	authzRefused(t, "federation show for an issuer no instance has", err, "no instance with issuer")
}

// An operator makes an instance a federation entity under a Superior, then
// makes it a Trust Anchor and says which Trust Mark issuers and owners it
// recognises. It issues, re-issues and revokes marks signed with the federation
// key it was given, delegates a type it owns, and publishes, then stops
// publishing, marks other entities granted it.
func TestAnInstanceJoinsAFederationAndIssuesAndHoldsTrustMarks(t *testing.T) {
	dsn, db, _, instance, issuer := authzFederated(t)
	ctx := context.Background()
	const (
		member  = "https://marks.example.test/member"
		audited = "https://marks.example.test/audited"
		leaf    = "https://leaf.example.test"
		ta      = "https://ta.example.test"
	)
	marks := authzFile(t, "issuers.json", `{"`+member+`": [], "`+audited+`": ["https://auditor.example.test"]}`)
	noClaim := authzFile(t, "clear.json", `{}`)
	stored := func(claim string) bool {
		t.Helper()
		var set bool
		if err := db.QueryRow(ctx, `SELECT `+claim+` IS NOT NULL FROM core.federation_config
			WHERE instance_id = $1::uuid`, instance).Scan(&set); err != nil {
			t.Fatal(err)
		}
		return set
	}
	issued := func() (rows, revoked int, reasons string) {
		t.Helper()
		if err := db.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE status = 'revoked'),
			coalesce(string_agg(revocation_reason, ', ' ORDER BY issued_at), '')
			FROM core.federation_trust_marks_issued WHERE instance_id = $1::uuid`, instance).
			Scan(&rows, &revoked, &reasons); err != nil {
			t.Fatal(err)
		}
		return rows, revoked, reasons
	}

	_, err := authzCLI(t, dsn, "federation", "show")
	authzRefused(t, "federation show before enable", err, "this instance is not part of a federation")
	_, err = authzCLI(t, dsn, "trust-mark", "issue", "-trust-mark-type", member, "-trust-mark-sub", leaf)
	authzRefused(t, "trust-mark issue before enable", err, "run `signari federation enable` first")
	_, err = authzCLI(t, dsn, "trust-mark", "issuers", "-trust-mark-file", marks)
	authzRefused(t, "trust-mark issuers before enable", err, "has no federation configuration")
	_, err = authzCLI(t, dsn, "trust-mark", "owners", "-trust-mark-file", noClaim)
	authzRefused(t, "trust-mark owners before enable", err, "has no federation configuration")

	out, err := authzCLI(t, dsn, "federation", "enable", "-authority-hints", ta, "-organization-name", "Authz CLI",
		"-homepage-uri", "https://www.example.test", "-trust-anchor-hints", ta,
		"-federation-contacts", "ops@example.test", "-entity-lifetime", "1h")
	authzSays(t, "federation enable", out, err, "generated federation key ", "federation enabled",
		"entity id : "+issuer, "published : "+issuer+"/.well-known/openid-federation", "superiors : "+ta,
		"restart `signari serve`")
	kid := strings.TrimSuffix(strings.TrimPrefix(strings.SplitN(out, "\n", 2)[0], "generated federation key "), " (ES256)")
	var hints, anchorHints, contacts []string
	var lifetime, keys int
	if err := db.QueryRow(ctx, `SELECT authority_hints, trust_anchor_hints, contacts, lifetime_seconds
		FROM core.federation_config WHERE instance_id = $1::uuid`, instance).
		Scan(&hints, &anchorHints, &contacts, &lifetime); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(hints, anchorHints, contacts, lifetime) != fmt.Sprint([]string{ta}, []string{ta},
		[]string{"ops@example.test"}, 3600) {
		t.Errorf("federation enable stored hints %v, anchor hints %v, contacts %v, lifetime %ds",
			hints, anchorHints, contacts, lifetime)
	}
	if err := db.QueryRow(ctx, `SELECT count(*) FROM core.signing_keys WHERE instance_id = $1::uuid
		AND purpose = 'federation' AND state = 'active' AND kid = $2`, instance, kid).Scan(&keys); err != nil {
		t.Fatal(err)
	}
	if keys != 1 {
		t.Fatalf("federation enable announced key %q, and %d active federation key(s) carry that id", kid, keys)
	}
	out, err = authzCLI(t, dsn, "federation", "show")
	authzSays(t, "federation show", out, err, "entity id       "+issuer, "federation keys 1",
		"lifetime        3600s", "authority_hints "+ta, "trust anchors   "+ta, "contacts        ops@example.test")

	// Only a Trust Anchor publishes who may issue a mark.
	_, err = authzCLI(t, dsn, "trust-mark", "issuers", "-trust-mark-file", marks)
	authzRefused(t, "trust-mark issuers under a Superior", err, "may only be published by a Trust Anchor")
	out, err = authzCLI(t, dsn, "federation", "enable", "-organization-name", "Authz CLI")
	authzSays(t, "federation enable with no superiors", out, err, "superiors : none, so this entity is a Trust Anchor")
	if strings.Contains(out, "generated federation key") {
		t.Errorf("enabling federation again made another key:\n%s", out)
	}
	out, err = authzCLI(t, dsn, "federation", "show")
	authzSays(t, "federation show of a Trust Anchor", out, err, "authority_hints (none -- published as a Trust Anchor)",
		"federation keys 1", "lifetime        3600s", "trust anchors   "+ta, "contacts        ops@example.test")

	out, err = authzCLI(t, dsn, "trust-mark", "issuers", "-trust-mark-file", marks)
	authzSays(t, "trust-mark issuers", out, err, "trust_mark_issuers set for 2 Trust Mark type(s)",
		"ANYONE may issue this", "    https://auditor.example.test")
	if !stored("trust_mark_issuers") {
		t.Error("trust-mark issuers stored nothing")
	}
	for _, c := range []struct{ body, says string }{
		{`[1]`, "is not a trust_mark_issuers object"},
		{`{"member": []}`, "is not an absolute URL"},
		{`{"` + member + `": ["http://auditor.example.test"]}`, "a trusted issuer of"},
	} {
		_, err := authzCLI(t, dsn, "trust-mark", "issuers", "-trust-mark-file", authzFile(t, "issuers.json", c.body))
		authzRefused(t, "trust-mark issuers "+c.body, err, c.says)
	}
	_, err = authzCLI(t, dsn, "trust-mark", "issuers")
	authzRefused(t, "trust-mark issuers with no file", err, "a JSON file is required")
	out, err = authzCLI(t, dsn, "trust-mark", "issuers", "-trust-mark-file", noClaim)
	authzSays(t, "trust-mark issuers {}", out, err, "trust_mark_issuers cleared")
	if stored("trust_mark_issuers") {
		t.Error("trust-mark issuers {} left the claim in place")
	}

	jwks := authzPublicJWKS(t)
	owners := authzFile(t, "owners.json", `{"`+member+`": {"sub": "https://owner.example.test", "jwks": `+jwks+`}}`)
	out, err = authzCLI(t, dsn, "trust-mark", "owners", "-trust-mark-file", owners)
	authzSays(t, "trust-mark owners", out, err, "trust_mark_owners set for 1 Trust Mark type(s)",
		member+"\n    owned by https://owner.example.test")
	if !stored("trust_mark_owners") {
		t.Error("trust-mark owners stored nothing")
	}
	for _, c := range []struct{ body, says string }{
		{`"owners"`, "is not a trust_mark_owners object"},
		{`{"member": {"sub": "https://owner.example.test", "jwks": ` + jwks + `}}`, "is not an absolute URL"},
		{`{"` + member + `": {"sub": "http://owner.example.test", "jwks": ` + jwks + `}}`, "the owner of"},
		{`{"` + member + `": {"sub": "https://owner.example.test"}}`, "has no jwks"},
		{`{"` + member + `": {"sub": "https://owner.example.test", "jwks": {"keys": []}}}`, "the jwks contains no keys"},
		{`{"` + member + `": {"sub": "https://owner.example.test", "jwks": ` + authzJWKS(t, true) + `}}`,
			`carries the private member "d"`},
	} {
		_, err := authzCLI(t, dsn, "trust-mark", "owners", "-trust-mark-file", authzFile(t, "owners.json", c.body))
		authzRefused(t, "trust-mark owners "+c.body, err, c.says)
	}
	_, err = authzCLI(t, dsn, "trust-mark", "owners")
	authzRefused(t, "trust-mark owners with no file", err, "a JSON file is required")
	out, err = authzCLI(t, dsn, "trust-mark", "owners", "-trust-mark-file", noClaim)
	authzSays(t, "trust-mark owners {}", out, err, "trust_mark_owners cleared")
	if stored("trust_mark_owners") {
		t.Error("trust-mark owners {} left the claim in place")
	}

	// Issuing, re-issuing, which supersedes, and revoking.
	out, err = authzCLI(t, dsn, "trust-mark", "list")
	authzSays(t, "trust-mark list with none", out, err, issuer+" issues:\n  (nothing)", issuer+" holds:\n  (nothing)")
	out, err = authzCLI(t, dsn, "trust-mark", "issue", "-trust-mark-type", member, "-trust-mark-sub", leaf,
		"-trust-mark-lifetime", "24h", "-trust-mark-logo", "https://marks.example.test/logo.png",
		"-trust-mark-ref", "https://marks.example.test/about")
	authzSays(t, "trust-mark issue", out, err, "issued "+member, "to     "+leaf, "by     "+issuer, "  expiry 20")
	claims := authzSignedBy(t, "the issued Trust Mark", authzLastLine(out), oidfed.TrustMarkTyp, kid)
	if claims["iss"] != issuer || claims["sub"] != leaf || claims["trust_mark_type"] != member ||
		claims["logo_uri"] != "https://marks.example.test/logo.png" || claims["ref"] != "https://marks.example.test/about" {
		t.Errorf("the issued Trust Mark claims %v", claims)
	}
	exp, _ := claims["exp"].(float64)
	iat, _ := claims["iat"].(float64)
	if exp-iat != (24 * time.Hour).Seconds() {
		t.Errorf("a Trust Mark issued for 24h lasts %vs", exp-iat)
	}
	out, err = authzCLI(t, dsn, "trust-mark", "issue", "-trust-mark-type", member, "-trust-mark-sub", leaf)
	authzSays(t, "trust-mark issue with no lifetime", out, err, "expiry none -- readers cannot tell")
	if _, ok := authzSignedBy(t, "the re-issued Trust Mark", authzLastLine(out), oidfed.TrustMarkTyp, kid)["exp"]; ok {
		t.Error("a Trust Mark issued with no lifetime carries exp")
	}
	out, err = authzCLI(t, dsn, "trust-mark", "list")
	authzSays(t, "trust-mark list after a re-issue", out, err, "  active   "+member, "  revoked  "+member,
		": superseded by a later issuance", "           to "+leaf)
	out, err = authzCLI(t, dsn, "trust-mark", "revoke", "-trust-mark-type", member, "-trust-mark-sub", leaf,
		"-trust-mark-reason", "audit lapsed")
	authzSays(t, "trust-mark revoke", out, err, "revoked "+member+" for "+leaf, "still carries this mark")
	_, err = authzCLI(t, dsn, "trust-mark", "revoke", "-trust-mark-type", member, "-trust-mark-sub", leaf)
	authzRefused(t, "trust-mark revoke of a revoked mark", err, "this entity has not issued that trust mark")
	if rows, revoked, reasons := issued(); rows != 2 || revoked != 2 ||
		reasons != "superseded by a later issuance, audit lapsed" {
		t.Errorf("after a re-issue and a revoke: %d mark(s), %d revoked, reasons %q", rows, revoked, reasons)
	}
	out, err = authzCLI(t, dsn, "trust-mark", "list", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	var listed struct {
		EntityID string           `json:"entity_id"`
		Issues   []map[string]any `json:"issues"`
		Holds    []map[string]any `json:"holds"`
	}
	if err := json.Unmarshal([]byte(out), &listed); err != nil {
		t.Fatalf("trust-mark list -o json: %v\n%s", err, out)
	}
	if listed.EntityID != issuer || len(listed.Issues) != 2 || len(listed.Holds) != 0 {
		t.Errorf("trust-mark list -o json: %s", out)
	}
	for _, m := range listed.Issues {
		if m["state"] != "revoked" || m["revoked_at"] == nil || m["subject"] != leaf {
			t.Errorf("trust-mark list -o json shows %v", m)
		}
	}

	for _, c := range []struct {
		args []string
		says string
	}{
		{[]string{"-trust-mark-sub", leaf}, "a Trust Mark type identifier is required"},
		{[]string{"-trust-mark-type", member, "-trust-mark-sub", "http://leaf.example.test"}, "the Trust Mark subject"},
		{[]string{"-trust-mark-type", member, "-trust-mark-sub", leaf, "-trust-mark-logo", "http://marks.example.test/l.png"},
			"logo_uri"},
		{[]string{"-trust-mark-type", member, "-trust-mark-sub", leaf, "-trust-mark-lifetime", "-1h"}, "cannot be negative"},
		{[]string{"-trust-mark-type", member, "-trust-mark-sub", leaf, "-trust-mark-delegation",
			filepath.Join(t.TempDir(), "absent.jwt")}, "reading the delegation"},
	} {
		_, err := authzCLI(t, dsn, append([]string{"trust-mark", "issue"}, c.args...)...)
		authzRefused(t, "trust-mark issue "+strings.Join(c.args, " "), err, c.says)
	}
	if rows, _, _ := issued(); rows != 2 {
		t.Errorf("refused issues left %d mark(s), want 2", rows)
	}

	// Delegating a type this entity owns, and a mark issued under a delegation.
	out, err = authzCLI(t, dsn, "trust-mark", "delegate", "-trust-mark-type", member, "-trust-mark-delegate", leaf,
		"-trust-mark-lifetime", "1h", "-trust-mark-ref", "https://marks.example.test/delegation")
	if err != nil {
		t.Fatalf("trust-mark delegate: %v", err)
	}
	delegation := strings.TrimSpace(out)
	claims = authzSignedBy(t, "the delegation", delegation, oidfed.DelegationTyp, kid)
	if claims["iss"] != issuer || claims["sub"] != leaf || claims["trust_mark_type"] != member {
		t.Errorf("the delegation claims %v", claims)
	}
	for _, c := range []struct {
		args []string
		says string
	}{
		{[]string{"-trust-mark-type", member, "-trust-mark-delegate", issuer}, "says nothing"},
		{[]string{"-trust-mark-type", member, "-trust-mark-delegate", "http://leaf.example.test"}, "the delegated issuer"},
		{[]string{"-trust-mark-type", member, "-trust-mark-delegate", leaf, "-trust-mark-ref", "http://x.example.test"},
			`ref "http://x.example.test" must use the https scheme`},
		{[]string{"-trust-mark-type", member, "-trust-mark-delegate", leaf, "-trust-mark-lifetime", "-1h"},
			"cannot be negative"},
	} {
		_, err := authzCLI(t, dsn, append([]string{"trust-mark", "delegate"}, c.args...)...)
		authzRefused(t, "trust-mark delegate "+strings.Join(c.args, " "), err, c.says)
	}
	out, err = authzCLI(t, dsn, "trust-mark", "issue", "-trust-mark-type", member, "-trust-mark-sub",
		"https://leaf2.example.test", "-trust-mark-delegation", authzFile(t, "delegation.jwt", delegation+"\n"))
	authzSays(t, "trust-mark issue under a delegation", out, err, "issued "+member)
	if got := authzSignedBy(t, "the delegated mark", authzLastLine(out), oidfed.TrustMarkTyp, kid)["delegation"]; got != delegation {
		t.Errorf("a mark issued under a delegation carries %v", got)
	}
	if _, err := authzCLI(t, dsn, "trust-mark", "revoke", "-trust-mark-type", member,
		"-trust-mark-sub", "https://leaf2.example.test"); err != nil {
		t.Fatal(err)
	}
	if _, _, reasons := issued(); !strings.HasSuffix(reasons, ", revoked by an operator") {
		t.Errorf("a revoke with no reason recorded %q", reasons)
	}

	// Marks other entities granted this one.
	now := time.Now()
	granted := authzFile(t, "granted.jwt", authzMark(t, map[string]any{"iss": ta, "sub": issuer,
		"trust_mark_type": member, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}))
	out, err = authzCLI(t, dsn, "trust-mark", "accept", "-trust-mark-file", granted)
	authzSays(t, "trust-mark accept", out, err, "now publishing "+member, "  from "+ta, "  expiry 20",
		"The signature is NOT checked here")
	forever := authzFile(t, "forever.jwt", authzMark(t, map[string]any{"iss": "https://auditor.example.test",
		"sub": issuer, "trust_mark_type": audited, "iat": now.Unix()}))
	out, err = authzCLI(t, dsn, "trust-mark", "accept", "-trust-mark-file", forever)
	authzSays(t, "trust-mark accept of a mark with no expiry", out, err, "now publishing "+audited, "  expiry none")
	for _, c := range []struct{ file, says string }{
		{authzFile(t, "theirs.jwt", authzMark(t, map[string]any{"iss": ta, "sub": leaf, "trust_mark_type": member,
			"iat": now.Unix()})), "was issued to"},
		{authzFile(t, "expired.jwt", authzMark(t, map[string]any{"iss": ta, "sub": issuer, "trust_mark_type": member,
			"iat": now.Add(-2 * time.Hour).Unix(), "exp": now.Add(-time.Hour).Unix()})), "expired at"},
		{authzFile(t, "junk.jwt", "not a trust mark"), "this is not a Trust Mark"},
		{filepath.Join(t.TempDir(), "absent.jwt"), "reading the trust mark"},
	} {
		_, err := authzCLI(t, dsn, "trust-mark", "accept", "-trust-mark-file", c.file)
		authzRefused(t, "trust-mark accept "+filepath.Base(c.file), err, c.says)
	}
	out, err = authzCLI(t, dsn, "trust-mark", "list")
	authzSays(t, "trust-mark list with marks held", out, err, "  published "+member+"\n            from "+ta,
		"  published "+audited+"\n            from https://auditor.example.test")
	out, err = authzCLI(t, dsn, "trust-mark", "list", "-o", "json")
	if err != nil || json.Unmarshal([]byte(out), &listed) != nil || len(listed.Holds) != 2 {
		t.Errorf("trust-mark list -o json with two marks held answered %v:\n%s", err, out)
	}
	out, err = authzCLI(t, dsn, "trust-mark", "drop", "-trust-mark-type", member, "-trust-mark-issuer", ta)
	authzSays(t, "trust-mark drop", out, err, "no longer publishing "+member+" from "+ta)
	_, err = authzCLI(t, dsn, "trust-mark", "drop", "-trust-mark-type", member, "-trust-mark-issuer", ta)
	authzRefused(t, "trust-mark drop of a mark not held", err, "that trust mark")
	var held int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM core.federation_trust_marks_held WHERE instance_id = $1::uuid`,
		instance).Scan(&held); err != nil {
		t.Fatal(err)
	}
	if held != 1 {
		t.Errorf("after one drop %d mark(s) are held, want 1", held)
	}
}

// An operator's instance speaks for an Intermediate held to a metadata policy
// and for a leaf, then stops speaking for the leaf; and it takes a Trust
// Anchor's word for relying parties, until taking that back deletes the client
// the anchor admitted.
func TestAnInstanceSpeaksForSubordinatesAndTakesAnAnchorsWord(t *testing.T) {
	dsn, db, org, instance, issuer := authzFederated(t)
	ctx := context.Background()
	const (
		leaf = "https://leaf.example.test"
		mid  = "https://intermediate.example.test"
		ta   = "https://ta.example.test"
	)
	jwks := authzFile(t, "jwks.json", authzPublicJWKS(t))
	policy := authzFile(t, "policy.json", `{"openid_relying_party": {"grant_types": {"subset_of": ["authorization_code"]}}}`)
	count := func(table string) int {
		t.Helper()
		var n int
		if err := db.QueryRow(ctx, `SELECT count(*) FROM core.`+table+` WHERE instance_id = $1::uuid`, instance).
			Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	out, err := authzCLI(t, dsn, "federation", "subordinates")
	authzSays(t, "federation subordinates with none", out, err, "this instance speaks for nobody")
	out, err = authzCLI(t, dsn, "federation", "add-subordinate", "-entity-id", mid, "-jwks-file", jwks,
		"-intermediate", "-max-path-length", "1", "-metadata-policy-file", policy)
	authzSays(t, "federation add-subordinate of an Intermediate", out, err, issuer+" speaks for "+mid+" from the next request")
	out, err = authzCLI(t, dsn, "federation", "add-subordinate", "-entity-id", leaf, "-jwks-file", jwks)
	authzSays(t, "federation add-subordinate of a leaf", out, err, issuer+" speaks for "+leaf)
	for _, c := range []struct {
		args []string
		says string
	}{
		{[]string{"-entity-id", issuer, "-jwks-file", jwks}, "an entity is not its own subordinate"},
		{[]string{"-entity-id", "http://leaf.example.test", "-jwks-file", jwks}, "the entity id"},
		{[]string{"-entity-id", leaf, "-jwks-file", authzFile(t, "none.json", `{"keys": []}`)},
			"give the keys it signs with"},
		{[]string{"-entity-id", leaf, "-jwks-file", authzFile(t, "private.json", authzJWKS(t, true))}, "is a private key"},
		{[]string{"-entity-id", leaf, "-jwks-file", authzFile(t, "junk.json", `[1]`)}, "the keys are not a JWK Set"},
		{[]string{"-entity-id", leaf, "-jwks-file", jwks, "-max-path-length", "-1"}, "cannot be negative"},
		{[]string{"-entity-id", leaf, "-jwks-file", jwks, "-metadata-policy-file", authzFile(t, "bad.json",
			`{"openid_relying_party": {"grant_types": {"one_of": ["implicit"], "subset_of": ["implicit"]}}}`)},
			"the metadata policy"},
	} {
		_, err := authzCLI(t, dsn, append([]string{"federation", "add-subordinate"}, c.args...)...)
		authzRefused(t, "federation add-subordinate "+strings.Join(c.args, " "), err, c.says)
	}
	out, err = authzCLI(t, dsn, "federation", "subordinates")
	authzSays(t, "federation subordinates", out, err, mid+"  intermediate", leaf+"  leaf")
	out, err = authzCLI(t, dsn, "federation", "subordinates", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]map[string]any{}
	for _, r := range authzRows(t, out) {
		byID[fmt.Sprint(r["entity_id"])] = r
	}
	if m, l := byID[mid], byID[leaf]; len(byID) != 2 || m["intermediate"] != true || m["max_path_length"] != 1.0 ||
		m["metadata_policy"] != true || l["intermediate"] != false || l["max_path_length"] != nil ||
		l["metadata_policy"] != false {
		t.Errorf("federation subordinates -o json, after refused changes to the leaf: %s", out)
	}
	out, err = authzCLI(t, dsn, "federation", "remove-subordinate", "-entity-id", leaf)
	authzSays(t, "federation remove-subordinate", out, err, "no longer speaking for "+leaf)
	_, err = authzCLI(t, dsn, "federation", "remove-subordinate", "-entity-id", leaf)
	authzRefused(t, "federation remove-subordinate twice", err, "this instance has no subordinate of that entity id")
	if n := count("federation_subordinates"); n != 1 {
		t.Errorf("%d subordinate(s) left, want 1", n)
	}

	out, err = authzCLI(t, dsn, "federation", "anchors")
	authzSays(t, "federation anchors with none", out, err, "no trust anchors, so no relying party is admitted")
	// An organisation of another instance is refused: the relying parties the
	// anchor vouches for would be registered among another instance's people.
	_, _, elsewhere := authzOrg(t)
	_, err = authzCLI(t, dsn, "federation", "add-anchor", "-entity-id", ta, "-org", elsewhere, "-jwks-file", jwks)
	authzRefused(t, "federation add-anchor for another instance's organisation", err,
		"that organisation is not in this instance")
	if n := count("federation_trust_anchors"); n != 0 {
		t.Fatalf("a refused anchor left %d anchor(s)", n)
	}
	out, err = authzCLI(t, dsn, "federation", "add-anchor", "-entity-id", ta, "-org", org, "-jwks-file", jwks,
		"-trust-marks", "https://marks.example.test/member, https://marks.example.test/audited")
	authzSays(t, "federation add-anchor", out, err,
		"relying parties "+ta+" vouches for sign in to organisation "+org+" from the next request")
	out, err = authzCLI(t, dsn, "federation", "anchors")
	authzSays(t, "federation anchors", out, err, ta+"  organisation "+org+
		"  trust marks [https://marks.example.test/member https://marks.example.test/audited]")
	out, err = authzCLI(t, dsn, "federation", "anchors", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	rows := authzRows(t, out)
	if len(rows) != 1 {
		t.Fatalf("federation anchors -o json: %s", out)
	}
	if marks, _ := rows[0]["trust_marks"].([]any); rows[0]["entity_id"] != ta || rows[0]["org_id"] != org ||
		len(marks) != 2 {
		t.Errorf("federation anchors -o json: %s", out)
	}

	// A relying party the anchor vouched for, as automatic registration makes one.
	rp := fmt.Sprintf("https://rp-%d.example.test", time.Now().UnixNano())
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RegisterFederatedClient(ctx, tx, store.FederatedClient{ClientID: rp, OrgID: org, Name: "Relying party",
		Anchor: ta, RedirectURIs: []string{rp + "/callback"}, Scopes: []string{"openid"},
		JWKS: []byte(authzPublicJWKS(t)), Expiry: time.Now().Add(time.Hour), RequestsSigned: true}); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	out, err = authzCLI(t, dsn, "federation", "remove-anchor", "-entity-id", ta)
	authzSays(t, "federation remove-anchor", out, err, "no longer taking "+ta+"'s word; 1 client(s) it admitted deleted")
	var clients int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM core.clients WHERE client_id = $1`, rp).Scan(&clients); err != nil {
		t.Fatal(err)
	}
	if clients != 0 || count("federation_trust_anchors") != 0 {
		t.Errorf("after remove-anchor %d client(s) it admitted and %d anchor(s) remain", clients,
			count("federation_trust_anchors"))
	}
	_, err = authzCLI(t, dsn, "federation", "remove-anchor", "-entity-id", ta)
	authzRefused(t, "federation remove-anchor twice", err, "that entity is not a trust anchor here")
}
