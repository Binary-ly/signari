package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
)

// SAML upstreams and wallet sign-ins: the two kinds of provider that are not an
// OAuth client, each through registration, the keys and issuers it believes, and
// what it is held to.

// fedinIdPMetadata is an upstream's SAML metadata: its entity, the certificates it
// signs with, its sign-in URL on the redirect binding and, when given, its logout
// URL on the same binding.
func fedinIdPMetadata(entityID, ssoURL, sloURL string, certs ...[]byte) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="%s">`, entityID)
	b.WriteString(`<IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">`)
	for _, c := range certs {
		fmt.Fprintf(&b, `<KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#">`+
			`<X509Data><X509Certificate>%s</X509Certificate></X509Data></KeyInfo></KeyDescriptor>`,
			base64.StdEncoding.EncodeToString(c))
	}
	if sloURL != "" {
		fmt.Fprintf(&b, `<SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="%s"/>`,
			sloURL)
	}
	fmt.Fprintf(&b, `<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="%s"/>`,
		ssoURL)
	b.WriteString(`</IDPSSODescriptor></EntityDescriptor>`)
	return b.String()
}

// fedinSPMetadata is a service provider's metadata, which declares no identity
// provider to sign in through.
func fedinSPMetadata(entityID string) string {
	return fmt.Sprintf(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="%s">`+
		`<SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">`+
		`<AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" `+
		`Location="https://sp.example.test/acs" index="0"/>`+
		`</SPSSODescriptor></EntityDescriptor>`, entityID)
}

// fedinSAMLSource is what is stored for a SAML upstream.
func fedinSAMLSource(t *testing.T, db *pgx.Conn, slug string) (entity, sso, slo string, read bool) {
	t.Helper()
	if err := db.QueryRow(context.Background(), `
		SELECT s.entity_id, s.sso_url, COALESCE(p.end_session_url, ''), s.metadata_read_at IS NOT NULL
		  FROM core.saml_sources s JOIN core.identity_providers p ON p.id = s.provider_id
		 WHERE p.slug = $1`, slug).Scan(&entity, &sso, &slo, &read); err != nil {
		t.Fatal(err)
	}
	return entity, sso, slo, read
}

// An operator registers a SAML upstream from the metadata it publishes, refreshes
// it when the upstream rotates its certificate and moves its endpoints, previewing
// the change first, and registers a second one by hand. Metadata nobody vouches
// for, a second answer beside it and metadata of the wrong kind are refused.
func TestASAMLUpstreamIsRegisteredFromItsMetadataAndRefreshed(t *testing.T) {
	dsn, db := fedinDB(t)
	ctx := context.Background()
	org := fedinOrg(t, db)
	slug := fedinSlug("saml")
	entity := "https://" + slug + ".example.test/idp"
	sso := "https://" + slug + ".example.test/sso"
	first := fedinFile(t, "first.xml", fedinIdPMetadata(entity, sso, "",
		fedinCert(t, fedinKey(t), false, time.Now().Add(30*24*time.Hour))))

	fedinRefused(t, dsn, "give the certificate the metadata is signed with", "idp", "add", "-org", org,
		"-slug", slug, "-kind", "saml", "-metadata", first)
	fedinRefused(t, dsn, "would be a second answer", "idp", "add", "-org", org, "-slug", slug, "-kind", "saml",
		"-metadata", first, "-metadata-unsigned", "-sso-url", sso)
	fedinRefused(t, dsn, "declares no SAML 2.0 identity provider", "idp", "add", "-org", org, "-slug", slug,
		"-kind", "saml", "-metadata", fedinFile(t, "sp.xml", fedinSPMetadata("https://sp-"+slug+".example.test")),
		"-metadata-unsigned")

	out := fedinMust(t, dsn, "idp", "add", "-org", org, "-slug", slug, "-kind", "saml", "-name", "Corporate SSO",
		"-metadata", first, "-metadata-unsigned")
	fedinSays(t, out, "recorded as verified", "registered Corporate SSO (saml source)", "/saml/source/"+slug+"/start",
		"/saml/source/"+slug+"/acs")
	gotEntity, gotSSO, gotSLO, read := fedinSAMLSource(t, db, slug)
	if gotEntity != entity || gotSSO != sso || gotSLO != "" || !read {
		t.Errorf("stored entity %q, sign-in %q, logout %q, read from metadata %v", gotEntity, gotSSO, gotSLO, read)
	}
	if row := fedinRow(fedinRows(t, fedinMust(t, dsn, "idp", "list", "-o", "json")), "slug", slug); row == nil ||
		row["kind"] != "saml" {
		t.Errorf("the upstream is listed as %v", row)
	}

	// The same document again changes nothing.
	fedinSays(t, fedinMust(t, dsn, "idp", "refresh-saml", "-slug", slug, "-metadata", first, "-metadata-unsigned",
		"-dry-run"), "nothing has changed", "-dry-run: nothing was changed")

	// A rotation: a new sign-in URL, a logout URL, a new certificate, and an expired
	// one, which is left out with a note.
	sso2, slo := "https://"+slug+".example.test/sso2", "https://"+slug+".example.test/slo"
	second := fedinFile(t, "second.xml", fedinIdPMetadata(entity, sso2, slo,
		fedinCert(t, fedinKey(t), false, time.Now().Add(60*24*time.Hour)),
		fedinCert(t, fedinKey(t), false, time.Now().Add(-24*time.Hour))))
	out = fedinMust(t, dsn, "idp", "refresh-saml", "-slug", slug, "-metadata", second, "-metadata-unsigned", "-dry-run")
	fedinSays(t, out, "note: left out a signing certificate that expired", "sso_url", "now : "+sso2, "slo_url",
		"signing_certificate", "-dry-run: nothing was changed")
	if _, stored, _, _ := fedinSAMLSource(t, db, slug); stored != sso {
		t.Errorf("a dry run moved the sign-in URL to %q", stored)
	}
	out = fedinMust(t, dsn, "idp", "refresh-saml", "-slug", slug, "-metadata", second, "-metadata-unsigned")
	fedinSays(t, out, "was : "+sso, "now : "+sso2)
	if strings.Contains(out, "-dry-run") {
		t.Errorf("a refresh called itself a dry run:\n%s", out)
	}
	if _, stored, storedSLO, _ := fedinSAMLSource(t, db, slug); stored != sso2 || storedSLO != slo {
		t.Errorf("after the refresh the sign-in URL is %q and the logout URL %q", stored, storedSLO)
	}
	var audited int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM core.audit_events WHERE org_id = $1::uuid
		AND event_type = 'admin.saml_metadata_read'`, org).Scan(&audited); err != nil {
		t.Fatal(err)
	}
	if audited != 1 {
		t.Errorf("%d audit records of the refresh, want the one that changed something", audited)
	}

	fedinRefused(t, dsn, "give -slug", "idp", "refresh-saml", "-metadata", second, "-metadata-unsigned")
	fedinRefused(t, dsn, "no SAML upstream has the slug", "idp", "refresh-saml", "-slug", "nobody-"+slug,
		"-metadata", second, "-metadata-unsigned")
	fedinRefused(t, dsn, "describes", "idp", "refresh-saml", "-slug", slug, "-metadata-unsigned", "-metadata",
		fedinFile(t, "other.xml", fedinIdPMetadata("https://other-"+slug+".example.test", sso2, "",
			fedinCert(t, fedinKey(t), false, time.Now().Add(24*time.Hour)))))
	fedinRefused(t, dsn, "no longer declares a SAML 2.0 identity provider", "idp", "refresh-saml", "-slug", slug,
		"-metadata-unsigned", "-metadata", fedinFile(t, "now-sp.xml", fedinSPMetadata(entity)))
	fedinRefused(t, dsn, "reading the metadata's signer", "idp", "refresh-saml", "-slug", slug, "-metadata", second,
		"-metadata-signer", filepath.Join(t.TempDir(), "missing-signer.pem"))

	// A SAML upstream takes no authorization request, hands over no token and sends
	// no ID token; where a sign-out goes and whether its addresses are believed are
	// the operator's to say.
	fedinRefused(t, dsn, "takes no authorization request", "idp", "forward", "-slug", slug, "-forward", "prompt")
	fedinRefused(t, dsn, "hands over no token to keep", "idp", "store-tokens", "-slug", slug)
	fedinRefused(t, dsn, "sends no ID token", "idp", "trust-mfa", "-slug", slug, "-upstream-amr", "mfa")
	fedinRefused(t, dsn, "has no token endpoint", "idp", "auth", "-slug", slug, "-method", "client_secret_post")
	fedinSays(t, fedinMust(t, dsn, "idp", "verified-email", "-slug", slug, "-trust-email-verification=false"),
		"recorded as unverified")

	// A second upstream, by hand.
	hand := fedinSlug("samlhand")
	handEntity := "https://" + hand + ".example.test/idp"
	cert := fedinFile(t, "upstream.pem", fedinPEM("CERTIFICATE", fedinCert(t, fedinKey(t), false,
		time.Now().Add(24*time.Hour))))
	byHand := []string{"idp", "add", "-org", org, "-slug", hand, "-kind", "saml"}
	fedinRefused(t, dsn, "give -entity-id", byHand...)
	fedinRefused(t, dsn, "give -sso-url", append(byHand, "-entity-id", handEntity)...)
	fedinRefused(t, dsn, "give -sp-cert", append(byHand, "-entity-id", handEntity, "-sso-url", sso)...)
	fedinRefused(t, dsn, "transient is refused", append(byHand, "-entity-id", handEntity, "-sso-url", sso,
		"-sp-cert", cert, "-nameid-format", "transient")...)
	fedinRefused(t, dsn, "outside 0 to 300", append(byHand, "-entity-id", handEntity, "-sso-url", sso,
		"-sp-cert", cert, "-skew", "400")...)
	out = fedinMust(t, dsn, append(byHand, "-entity-id", handEntity, "-sso-url", "https://"+hand+".example.test/sso",
		"-sp-cert", cert, "-allow-unsolicited", "-force-authn", "-trust-email-verification")...)
	fedinSays(t, out, "registered "+hand+" (saml source)", "WARNING: unsolicited sign-in is enabled")
	if strings.Contains(out, "recorded as verified") {
		t.Errorf("the note about recorded addresses was printed though trust was given:\n%s", out)
	}
	var unsolicited, forceAuthn bool
	if err := db.QueryRow(ctx, `SELECT s.allow_unsolicited, s.force_authn FROM core.saml_sources s
		JOIN core.identity_providers p ON p.id = s.provider_id WHERE p.slug = $1`, hand).
		Scan(&unsolicited, &forceAuthn); err != nil {
		t.Fatal(err)
	}
	if !unsolicited || !forceAuthn {
		t.Errorf("unsolicited %v and force authn %v, want both", unsolicited, forceAuthn)
	}
}

// A SAML upstream's own keys: none at first, so it cannot be held to signing; a
// signing key and an encryption key are made and listed; it is held to both; the
// last signing key it is held to cannot be retired until that is turned off; and
// then it is retired and listed as such.
func TestASAMLUpstreamsKeysAreMadeUsedAndRetired(t *testing.T) {
	dsn, db := fedinDB(t)
	ctx := context.Background()
	org := fedinOrg(t, db)
	slug := fedinSlug("samlkeys")
	fedinMust(t, dsn, "idp", "add", "-org", org, "-slug", slug, "-kind", "saml", "-metadata-unsigned", "-metadata",
		fedinFile(t, "idp.xml", fedinIdPMetadata("https://"+slug+".example.test/idp", "https://"+slug+".example.test/sso",
			"", fedinCert(t, fedinKey(t), false, time.Now().Add(24*time.Hour)))))

	fedinSays(t, fedinMust(t, dsn, "idp", "saml-key", "-slug", slug), "no keys")
	fedinRefused(t, dsn, "has no signing key; make one first", "idp", "saml-use", "-slug", slug, "-sign-requests")
	fedinRefused(t, dsn, "-sign-requests=true|false", "idp", "saml-use", "-slug", slug)

	fedinSays(t, fedinMust(t, dsn, "idp", "saml-key", "-slug", slug, "-purpose", "signing"), "made, for signing",
		"BEGIN CERTIFICATE")
	fedinSays(t, fedinMust(t, dsn, "idp", "saml-key", "-slug", slug, "-purpose", "encryption"), "made, for encryption")
	live := func(purpose string) string {
		t.Helper()
		var id string
		if err := db.QueryRow(ctx, `SELECT k.id::text FROM core.saml_source_keys k
			JOIN core.identity_providers p ON p.id = k.provider_id
			WHERE p.slug = $1 AND k.purpose = $2 AND k.retired_at IS NULL`, slug, purpose).Scan(&id); err != nil {
			t.Fatalf("the live %s key: %v", purpose, err)
		}
		return id
	}
	signing, encryption := live("signing"), live("encryption")
	out := fedinMust(t, dsn, "idp", "saml-key", "-slug", slug)
	fedinSays(t, out, signing, encryption, "live")

	out = fedinMust(t, dsn, "idp", "saml-use", "-slug", slug, "-sign-requests", "-require-encryption")
	fedinSays(t, out, "requests to it are signed: true", "must be encrypted: true")
	var signs, encrypted bool
	if err := db.QueryRow(ctx, `SELECT s.sign_requests, s.require_encryption FROM core.saml_sources s
		JOIN core.identity_providers p ON p.id = s.provider_id WHERE p.slug = $1`, slug).
		Scan(&signs, &encrypted); err != nil {
		t.Fatal(err)
	}
	if !signs || !encrypted {
		t.Errorf("sign requests %v and require encryption %v, want both", signs, encrypted)
	}

	fedinRefused(t, dsn, "this is the last signing key", "idp", "saml-key", "-slug", slug, "-retire", signing)
	fedinSays(t, fedinMust(t, dsn, "idp", "saml-use", "-slug", slug, "-sign-requests=false"),
		"requests to it are signed: false")
	fedinMust(t, dsn, "idp", "saml-key", "-slug", slug, "-retire", signing)
	fedinSays(t, fedinMust(t, dsn, "idp", "saml-key", "-slug", slug), "retired ")
	var retired int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM core.audit_events WHERE org_id = $1::uuid
		AND event_type = 'admin.saml_source_key_retired'`, org).Scan(&retired); err != nil {
		t.Fatal(err)
	}
	if retired != 1 {
		t.Errorf("%d audit records of a retired key, want 1", retired)
	}

	// A key retired already cannot be retired again.
	fedinRefused(t, dsn, "", "idp", "saml-key", "-slug", slug, "-retire", signing)
	fedinRefused(t, dsn, "not both", "idp", "saml-key", "-slug", slug, "-purpose", "signing", "-retire", encryption)
	fedinRefused(t, dsn, "give -slug", "idp", "saml-key")
	fedinRefused(t, dsn, "no SAML upstream has the slug", "idp", "saml-key", "-slug", "nobody-"+slug)
	fedinRefused(t, dsn, "no SAML upstream has the slug", "idp", "saml-use", "-slug", "nobody-"+slug,
		"-sign-requests")
}

// fedinVerifier is what is stored for a wallet sign-in.
func fedinVerifier(t *testing.T, db *pgx.Conn, slug string) (prefix, format string, crossDevice, dcAPI, signed bool) {
	t.Helper()
	if err := db.QueryRow(context.Background(), `
		SELECT x.client_id_prefix, x.format, x.cross_device, x.dc_api, x.signing_key IS NOT NULL
		  FROM core.vp_verifiers x JOIN core.identity_providers p ON p.id = x.provider_id
		 WHERE p.slug = $1`, slug).Scan(&prefix, &format, &crossDevice, &dcAPI, &signed); err != nil {
		t.Fatal(err)
	}
	return prefix, format, crossDevice, dcAPI, signed
}

// A wallet sign-in is registered unsigned, believes an issuer by pinned keys, then
// by its published metadata, then by the roots its certificate chain leads to,
// and stops believing it; it is asked through the browser's credential API and
// stopped; and it cannot have a wallet on another device without signing its
// requests. Every way of naming an issuer wrongly is refused.
func TestAWalletSignInBelievesIssuersTheWayItIsTold(t *testing.T) {
	dsn, db := fedinDB(t)
	ctx := context.Background()
	org := fedinOrg(t, db)
	slug := fedinSlug("wallet")
	key := fedinKey(t)
	keyFile := fedinFile(t, "request.key", fedinPKCS8(t, key))
	ca := fedinFile(t, "roots.pem", fedinPEM("CERTIFICATE", fedinCert(t, fedinKey(t), true, time.Now().Add(24*time.Hour))))
	leaf := fedinFile(t, "leaf.pem", fedinPEM("CERTIFICATE", fedinCert(t, fedinKey(t), false, time.Now().Add(24*time.Hour))))
	add := []string{"idp", "add", "-org", org, "-slug", slug, "-kind", "oid4vp", "-subject-claim",
		"personal_administrative_number"}

	fedinRefused(t, dsn, "give -org", "idp", "add", "-slug", slug, "-kind", "oid4vp")
	fedinRefused(t, dsn, "give -slug", "idp", "add", "-org", org, "-kind", "oid4vp")
	fedinRefused(t, dsn, "want x509_san_dns, x509_hash or redirect_uri", append(add, "-client-id-prefix", "bogus",
		"-vct", "urn:fedin:pid")...)
	fedinRefused(t, dsn, "name at least one credential type", append(add, "-client-id-prefix", "redirect_uri")...)
	fedinRefused(t, dsn, "needs a signed request", append(add, "-client-id-prefix", "redirect_uri", "-vct",
		"urn:fedin:pid", "-cross-device")...)
	fedinRefused(t, dsn, "redirect_uri cannot sign a request", append(add, "-client-id-prefix", "redirect_uri", "-vct",
		"urn:fedin:pid", "-client-key-file", keyFile, "-client-cert-file", leaf)...)
	fedinRefused(t, dsn, "so it needs the signing key", append(add, "-client-id-prefix", "x509_san_dns", "-vct",
		"urn:fedin:pid")...)
	fedinRefused(t, dsn, "are an mdoc's", append(add, "-client-id-prefix", "redirect_uri", "-vct", "urn:fedin:pid",
		"-root-cert", ca)...)
	fedinRefused(t, dsn, "missing.key", append(add, "-client-id-prefix", "x509_san_dns", "-vct", "urn:fedin:pid",
		"-client-key-file", keyFile+".missing.key")...)

	out := fedinMust(t, dsn, append(add, "-client-id-prefix", "redirect_uri", "-vct", "urn:fedin:pid",
		"-email-claim", "email", "-name", "EU wallet")...)
	fedinSays(t, out, "registered EU wallet (wallet sign-in, redirect_uri)", "/oid4vp/"+slug+"/start",
		"believes no issuer yet")
	if prefix, format, cross, dc, signed := fedinVerifier(t, db, slug); prefix != "redirect_uri" ||
		format != "dc+sd-jwt" || cross || dc || signed {
		t.Errorf("stored as %s, %s, cross-device %v, dc api %v, signed %v", prefix, format, cross, dc, signed)
	}
	fedinRefused(t, dsn, "already taken", append(add, "-client-id-prefix", "redirect_uri", "-vct", "urn:fedin:pid")...)

	issuer := "https://issuer-" + slug + ".example.test"
	keysFrom := func() string {
		t.Helper()
		var from string
		err := db.QueryRow(ctx, `SELECT t.keys_from FROM core.vp_trusted_issuers t
			JOIN core.identity_providers p ON p.id = t.provider_id WHERE p.slug = $1 AND t.issuer = $2`, slug, issuer).
			Scan(&from)
		if errors.Is(err, pgx.ErrNoRows) {
			return ""
		}
		if err != nil {
			t.Fatal(err)
		}
		return from
	}
	jwks := fedinFile(t, "issuer.jwks", string(fedinJWKS(t, fedinKey(t))))
	fedinSays(t, fedinMust(t, dsn, "idp", "vp-issuer", "-slug", slug, "-issuer", issuer, "-jwks-file", jwks),
		"believes credentials from "+issuer+", checked with the keys in")
	if from := keysFrom(); from != "pinned" {
		t.Errorf("the issuer's keys come from %q, want pinned", from)
	}
	fedinSays(t, fedinMust(t, dsn, "idp", "vp-issuer", "-slug", slug, "-issuer", issuer, "-keys-from-metadata"),
		"keys published at "+issuer+"/.well-known/jwt-vc-issuer")
	if from := keysFrom(); from != "metadata" {
		t.Errorf("the issuer's keys come from %q, want metadata", from)
	}
	fedinSays(t, fedinMust(t, dsn, "idp", "vp-issuer", "-slug", slug, "-issuer", issuer, "-root-cert", ca),
		"whose x5c chain leads to a root in")
	if from := keysFrom(); from != "x5c" {
		t.Errorf("the issuer's keys come from %q, want x5c", from)
	}
	fedinSays(t, fedinMust(t, dsn, "idp", "vp-issuer", "-slug", slug, "-issuer", issuer, "-remove"),
		"no longer believes "+issuer)
	if from := keysFrom(); from != "" {
		t.Errorf("the issuer is still believed, by %q", from)
	}

	private, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key, KeyID: "private",
		Algorithm: string(jose.ES256)}}})
	if err != nil {
		t.Fatal(err)
	}
	fedinRefused(t, dsn, "does not believe that issuer", "idp", "vp-issuer", "-slug", slug, "-issuer", issuer, "-remove")
	fedinRefused(t, dsn, "-remove takes no", "idp", "vp-issuer", "-slug", slug, "-issuer", issuer, "-remove",
		"-jwks-file", jwks)
	fedinRefused(t, dsn, "an issuer is believed one way", "idp", "vp-issuer", "-slug", slug, "-issuer", issuer,
		"-jwks-file", jwks, "-keys-from-metadata")
	fedinRefused(t, dsn, "give -jwks-file", "idp", "vp-issuer", "-slug", slug, "-issuer", issuer)
	fedinRefused(t, dsn, "give -issuer", "idp", "vp-issuer", "-slug", slug, "-jwks-file", jwks)
	fedinRefused(t, dsn, "give -slug, the wallet sign-in", "idp", "vp-issuer", "-issuer", issuer, "-jwks-file", jwks)
	fedinRefused(t, dsn, "is not a public signing key", "idp", "vp-issuer", "-slug", slug, "-issuer", issuer,
		"-jwks-file", fedinFile(t, "private.jwks", string(private)))
	fedinRefused(t, dsn, "is not an https URL", "idp", "vp-issuer", "-slug", slug, "-issuer",
		"http://plain.example.test", "-keys-from-metadata")
	fedinRefused(t, dsn, "is not a certificate authority's", "idp", "vp-issuer", "-slug", slug, "-issuer", issuer,
		"-root-cert", leaf)
	fedinRefused(t, dsn, "is not an absolute URI", "idp", "vp-issuer", "-slug", slug, "-issuer", "plain-name",
		"-root-cert", ca)
	fedinRefused(t, dsn, "no identity provider", "idp", "vp-issuer", "-slug", "nobody-"+slug, "-issuer", issuer,
		"-jwks-file", jwks)

	// The browser's credential API, asked and then not.
	fedinSays(t, fedinMust(t, dsn, "idp", "vp-dc-api", "-slug", slug), "Digital Credentials API, the sign-in page asks")
	if _, _, _, dc, _ := fedinVerifier(t, db, slug); !dc {
		t.Error("the credential API is not asked after vp-dc-api")
	}
	fedinSays(t, fedinMust(t, dsn, "idp", "vp-dc-api", "-slug", slug, "-remove"), "is not asked")
	if _, _, _, dc, _ := fedinVerifier(t, db, slug); dc {
		t.Error("the credential API is still asked after -remove")
	}
	fedinRefused(t, dsn, "give -slug, the wallet sign-in", "idp", "vp-dc-api")

	// An unsigned request cannot reach a wallet on another device, and IACA
	// certificates are an mdoc's.
	fedinRefused(t, dsn, "needs a signed request", "idp", "vp-cross-device", "-slug", slug)
	fedinSays(t, fedinMust(t, dsn, "idp", "vp-cross-device", "-slug", slug, "-remove"),
		"has to be on the device the sign-in began on")
	fedinRefused(t, dsn, "give -slug, the wallet sign-in", "idp", "vp-cross-device")
	fedinRefused(t, dsn, "IACA certificates are an mdoc's", "idp", "vp-iaca", "-slug", slug, "-root-cert", ca)
}

// A wallet sign-in that signs its requests may have the wallet on another device,
// turned off and on again; one that asks for an mdoc believes the IACA
// certificates it was given, has them replaced, and believes no issuer.
func TestSignedAndMdocWalletSignInsAreHeldToWhatTheyAskFor(t *testing.T) {
	dsn, db := fedinDB(t)
	ctx := context.Background()
	org := fedinOrg(t, db)

	signed := fedinSlug("walletx")
	key := fedinKey(t)
	keyFile := fedinFile(t, "request.key", fedinPKCS8(t, key))
	chain := fedinFile(t, "chain.pem", fedinPEM("CERTIFICATE", fedinCert(t, key, false, time.Now().Add(24*time.Hour))))
	out := fedinMust(t, dsn, "idp", "add", "-org", org, "-slug", signed, "-kind", "oid4vp", "-client-id-prefix",
		"x509_san_dns", "-vct", "urn:fedin:pid", "-subject-claim", "sub", "-client-key-file", keyFile,
		"-client-cert-file", chain, "-cross-device", "-dc-api")
	fedinSays(t, out, "(wallet sign-in, x509_san_dns)")
	if prefix, _, cross, dc, sealed := fedinVerifier(t, db, signed); prefix != "x509_san_dns" || !cross || !dc || !sealed {
		t.Errorf("stored as %s, cross-device %v, dc api %v, key held %v", prefix, cross, dc, sealed)
	}
	var keyAtRest []byte
	if err := db.QueryRow(ctx, `SELECT x.signing_key FROM core.vp_verifiers x
		JOIN core.identity_providers p ON p.id = x.provider_id WHERE p.slug = $1`, signed).Scan(&keyAtRest); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(keyAtRest), "PRIVATE KEY") {
		t.Error("the request key is stored in the clear")
	}
	fedinSays(t, fedinMust(t, dsn, "idp", "vp-cross-device", "-slug", signed, "-remove"),
		"has to be on the device the sign-in began on")
	if _, _, cross, _, _ := fedinVerifier(t, db, signed); cross {
		t.Error("a wallet on another device is still allowed after -remove")
	}
	fedinSays(t, fedinMust(t, dsn, "idp", "vp-cross-device", "-slug", signed), "a code to scan with a wallet on another device",
		"Mail has to be set up")
	if _, _, cross, _, _ := fedinVerifier(t, db, signed); !cross {
		t.Error("a wallet on another device is not allowed after vp-cross-device")
	}

	mdoc := fedinSlug("mdl")
	first := fedinPEM("CERTIFICATE", fedinCert(t, fedinKey(t), true, time.Now().Add(24*time.Hour)))
	replacement := fedinPEM("CERTIFICATE", fedinCert(t, fedinKey(t), true, time.Now().Add(48*time.Hour)))
	mdocAdd := []string{"idp", "add", "-org", org, "-slug", mdoc, "-kind", "oid4vp", "-client-id-prefix", "redirect_uri",
		"-credential-format", "mso_mdoc", "-doctype", "org.iso.18013.5.1.mDL",
		"-subject-claim", `["org.iso.18013.5.1","document_number"]`}
	fedinRefused(t, dsn, "none was given", mdocAdd...)
	fedinSays(t, fedinMust(t, dsn, append(mdocAdd, "-root-cert", fedinFile(t, "iaca.pem", first))...),
		"(wallet sign-in, redirect_uri)")
	if _, format, _, _, _ := fedinVerifier(t, db, mdoc); format != "mso_mdoc" {
		t.Errorf("the mdoc sign-in is stored as %q", format)
	}
	fedinSays(t, fedinMust(t, dsn, "idp", "vp-iaca", "-slug", mdoc, "-root-cert", fedinFile(t, "iaca2.pem", replacement)),
		"leads to one of these IACA certificates")
	var roots string
	if err := db.QueryRow(ctx, `SELECT x.iaca_roots FROM core.vp_verifiers x
		JOIN core.identity_providers p ON p.id = x.provider_id WHERE p.slug = $1`, mdoc).Scan(&roots); err != nil {
		t.Fatal(err)
	}
	if roots != replacement {
		t.Errorf("the IACA certificates were not replaced:\n%s", roots)
	}
	fedinRefused(t, dsn, "the IACA certificates", "idp", "vp-iaca", "-slug", mdoc, "-root-cert",
		fedinFile(t, "not.pem", "not a certificate"))
	fedinRefused(t, dsn, "give -root-cert", "idp", "vp-iaca", "-slug", mdoc)
	fedinRefused(t, dsn, "give -slug, the wallet sign-in", "idp", "vp-iaca", "-root-cert", "x.pem")
	fedinRefused(t, dsn, "believed by IACA certificates", "idp", "vp-issuer", "-slug", mdoc, "-issuer",
		"https://issuer.example.test", "-jwks-file", fedinFile(t, "k.jwks", string(fedinJWKS(t, fedinKey(t)))))
}
