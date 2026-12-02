package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// An operator gives a client its public keys while it keeps its secret, has its ID
// token, userinfo, authorization and introspection answers encrypted to them, then
// moves it to private_key_jwt and holds it to FAPI 2.0. A key set that is private,
// empty or not a key set is refused, as is encryption to a key it does not hold, and a
// new key set that would leave an encrypted response with no key to encrypt to.
func TestAClientRegistersItsKeysHasResponsesEncryptedToThemAndIsHeldToFAPI(t *testing.T) {
	db, dsn := clientsDB(t)
	cli := clientsCLI{t: t, dsn: dsn}
	d := clientsNewDeployment(t, db, false)
	app := fmt.Sprintf("keys-%d", time.Now().UnixNano())
	cli.client(d.org, app, "https://keys.example/cb", false)

	signing, encrypting := clientsECKey(t), clientsECKey(t)
	sig := jose.JSONWebKey{Key: &signing.PublicKey, KeyID: "sig-1", Use: "sig", Algorithm: "ES256"}
	enc := jose.JSONWebKey{Key: &encrypting.PublicKey, KeyID: "enc-1", Use: "enc", Algorithm: "ECDH-ES"}
	both, sigOnly := clientsJWKS(t, sig, enc), clientsJWKS(t, sig)

	cli.refused("registered no key to encrypt to with ECDH-ES; register one with `signari client set-keys -keep-auth`",
		"client set-encryption", "-client-id", app, "-for", "id_token", "-alg", "ECDH-ES")

	clientsSays(t, cli.must("client set-keys", "-client-id", app, "-jwks", both, "-keep-auth"),
		app+" holds 2 key(s), and authenticates as it did")
	if got := clientsColumn[string](t, db, app, "token_endpoint_auth_method"); got != "client_secret_post" {
		t.Errorf("-keep-auth moved the client to %s", got)
	}
	if clientsColumn[*string](t, db, app, "client_secret_hash") == nil {
		t.Error("-keep-auth dropped the client's secret")
	}
	if n := clientsColumn[int](t, db, app, "jsonb_array_length(jwks->'keys')"); n != 2 {
		t.Errorf("%d keys stored, want 2", n)
	}

	clientsSays(t, cli.must("client set-encryption", "-client-id", app, "-for", "id_token", "-alg", "ECDH-ES"),
		app+": id_token is encrypted to its key with ECDH-ES")
	cli.must("client set-encryption", "-client-id", app, "-for", "userinfo", "-alg", "ECDH-ES", "-enc", "A256CBC-HS512")
	cli.must("client set-encryption", "-client-id", app, "-for", "authorization", "-alg", "ECDH-ES")
	cli.must("client set-encryption", "-client-id", app, "-for", "introspection", "-alg", "ECDH-ES")
	for column, want := range map[string]string{
		"id_token_encrypted_response_alg": "ECDH-ES", "id_token_encrypted_response_enc": "A128CBC-HS256",
		"userinfo_encrypted_response_alg": "ECDH-ES", "userinfo_encrypted_response_enc": "A256CBC-HS512",
		"authorization_encrypted_response_alg": "ECDH-ES", "introspection_encrypted_response_alg": "ECDH-ES",
	} {
		if got := clientsColumn[*string](t, db, app, column); got == nil || *got != want {
			t.Errorf("%s = %v, want %s", column, got, want)
		}
	}

	cli.refused("give -client-id, -for, and -alg", "client set-encryption", "-client-id", app, "-for", "id_token")
	cli.refused("give -for, one of id_token, userinfo, authorization or introspection", "client set-encryption",
		"-client-id", app, "-for", "logout", "-alg", "ECDH-ES")
	cli.refused(`"RSA1_5" is not an encryption algorithm a client may use`, "client set-encryption",
		"-client-id", app, "-for", "id_token", "-alg", "RSA1_5")
	cli.refused("registered no key to encrypt to with RSA-OAEP-256", "client set-encryption",
		"-client-id", app, "-for", "id_token", "-alg", "RSA-OAEP-256")
	cli.refused(`"A999" is not a content encryption a client may use`, "client set-encryption",
		"-client-id", app, "-for", "userinfo", "-alg", "ECDH-ES", "-enc", "A999")
	cli.refused("a content encryption means nothing without the algorithm beside it", "client set-encryption",
		"-client-id", app, "-for", "userinfo", "-alg", "", "-enc", "A256CBC-HS512")
	cli.refused(`no client "`, "client set-encryption", "-client-id", app+"-gone", "-for", "id_token", "-alg", "")
	cli.refused("and this client's responses are encrypted with it", "client set-keys",
		"-client-id", app, "-jwks", sigOnly, "-keep-auth")

	clientsSays(t, cli.must("client set-encryption", "-client-id", app, "-for", "authorization", "-alg", ""),
		app+": authorization is no longer encrypted")
	if clientsColumn[*string](t, db, app, "authorization_encrypted_response_alg") != nil ||
		clientsColumn[*string](t, db, app, "authorization_encrypted_response_enc") != nil {
		t.Error("stopping encryption left an algorithm or a content encryption behind")
	}

	cli.refused("give -client-id and -jwks", "client set-keys", "-client-id", app)
	cli.refused("reading ", "client set-keys", "-client-id", app, "-jwks", both+".missing")
	cli.refused("PRIVATE or symmetric key material", "client set-keys", "-client-id", app,
		"-jwks", clientsJWKS(t, jose.JSONWebKey{Key: signing, KeyID: "oops", Use: "sig"}))
	cli.refused("the key set holds no keys", "client set-keys", "-client-id", app, "-jwks", clientsJWKS(t))
	cli.refused("not a JWKS document", "client set-keys", "-client-id", app,
		"-jwks", clientsFile(t, "notjwks.json", []byte("keys, please")))
	cli.refused(`no client with id "`, "client set-keys", "-client-id", app+"-gone", "-jwks", sigOnly)

	out := cli.must("client set-keys", "-client-id", app, "-jwks", both)
	clientsSays(t, out, app+" now authenticates with private_key_jwt (2 key(s))", "The client secret has been REMOVED")
	if got := clientsColumn[string](t, db, app, "token_endpoint_auth_method"); got != "private_key_jwt" {
		t.Errorf("token_endpoint_auth_method = %s", got)
	}
	if clientsColumn[*string](t, db, app, "client_secret_hash") != nil {
		t.Error("moving to private_key_jwt kept the secret, which would go on authenticating")
	}

	// Authenticating by key, with sender-constrained tokens and pushed requests, it meets
	// FAPI 2.0, and from then on a change that would leave the profile is refused.
	cli.must("client set-dpop", "-client-id", app, "-dpop-bound")
	cli.must("client set-par", "-client-id", app, "-require-par")
	clientsSays(t, cli.must("client set-profile", "-client-id", app, "-security-profile", "fapi2"),
		"held to the fapi2 security profile")
	if got := clientsColumn[string](t, db, app, "security_profile"); got != "fapi2" {
		t.Errorf("security_profile = %s", got)
	}
	cli.refused("it does not require pushed authorization requests", "client set-par",
		"-client-id", app, "-require-par=false")
	if !clientsColumn[bool](t, db, app, "require_pushed_authorization") {
		t.Error("a change refused for leaving the profile was stored")
	}
}

// An operator registers a client for mutual TLS by exactly one rule: a subject, a SAN,
// or a self-signed certificate's thumbprint. Each new rule replaces the last, a
// certificate-bound token is said to need the certificate everywhere, and no rule,
// two rules or a file that is not a certificate is refused.
func TestAClientIsRegisteredForMutualTLSByOneRuleAtATime(t *testing.T) {
	db, dsn := clientsDB(t)
	cli := clientsCLI{t: t, dsn: dsn}
	d := clientsNewDeployment(t, db, false)
	app := fmt.Sprintf("mtls-%d", time.Now().UnixNano())
	cli.client(d.org, app, "https://mtls.example/cb", false)
	rules := func() [5]*string {
		t.Helper()
		var r [5]*string
		if err := db.QueryRow(context.Background(), `SELECT tls_subject_dn, tls_san_dns, tls_san_uri, tls_san_ip,
			tls_san_email FROM core.clients WHERE client_id = $1`, app).Scan(&r[0], &r[1], &r[2], &r[3], &r[4]); err != nil {
			t.Fatal(err)
		}
		return r
	}

	subject := "CN=" + app + ",O=Example"
	out := cli.must("client set-tls", "-client-id", app, "-tls-subject-dn", subject, "-tls-bound-tokens")
	clientsSays(t, out, app+" now authenticates with tls_client_auth", "SIGNARI_TLS_CLIENT_CA",
		"Access tokens are bound to the certificate")
	if r := rules(); r[0] == nil || *r[0] != subject || !clientsColumn[bool](t, db, app, "tls_bound_tokens") {
		t.Errorf("the subject rule or token binding was not stored: %v", r)
	}

	cli.must("client set-tls", "-client-id", app, "-tls-san-dns", "client.mtls.example")
	if r := rules(); r[0] != nil || r[1] == nil || *r[1] != "client.mtls.example" {
		t.Errorf("a DNS SAN rule did not replace the subject rule: %v", r)
	}
	if clientsColumn[bool](t, db, app, "tls_bound_tokens") {
		t.Error("tokens are still bound after a run that did not ask for it")
	}
	cli.must("client set-tls", "-client-id", app, "-tls-san-uri", "spiffe://mtls.example/app")
	cli.must("client set-tls", "-client-id", app, "-tls-san-ip", "192.0.2.10")
	cli.must("client set-tls", "-client-id", app, "-tls-san-email", "app@mtls.example")
	if r := rules(); r[2] != nil || r[3] != nil || r[4] == nil || *r[4] != "app@mtls.example" {
		t.Errorf("each rule did not replace the last: %v", r)
	}

	certPEM, der := clientsCertificate(t, app)
	out = cli.must("client set-tls", "-client-id", app, "-sp-cert", clientsFile(t, "client.pem", certPEM))
	clientsSays(t, out, app+" now authenticates with self_signed_tls_client_auth")
	want := sha256.Sum256(der)
	if got := clientsColumn[[]byte](t, db, app, "tls_thumbprint"); !bytes.Equal(got, want[:]) {
		t.Errorf("the thumbprint stored is not the certificate's SHA-256")
	}
	if r := rules(); r != [5]*string{} {
		t.Errorf("a self-signed rule left PKI rules behind: %v", r)
	}

	cli.refused("give -client-id", "client set-tls", "-tls-san-dns", "client.mtls.example")
	cli.refused("give exactly one of -tls-subject-dn", "client set-tls", "-client-id", app)
	cli.refused("give exactly ONE matching rule", "client set-tls", "-client-id", app,
		"-tls-subject-dn", subject, "-tls-san-dns", "client.mtls.example")
	cli.refused("the certificate is not PEM", "client set-tls", "-client-id", app,
		"-sp-cert", clientsFile(t, "not.pem", []byte("not a certificate")))
	cli.refused("no such file", "client set-tls", "-client-id", app, "-sp-cert", "/nonexistent/client.pem")
	cli.refused(`no client "`, "client set-tls", "-client-id", app+"-gone", "-tls-san-dns", "client.mtls.example")
}

// An operator registers where a client's people may land after signing out and its
// front- and back-channel logout URIs, then changes the front channel alone, which
// leaves the back channel as it was, then clears all three. A URI that is not https
// or carries a fragment is refused, and a refused run changes nothing.
func TestAClientsSignOutIsReplacedWholeButItsBackChannelOnlyWhenNamed(t *testing.T) {
	db, dsn := clientsDB(t)
	cli := clientsCLI{t: t, dsn: dsn}
	d := clientsNewDeployment(t, db, false)
	app := fmt.Sprintf("logout-%d", time.Now().UnixNano())
	cli.client(d.org, app, "https://logout.example/cb", false)
	redirects := func() []string {
		t.Helper()
		return clientsValue[[]string](t, db, `SELECT COALESCE(array_agg(redirect_uri ORDER BY redirect_uri), '{}')
			FROM core.client_post_logout_redirect_uris WHERE client_id = $1`, app)
	}

	out := cli.must("client set-logout", "-client-id", app,
		"-post-logout-redirects", "https://logout.example/signed-out,https://logout.example/goodbye",
		"-frontchannel-uri", "https://logout.example/fc", "-frontchannel-sid=false",
		"-backchannel-uri", "https://logout.example/bc", "-backchannel-sid=false")
	clientsSays(t, out, "post-logout redirects https://logout.example/goodbye, https://logout.example/signed-out",
		"front-channel logout https://logout.example/fc (iss and sid added: false)",
		"back-channel logout https://logout.example/bc")
	if got := redirects(); strings.Join(got, " ") != "https://logout.example/goodbye https://logout.example/signed-out" {
		t.Errorf("post-logout redirects stored: %v", got)
	}
	if clientsColumn[bool](t, db, app, "frontchannel_logout_session_required") ||
		clientsColumn[bool](t, db, app, "backchannel_logout_session_required") {
		t.Error("-frontchannel-sid=false or -backchannel-sid=false was not stored")
	}

	out = cli.must("client set-logout", "-client-id", app, "-post-logout-redirects", "https://logout.example/signed-out",
		"-frontchannel-uri", "https://logout.example/fc2")
	if strings.Contains(out, "back-channel") {
		t.Errorf("a run that did not name the back channel reported on it:\n%s", out)
	}
	if got := clientsColumn[*string](t, db, app, "backchannel_logout_uri"); got == nil || *got != "https://logout.example/bc" {
		t.Errorf("a front-channel change cleared the back channel: %v", got)
	}
	if clientsColumn[bool](t, db, app, "backchannel_logout_session_required") {
		t.Error("a front-channel change reset the back channel's sid setting")
	}
	if !clientsColumn[bool](t, db, app, "frontchannel_logout_session_required") {
		t.Error("the front channel's sid setting is not the default it was given")
	}
	if got := redirects(); len(got) != 1 {
		t.Errorf("the redirects were not replaced whole: %v", got)
	}

	cli.refused("frontchannel_logout_uri", "client set-logout", "-client-id", app,
		"-post-logout-redirects", "https://logout.example/later", "-frontchannel-uri", "http://logout.example/fc")
	cli.refused("must be an absolute https URL with no user information and no fragment", "client set-logout",
		"-client-id", app, "-backchannel-uri", "https://logout.example/bc#frag")
	cli.refused("post_logout_redirect_uri", "client set-logout", "-client-id", app,
		"-post-logout-redirects", "http://logout.example/out")
	cli.refused("give -client-id", "client set-logout", "-frontchannel-uri", "https://logout.example/fc")
	cli.refused(`no client "`, "client set-logout", "-client-id", app+"-gone")
	if got := redirects(); len(got) != 1 || got[0] != "https://logout.example/signed-out" {
		t.Errorf("a refused run changed the redirects: %v", got)
	}

	out = cli.must("client set-logout", "-client-id", app, "-post-logout-redirects", "", "-frontchannel-uri", "",
		"-backchannel-uri", "")
	clientsSays(t, out, "no post-logout redirect", "no front-channel logout", "no back-channel logout")
	if got := redirects(); len(got) != 0 {
		t.Errorf("clearing left %v", got)
	}
	if clientsColumn[*string](t, db, app, "frontchannel_logout_uri") != nil ||
		clientsColumn[*string](t, db, app, "backchannel_logout_uri") != nil {
		t.Error("clearing left a logout URI")
	}
}

// An operator names a client in other languages: a name per tag, a tag compared
// without regard to case so a new spelling replaces the old, control characters taken
// out, and a name taken away. A tag that is not BCP 47, or a name that is empty once
// cleaned, is refused.
func TestAClientIsNamedInOtherLanguages(t *testing.T) {
	db, dsn := clientsDB(t)
	cli := clientsCLI{t: t, dsn: dsn}
	d := clientsNewDeployment(t, db, false)
	app := fmt.Sprintf("named-%d", time.Now().UnixNano())
	cli.client(d.org, app, "https://named.example/cb", false)
	names := func() map[string]string {
		t.Helper()
		rows, err := db.Query(context.Background(),
			`SELECT tag, name FROM core.client_localized_names WHERE client_id = $1`, app)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]string{}
		for rows.Next() {
			var tag, name string
			if err := rows.Scan(&tag, &name); err != nil {
				t.Fatal(err)
			}
			out[tag] = name
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}

	clientsSays(t, cli.must("client name", "-client-id", app, "-locale", "de", "-name", "Kundendaten"),
		app+` is named "Kundendaten" to a person asking for de`)
	cli.must("client name", "-client-id", app, "-locale", "pt-BR", "-name", "Dados")
	clientsSays(t, cli.must("client name", "-client-id", app, "-locale", "DE", "-name", "Kunden\takte"),
		`is named "Kundenakte"`)
	if got := names(); len(got) != 2 || got["DE"] != "Kundenakte" || got["pt-BR"] != "Dados" {
		t.Errorf("names stored: %v", got)
	}

	clientsSays(t, cli.must("client name", "-client-id", app, "-locale", "de", "-remove"),
		app+" no longer has a name in de")
	clientsSays(t, cli.must("client name", "-client-id", app, "-locale", "de", "-remove"),
		app+" has no name in de; nothing to do")
	if got := names(); len(got) != 1 || got["pt-BR"] != "Dados" {
		t.Errorf("after removing de: %v", got)
	}

	cli.refused("give -client-id, -locale and -name, or -remove", "client name", "-client-id", app, "-locale", "fr")
	cli.refused("is not a BCP 47 language tag", "client name", "-client-id", app, "-locale", "not a tag", "-name", "x")
	cli.refused(`the name for "fr" is empty`, "client name", "-client-id", app, "-locale", "fr", "-name", "\t")
	cli.refused(`no client "`, "client name", "-client-id", app+"-gone", "-locale", "fr", "-name", "Dossier")
	if got := names(); len(got) != 1 {
		t.Errorf("a refused name was stored: %v", got)
	}
}

// An operator lets a confidential client whose application sends no PKCE challenge go
// without one, is warned what that gives up, and turns it back on. The change is
// audited and moves the configuration version; a public client cannot opt out.
func TestAConfidentialClientMayGoWithoutPKCEButAPublicOneMayNot(t *testing.T) {
	db, dsn := clientsDB(t)
	cli := clientsCLI{t: t, dsn: dsn}
	d := clientsNewDeployment(t, db, false)
	stamp := time.Now().UnixNano()
	app, spa := fmt.Sprintf("pkce-%d", stamp), fmt.Sprintf("pkce-spa-%d", stamp)
	cli.client(d.org, app, "https://pkce.example/cb", false)
	cli.client(d.org, spa, "http://127.0.0.1:8400/cb", true)
	version := func() int64 {
		t.Helper()
		return clientsValue[int64](t, db, `SELECT version FROM core.config_version`)
	}

	before := version()
	out := cli.must("client set-pkce", "-client-id", app, "-require-pkce=false")
	clientsSays(t, out, app+" now accepts an authorization request with no PKCE challenge", "FAPI 2.0")
	if clientsColumn[bool](t, db, app, "require_pkce") {
		t.Fatal("require_pkce is still on")
	}
	if version() <= before {
		t.Error("the configuration version did not move, so a running server would not reload")
	}
	if n := clientsValue[int](t, db, `SELECT count(*) FROM core.audit_events
		WHERE client_id = $1 AND event_type = 'admin.client_updated' AND detail->>'require_pkce' = 'false'
		  AND detail->>'via' = 'cli'`, app); n != 1 {
		t.Errorf("%d audit records of the change, want 1", n)
	}

	clientsSays(t, cli.must("client set-pkce", "-client-id", app),
		app+" now refuses an authorization request with no PKCE challenge")
	if !clientsColumn[bool](t, db, app, "require_pkce") {
		t.Error("require_pkce did not come back on")
	}

	cli.refused("is a public client and must require PKCE", "client set-pkce", "-client-id", spa, "-require-pkce=false")
	if !clientsColumn[bool](t, db, spa, "require_pkce") {
		t.Error("a public client was let off PKCE")
	}
	cli.refused("give -client-id", "client set-pkce", "-require-pkce=false")
	cli.refused(`no client "`, "client set-pkce", "-client-id", app+"-gone")
}
