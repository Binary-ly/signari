package httpapi

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/oid4vci"
)

type credentialPath struct{ leaf, intermediate, root *x509.Certificate }

func (p credentialPath) bundle() []byte {
	var b []byte
	for _, c := range []*x509.Certificate{p.leaf, p.intermediate, p.root} {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return b
}

func testCredentialPath(t *testing.T, key keys.Key) credentialPath {
	t.Helper()
	return credentialPathFor(t, key, tokenTestIssuer)
}

func credentialPathFor(t *testing.T, key keys.Key, issuerID string) credentialPath {
	t.Helper()
	now := time.Now()
	issuer, err := url.Parse(issuerID)
	if err != nil {
		t.Fatal(err)
	}
	caKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	sign := func(c, parent *x509.Certificate, pub crypto.PublicKey, k crypto.Signer) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, c, parent, pub, k)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	rootKey, interKey := caKey(), caKey()
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(6 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	root := sign(c, c, rootKey.Public(), rootKey)
	c.Subject.CommonName = "Test intermediate"
	c.SerialNumber = big.NewInt(2)
	c.NotAfter = now.Add(time.Hour)
	inter := sign(c, root, interKey.Public(), rootKey)
	c.Subject.CommonName = "Test issuer"
	c.SerialNumber = big.NewInt(3)
	c.NotAfter = now.Add(4 * time.Hour)
	c.IsCA = false
	c.URIs = []*url.URL{issuer}
	c.KeyUsage = x509.KeyUsageDigitalSignature
	return credentialPath{sign(c, inter, key.PublicJWK().Key, interKey), inter, root}
}

func activeCredentialKey(t *testing.T) keys.Key {
	t.Helper()
	k, err := keys.Generate(keys.NewKID(), keys.ES256)
	if err != nil {
		t.Fatal(err)
	}
	k, err = keys.WithState(k, keys.StateActive)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestCredentialSigningChainValidation(t *testing.T) {
	k := activeCredentialKey(t)
	p := testCredentialPath(t, k)
	b := p.bundle()
	now := time.Now()
	other := testCredentialPath(t, k)
	for name, bad := range map[string][][]byte{
		"empty": nil, "missing root": {bytes.Split(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.root.Raw}))[0]},
		"private material": {append(b, []byte("-----BEGIN PRIVATE KEY-----")...)},
		"duplicate":        {b, b}, "unrelated CA": {credentialPath{p.leaf, p.intermediate, other.root}.bundle()},
		"order":                 {credentialPath{p.intermediate, p.leaf, p.root}.bundle()},
		"repeated intermediate": {append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.leaf.Raw}), b...)},
	} {
		if _, err := oid4vci.NewSigningChains(tokenTestIssuer, bad, now); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	if _, err := oid4vci.NewSigningChains(tokenTestIssuer+"/tenant", [][]byte{b}, now); err == nil {
		t.Fatal("wrong URI SAN")
	}
	set, err := oid4vci.NewSigningChains(tokenTestIssuer, [][]byte{b}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := set.Header(tokenTestIssuer, k.PublicJWK().Key, now.Add(2*time.Hour)); err == nil {
		t.Error("used expired intermediate")
	}
	if _, err := set.Header(tokenTestIssuer, k.PublicJWK().Key, now.Add(-2*time.Hour)); err == nil {
		t.Error("used certificate before validity")
	}
	if _, err := set.Header(tokenTestIssuer+"/tenant", k.PublicJWK().Key, now); err == nil {
		t.Error("shared across issuers")
	}
	if _, err := set.Header(tokenTestIssuer, activeCredentialKey(t).PublicJWK().Key, now); err == nil {
		t.Error("accepted another key")
	}
}

func checkCredentialChain(t *testing.T, raw, typ string, p *credentialPath) {
	t.Helper()
	compact, _, _ := strings.Cut(raw, "~")
	enc, _, _ := strings.Cut(compact, ".")
	data, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		t.Fatal(err)
	}
	var header map[string]any
	if err := json.Unmarshal(data, &header); err != nil {
		t.Fatal(err)
	}
	if p == nil {
		if _, ok := header["x5c"]; ok {
			t.Error("unexpected certificate chain")
		}
		return
	}
	if header["typ"] != typ || header["alg"] != "ES256" || header["kid"] == nil {
		t.Fatal("unexpected protected header")
	}
	chain, err := oid4vci.ParseX5CChain(header["x5c"])
	if err != nil || len(chain) != 2 || !chain[0].Equal(p.leaf) || !chain[1].Equal(p.intermediate) {
		t.Fatalf("wrong signing path: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(p.root)
	jwk, err := oid4vci.ResolveX5CKey(chain, pool, "ES256", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	obj, err := jose.ParseSignedCompact(compact, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := obj.Verify(jwk.Key); err != nil {
		t.Fatal(err)
	}
}

func TestCredentialSigningChainRotationAndScope(t *testing.T) {
	r := newRevocableFixture(t)
	s := r.f.srv
	k, err := s.cfg.Keys.Active(keys.ES256)
	if err != nil {
		t.Fatal(err)
	}
	cred, place := r.issue(t)
	checkCredentialChain(t, cred, "", nil)
	checkCredentialChain(t, r.get(t, place.URI).Body.String(), "", nil)
	first := testCredentialPath(t, k)
	next := activeCredentialKey(t)
	second := testCredentialPath(t, next)
	chains, err := oid4vci.NewSigningChains(tokenTestIssuer, [][]byte{first.bundle(), second.bundle()}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetCredentialSigningChains(chains); err != nil {
		t.Fatal(err)
	}
	checkCredentialChain(t, r.f.mintAccessToken(t, "IdentityCredential"), "", nil)
	cred, place = r.issue(t)
	checkCredentialChain(t, cred, "dc+sd-jwt", &first)
	checkCredentialChain(t, r.get(t, place.URI).Body.String(), "statuslist+jwt", &first)
	old, err := keys.WithState(k, keys.StatePassive)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.cfg.Keys.Replace(old, next); err != nil {
		t.Fatal(err)
	}
	cred, place = r.issue(t)
	checkCredentialChain(t, cred, "dc+sd-jwt", &second)
	checkCredentialChain(t, r.get(t, place.URI).Body.String(), "statuslist+jwt", &second)
	if r.bit(t, place) != 0 {
		t.Fatal("unexpected revocation")
	}
	if err := s.cfg.Keys.Replace(old, activeCredentialKey(t)); err != nil {
		t.Fatal(err)
	}
	if r.get(t, "/readyz").Code != http.StatusServiceUnavailable {
		t.Fatal("uncovered signing key was ready")
	}
	if r.get(t, place.URI).Code != http.StatusInternalServerError {
		t.Fatal("status fell back to kid without x5c")
	}
}

func TestCredentialSigningFailurePreservesDeferredCollection(t *testing.T) {
	d := newDeferredFixture(t)
	s := d.f.srv
	k, err := s.cfg.Keys.Active(keys.ES256)
	if err != nil {
		t.Fatal(err)
	}
	p := testCredentialPath(t, k)
	chain, err := oid4vci.NewSigningChains(tokenTestIssuer, [][]byte{p.bundle()}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetCredentialSigningChains(chain); err != nil {
		t.Fatal(err)
	}
	id := d.ask(t)
	d.decide(t, true)
	passive, err := keys.WithState(k, keys.StatePassive)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.cfg.Keys.Replace(passive, activeCredentialKey(t)); err != nil {
		t.Fatal(err)
	}
	if code, resp := d.fetch(t, d.token, id); code != 500 || resp["credentials"] != nil {
		t.Fatalf("missing chain gave %d", code)
	}
	if err := s.cfg.Keys.Replace(k); err != nil {
		t.Fatal(err)
	}
	code, resp := d.fetch(t, d.token, id)
	if code != 200 {
		t.Fatalf("retry after recovery gave %d", code)
	}
	checkCredentialChain(t, resp["credentials"].([]any)[0].(map[string]any)["credential"].(string), "dc+sd-jwt", &p)
	if code, _ := d.fetch(t, d.token, id); code != 400 {
		t.Fatalf("replay gave %d", code)
	}
}
