package main

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"signari.dev/engine/internal/keys"
)

func TestCredentialSigningFilesBelongToTheirIssuer(t *testing.T) {
	const a, b = "https://a.example.test", "https://b.example.test"
	served := []servedInstance{{issuer: a}, {issuer: b}}
	if chains, err := credentialSigningChains("", served); err != nil || chains != nil {
		t.Fatal("unexpected default")
	}
	ca := newTestAuthority(t)
	key, err := keys.Generate(keys.NewKID(), keys.ES256)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), URIs: []*url.URL{u}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca.cert, key.PublicJWK().Key, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "issuer.pem")
	contents := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.der})...)
	if err := os.WriteFile(file, contents, 0600); err != nil {
		t.Fatal(err)
	}
	entry := func(issuer, path string) string { return fmt.Sprintf(`[{"issuer":%q,"file":%q}]`, issuer, path) }
	config := entry(b, file)
	chains, err := credentialSigningChains(config, served)
	if err != nil || chains[a] != nil || chains[b] == nil {
		t.Fatalf("loading second issuer: %v", err)
	}
	chain, err := chains[b].Header(b, key.PublicJWK().Key, now)
	if err != nil || len(chain) != 1 {
		t.Fatalf("wrong leaf-only header: %v", err)
	}
	for _, invalid := range []string{"null", "[]", config + "[]", entry(a, file), entry("https://other.example.test", file), entry(b, "relative.pem"), entry(b, file+".missing"), `[{"issue":"test","file":"test"}]`} {
		if _, err := credentialSigningChains(invalid, served); err == nil {
			t.Errorf("accepted %q", invalid)
		}
	}
}
