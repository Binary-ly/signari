package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestCompareRotation(t *testing.T) {
	for slot := range 5 {
		seen := map[int]bool{}
		for round := range 5 {
			seen[position(round, slot)] = true
		}
		if len(seen) != 5 {
			t.Fatalf("slot %d does not see every fixture", slot)
		}
	}
}
func TestComparisonStaysLocal(t *testing.T) {
	fs := []fixture{}
	for i := range 5 {
		fs = append(fs, fixture{"v1.2.3", fmt.Sprintf("https://%c.test", 'a'+i), "client", "test", ""})
	}
	raw, _ := json.Marshal(fs)
	if _, err := readFixtures(strings.NewReader(string(raw))); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"https://a.test@b.test", "http://a.test", "https://a.test:444", "https://example.com", "https://a.test#frag"} {
		if _, err := readFixtures(strings.NewReader(strings.Replace(string(raw), fs[0].Issuer, bad, 1))); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	d := discovery{AuthorizationEndpoint: "https://a.test/start", TokenEndpoint: "https://a.test/token", JWKSURI: "https://a.test/keys"}
	if err := checkOrigin(fs[0].Issuer, d); err != nil {
		t.Fatal(err)
	}
	d.TokenEndpoint = "https://b.test/token"
	if checkOrigin(fs[0].Issuer, d) == nil {
		t.Fatal("sent credentials across origins")
	}
}
func TestComparisonRequiresRealToken(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	var set publicKeySet
	if err = json.Unmarshal([]byte(fmt.Sprintf(`{"keys":[{"kid":"demo","kty":"RSA","n":"%s","e":"AQAB"}]}`, encode(key.N.Bytes()))), &set); err != nil {
		t.Fatal(err)
	}
	input := encode([]byte(`{"alg":"RS256","kid":"demo"}`)) + "." + encode([]byte(`{"exp":4102444800}`))
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if err = checkSample(input+"."+encode(sig), set); err != nil {
		t.Fatal(err)
	}
	sig[0] ^= 1
	for _, bad := range []string{"opaque", input + "." + encode(sig)} {
		if checkSample(bad, set) == nil {
			t.Fatal("accepted an invalid sample")
		}
	}
}
