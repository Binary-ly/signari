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

func TestServiceWindowsCoverEveryPosition(t *testing.T) {
	plan := comparisonPlan(true)
	if len(plan) != 150 || len(comparisonPlan(false)) != 75 {
		t.Fatal("incomplete five-round comparison")
	}
	work := []string{"discovery", "jwks", "client-credentials", "client-credentials", "client-credentials", "client-credentials"}
	for i, w := range plan {
		round, which, slot := i/30, i%30/5, i%5
		wantDuration := []int{25, 25, 30, 30, 30, 30}[which]
		wantWorkers := []int{4, 4, 4, 8, 12, 32}[which]
		order := []string{"ABCDE", "BCDEA", "CDEAB", "DEABC", "EABCD"}[round]
		if w.Round != round+1 || w.Position != slot+1 || w.Target != order[slot:slot+1] ||
			w.Scenario != work[which] || w.Workers != wantWorkers || w.Warmup != 8 || w.Seconds != wantDuration {
			t.Fatalf("window %d: %+v", i+1, w)
		}
	}
}

func TestOnlyTheFirstFixtureCanIdentifyADevelopmentBuild(t *testing.T) {
	fs := make([]fixture, 5)
	for i := range fs {
		fs[i] = fixture{"v1.0.0", fmt.Sprintf("https://%c.test", 'a'+i), "client", "test", ""}
	}
	for _, tc := range []struct {
		first, second string
		wantOK        bool
	}{
		{"abcdef123456", "1.0.0", true},
		{"main", "1.0.0", false},
		{"abcdef123456", "abcdef123456", false},
		{"abcdef1234567", "v1.0.0", false},
	} {
		fs[0].Version, fs[1].Version = tc.first, tc.second
		raw, _ := json.Marshal(fs)
		if _, err := readFixtures(strings.NewReader(string(raw))); (err == nil) != tc.wantOK {
			t.Errorf("unexpected fixture result for %v: %v", tc, err)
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
	keys, err := signingKeys([]byte(fmt.Sprintf(`{"keys":[{"kid":"demo","kty":"RSA","n":"%s","e":"AQAB"}]}`, encode(key.N.Bytes()))))
	if err != nil {
		t.Fatal(err)
	}
	s := serviceSnapshot{signing: keys}
	c := &config{Issuer: "https://a.test", ClientID: "test"}
	check := func(value string) error {
		body, _ := json.Marshal(map[string]string{"token_type": "Bearer", "access_token": value})
		return s.checkToken(body, c)
	}
	input := encode([]byte(`{"alg":"RS256","kid":"demo"}`)) + "." + encode([]byte(`{"iss":"https://a.test","exp":4102444800}`))
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if err = check(input + "." + encode(sig)); err != nil {
		t.Fatal(err)
	}
	sig[0] ^= 1
	for _, bad := range []string{"opaque", input + "." + encode(sig)} {
		if check(bad) == nil {
			t.Fatal("accepted an invalid sample")
		}
	}
}
