package main

import (
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestDiscoveryAcceptsOnlyTheSpecifiedLabAuthority(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer s.Close()
	ca := filepath.Join(t.TempDir(), "lab.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	roots, err := labRoots(ca)
	if err != nil {
		t.Fatal(err)
	}
	hc := httpClient(&config{httpRoots: roots})
	defer hc.CloseIdleConnections()
	if _, err := get(t.Context(), hc, s.URL, ""); err != nil {
		t.Fatal(err)
	}
	if hc.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify {
		t.Fatal("an explicit authority must still verify the server")
	}
	if _, err := get(t.Context(), httpClient(&config{}), s.URL, ""); err == nil {
		t.Fatal("the fixture certificate was trusted outside the configured client")
	}
	if err := runBench([]string{"-ca", ca, "-insecure", "discovery"}, io.Discard); err == nil {
		t.Fatal("the command accepted conflicting trust settings")
	}
	if err := os.WriteFile(ca, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := labRoots(ca); err == nil {
		t.Fatal("the command accepted an empty certificate pool")
	}
}

func TestDiscoveryChecksEvidence(t *testing.T) {
	const issuer = "https://id.example.test/one"
	d := discovery{Issuer: issuer, AuthorizationEndpoint: issuer + "/authorize", TokenEndpoint: issuer + "/token", JWKSURI: "https://keys.example.test/set"}
	if err := checkDiscovery(issuer, d); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "http://id.example.test", "https://user@id.example.test", "/relative", "https://example.test/#x"} {
		for i := 0; i < 4; i++ {
			altered := d
			fields := []*string{&altered.Issuer, &altered.AuthorizationEndpoint, &altered.TokenEndpoint, &altered.JWKSURI}
			*fields[i] = bad
			if checkDiscovery(issuer, altered) == nil {
				t.Errorf("accepted field %d with %q", i, bad)
			}
		}
	}
	if checkDiscovery(issuer+"/", d) == nil {
		t.Error("accepted different issuer")
	}
	if discoveryAddress(issuer+"?extra", true) == nil {
		t.Error("accepted issuer query")
	}
}

func TestComparisonRejectsIncompleteMethod(t *testing.T) {
	for _, args := range [][]string{
		{"-repeat", "1", "discovery"}, {"-repeat", "5", "-insecure", "discovery"},
		{"-repeat", "5", "-warmup", "0s", "discovery"}, {"-repeat", "5", "jwks"},
	} {
		err := runBench(append([]string{"-issuer", "https://id.example.test", "-discovery-version", "1.0.0"}, args...), io.Discard)
		if err == nil {
			t.Errorf("accepted %v", args)
		}
	}
}
