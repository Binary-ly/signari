package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// A valid startup sample is insufficient. Change the response only after
// the preflight and worker setup have both succeeded.
func serviceLab(t *testing.T) (*config, *atomic.Value, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub := jose.JSONWebKey{Key: &key.PublicKey, KeyID: "lab", Algorithm: "RS256", Use: "sig"}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "lab"))
	if err != nil {
		t.Fatal(err)
	}
	var fault atomic.Value
	fault.Store("")
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		issuer := "https://" + r.Host
		bad := fault.Load().(string)
		if strings.HasSuffix(r.Host, ".test") && (r.TLS == nil || r.TLS.ServerName != r.Host) {
			t.Error("incorrect TLS host")
		}
		if bad == "last" && r.Host == "e.test" {
			bad = "opaque"
		}
		w.Header().Set("Content-Type", "application/json")
		switch bad {
		case "limited":
			http.Error(w, "private", http.StatusTooManyRequests)
			return
		case "redirect":
			http.Redirect(w, r, "/different", http.StatusFound)
			return
		case "not-modified":
			w.WriteHeader(http.StatusNotModified)
			return
		case "created":
			w.WriteHeader(http.StatusCreated)
		case "oversize":
			fmt.Fprint(w, strings.Repeat(" ", (1<<20)+1))
			return
		case "malformed":
			fmt.Fprint(w, "private")
			return
		}
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			md := discovery{Issuer: issuer, AuthorizationEndpoint: issuer + "/authorize", TokenEndpoint: issuer + "/token", JWKSURI: issuer + "/keys"}
			if bad == "issuer" {
				md.Issuer = "https://other.test"
			}
			if bad == "endpoint" {
				md.TokenEndpoint = issuer + "/changed"
			}
			_ = json.NewEncoder(w).Encode(md)
		case "/keys":
			keys := []jose.JSONWebKey{pub}
			switch bad {
			case "empty":
				keys = nil
			case "changed":
				keys[0].KeyID = "new"
			case "duplicate":
				keys = append(keys, pub)
			case "wrong-use":
				keys[0].Use = "enc"
			case "private":
				keys[0].Key = key
			}
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: keys})
		case "/token":
			id, secret, ok := r.BasicAuth()
			if r.Method != "POST" || !ok || id != "test-client" || secret != "test-only" || r.PostFormValue("grant_type") != "client_credentials" {
				http.Error(w, "unexpected", http.StatusBadRequest)
				return
			}
			expiration := time.Now().Add(time.Minute)
			if bad == "expired" {
				expiration = time.Unix(1, 0)
			}
			if bad == "issuer" {
				issuer = "https://other.test"
			}
			if bad == "client" {
				id = "other-client"
			}
			token, err := jwt.Signed(signer).Claims(map[string]any{"exp": expiration.Unix(), "iss": issuer, "client_id": id}).Serialize()
			if err != nil {
				t.Error(err)
				return
			}
			if bad == "opaque" {
				token = "private"
			}
			if bad == "signature" {
				parts := strings.Split(token, ".")
				parts[2] = strings.Repeat("A", len(parts[2]))
				token = strings.Join(parts, ".")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": token, "token_type": "Bearer"})
		default:
			t.Error("unexpected endpoint")
			http.NotFound(w, r)
		}
	}))
	ca := startLabTLS(t, srv)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	return &config{Issuer: srv.URL, ClientID: "test-client", ClientSecret: "test-only", DiscoveryVersion: "1.0.0", httpRoots: roots, Concurrency: 1}, &fault, ca
}

func startLabTLS(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	tlsKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"a.test", "b.test", "c.test", "d.test", "e.test"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	raw, err := x509.CreateCertificate(rand.Reader, cert, cert, &tlsKey.PublicKey, tlsKey)
	if err != nil {
		t.Fatal(err)
	}
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{raw}, PrivateKey: tlsKey}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	ca := filepath.Join(t.TempDir(), "lab.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), 0600); err != nil {
		t.Fatal(err)
	}
	return ca
}

func TestServiceDocumentsKeepEveryKeyAndField(t *testing.T) {
	ref := []byte(`{"keys":[{"kid":"a","use":"sig"},{"kid":"b"}],"issuer":"example"}`)
	if !sameDocument([]byte(`{"issuer":"example","keys":[{"kid":"b"},{"use":"sig","kid":"a"}]}`), ref, true) {
		t.Fatal("a reordered key set must still match")
	}
	for _, changed := range []string{
		`{"keys":[{"kid":"a","use":"sig"}],"issuer":"example"}`,
		`{"keys":[{"kid":"a","use":"sig"},{"kid":"a","use":"sig"}],"issuer":"example"}`,
		`{"keys":[{"kid":"a","use":"sig"},{"kid":"b"}]}`,
		`{"keys":[{"kid":"a","use":"enc"},{"kid":"b"}],"issuer":"example"}`,
		`{"keys":[],"keys":[{"kid":"a","use":"sig"},{"kid":"b"}],"issuer":"example"}`,
	} {
		if sameDocument([]byte(changed), ref, true) {
			t.Error("accepted a partial or changed key set")
		}
	}
}

func TestTimedServiceChecksEachResponse(t *testing.T) {
	c, bad, _ := serviceLab(t)
	ctx := t.Context()
	if err := checkFixture(ctx, c); err != nil {
		t.Fatal(err)
	}
	for name, changes := range map[string][]string{
		"discovery": {"issuer", "endpoint"}, "jwks": {"empty", "changed", "duplicate", "wrong-use", "private"}, "client-credentials": {"issuer", "client", "expired", "opaque", "signature"},
	} {
		bad.Store("")
		sc := scenarios[name]
		e, err := newEnv(ctx, c, sc.needsDiscovery)
		if err != nil {
			t.Fatal(err)
		}
		worker, err := sc.worker(ctx, e)
		if err != nil {
			t.Fatal(err)
		}
		if err := worker(ctx); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, change := range append(changes, "malformed", "oversize", "created", "redirect", "not-modified", "limited") {
			bad.Store(change)
			err := worker(ctx)
			_, shed := err.(shedError)
			if err == nil || strings.Contains(err.Error(), "private") || shed != (change == "limited") {
				t.Errorf("%s/%s: accepted, leaked body or miscounted a refusal", name, change)
			}
		}
	}
}

func TestFiveServiceHostsRequireTrustedTLSAndEveryFixture(t *testing.T) {
	c, bad, ca := serviceLab(t)
	address, err := url.Parse(c.Issuer)
	if err != nil {
		t.Fatal(err)
	}
	fs := make([]fixture, 5)
	for i := range fs {
		fs[i] = fixture{Version: c.DiscoveryVersion, Issuer: fmt.Sprintf("https://%c.test", 'a'+i), Client: c.ClientID, Secret: c.ClientSecret}
	}
	raw, err := json.Marshal(fs)
	if err != nil {
		t.Fatal(err)
	}
	invoke := func(args ...string) error {
		t.Helper()
		var output bytes.Buffer
		err := runComparison(args, bytes.NewReader(raw), &output)
		if output.Len() != 0 || err != nil && (strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), c.ClientSecret)) {
			t.Fatal("published data during preflight")
		}
		return err
	}
	flags := []string{"-services", "-check", "-port", address.Port()}
	if err := invoke(flags...); err == nil {
		t.Fatal("trusted an unknown lab certificate")
	}
	flags = append(flags, "-ca", ca)
	if err := invoke(flags...); err != nil {
		t.Fatal(err)
	}
	bad.Store("last")
	if err := invoke(flags...); err == nil || !strings.Contains(err.Error(), "fixture E") {
		t.Fatalf("missed last fixture: %v", err)
	}
	for _, port := range []string{"0", "80", "65536", "example.com"} {
		if err := invoke("-check", "-port", port); err == nil || !strings.Contains(err.Error(), "usage:") {
			t.Fatalf("invalid port %s", port)
		}
	}
}

func TestTimedServiceCountsOnlyVerifiedOperations(t *testing.T) {
	c, bad, _ := serviceLab(t)
	if err := checkFixture(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	c.Warmup = 35 * time.Millisecond
	c.Duration = 70 * time.Millisecond
	for _, fault := range []string{"", "opaque", "limited"} {
		bad.Store(fault)
		r, err := measure(t.Context(), c, "client-credentials", scenarios["client-credentials"])
		if err != nil || r.Checks == nil || r.Checks.Method != serviceMethod {
			t.Fatalf("missing checks: %v", err)
		}
		switch fault {
		case "":
			if r.Ops == 0 || r.Checks.Ops == 0 || r.Errors+r.Checks.Errors+r.Shed+r.Checks.Shed != 0 {
				t.Error("lost verified responses")
			}
		case "opaque":
			if r.Ops+r.Shed+r.Checks.Ops+r.Checks.Shed != 0 || r.Errors == 0 || r.Checks.Errors == 0 {
				t.Error("unverified token counted as success")
			}
		case "limited":
			if r.Ops+r.Errors+r.Checks.Ops+r.Checks.Errors != 0 || r.Shed == 0 || r.Checks.Shed == 0 {
				t.Error("rate-limited response counted as work")
			}
		}
	}
}

func TestTimedServiceRejectsKeyChangeBetweenVisits(t *testing.T) {
	c, bad, _ := serviceLab(t)
	if err := checkFixture(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	bad.Store("changed")
	if checkFixture(t.Context(), c) == nil {
		t.Fatal("accepted a different key set on the next visit")
	}
}
