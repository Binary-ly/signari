package signari

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func testCertSettings(t *testing.T) {
	t.Helper()
	for _, key := range []string{"SIGNARI_ADMIN_CA_FILE", "SIGNARI_ADMIN_CLIENT_CERT", "SIGNARI_ADMIN_CLIENT_KEY"} {
		t.Setenv(key, "")
	}
}

func TestAdminConnectionChecksTheEndpointBeforeUse(t *testing.T) {
	testCertSettings(t)
	for _, endpoint := range []string{"", "ftp://localhost", "http://admin.example.test",
		"https://user@localhost", "https://host.example/a?b=c", "https://host.example/#x"} {
		if _, err := NewClient(endpoint, "test"); err == nil {
			t.Errorf("accepted %q", endpoint)
		}
	}
	for _, endpoint := range []string{"http://localhost:8090", "http://[::1]:8090", "https://admin.example.test/base/"} {
		if _, err := NewClient(endpoint, "test"); err != nil {
			t.Errorf("refused %q: %v", endpoint, err)
		}
	}
	file := filepath.Join(t.TempDir(), "trust.pem")
	t.Setenv("SIGNARI_ADMIN_CA_FILE", file)
	for _, bad := range []string{"", "no certificates"} {
		if err := os.WriteFile(file, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewClient("https://admin.example.test", "test"); err == nil {
			t.Fatal("a configured but unusable bundle fell back to system trust")
		}
	}
	t.Setenv("SIGNARI_ADMIN_CA_FILE", "")
	t.Setenv("SIGNARI_ADMIN_CLIENT_KEY", "unpaired-key")
	if _, err := NewClient("https://admin.example.test", "test"); err == nil {
		t.Error("accepted a key without a client certificate")
	}
}

func TestProviderTrustIsPrivateToOneConnection(t *testing.T) {
	testCertSettings(t)
	var requests atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") != "Bearer test" || r.URL.Path != "/base/admin/groups" {
			t.Error("unexpected authenticated request")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer s.Close()
	makeClient := func() *Client {
		t.Helper()
		c, err := NewClient(s.URL+"/base/", "test")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.HTTP.CloseIdleConnections)
		return c
	}
	untrusted := makeClient()
	file := filepath.Join(t.TempDir(), "trust.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SIGNARI_ADMIN_CA_FILE", file)
	if _, err := NewClient("http://127.0.0.1:8090", "test"); err == nil {
		t.Fatal("ignored TLS settings on a plaintext endpoint")
	}
	c := makeClient()
	if _, err := c.Do(t.Context(), "GET", "/admin/groups", nil, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := untrusted.Do(t.Context(), "GET", "/admin/groups", nil, 0); err == nil {
		t.Fatal("test CA affected a client using system roots")
	}
	wrongName := makeClient()
	t.Setenv("SIGNARI_ADMIN_CA_FILE", "../../../deploy/tls/ca.crt")
	if _, err := makeClient().Do(t.Context(), "GET", "/admin/groups", nil, 0); err == nil {
		t.Fatal("accepted the wrong issuer")
	}
	// Use the same trusted certificate but request a different TLS name.
	wrongName.HTTP.Transport.(*http.Transport).TLSClientConfig.ServerName = "other.example.test"
	_, err := wrongName.Do(t.Context(), "GET", "/admin/groups", nil, 0)
	var mismatch x509.HostnameError
	if !errors.As(err, &mismatch) || requests.Load() != 1 {
		t.Errorf("name check returned %v, %d requests reached the handler", err, requests.Load())
	}
}

func TestProviderStopsAtAnAdminRedirect(t *testing.T) {
	testCertSettings(t)
	var followed atomic.Bool
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/groups" {
			followed.Store(true)
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer s.Close()
	c, err := NewClient(s.URL, "test")
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Write(t.Context(), http.MethodPost, "/admin/groups", map[string]string{"name": "test"}, 0)
	var refusal *APIError
	if !errors.As(err, &refusal) || refusal.Status != 307 || followed.Load() {
		t.Fatal("redirect must neither be followed nor counted as a write")
	}
}

// The server asks for a client certificate. The client also has to
// verify the private server certificate before it sends its token.
func TestPrivateTrustPreservesTheClientCertificate(t *testing.T) {
	testCertSettings(t)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) != 1 || r.Header.Get("Authorization") != "Bearer test" {
			t.Error("missing test certificate or token")
		}
		w.WriteHeader(http.StatusOK)
	}))
	s.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12}
	s.StartTLS()
	defer s.Close()
	file := filepath.Join(t.TempDir(), "server.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SIGNARI_ADMIN_CA_FILE", file)
	// The checked-in loopback pair is only a fixture for presentation.
	// The test server requires a peer certificate without checking its purpose.
	t.Setenv("SIGNARI_ADMIN_CLIENT_CERT", "../../../deploy/tls/engine.crt")
	t.Setenv("SIGNARI_ADMIN_CLIENT_KEY", "../../../deploy/tls/engine.key")
	client, err := NewClient(s.URL, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer client.HTTP.CloseIdleConnections()
	if _, err := client.Do(t.Context(), "GET", "/admin/groups", nil, 0); err != nil {
		t.Fatal(err)
	}
}
