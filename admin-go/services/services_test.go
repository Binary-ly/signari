package services_test

// The twin of admin/tests/Feature/AdminClientCertificateTest.php: an engine with
// SIGNARI_ADMIN_CLIENT_CA admits nobody without a certificate, so a console that did not
// present the one it was given would be locked out by the setting meant to protect it.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.laravel.com/config"

	"signari.dev/console/services"
)

// certificate writes a self-signed client certificate and its key to dir.
func certificate(t *testing.T, dir string) (certFile, keyFile string, der []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "console"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err = x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile = filepath.Join(dir, "client.pem"), filepath.Join(dir, "client.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile, der
}

// engine is an Admin API that, as with SIGNARI_ADMIN_CLIENT_CA, completes no handshake
// without a certificate it trusts, and says which one it was shown.
func engine(t *testing.T, trusted []byte) (*httptest.Server, chan []byte) {
	t.Helper()
	seen := make(chan []byte, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.TLS.PeerCertificates[0].Raw
		_, _ = w.Write([]byte(`{"config_version":1}`))
	}))
	pool := x509.NewCertPool()
	if leaf, err := x509.ParseCertificate(trusted); err == nil {
		pool.AddCert(leaf)
	}
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, seen
}

// reach asks the engine with client, trusting the test server's own certificate as a
// deployment trusts its engine's, and nothing else changed.
func reach(t *testing.T, client *http.Client, srv *httptest.Server) error {
	t.Helper()
	tr, ok := client.Transport.(*http.Transport)
	if !ok || tr == nil {
		tr = http.DefaultTransport.(*http.Transport)
	}
	tr = tr.Clone()
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{}
	}
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	tr.TLSClientConfig.RootCAs = roots
	res, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(srv.URL + "/admin/config-version")
	if err != nil {
		return err
	}
	return res.Body.Close()
}

func TestItPresentsTheCertificateItWasGiven(t *testing.T) {
	certFile, keyFile, der := certificate(t, t.TempDir())
	built := services.New(config.NewEnv(map[string]string{
		"SIGNARI_ADMIN_CLIENT_CERT": certFile, "SIGNARI_ADMIN_CLIENT_KEY": keyFile,
	}), nil)
	srv, seen := engine(t, der)
	if err := reach(t, built.SignIn.Admin(), srv); err != nil {
		t.Fatalf("an engine that asks for the certificate the console was given refused it: %v", err)
	}
	if got := <-seen; string(got) != string(der) {
		t.Fatal("the console presented a certificate other than the one it was given")
	}
}

func TestItPresentsNoneWhenItHasNone(t *testing.T) {
	_, _, der := certificate(t, t.TempDir())
	built := services.New(config.NewEnv(map[string]string{
		"SIGNARI_ADMIN_CLIENT_CERT": "", "SIGNARI_ADMIN_CLIENT_KEY": "",
	}), nil)
	if built.SignIn.AdminHTTP != nil {
		t.Fatal("with no certificate set the console built a client to present one")
	}
	srv, _ := engine(t, der)
	if err := reach(t, built.SignIn.Admin(), srv); err == nil {
		t.Fatal("an engine that asks for a certificate admitted a console with none: this test checks nothing")
	}
}

// Unset, Signari returns to the console's own callback at APP_URL, as the PHP console's
// url('/signari/callback') does; set, it returns where it is told. An empty redirect_uri
// is refused by the engine, so a console set up as docs/admin-tokens.md describes, with no
// SIGNARI_CONSOLE_REDIRECT_URI, could not sign anybody in.
func TestSignariReturnsToTheConsolesOwnCallbackUnlessToldOtherwise(t *testing.T) {
	for _, c := range []struct {
		vars map[string]string
		want string
	}{
		{map[string]string{"APP_URL": "https://console.example.test/"}, "https://console.example.test/signari/callback"},
		{map[string]string{"APP_URL": "http://localhost:8000"}, "http://localhost:8000/signari/callback"},
		{map[string]string{}, "http://localhost/signari/callback"},
		{map[string]string{"APP_URL": "https://console.example.test", "SIGNARI_CONSOLE_REDIRECT_URI": "https://elsewhere.example.test/cb"},
			"https://elsewhere.example.test/cb"},
	} {
		if got := services.New(config.NewEnv(c.vars), nil).SignIn.RedirectURI; got != c.want {
			t.Errorf("%v: Signari returns to %q, want %q", c.vars, got, c.want)
		}
	}
}

// Half a pair, or a pair that cannot be read, stops the console at startup, saying which
// variables, rather than leaving every Admin API request to fail at the engine's handshake.
func TestACertificateItCannotPresentStopsItStarting(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, _ := certificate(t, dir)
	other, _, _ := certificate(t, t.TempDir())
	for name, vars := range map[string]map[string]string{
		"the certificate alone": {"SIGNARI_ADMIN_CLIENT_CERT": certFile},
		"the key alone":         {"SIGNARI_ADMIN_CLIENT_KEY": keyFile},
		"a file not there":      {"SIGNARI_ADMIN_CLIENT_CERT": filepath.Join(dir, "missing.pem"), "SIGNARI_ADMIN_CLIENT_KEY": keyFile},
		"a key of another":      {"SIGNARI_ADMIN_CLIENT_CERT": other, "SIGNARI_ADMIN_CLIENT_KEY": keyFile},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: the console started", name)
				}
			}()
			services.New(config.NewEnv(vars), nil)
		}()
	}
}
