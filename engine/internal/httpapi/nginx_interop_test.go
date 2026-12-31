package httpapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"signari.dev/engine/internal/proxyrules"
)

// Only run the fixed configurations. The docs check compares them with
// the guide without executing anything from Markdown.
//
//go:embed testdata/nginx.conf
var nginxApp string

//go:embed testdata/nginx-own.conf
var nginxOwn string

// A fresh test certificate shared by the two HTTPS listeners. Trust it
// only in this client and this nginx process.
func proxyTestCertificate(t *testing.T, dir string, hosts ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: hosts,
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	crt := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	for name, data := range map[string][]byte{"tls.crt": crt, "tls.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: secret})} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(crt) {
		t.Fatal("test trust store")
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, roots
}

// Count the TLS attempts separately from HTTP requests. A route that
// never talks to the issuer cannot prove a certificate was rejected.
func proxyIssuer(t *testing.T, pa *proxyAuthz, cert tls.Certificate, name string) (*httptest.Server, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	var handshakes, checks atomic.Int32
	routes := pa.f.srv.Routes()
	auth := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checks.Add(1)
		if r.TLS == nil || r.TLS.ServerName != name {
			t.Error("wrong TLS server name")
		}
		routes.ServeHTTP(w, r)
	}))
	auth.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if hello.ServerName == name {
				handshakes.Add(1)
			}
			return nil, nil
		},
	}
	auth.StartTLS()
	t.Cleanup(auth.Close)
	return auth, &handshakes, &checks
}

func startNginx(t *testing.T, bin, dir, conf string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	command := func(extra ...string) *exec.Cmd {
		args := []string{"-p", dir + "/", "-c", "nginx.conf", "-e", "stderr"}
		cmd := exec.CommandContext(ctx, bin, append(args, extra...)...)
		cmd.Dir = dir
		cmd.Env = []string{"HOME=" + dir}
		return cmd
	}
	if out, err := command("-t").CombinedOutput(); err != nil {
		t.Fatalf("nginx configuration check failed: %s", out)
	}
	cmd := command()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	for i := 0; i < 250; i++ {
		conn, err := net.DialTimeout("unix", filepath.Join(dir, "app.sock"), time.Second)
		if err == nil {
			conn.Close()
			return
		}
		select {
		case <-done:
			t.Fatal("nginx exited before listening")
		case <-time.After(20 * time.Millisecond):
		}
	}
	t.Fatal("nginx did not start")
}

func TestNginxForwardAuth(t *testing.T) {
	bin, err := exec.LookPath("nginx")
	if err != nil {
		if os.Getenv("SIGNARI_REQUIRE_INTEROP") == "1" {
			t.Fatal(err)
		}
		t.Skip("install nginx with http_auth_request and http_ssl for the forward auth check")
	}
	if info, err := exec.Command(bin, "-v").CombinedOutput(); err != nil {
		t.Fatal(err)
	} else {
		t.Log(strings.TrimSpace(string(info)))
	}
	pa := newProxyAuthz(t)
	pa.setRules(t, pa.own,
		proxyrules.Rule{Effect: proxyrules.EffectPublic, Path: "/static/**", Methods: []string{"GET", "HEAD"}},
		proxyrules.Rule{Effect: proxyrules.EffectDeny, Path: "/metrics/**"})
	issuer := pa.f.srv.cfg.Issuer
	name := strings.TrimPrefix(issuer, "https://")
	site := "https://" + pa.own
	for _, peer := range []string{"wrong_name", "untrusted", "trusted"} {
		t.Run(peer, func(t *testing.T) {
			dir := t.TempDir()
			certName := name
			if peer == "wrong_name" {
				certName = "different.test"
			}
			cert, roots := proxyTestCertificate(t, dir, certName, pa.own)
			if peer == "untrusted" {
				cert, _ = proxyTestCertificate(t, t.TempDir(), name)
			}
			auth, handshakes, checks := proxyIssuer(t, pa, cert, name)
			var visits atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				visits.Add(1)
				want := map[string]string{}
				if r.URL.Path != "/static/app.js" {
					want["X-Forwarded-User"] = pa.f.userID
					want["X-Forwarded-Sub"] = pa.f.userID
					if r.URL.Path == "/dashboard" {
						want["X-Forwarded-Email"] = pa.f.email
						want["X-Forwarded-Groups"] = "admins"
					}
				}
				for _, h := range identityHeaders {
					if r.Header.Get(h) != want[h] || len(r.Header.Values(h)) > 1 {
						t.Errorf("unexpected %s at application on %s", h, r.URL.Path)
					}
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(upstream.Close)
			// The names seen on the wire and the addresses resolvable
			// by nginx are synthetic. No new external ports or DNS.
			config := strings.TrimSuffix(strings.TrimSpace(nginxApp), "}") + nginxOwn + "}"
			config = strings.NewReplacer("listen 443 ssl", "listen unix:app.sock ssl",
				"n8n.example.com", pa.own, "auth.example.com", name,
				"/etc/nginx/tls.", "tls.", "/etc/nginx/signari-ca.pem", "tls.crt",
				"n8n:5678", upstream.Listener.Addr().String()).Replace(config)
			// Packaged builds may default to system-owned temporary directories.
			startNginx(t, bin, dir, fmt.Sprintf(`daemon off;
master_process off;
pid nginx.pid;
error_log stderr crit;
events {}
http {
    access_log off;
    client_body_temp_path body;
    proxy_temp_path proxy;
    fastcgi_temp_path fastcgi;
    uwsgi_temp_path uwsgi;
    scgi_temp_path scgi;
    upstream %s { server %s; }
    %s
}`, name, auth.Listener.Addr(), config))
			tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					var d net.Dialer
					switch addr {
					case pa.own + ":443":
						return d.DialContext(ctx, "unix", filepath.Join(dir, "app.sock"))
					case name + ":443":
						return d.DialContext(ctx, "tcp", auth.Listener.Addr().String())
					default:
						return nil, fmt.Errorf("unexpected test destination")
					}
				}}
			t.Cleanup(tr.CloseIdleConnections)
			jar, err := cookiejar.New(nil)
			if err != nil {
				t.Fatal(err)
			}
			client := &http.Client{Transport: tr, Jar: jar, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			ask := func(method, target string, want int) string {
				t.Helper()
				r, err := http.NewRequestWithContext(t.Context(), method, target, nil)
				if err != nil {
					t.Fatal("invalid test request")
				}
				for _, h := range identityHeaders {
					r.Header.Set(h, "client-supplied")
				}
				before := visits.Load()
				res, err := client.Do(r)
				if err != nil {
					t.Fatalf("%s %s failed (%T)", method, r.URL.Path, err)
				}
				_, _ = io.Copy(io.Discard, res.Body)
				res.Body.Close()
				if res.StatusCode != want {
					t.Fatalf("%s %s got %d, want %d", method, r.URL.Path, res.StatusCode, want)
				}
				if (visits.Load() != before) != (want == http.StatusNoContent) {
					t.Fatalf("unexpected application traffic on %s", r.URL.Path)
				}
				return res.Header.Get("Location")
			}
			if peer != "trusted" {
				ask("GET", site+"/static/app.js", 500)
				first := handshakes.Load()
				ask("GET", site+pathProxyBegin, 502)
				if first == 0 || handshakes.Load() <= first {
					t.Fatal("expected both routes to attempt TLS with the issuer")
				}
				if checks.Load() != 0 {
					t.Fatal("nginx sent a request to the wrong TLS peer")
				}
				return
			}

			target := site + "/dashboard?tab=1"
			if ask("GET", target, 302) != issuer+"/proxy/start?rd="+url.QueryEscape(target) {
				t.Fatal("shared cookie return address changed")
			}
			ask("GET", site+"/signari-auth", 404)
			ask("GET", site+"/static/app.js", 204)
			ask("POST", site+"/static/app.js", 302)
			ask("GET", site+"/metrics/private", 403)
			appURL, _ := url.Parse(site)
			jar.SetCookies(appURL, []*http.Cookie{{Name: ProxyCookieName, Value: pa.token(t, pa.f.orgID), Path: "/", Secure: true}})
			ask("GET", site+"/private", 204)
			ask("GET", site+"/static/app.js", 204)
			ask("GET", site+"/metrics/private", 403)

			pa.setProxyHost(t, []string{"admins"}, false)
			if _, err := pa.f.pool.Exec(t.Context(), "UPDATE core.proxy_hosts SET own_cookie=true WHERE host=$1", pa.own); err != nil {
				t.Fatal(err)
			}
			client.Jar, _ = cookiejar.New(nil)
			authURL, _ := url.Parse(issuer)
			client.Jar.SetCookies(authURL, []*http.Cookie{{Name: SessionCookieName, Value: pa.f.signInAndReturnCookie(t), Path: "/", Secure: true}})
			begin := ask("GET", target, 302)
			if !strings.HasPrefix(begin, site+pathProxyBegin+"?") {
				t.Fatal("missing application redirect")
			}
			start := ask("GET", begin, 303)
			if !strings.HasPrefix(start, issuer+"/proxy/start?") {
				t.Fatal("issuer redirect changed")
			}
			callback := ask("GET", start, 303)
			if !strings.HasPrefix(callback, site+pathProxyCallback+"?") {
				t.Fatal("missing callback")
			}
			if ask("GET", callback, 303) != target {
				t.Fatal("lost return address")
			}
			ask("GET", target, 204)
			if _, err := pa.f.pool.Exec(t.Context(), "UPDATE core.users SET status='deactivated' WHERE id=$1::uuid", pa.f.userID); err != nil {
				t.Fatal(err)
			}
			ask("GET", target, 302)
		})
	}
}
