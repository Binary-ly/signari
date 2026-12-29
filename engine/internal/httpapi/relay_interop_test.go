package httpapi

import (
	"bytes"
	"context"
	"crypto/tls"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"signari.dev/engine/internal/proxyrules"
	"signari.dev/engine/internal/tokens"
)

// The snippets match the guide. Only these fixed files run. Replace the
// addresses with loopback and supply private listeners, TLS and an app.
//
//go:embed testdata/traefik.yaml
var traefikRecipe string

//go:embed testdata/Caddyfile
var caddyRecipe string

//go:embed testdata/envoy.yaml
var envoyRecipe string

func relayConfig(kind, host, port, authPort, appPort string) (string, []string) {
	local := strings.NewReplacer("auth.example.com", "localhost:"+authPort, "n8n:5678", "127.0.0.1:"+appPort)
	switch kind {
	case "traefik":
		conf := strings.ReplaceAll(local.Replace(traefikRecipe), "n8n.example.com", host)
		return conf + `  services:
    n8n:
      loadBalancer:
        servers:
          - url: http://127.0.0.1:` + appPort + `
tls:
  certificates:
    - certFile: tls.crt
      keyFile: tls.key
`, []string{"--entrypoints.app.address=127.0.0.1:" + port, "--providers.file.filename=config.yaml", "--providers.file.watch=false", "--global.checknewversion=false", "--global.sendanonymoususage=false", "--log.level=ERROR"}
	case "caddy":
		conf := strings.Replace(local.Replace(caddyRecipe), "n8n.example.com {", "https://"+host+":"+port+" {\n    bind 127.0.0.1\n    tls tls.crt tls.key", 1)
		return `{
    admin off
    auto_https off
    persist_config off
}
` + conf, []string{"run", "--config", "config.yaml", "--adapter", "caddyfile"}
	case "envoy":
		filter := strings.ReplaceAll(local.Replace(envoyRecipe), "n8n.example.com", host+":"+port)
		return fmt.Sprintf(`static_resources:
  listeners:
  - name: frontend
    address: {socket_address: {address: 127.0.0.1, port_value: %s}}
    filter_chains:
    - transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
          common_tls_context:
            tls_certificates:
            - certificate_chain: {filename: tls.crt}
              private_key: {filename: tls.key}
      filters:
        %s
  clusters:
  - name: n8n
    connect_timeout: 2s
    load_assignment:
      cluster_name: n8n
      endpoints:
      - lb_endpoints:
        - endpoint:
            address: {socket_address: {address: 127.0.0.1, port_value: %s}}
  - name: signari
    connect_timeout: 2s
    load_assignment:
      cluster_name: signari
      endpoints:
      - lb_endpoints:
        - endpoint:
            address: {socket_address: {address: 127.0.0.1, port_value: %s}}
    transport_socket:
      name: envoy.transport_sockets.tls
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
        sni: localhost
        common_tls_context:
          validation_context:
            trusted_ca: {filename: tls.crt}
            match_typed_subject_alt_names:
            - san_type: DNS
              matcher: {exact: localhost}
`, port, strings.ReplaceAll(strings.TrimSpace(filter), "\n", "\n        "), appPort, authPort), []string{"-c", "config.yaml", "--disable-hot-restart", "--concurrency", "1", "-l", "error"}
	}
	panic("unknown relay")
}

// Start one private process at a time. Never inherit the database or CI
// environment. Wait for the configured front certificate, not just a port.
func startRelay(t *testing.T, bin, dir, addr, config string, args []string, front *tls.Config) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir, "XDG_CONFIG_HOME=" + dir, "XDG_DATA_HOME=" + dir, "GOMAXPROCS=2", "SSL_CERT_FILE=" + filepath.Join(dir, "tls.crt")}
	var startup bytes.Buffer
	cmd.Stdout, cmd.Stderr = &startup, &startup
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", addr, front)
		if err == nil {
			conn.Close()
			return
		}
		select {
		case <-done:
			t.Fatalf("proxy exited during startup: %.1200s", startup.String())
		case <-time.After(50 * time.Millisecond):
		}
	}
	t.Fatal("proxy did not present its test certificate")
}

func TestForwardAuthRelays(t *testing.T) {
	if os.Getenv("SIGNARI_REQUIRE_RELAYS") == "1" && os.Getenv("SIGNARI_TEST_DSN") == "" {
		t.Fatal("relay checks require SIGNARI_TEST_DSN")
	}
	for _, kind := range []string{"caddy", "traefik", "envoy"} {
		t.Run(kind, func(t *testing.T) {
			bin, err := exec.LookPath(kind)
			if err != nil {
				if os.Getenv("SIGNARI_REQUIRE_RELAYS") == "1" {
					t.Fatal(err)
				}
				t.Skip("install " + kind + " to run the external forward authentication check")
			}
			for _, peer := range []string{"trusted", "wrong_name", "untrusted"} {
				t.Run(peer, func(t *testing.T) { checkRelay(t, kind, bin, peer) })
			}
		})
	}
}

func checkRelay(t *testing.T, kind, bin, peer string) {
	dir := t.TempDir()
	pa := newProxyAuthz(t)
	host := pa.own
	slot, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer slot.Close()
	addr := slot.Addr().String()
	_, port, _ := net.SplitHostPort(addr)
	pa.own = net.JoinHostPort(host, port)
	if _, err := pa.f.pool.Exec(t.Context(), "UPDATE core.proxy_hosts SET host=$1 WHERE host=$2", pa.own, host); err != nil {
		t.Fatal(err)
	}
	pa.setRules(t, pa.own,
		proxyrules.Rule{Effect: proxyrules.EffectPublic, Path: "/static/**", Methods: []string{"GET", "HEAD"}},
		proxyrules.Rule{Effect: proxyrules.EffectDeny, Path: "/metrics/**"})
	dns := "localhost"
	if peer == "wrong_name" {
		dns = "other.test"
	}
	cert, roots := proxyTestCertificate(t, dir, host, dns)
	if peer == "untrusted" {
		cert, _ = proxyTestCertificate(t, t.TempDir(), "localhost")
	}
	auth, handshakes, checks := proxyIssuer(t, pa, cert, "localhost")
	var visits atomic.Int32
	got := make(chan http.Header, 12)
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		visits.Add(1)
		got <- r.Header.Clone()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(app.Close)
	_, authPort, _ := net.SplitHostPort(auth.Listener.Addr().String())
	_, appPort, _ := net.SplitHostPort(app.Listener.Addr().String())
	conf, args := relayConfig(kind, host, port, authPort, appPort)
	front := &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12}
	slot.Close()
	startRelay(t, bin, dir, addr, conf, args, front)
	tr := &http.Transport{TLSClientConfig: front}
	t.Cleanup(tr.CloseIdleConnections)
	client := &http.Client{Transport: tr, Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	token := pa.token(t, pa.f.orgID)
	ask := func(method, path, accept string, signedIn bool, want int) http.Header {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), method, "https://"+addr+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Host = pa.own
		r.Header.Set("Accept", accept)
		if signedIn {
			r.AddCookie(&http.Cookie{Name: ProxyCookieName, Value: token})
		}
		for _, field := range identityHeaders {
			r.Header.Set(field, "client-supplied")
		}
		before, seen := checks.Load(), visits.Load()
		res, err := client.Do(r)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		res.Body.Close()
		if peer != "trusted" {
			if handshakes.Load() == 0 {
				t.Fatal("no TLS handshake with the test issuer")
			}
			if res.StatusCode < 400 || checks.Load() != 0 || visits.Load() != 0 {
				t.Fatalf("wrong TLS peer received HTTP or request passed (%d)", res.StatusCode)
			}
			return nil
		}
		if res.StatusCode != want || checks.Load() != before+1 {
			t.Fatalf("%s %s got %d with %d checks, want %d with one check", method, path, res.StatusCode, checks.Load()-before, want)
		}
		if want == 302 && res.Header.Get("Location") != pa.f.srv.cfg.Issuer+"/proxy/start?rd="+url.QueryEscape("https://"+pa.own+path) {
			t.Fatal("browser redirect lost the issuer or original URL")
		}
		if want != 204 {
			if visits.Load() != seen {
				t.Fatal("refused request reached application")
			}
			return nil
		}
		if visits.Load() != seen+1 {
			t.Fatal("expected one application request")
		}
		fields := <-got
		for _, h := range identityHeaders {
			if len(fields.Values(h)) > 1 || fields.Get(h) == "client-supplied" {
				t.Errorf("unverified %s at application", h)
			}
		}
		return fields
	}
	const target = "/dashboard?tab=1"
	if peer != "trusted" {
		ask("GET", target, "text/html", true, 0)
		return
	}
	ask("GET", target, "text/html", false, 302)
	ask("HEAD", target, "text/html", false, 302)
	ask("GET", target, "application/json", false, 401)
	ask("POST", "/static/a", "text/html", false, 401)
	ask("GET", "/metrics/private", "text/html", true, 403)
	pa.setProxyHost(t, []string{"admins"}, true)
	headers := ask("GET", target, "text/html", true, 204)
	if headers.Get("X-Forwarded-User") != pa.f.userID || headers.Get("X-Forwarded-Sub") != pa.f.userID ||
		headers.Get("X-Forwarded-Email") != "" || headers.Get("X-Forwarded-Groups") != "admins" {
		t.Fatal("unexpected account or groups")
	}
	data, err := tokens.VerifyTyped(pa.f.srv.cfg.Keys, pa.f.srv.cfg.Issuer, headers.Get("X-Forwarded-Jwt"), typProxyIdentity)
	var id proxyIdentity
	if err != nil || json.Unmarshal(data, &id) != nil || id.Audience != "https://"+pa.own || id.Subject != pa.f.userID || !slices.Equal(id.Groups, []string{"admins"}) {
		t.Fatal("incorrect signed identity")
	}
	public := ask("GET", "/static/a", "text/html", true, 204)
	for _, h := range identityHeaders {
		if public.Get(h) != "" {
			t.Errorf("public request disclosed %s", h)
		}
	}
	pa.setProxyHost(t, []string{}, false)
	limited := ask("GET", target, "text/html", true, 204)
	if limited.Get("X-Forwarded-User") != pa.f.userID || limited.Get("X-Forwarded-Groups") != "" || limited.Get("X-Forwarded-Jwt") != "" {
		t.Fatal("identity release change missed")
	}
	if _, err := pa.f.pool.Exec(t.Context(), "UPDATE core.users SET status='deactivated' WHERE id=$1::uuid", pa.f.userID); err != nil {
		t.Fatal(err)
	}
	ask("GET", target, "application/json", true, 401)
}
