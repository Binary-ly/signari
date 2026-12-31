//go:build unix

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/audit"
	"signari.dev/engine/internal/clientip"
	"signari.dev/engine/internal/janitor"
	"signari.dev/engine/internal/migrate"
	"signari.dev/engine/internal/posture"
	"signari.dev/engine/internal/provider"
	"signari.dev/engine/internal/proxyproto"
	"signari.dev/engine/internal/store"
)

// serveRootKey is 32 zero bytes, the root key the suite's other tests seal with.
const serveRootKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

// serveVars is every setting serve reads that a test here might otherwise
// inherit from the environment the suite runs in.
var serveVars = []string{
	"SIGNARI_DSN", "SIGNARI_ADDR", "SIGNARI_ALLOW_HTTP", "SIGNARI_ISSUER", "SIGNARI_ADDITIONAL_ISSUERS", "SIGNARI_CREDENTIAL_SIGNING_CHAINS",
	"SIGNARI_ROOT_KEY", "SIGNARI_ROOT_KEY_FILE", "SIGNARI_ROOT_KEY_REF", "SIGNARI_ACCEPTED_ROOT_KEY",
	"SIGNARI_ACCEPTED_ROOT_KEY_FILE", "SIGNARI_PKCS11_MODULE", "SIGNARI_VAULT_ADDR",
	"SIGNARI_TLS_CERT", "SIGNARI_TLS_KEY", "SIGNARI_TLS_CLIENT_CA", "SIGNARI_TLS_ECH_KEYS",
	"SIGNARI_ADMIN_ADDR", "SIGNARI_ADMIN_TOKEN", "SIGNARI_ADMIN_INSECURE", "SIGNARI_ADMIN_CLIENT_CA",
	"SIGNARI_ALLOW_RLS_BYPASS", "SIGNARI_READ_DSN", "SIGNARI_METRICS_ADDR",
	"SIGNARI_LDAP_ADDR", "SIGNARI_LDAP_ORG_ID", "SIGNARI_LDAP_BASE_DN", "SIGNARI_LDAP_INSECURE",
	"SIGNARI_LDAP_WRITE_GROUP", "SIGNARI_LDAP_ANONYMOUS_SEARCH",
	"SIGNARI_RADIUS_ADDR", "SIGNARI_RADIUS_ORG_ID", "SIGNARI_EAP_TLS_CERT", "SIGNARI_EAP_TLS_KEY",
	"SIGNARI_EAP_CLIENT_CA", "SIGNARI_EAP_TUNNELS", "SIGNARI_EAP_IDENTITY_FROM",
	"SIGNARI_SMS_GATEWAY", "SIGNARI_SMS_ALLOWED_PREFIXES", "SIGNARI_SMS_NUMBER_DAILY_LIMIT",
	"SIGNARI_SMS_ORG_DAILY_LIMIT", "SIGNARI_SMS_VERIFY_URL",
	"SIGNARI_MFA_FAILURE_LIMIT", "SIGNARI_PROXY_PROTOCOL", "SIGNARI_TRUSTED_PROXIES", "SIGNARI_CLIENT_IP_SOURCE",
	"SIGNARI_DEVICE_CA", "SIGNARI_DEVICE_TRUSTED_PROXIES", "SIGNARI_CHROME_CREDENTIALS",
	"SIGNARI_ACCESS_LOG", "SIGNARI_H2C", "SIGNARI_AUTHZ_DECISION_LOG", "SIGNARI_DPOP_NONCE", "SIGNARI_INSECURE_ISSUER",
	"SIGNARI_KEY_ROTATION_PERIOD", "SIGNARI_RETENTION_SESSIONS", "SIGNARI_RETENTION_REFRESH_FAMILIES",
	"SIGNARI_RETENTION_DELIVERED", "SIGNARI_RETENTION_RECEIVED_EVENTS", "SIGNARI_RETENTION_SIGNIN_LOCATIONS",
	"SIGNARI_RETENTION_CREDENTIAL_NONCES", "SIGNARI_AUDIT_HEAD_INTERVAL", "SIGNARI_AUDIT_SYSLOG_ADDR",
	"SIGNARI_AUDIT_WEBHOOK_URL", "SIGNARI_FIDO_MDS_PATH", "SIGNARI_FIDO_MDS_URL", "SIGNARI_FIDO_MDS_FETCH",
	"SIGNARI_SMTP_HOST", "SIGNARI_MAIL_FROM", "SIGNARI_LOG_LEVEL", "SIGNARI_LOG_FORMAT",
	"SIGNARI_SHUTDOWN_DRAIN", "SIGNARI_SHUTDOWN_TIMEOUT", "SIGNARI_OTLP_TRACES_ENDPOINT",
	"SIGNARI_OUTBOUND_ALLOW_PRIVATE", "SIGNARI_CA_BUNDLE",
	"SIGNARI_DB_MAX_CONNS", "SIGNARI_DB_MIN_CONNS", "SIGNARI_DB_WORKER_MAX_CONNS",
}

// serveEnv sets every variable in serveVars: those named in set to their
// values, the rest to nothing.
func serveEnv(t *testing.T, set map[string]string) {
	t.Helper()
	for _, k := range serveVars {
		t.Setenv(k, set[k])
	}
	for k, v := range set {
		if !slices.Contains(serveVars, k) {
			t.Setenv(k, v)
		}
	}
}

// serveScratch is a database of the test's own, migrated to head and dropped
// when the test ends.
func serveScratch(t *testing.T) (string, *pgx.Conn) {
	t.Helper()
	dsn := os.Getenv("SIGNARI_TEST_DSN")
	if dsn == "" {
		t.Skip("SIGNARI_TEST_DSN not set")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	name := fmt.Sprintf("signari_servetest_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Skipf("cannot create a scratch database: %v", err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(),
			`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1`, name)
		_, _ = admin.Exec(context.Background(), "DROP DATABASE IF EXISTS "+name)
	})
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	conn, err := pgx.Connect(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	for _, tier := range []migrate.Tier{migrate.TierBootstrap, migrate.TierCore} {
		if _, err := migrate.Up(ctx, conn, tier, 0, migrate.Options{}); err != nil {
			t.Fatal(err)
		}
	}
	return u.String(), conn
}

const serveSwitchSecret = "a shared secret of some length"

// serveFixture is a deployment as `signari instance create` and the operator
// commands leave it: two instances with their signing keys, two organisations
// in the first, and a RADIUS client in one of them.
type serveFixture struct {
	dsn              string
	conn             *pgx.Conn
	issuerA, issuerB string
	instA, instB     string
	orgA, orgB       string
}

// serveDeployment makes a serveFixture in a database of its own. serve's
// background workers -- the outbox, the janitor, the directory scheduler, the
// key refreshers -- work on every instance and organisation they can see, so
// on the shared database they would work on other tests' rows.
func serveDeployment(t *testing.T) serveFixture {
	t.Helper()
	dsn, conn := serveScratch(t)
	ctx := context.Background()
	serveEnv(t, map[string]string{"SIGNARI_ROOT_KEY": serveRootKey})
	root, err := rootKey()
	if err != nil {
		t.Fatal(err)
	}
	n := time.Now().UnixNano()
	d := serveFixture{dsn: dsn, conn: conn,
		issuerA: fmt.Sprintf("https://serve-a-%d.test", n), issuerB: fmt.Sprintf("https://serve-b-%d.test", n)}
	for _, iss := range []string{d.issuerA, d.issuerB} {
		if err := instanceCreateWith(ctx, conn, root, io.Discard, iss, ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := conn.QueryRow(ctx, `SELECT (SELECT id::text FROM core.instances WHERE issuer = $1),
		(SELECT id::text FROM core.instances WHERE issuer = $2)`, d.issuerA, d.issuerB).Scan(&d.instA, &d.instB); err != nil {
		t.Fatal(err)
	}
	for _, o := range []struct {
		into *string
		slug string
	}{{&d.orgA, "serve-a"}, {&d.orgB, "serve-b"}} {
		if err := conn.QueryRow(ctx, `INSERT INTO core.organizations (instance_id, slug, display_name)
			VALUES ($1::uuid, $2, $2) RETURNING id::text`, d.instA, o.slug).Scan(o.into); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := captureStdout(t, func() error {
		return radiusAddClient(ctx, conn, d.orgA, "switch", "127.0.0.0/8", serveSwitchSecret, "")
	}); err != nil {
		t.Fatal(err)
	}
	return d
}

// serveHoldSignals keeps SIGTERM from ending the test binary: serve listens for
// it only while it runs, and a signal sent as it returned would otherwise kill
// the whole run.
func serveHoldSignals(t *testing.T) {
	ch := make(chan os.Signal, 8)
	signal.Notify(ch, syscall.SIGTERM)
	t.Cleanup(func() { signal.Stop(ch) })
}

// serveResetGlobals puts back what serve installs for the whole process, so a
// later test does not publish, observe or sign through a server that stopped.
func serveResetGlobals(t *testing.T) {
	t.Cleanup(func() {
		audit.SetPublisher(nil)
		audit.SetObserver(nil)
		janitor.SetHeadSigner(nil)
		janitor.SetRetention(store.DefaultRetention())
		janitor.SetRetentionObserver(nil)
		provider.SetObserver(nil)
	})
}

// serveFreeTCP is a loopback address nothing listens on.
func serveFreeTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// serveFreeUDP is a loopback UDP address nothing listens on.
func serveFreeUDP(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	_ = pc.Close()
	return addr
}

// serveLog is what serve wrote to standard error.
type serveLog struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (l *serveLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// serveStderr sends standard error to a serveLog until stop is called. serve
// builds its logger on os.Stderr as it starts, so what it logs lands here.
func serveStderr(t *testing.T) (*serveLog, func()) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stderr
	os.Stderr = w
	l := &serveLog{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, err := r.Read(buf)
			l.mu.Lock()
			l.buf.Write(buf[:n])
			l.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			os.Stderr = saved
			_ = w.Close()
			<-done
			_ = r.Close()
		})
	}
	t.Cleanup(stop)
	return l, stop
}

// serveProc is a `signari serve` started in this process.
type serveProc struct {
	t         *testing.T
	done      chan error
	logs      *serveLog
	closeLogs func()
	ended     bool
	err       error
}

// serveStart runs `signari serve` with args in the background. If the test
// ends with it still running, it is stopped as an orchestrator stops it.
func serveStart(t *testing.T, args ...string) *serveProc {
	t.Helper()
	logs, closeLogs := serveStderr(t)
	s := &serveProc{t: t, done: make(chan error, 1), logs: logs, closeLogs: closeLogs}
	go func() { s.done <- run(append([]string{"serve"}, args...)) }()
	t.Cleanup(func() {
		if !s.ended {
			s.signal()
			_ = s.wait(time.Minute)
		}
	})
	return s
}

// signal sends SIGTERM, what an orchestrator sends first.
func (s *serveProc) signal() {
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		s.t.Errorf("sending SIGTERM: %v", err)
	}
}

// wait is what serve returned, or a failure if it has not returned within d.
func (s *serveProc) wait(d time.Duration) error {
	if s.ended {
		return s.err
	}
	select {
	case s.err = <-s.done:
		s.ended = true
		s.closeLogs()
		return s.err
	case <-time.After(d):
		s.t.Errorf("serve had not returned after %s; it logged:\n%s", d, s.logs)
		return fmt.Errorf("serve is still running")
	}
}

// ready waits until u answers 200, failing the test if serve returns first.
func (s *serveProc) ready(c *http.Client, u string) {
	s.t.Helper()
	for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		select {
		case s.err = <-s.done:
			s.ended = true
			s.closeLogs()
			s.t.Fatalf("serve returned before it was ready: %v\nit logged:\n%s", s.err, s.logs)
		default:
		}
		if code, _, err := serveFetch(c, u, "", ""); err == nil && code == http.StatusOK {
			return
		}
	}
	s.t.Fatalf("%s did not answer 200 within a minute; serve logged:\n%s", u, s.logs)
}

// serveFetch is a GET of u, sent as if to host when one is given, with a
// bearer token when one is given.
func serveFetch(c *http.Client, u, host, bearer string) (int, []byte, error) {
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return 0, nil, err
	}
	if host != "" {
		req.Host = host
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, body, err
}

// serveEventually retries fn for up to ten seconds, for a listener serve
// starts in a goroutine of its own.
func serveEventually(t *testing.T, what string, fn func() error) {
	t.Helper()
	var err error
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if err = fn(); err == nil {
			return
		}
	}
	t.Fatalf("%s: %v", what, err)
}

// serveKids are the key ids an instance publishes, as the database holds them.
func serveKids(t *testing.T, conn *pgx.Conn, instance string) []string {
	t.Helper()
	rows, err := conn.Query(context.Background(), `SELECT kid FROM core.signing_keys
		WHERE instance_id = $1::uuid AND purpose = 'oidc' AND state IN ('next', 'active', 'passive')`, instance)
	if err != nil {
		t.Fatal(err)
	}
	kids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(kids)
	return kids
}

// serveAnonymousBind binds with no name and no password, a directory browser's
// first request, and returns the reply.
func serveAnonymousBind(t *testing.T, c net.Conn) []byte {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	// LDAPMessage { messageID 1, BindRequest { version 3, name "", simple "" } }
	if _, err := c.Write([]byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00,
		0x80, 0x00}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 256)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("reading the bind response: %v", err)
	}
	return buf[:n]
}

// serveBound says whether reply is a BindResponse to message 1 with result
// success.
func serveBound(reply []byte) bool {
	return bytes.Contains(reply, []byte{0x02, 0x01, 0x01, 0x61}) && bytes.Contains(reply, []byte{0x0a, 0x01, 0x00})
}

// serveAuthority is a certificate authority of the test's own.
type serveAuthority struct {
	cert     *x509.Certificate
	key      *ecdsa.PrivateKey
	pemBytes []byte
}

func serveNewAuthority(t *testing.T) *serveAuthority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Serve Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &serveAuthority{cert: cert, key: key,
		pemBytes: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// serveLeaf is a certificate for name, an address or a host name, valid from
// notBefore to notAfter.
func serveLeaf(name string, notBefore, notAfter time.Time, usage x509.ExtKeyUsage) *x509.Certificate {
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	c := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name},
		NotBefore: notBefore, NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{usage}}
	if ip := net.ParseIP(name); ip != nil {
		c.IPAddresses = []net.IP{ip}
	} else {
		c.DNSNames = []string{name}
	}
	return c
}

// issue signs tmpl for a new key, and returns the certificate and the key as PEM.
func (a *serveAuthority) issue(t *testing.T, tmpl *x509.Certificate) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, &key.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	k, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k})
}

// serveWrite writes b to dir/name, readable by this user alone.
func serveWrite(t *testing.T, dir, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// An operator runs `signari serve` for two issuers, with the admin API, the
// metrics listener, LDAP and RADIUS turned on, and stops it as an orchestrator
// does. Each issuer's discovery document and key set answer on that issuer's
// host, with its own keys and nobody else's, and a host no issuer names gets the
// first; the admin API refuses a caller with no token and lists both issuers to
// one with it; the pool gauges are scraped; an LDAP client's anonymous bind is
// answered. On SIGTERM /readyz says draining while the listener still answers,
// so a balancer can take the node out, and then serve returns nil and nothing is
// listening. The same deployment served over TLS answers discovery over HTTPS,
// takes LDAP binds over TLS, and lets nobody into the admin API without a
// certificate the named authority signed.
//
// Run in this process, so its statements count towards coverage. Against a
// database of its own, because serve's workers work on every instance and
// organisation they can see.
func TestServeAnswersEachIssuerItServesAndStopsCleanlyOnSIGTERM(t *testing.T) {
	d := serveDeployment(t)
	serveHoldSignals(t)
	serveResetGlobals(t)
	token := strings.Repeat("t", 40)

	httpAddr, adminAddr, metricsAddr, ldapAddr := serveFreeTCP(t), serveFreeTCP(t), serveFreeTCP(t), serveFreeTCP(t)
	radiusAddr := serveFreeUDP(t)
	serveEnv(t, map[string]string{
		"SIGNARI_ROOT_KEY":               serveRootKey,
		"SIGNARI_ISSUER":                 d.issuerA,
		"SIGNARI_ADDITIONAL_ISSUERS":     d.issuerB,
		"SIGNARI_ADMIN_TOKEN":            token,
		"SIGNARI_METRICS_ADDR":           metricsAddr,
		"SIGNARI_LDAP_ADDR":              ldapAddr,
		"SIGNARI_LDAP_ORG_ID":            d.orgA,
		"SIGNARI_LDAP_BASE_DN":           "dc=serve,dc=test",
		"SIGNARI_LDAP_INSECURE":          "1",
		"SIGNARI_RADIUS_ADDR":            radiusAddr,
		"SIGNARI_RADIUS_ORG_ID":          d.orgA,
		"SIGNARI_SMS_GATEWAY":            "verify-webhook",
		"SIGNARI_SMS_VERIFY_URL":         "https://verify.serve.test/check",
		"SIGNARI_MFA_FAILURE_LIMIT":      "20",
		"SIGNARI_DEVICE_TRUSTED_PROXIES": "10.0.0.0/8",
		"SIGNARI_ACCESS_LOG":             "1",
		"SIGNARI_H2C":                    "1",
		"SIGNARI_LOG_FORMAT":             "json",
		"SIGNARI_SHUTDOWN_DRAIN":         "3s",
		"SIGNARI_SHUTDOWN_TIMEOUT":       "10s",
	})
	s := serveStart(t, "-dsn", d.dsn, "-addr", httpAddr, "-admin-addr", adminAddr, "-admin-insecure",
		"-allow-rls-bypass")
	plain := &http.Client{Transport: &http.Transport{}, Timeout: 5 * time.Second}
	base := "http://" + httpAddr
	s.ready(plain, base+"/readyz")

	for _, c := range []struct{ why, host, issuer, instance string }{
		{"its own host", strings.TrimPrefix(d.issuerA, "https://"), d.issuerA, d.instA},
		{"the second issuer's host", strings.TrimPrefix(d.issuerB, "https://"), d.issuerB, d.instB},
		{"a host no issuer names", "", d.issuerA, d.instA},
	} {
		code, body, err := serveFetch(plain, base+"/.well-known/openid-configuration", c.host, "")
		var meta struct {
			Issuer  string `json:"issuer"`
			JWKSURI string `json:"jwks_uri"`
		}
		if err != nil || code != http.StatusOK || json.Unmarshal(body, &meta) != nil || meta.Issuer != c.issuer ||
			meta.JWKSURI != c.issuer+"/oauth2/jwks" {
			t.Errorf("discovery asked for on %s: %d %s %v; want issuer %s", c.why, code, body, err, c.issuer)
		}
		code, body, err = serveFetch(plain, base+"/oauth2/jwks", c.host, "")
		var set struct {
			Keys []struct {
				Kid string `json:"kid"`
			} `json:"keys"`
		}
		if err != nil || code != http.StatusOK || json.Unmarshal(body, &set) != nil {
			t.Errorf("the key set asked for on %s: %d %s %v", c.why, code, body, err)
			continue
		}
		var kids []string
		for _, k := range set.Keys {
			kids = append(kids, k.Kid)
		}
		slices.Sort(kids)
		if want := serveKids(t, d.conn, c.instance); len(want) == 0 || !slices.Equal(kids, want) {
			t.Errorf("the key set asked for on %s holds %v; the instance publishes %v", c.why, kids, want)
		}
	}

	adminURL := "http://" + adminAddr + "/admin/instances"
	serveEventually(t, "the admin API", func() error { _, _, err := serveFetch(plain, adminURL, "", ""); return err })
	if code, _, err := serveFetch(plain, adminURL, "", ""); err != nil || code != http.StatusUnauthorized {
		t.Errorf("the admin API without a token: %d %v", code, err)
	}
	code, body, err := serveFetch(plain, adminURL, "", token)
	var listed struct {
		Instances []struct {
			Issuer string `json:"issuer"`
		} `json:"instances"`
	}
	if err != nil || code != http.StatusOK || json.Unmarshal(body, &listed) != nil {
		t.Errorf("the admin API with the token: %d %s %v", code, body, err)
	}
	var issuers []string
	for _, in := range listed.Instances {
		issuers = append(issuers, in.Issuer)
	}
	if !slices.Contains(issuers, d.issuerA) || !slices.Contains(issuers, d.issuerB) {
		t.Errorf("the admin API lists %v", issuers)
	}

	metricsURL := "http://" + metricsAddr + "/metrics"
	serveEventually(t, "the metrics listener", func() error { _, _, err := serveFetch(plain, metricsURL, "", ""); return err })
	code, body, err = serveFetch(plain, metricsURL, "", "")
	for _, gauge := range []string{"signari_db_pool_connections_total", "signari_db_pool_connections_max",
		"signari_password_hash_slots", "signari_key_refresh_failures"} {
		if err != nil || code != http.StatusOK || !strings.Contains(string(body), gauge) {
			t.Errorf("the metrics scrape (%d, %v) does not carry %s", code, err, gauge)
		}
	}

	lc, err := net.DialTimeout("tcp", ldapAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("the LDAP listener: %v", err)
	}
	if reply := serveAnonymousBind(t, lc); !serveBound(reply) {
		t.Errorf("an anonymous bind was answered % x", reply)
	}
	_ = lc.Close()

	s.signal()
	drained := false
	for end := time.Now().Add(3 * time.Second); !drained && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		code, body, err := serveFetch(plain, base+"/readyz", "", "")
		drained = err == nil && code == http.StatusServiceUnavailable && strings.Contains(string(body), "draining")
	}
	if !drained {
		t.Error("after SIGTERM /readyz never said draining, so a balancer would go on sending traffic")
	}
	if err := s.wait(time.Minute); err != nil {
		t.Errorf("serve returned %v after SIGTERM; a stop asked for is not a failure", err)
	}
	if c, err := net.DialTimeout("tcp", httpAddr, time.Second); err == nil {
		_ = c.Close()
		t.Error("the public listener still accepts connections after serve returned")
	}
	logs := s.logs.String()
	for _, want := range []string{"also serving", "admin API listening", "metrics listening", "LDAP listening",
		"LDAP is listening WITHOUT TLS", "RADIUS listening", "SMS second factor available",
		"SMS is enabled with no SIGNARI_SMS_ALLOWED_PREFIXES", "serving over plaintext HTTP", "shutting down"} {
		if !strings.Contains(logs, want) {
			t.Errorf("serve did not log %q", want)
		}
	}
	accessLogged := false
	for _, line := range strings.Split(logs, "\n") {
		accessLogged = accessLogged || strings.Contains(line, `"msg":"request"`) && strings.Contains(line, "/oauth2/jwks")
	}
	if !accessLogged {
		t.Error("SIGNARI_ACCESS_LOG=1 wrote no line for the key set requests")
	}
	if t.Failed() {
		t.Logf("serve logged:\n%s", logs)
	}

	// The same deployment over TLS, with the admin API held to a client
	// certificate authority.
	ca := serveNewAuthority(t)
	dir := t.TempDir()
	serverCert, serverKey := ca.issue(t, serveLeaf("127.0.0.1", time.Now().Add(-time.Hour),
		time.Now().Add(24*time.Hour), x509.ExtKeyUsageServerAuth))
	certFile, keyFile := serveWrite(t, dir, "server.pem", serverCert), serveWrite(t, dir, "server.key", serverKey)
	caFile := serveWrite(t, dir, "ca.pem", ca.pemBytes)
	consoleCert, consoleKey := ca.issue(t, serveLeaf("console.serve.test", time.Now().Add(-time.Hour),
		time.Now().Add(24*time.Hour), x509.ExtKeyUsageClientAuth))
	console, err := tls.X509KeyPair(consoleCert, consoleKey)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)

	httpsAddr, adminTLSAddr, ldapsAddr := serveFreeTCP(t), serveFreeTCP(t), serveFreeTCP(t)
	serveEnv(t, map[string]string{
		"SIGNARI_ROOT_KEY":        serveRootKey,
		"SIGNARI_ISSUER":          d.issuerA,
		"SIGNARI_ADMIN_TOKEN":     token,
		"SIGNARI_ADMIN_CLIENT_CA": caFile,
		"SIGNARI_TLS_CLIENT_CA":   caFile,
		"SIGNARI_LDAP_ADDR":       ldapsAddr,
		"SIGNARI_LDAP_ORG_ID":     d.orgA,
		"SIGNARI_LDAP_BASE_DN":    "dc=serve,dc=test",
		"SIGNARI_LOG_FORMAT":      "json",
		"SIGNARI_SHUTDOWN_DRAIN":  "0",
	})
	s2 := serveStart(t, "-dsn", d.dsn, "-addr", httpsAddr, "-tls-cert", certFile, "-tls-key", keyFile,
		"-admin-addr", adminTLSAddr, "-allow-rls-bypass")
	secure := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots,
		MinVersion: tls.VersionTLS12}}, Timeout: 5 * time.Second}
	s2.ready(secure, "https://"+httpsAddr+"/readyz")
	code, body, err = serveFetch(secure, "https://"+httpsAddr+"/.well-known/openid-configuration", "", "")
	if err != nil || code != http.StatusOK || !strings.Contains(string(body), `"issuer":"`+d.issuerA+`"`) {
		t.Errorf("discovery over HTTPS: %d %s %v", code, body, err)
	}

	withCert := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots,
		Certificates: []tls.Certificate{console}, MinVersion: tls.VersionTLS12}}, Timeout: 5 * time.Second}
	adminTLSURL := "https://" + adminTLSAddr + "/admin/instances"
	serveEventually(t, "the admin API over TLS with a client certificate", func() error {
		code, _, err := serveFetch(withCert, adminTLSURL, "", token)
		if err == nil && code != http.StatusOK {
			return fmt.Errorf("answered %d", code)
		}
		return err
	})
	if code, _, err := serveFetch(secure, adminTLSURL, "", token); err == nil {
		t.Errorf("the admin API answered %d to the token without a client certificate", code)
	}

	tc, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", ldapsAddr,
		&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatalf("LDAP over TLS: %v", err)
	}
	if reply := serveAnonymousBind(t, tc); !serveBound(reply) {
		t.Errorf("an anonymous bind over TLS was answered % x", reply)
	}
	_ = tc.Close()

	s2.signal()
	if err := s2.wait(time.Minute); err != nil {
		t.Errorf("serve over TLS returned %v after SIGTERM", err)
	}
	logs = s2.logs.String()
	if !strings.Contains(logs, "serving over HTTPS") || !strings.Contains(logs, `"tls":true`) {
		t.Errorf("serve over TLS logged:\n%s", logs)
	}
}

// An operator who gets a setting wrong is told which one and what to set
// instead, and serve stops before it answers anybody: a log level, the root key,
// an issuer, a rotation period, the SMS gateway and its limits, the second-factor
// failure limit, the client address and PROXY header settings, device posture,
// the access and decision logs, retention, the audit head interval and stream,
// the admin API's token and transport, and the LDAP, RADIUS, EAP, Encrypted
// Client Hello and public listeners. Through `signari serve` itself, against a
// database of its own; each refusal exits 1, not as a usage error.
func TestServeRefusesEachMisconfigurationBeforeItServes(t *testing.T) {
	d := serveDeployment(t)
	serveHoldSignals(t)
	serveResetGlobals(t)
	token := strings.Repeat("t", 40)

	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = busy.Close() })
	busyUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = busyUDP.Close() })
	radius := map[string]string{"SIGNARI_RADIUS_ADDR": "127.0.0.1:0", "SIGNARI_RADIUS_ORG_ID": d.orgA}
	with := func(base map[string]string, more map[string]string) map[string]string {
		out := maps.Clone(base)
		maps.Copy(out, more)
		return out
	}

	for _, c := range []struct {
		name string
		env  map[string]string
		args []string
		want []string
	}{
		{"a log level that does not exist", map[string]string{"SIGNARI_LOG_LEVEL": "loud"}, nil,
			[]string{`SIGNARI_LOG_LEVEL="loud"`}},
		{"no root key", map[string]string{"SIGNARI_ROOT_KEY": ""}, nil,
			[]string{"SIGNARI_ROOT_KEY is unset"}},
		{"an issuer nobody created", map[string]string{"SIGNARI_ISSUER": "https://nobody.serve.test"}, nil,
			[]string{"no instance with issuer", "signari instance create -issuer https://nobody.serve.test"}},
		{"no issuer named with two instances", map[string]string{"SIGNARI_ISSUER": ""}, nil,
			[]string{"set SIGNARI_ISSUER to name the one to serve", d.issuerA, d.issuerB}},
		{"the primary named again beside itself", map[string]string{"SIGNARI_ADDITIONAL_ISSUERS": d.issuerA}, nil,
			[]string{"SIGNARI_ADDITIONAL_ISSUERS names " + d.issuerA + " twice"}},
		{"rotation faster than a key can be published", map[string]string{"SIGNARI_KEY_ROTATION_PERIOD": "1h"}, nil,
			[]string{`SIGNARI_KEY_ROTATION_PERIOD="1h"`, "48h0m0s"}},
		{"an SMS gateway that does not exist", map[string]string{"SIGNARI_SMS_GATEWAY": "pigeon"}, nil,
			[]string{"configuring the SMS gateway", "twilio, webhook or verify-webhook"}},
		{"an SMS verification service in clear", map[string]string{"SIGNARI_SMS_GATEWAY": "verify-webhook",
			"SIGNARI_SMS_VERIFY_URL": "http://verify.serve.test/check"}, nil,
			[]string{"configuring the SMS verification service", "must be https"}},
		{"an SMS limit of nothing", map[string]string{"SIGNARI_SMS_NUMBER_DAILY_LIMIT": "0"}, nil,
			[]string{"configuring SMS limits", "SIGNARI_SMS_NUMBER_DAILY_LIMIT"}},
		{"a failure limit that is not a number", map[string]string{"SIGNARI_MFA_FAILURE_LIMIT": "many"}, nil,
			[]string{`SIGNARI_MFA_FAILURE_LIMIT is not a number: "many"`}},
		{"a failure limit below the floor", map[string]string{"SIGNARI_MFA_FAILURE_LIMIT": "3"}, nil,
			[]string{"SIGNARI_MFA_FAILURE_LIMIT", "between 10 and 100"}},
		{"a PROXY header on a listener that does not exist", map[string]string{"SIGNARI_PROXY_PROTOCOL": "smtp"}, nil,
			[]string{`"smtp" is not a listener`}},
		{"a PROXY header from balancers nobody named", map[string]string{"SIGNARI_PROXY_PROTOCOL": "http"}, nil,
			[]string{"SIGNARI_PROXY_PROTOCOL needs SIGNARI_TRUSTED_PROXIES"}},
		{"a client address source that does not exist", map[string]string{"SIGNARI_CLIENT_IP_SOURCE": "carrier"}, nil,
			[]string{`SIGNARI_CLIENT_IP_SOURCE "carrier"`}},
		{"trusted proxies with no header to read", map[string]string{"SIGNARI_TRUSTED_PROXIES": "10.0.0.0/8"}, nil,
			[]string{"SIGNARI_TRUSTED_PROXIES is set but SIGNARI_CLIENT_IP_SOURCE is socket"}},
		{"device posture believed from every address",
			map[string]string{"SIGNARI_DEVICE_TRUSTED_PROXIES": "0.0.0.0/0"}, nil,
			[]string{"SIGNARI_DEVICE_TRUSTED_PROXIES", "trusts every address"}},
		{"an access log that is neither on nor off", map[string]string{"SIGNARI_ACCESS_LOG": "yes"}, nil,
			[]string{`SIGNARI_ACCESS_LOG="yes": want 1 or 0`}},
		{"a decision log share above one", map[string]string{"SIGNARI_AUTHZ_DECISION_LOG": "2"}, nil,
			[]string{"SIGNARI_AUTHZ_DECISION_LOG must be a share between 0 and 1"}},
		{"a retention under an hour", map[string]string{"SIGNARI_RETENTION_SESSIONS": "1m"}, nil,
			[]string{`SIGNARI_RETENTION_SESSIONS="1m"`}},
		{"an audit head interval under a minute", map[string]string{"SIGNARI_AUDIT_HEAD_INTERVAL": "5s"}, nil,
			[]string{`SIGNARI_AUDIT_HEAD_INTERVAL="5s"`}},
		{"an audit stream in clear", map[string]string{"SIGNARI_AUDIT_WEBHOOK_URL": "http://sink.serve.test/audit"}, nil,
			[]string{"audit streaming", "must be https"}},
		{"a short admin token", map[string]string{"SIGNARI_ADMIN_TOKEN": "short"},
			[]string{"-admin-addr", "127.0.0.1:0", "-admin-insecure"},
			[]string{"admin API token must be at least 32 characters (got 5)"}},
		{"the admin API in clear, not asked for", map[string]string{"SIGNARI_ADMIN_TOKEN": token},
			[]string{"-admin-addr", "127.0.0.1:0"},
			[]string{"the admin API will not serve plaintext"}},
		{"an admin client authority on a plaintext admin API",
			map[string]string{"SIGNARI_ADMIN_TOKEN": token, "SIGNARI_ADMIN_CLIENT_CA": "/nonexistent/ca.pem"},
			[]string{"-admin-addr", "127.0.0.1:0", "-admin-insecure"},
			[]string{"SIGNARI_ADMIN_CLIENT_CA needs the admin API on TLS"}},
		{"LDAP with no base DN", map[string]string{"SIGNARI_LDAP_ADDR": "127.0.0.1:0", "SIGNARI_LDAP_ORG_ID": d.orgA},
			nil, []string{"SIGNARI_LDAP_ADDR is set but SIGNARI_LDAP_BASE_DN is not"}},
		{"LDAP in clear, not asked for", map[string]string{"SIGNARI_LDAP_ADDR": "127.0.0.1:0",
			"SIGNARI_LDAP_ORG_ID": d.orgA, "SIGNARI_LDAP_BASE_DN": "dc=serve,dc=test"}, nil,
			[]string{"the LDAP listener will not take passwords in clear"}},
		{"LDAP with no organisation named among two", map[string]string{"SIGNARI_LDAP_ADDR": "127.0.0.1:0",
			"SIGNARI_LDAP_BASE_DN": "dc=serve,dc=test", "SIGNARI_LDAP_INSECURE": "1"}, nil,
			[]string{"SIGNARI_LDAP_ORG_ID is not set and this database holds"}},
		{"LDAP on a port already taken", map[string]string{"SIGNARI_LDAP_ADDR": busy.Addr().String(),
			"SIGNARI_LDAP_ORG_ID": d.orgA, "SIGNARI_LDAP_BASE_DN": "dc=serve,dc=test", "SIGNARI_LDAP_INSECURE": "1"},
			nil, []string{"LDAP listener:"}},
		{"RADIUS with no organisation named among two", map[string]string{"SIGNARI_RADIUS_ADDR": "127.0.0.1:0"}, nil,
			[]string{"SIGNARI_RADIUS_ORG_ID is not set and this database holds"}},
		{"RADIUS for an organisation with no devices",
			map[string]string{"SIGNARI_RADIUS_ADDR": "127.0.0.1:0", "SIGNARI_RADIUS_ORG_ID": d.orgB}, nil,
			[]string{"no RADIUS clients configured", "register one with `signari radius add-client`"}},
		{"an EAP tunnel that does not exist", with(radius, map[string]string{"SIGNARI_EAP_TUNNELS": "wpa"}), nil,
			[]string{"configuring EAP-TTLS and PEAP", `SIGNARI_EAP_TUNNELS names "wpa"`}},
		{"EAP-TLS with half its settings",
			with(radius, map[string]string{"SIGNARI_EAP_TLS_CERT": "/nonexistent/eap.pem"}), nil,
			[]string{"configuring EAP-TLS: EAP-TLS needs SIGNARI_EAP_TLS_CERT and SIGNARI_EAP_TLS_KEY"}},
		{"RADIUS on a port already taken", with(radius, map[string]string{"SIGNARI_RADIUS_ADDR": busyUDP.LocalAddr().String()}),
			nil, []string{"RADIUS listener:"}},
		{"Encrypted Client Hello with no certificate", map[string]string{"SIGNARI_TLS_ECH_KEYS": "/nonexistent/ech.pem"},
			nil, []string{"SIGNARI_TLS_ECH_KEYS is set and the listener has no -tls-cert"}},
		{"non-local plaintext listener", nil, []string{"-addr", ":0"}, []string{"refusing plain HTTP", "SIGNARI_ALLOW_HTTP=1"}},
		{"half of TLS is never plaintext", map[string]string{"SIGNARI_ALLOW_HTTP": "1"}, []string{"-tls-cert", "unused.pem"}, []string{"both -tls-cert and -tls-key"}},
		{"the public port already taken", nil, []string{"-addr", busy.Addr().String()},
			[]string{"HTTP listener:"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			serveEnv(t, with(map[string]string{
				"SIGNARI_ROOT_KEY":       serveRootKey,
				"SIGNARI_ISSUER":         d.issuerA,
				"SIGNARI_LOG_LEVEL":      "error",
				"SIGNARI_SHUTDOWN_DRAIN": "0",
			}, c.env))
			s := serveStart(t, append([]string{"-dsn", d.dsn, "-addr", "127.0.0.1:0", "-allow-rls-bypass"},
				c.args...)...)
			err := s.wait(time.Minute)
			if err == nil {
				t.Fatalf("serve started and stopped without a word; it logged:\n%s", s.logs)
			}
			for _, w := range c.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("the refusal does not say %q: %v", w, err)
				}
			}
			if exitCode(err) != 1 {
				t.Errorf("the refusal exits %d: %v", exitCode(err), err)
			}
		})
	}

	// A development database accumulates instances, and the list serve prints
	// when none is named is capped rather than a wall of issuers.
	ctx := context.Background()
	for i := range 10 {
		if _, err := d.conn.Exec(ctx, `INSERT INTO core.instances (issuer, display_name) VALUES ($1, 'extra')`,
			fmt.Sprintf("%s/extra-%d", d.issuerB, i)); err != nil {
			t.Fatal(err)
		}
	}
	var total int
	if err := d.conn.QueryRow(ctx, `SELECT count(*) FROM core.instances`).Scan(&total); err != nil {
		t.Fatal(err)
	}
	_, _, err = selectInstance(ctx, d.conn, "")
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("this database has %d instances", total)) ||
		!strings.Contains(err.Error(), fmt.Sprintf("and %d more", total-10)) {
		t.Errorf("with %d instances and none named: %v", total, err)
	}
	if id, issuer, err := selectInstance(ctx, d.conn, d.issuerB); err != nil || id != d.instB || issuer != d.issuerB {
		t.Errorf("naming the second instance: %s %s %v", id, issuer, err)
	}
}

// An operator turns device posture on by naming where it comes from: an
// authority that issues device certificates, proxies trusted to assert it, or
// Chrome device trust. Each is taken as meant, a source that cannot be read or
// would mean nothing is refused, and with none named there is no posture
// source at all.
func TestServeReadsDevicePostureAsTheOperatorNamedIt(t *testing.T) {
	vars := []string{"SIGNARI_DEVICE_MANAGED_HEADER", "SIGNARI_DEVICE_COMPLIANT_HEADER", "SIGNARI_DEVICE_CA",
		"SIGNARI_DEVICE_TRUSTED_PROXIES", "SIGNARI_CHROME_CREDENTIALS", "SIGNARI_CHROME_CUSTOMER_ID",
		"SIGNARI_CHROME_IMPERSONATE", "SIGNARI_CHROME_REQUIRE_FIREWALL", "SIGNARI_CHROME_HEADER"}
	read := func(set map[string]string) (*posture.Config, error) {
		for _, k := range vars {
			t.Setenv(k, set[k])
		}
		return postureFromEnv()
	}
	if cfg, err := read(nil); cfg != nil || err != nil {
		t.Errorf("with nothing named: %+v %v", cfg, err)
	}

	dir := t.TempDir()
	caFile := serveWrite(t, dir, "device-ca.pem", serveNewAuthority(t).pemBytes)
	notPEM := serveWrite(t, dir, "notes.txt", []byte("not a certificate\n"))
	creds := serveWrite(t, dir, "chrome.json", []byte(`{"type": "service_account",
		"client_email": "posture@serve.iam.gserviceaccount.com", "private_key": "not read here"}`))
	oauthClient := serveWrite(t, dir, "oauth.json", []byte(`{"type": "authorized_user"}`))
	missing := filepath.Join(dir, "missing")

	cfg, err := read(map[string]string{"SIGNARI_DEVICE_CA": caFile})
	if err != nil || cfg == nil || cfg.DeviceCAs == nil || cfg.ManagedHeader != "X-Device-Managed" ||
		cfg.CompliantHeader != "X-Device-Compliant" || cfg.Chrome != nil || len(cfg.TrustedProxies) != 0 {
		t.Errorf("a device authority: %+v %v", cfg, err)
	}
	cfg, err = read(map[string]string{"SIGNARI_DEVICE_TRUSTED_PROXIES": "10.0.0.0/8, 192.0.2.0/24",
		"SIGNARI_DEVICE_MANAGED_HEADER": "X-Managed", "SIGNARI_DEVICE_COMPLIANT_HEADER": "X-Compliant"})
	if err != nil || cfg == nil || len(cfg.TrustedProxies) != 2 || cfg.ManagedHeader != "X-Managed" ||
		cfg.CompliantHeader != "X-Compliant" || cfg.DeviceCAs != nil {
		t.Errorf("proxies trusted to assert posture: %+v %v", cfg, err)
	}
	cfg, err = read(map[string]string{"SIGNARI_CHROME_CREDENTIALS": creds, "SIGNARI_CHROME_CUSTOMER_ID": "C0serve",
		"SIGNARI_CHROME_REQUIRE_FIREWALL": "1"})
	if err != nil || cfg == nil || cfg.Chrome == nil || cfg.Chrome.CustomerID != "C0serve" ||
		!cfg.Chrome.RequireOSFirewall || cfg.Chrome.Token == nil ||
		cfg.ChromeHeader != "X-Verified-Access-Challenge-Response" {
		t.Errorf("Chrome device trust: %+v %v", cfg, err)
	}

	for _, c := range []struct {
		why  string
		set  map[string]string
		says string
	}{
		{"an authority file that is not there", map[string]string{"SIGNARI_DEVICE_CA": missing},
			"reading SIGNARI_DEVICE_CA"},
		{"an authority file with no certificate", map[string]string{"SIGNARI_DEVICE_CA": notPEM},
			"SIGNARI_DEVICE_CA contained no certificates"},
		{"every address trusted", map[string]string{"SIGNARI_DEVICE_TRUSTED_PROXIES": "0.0.0.0/0"},
			"trusts every address"},
		{"a proxy named by host", map[string]string{"SIGNARI_DEVICE_TRUSTED_PROXIES": "proxy.internal"},
			"is not a CIDR"},
		{"a credentials file that is not there", map[string]string{"SIGNARI_CHROME_CREDENTIALS": missing,
			"SIGNARI_CHROME_CUSTOMER_ID": "C0serve"}, "reading SIGNARI_CHROME_CREDENTIALS"},
		{"an OAuth client in place of a service account", map[string]string{"SIGNARI_CHROME_CREDENTIALS": oauthClient,
			"SIGNARI_CHROME_CUSTOMER_ID": "C0serve"}, "expected a service_account key"},
		{"Chrome device trust for any customer", map[string]string{"SIGNARI_CHROME_CREDENTIALS": creds},
			"SIGNARI_CHROME_CUSTOMER_ID is required"},
	} {
		if cfg, err := read(c.set); err == nil || cfg != nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %+v %v", c.why, cfg, err)
		}
	}
}

// RADIUS's EAP methods are turned on by naming them. The password tunnels need
// the server certificate a supplicant checks before it sends a password, and
// EAP-TLS needs that certificate and the authority that issues supplicant
// certificates: a half-given setting, an expired certificate, a key that does
// not match and an authority file with nothing in it are each refused, and a
// certificate given for the tunnels alone does not turn EAP-TLS on.
func TestServeReadsEAPMethodsAsTheOperatorNamedThem(t *testing.T) {
	vars := []string{"SIGNARI_EAP_TLS_CERT", "SIGNARI_EAP_TLS_KEY", "SIGNARI_EAP_CLIENT_CA", "SIGNARI_EAP_TUNNELS",
		"SIGNARI_EAP_IDENTITY_FROM"}
	set := func(m map[string]string) {
		for _, k := range vars {
			t.Setenv(k, m[k])
		}
	}
	dir := t.TempDir()
	ca := serveNewAuthority(t)
	now := time.Now()
	cert, key := ca.issue(t, serveLeaf("radius.serve.test", now.Add(-time.Hour), now.Add(24*time.Hour),
		x509.ExtKeyUsageServerAuth))
	oldCert, oldKey := ca.issue(t, serveLeaf("radius.serve.test", now.Add(-48*time.Hour), now.Add(-24*time.Hour),
		x509.ExtKeyUsageServerAuth))
	certFile, keyFile := serveWrite(t, dir, "eap.pem", cert), serveWrite(t, dir, "eap.key", key)
	oldCertFile, oldKeyFile := serveWrite(t, dir, "old.pem", oldCert), serveWrite(t, dir, "old.key", oldKey)
	caFile := serveWrite(t, dir, "ca.pem", ca.pemBytes)
	emptyCA := serveWrite(t, dir, "empty.pem", []byte("nothing here\n"))

	set(nil)
	if tun, err := eapTunnelsFromEnv(); tun != nil || err != nil {
		t.Errorf("no tunnels named: %+v %v", tun, err)
	}
	if cfg, err := eapTLSFromEnv(nil, "org"); cfg != nil || err != nil {
		t.Errorf("no EAP-TLS settings: %+v %v", cfg, err)
	}

	set(map[string]string{"SIGNARI_EAP_TUNNELS": " TTLS , peap ", "SIGNARI_EAP_TLS_CERT": certFile,
		"SIGNARI_EAP_TLS_KEY": keyFile})
	if tun, err := eapTunnelsFromEnv(); err != nil || tun == nil || !tun.TTLS || !tun.PEAP ||
		len(tun.Certificate.Certificate) == 0 {
		t.Errorf("both tunnels with a certificate: %+v %v", tun, err)
	}
	if cfg, err := eapTLSFromEnv(nil, "org"); cfg != nil || err != nil {
		t.Errorf("a certificate for the tunnels alone turned EAP-TLS on: %+v %v", cfg, err)
	}

	for _, c := range []struct {
		why  string
		set  map[string]string
		says string
	}{
		{"a tunnel with no certificate", map[string]string{"SIGNARI_EAP_TUNNELS": "ttls"},
			"need SIGNARI_EAP_TLS_CERT and SIGNARI_EAP_TLS_KEY"},
		{"a tunnel that does not exist", map[string]string{"SIGNARI_EAP_TUNNELS": "ttls,wpa",
			"SIGNARI_EAP_TLS_CERT": certFile, "SIGNARI_EAP_TLS_KEY": keyFile}, `names "wpa"`},
		{"an expired certificate", map[string]string{"SIGNARI_EAP_TUNNELS": "peap",
			"SIGNARI_EAP_TLS_CERT": oldCertFile, "SIGNARI_EAP_TLS_KEY": oldKeyFile}, "the EAP server certificate expired on"},
		{"a key named as the certificate", map[string]string{"SIGNARI_EAP_TUNNELS": "peap",
			"SIGNARI_EAP_TLS_CERT": keyFile, "SIGNARI_EAP_TLS_KEY": certFile}, "loading the EAP server certificate"},
	} {
		set(c.set)
		if tun, err := eapTunnelsFromEnv(); err == nil || tun != nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %+v %v", c.why, tun, err)
		}
	}

	set(map[string]string{"SIGNARI_EAP_TLS_CERT": certFile, "SIGNARI_EAP_TLS_KEY": keyFile,
		"SIGNARI_EAP_CLIENT_CA": caFile, "SIGNARI_EAP_IDENTITY_FROM": "upn"})
	if cfg, err := eapTLSFromEnv(nil, "org"); err != nil || cfg == nil || cfg.ClientCAs == nil || cfg.Auth == nil ||
		len(cfg.Certificate.Certificate) == 0 {
		t.Errorf("EAP-TLS with all three settings: %+v %v", cfg, err)
	}
	for _, c := range []struct {
		why  string
		set  map[string]string
		says string
	}{
		{"a misspelled identity field", map[string]string{"SIGNARI_EAP_TLS_CERT": certFile,
			"SIGNARI_EAP_TLS_KEY": keyFile, "SIGNARI_EAP_CLIENT_CA": caFile,
			"SIGNARI_EAP_IDENTITY_FROM": "emali"}, "SIGNARI_EAP_IDENTITY_FROM"},
		{"a certificate with no key", map[string]string{"SIGNARI_EAP_TLS_CERT": certFile},
			"EAP-TLS needs SIGNARI_EAP_TLS_CERT and SIGNARI_EAP_TLS_KEY"},
		{"an authority with no certificate", map[string]string{"SIGNARI_EAP_CLIENT_CA": caFile},
			"EAP-TLS needs SIGNARI_EAP_TLS_CERT and SIGNARI_EAP_TLS_KEY"},
		{"a certificate with no authority", map[string]string{"SIGNARI_EAP_TLS_CERT": certFile,
			"SIGNARI_EAP_TLS_KEY": keyFile}, "EAP-TLS needs SIGNARI_EAP_CLIENT_CA"},
		{"an expired certificate", map[string]string{"SIGNARI_EAP_TLS_CERT": oldCertFile,
			"SIGNARI_EAP_TLS_KEY": oldKeyFile, "SIGNARI_EAP_CLIENT_CA": caFile}, "the EAP-TLS server certificate expired on"},
		{"a key named as the certificate", map[string]string{"SIGNARI_EAP_TLS_CERT": keyFile,
			"SIGNARI_EAP_TLS_KEY": certFile, "SIGNARI_EAP_CLIENT_CA": caFile}, "loading the EAP-TLS server certificate"},
		{"an authority file with nothing in it", map[string]string{"SIGNARI_EAP_TLS_CERT": certFile,
			"SIGNARI_EAP_TLS_KEY": keyFile, "SIGNARI_EAP_CLIENT_CA": emptyCA}, "contains no certificates"},
		{"an authority file that is not there", map[string]string{"SIGNARI_EAP_TLS_CERT": certFile,
			"SIGNARI_EAP_TLS_KEY": keyFile, "SIGNARI_EAP_CLIENT_CA": filepath.Join(dir, "missing.pem")}, "missing.pem"},
	} {
		set(c.set)
		if cfg, err := eapTLSFromEnv(nil, "org"); err == nil || cfg != nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: configured=%t, err=%v", c.why, cfg != nil, err)
		}
	}
}

// How long serve drains and then waits on shutdown, how often it rotates keys
// and how long the janitor keeps rows all come from the environment. A drain or
// timeout that cannot be read falls back to its default rather than stopping a
// shutdown; a rotation period too short to publish a key in, or a retention
// under an hour, is refused naming the variable; a password history depth that
// is not a count is ignored.
func TestServeReadsItsTimingsFromTheEnvironment(t *testing.T) {
	t.Setenv("SIGNARI_SHUTDOWN_DRAIN", "")
	t.Setenv("SIGNARI_SHUTDOWN_TIMEOUT", "")
	if shutdownDrain() != 5*time.Second || shutdownTimeout() != 20*time.Second {
		t.Errorf("defaults: drain %s, timeout %s", shutdownDrain(), shutdownTimeout())
	}
	for raw, want := range map[string]time.Duration{"250ms": 250 * time.Millisecond, "0": 0, "soon": 5 * time.Second,
		"-1s": 5 * time.Second} {
		t.Setenv("SIGNARI_SHUTDOWN_DRAIN", raw)
		if got := shutdownDrain(); got != want {
			t.Errorf("SIGNARI_SHUTDOWN_DRAIN=%q gives %s, want %s", raw, got, want)
		}
	}
	t.Setenv("SIGNARI_SHUTDOWN_TIMEOUT", "45s")
	if got := shutdownTimeout(); got != 45*time.Second {
		t.Errorf("SIGNARI_SHUTDOWN_TIMEOUT=45s gives %s", got)
	}

	for raw, want := range map[string]time.Duration{"": 0, "2160h": 2160 * time.Hour, "48h": 48 * time.Hour} {
		if got, err := keyRotationPeriod(raw); err != nil || got != want {
			t.Errorf("SIGNARI_KEY_ROTATION_PERIOD=%q: %s %v", raw, got, err)
		}
	}
	for _, raw := range []string{"47h", "often"} {
		if _, err := keyRotationPeriod(raw); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("%q", raw)) ||
			!strings.Contains(err.Error(), "48h0m0s") {
			t.Errorf("SIGNARI_KEY_ROTATION_PERIOD=%q: %v", raw, err)
		}
	}

	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if r, err := retentionFromEnv(env(nil)); err != nil || r != store.DefaultRetention() {
		t.Errorf("no retention set: %+v %v", r, err)
	}
	r, err := retentionFromEnv(env(map[string]string{
		"SIGNARI_RETENTION_SESSIONS": "48h", "SIGNARI_RETENTION_REFRESH_FAMILIES": "72h",
		"SIGNARI_RETENTION_DELIVERED": "2h", "SIGNARI_RETENTION_RECEIVED_EVENTS": "100h",
		"SIGNARI_RETENTION_SIGNIN_LOCATIONS": "200h", "SIGNARI_RETENTION_CREDENTIAL_NONCES": "1h",
		"SIGNARI_PASSWORD_HISTORY": "7",
	}))
	want := store.Retention{Sessions: 48 * time.Hour, Families: 72 * time.Hour, Delivered: 2 * time.Hour,
		Received: 100 * time.Hour, Locations: 200 * time.Hour, Nonces: time.Hour, PasswordHistory: 7}
	if err != nil || r != want {
		t.Errorf("every retention set: %+v %v", r, err)
	}
	for _, raw := range []string{"-1", "seven"} {
		if r, err := retentionFromEnv(env(map[string]string{"SIGNARI_PASSWORD_HISTORY": raw})); err != nil ||
			r.PasswordHistory != store.DefaultRetention().PasswordHistory {
			t.Errorf("SIGNARI_PASSWORD_HISTORY=%q: %+v %v", raw, r, err)
		}
	}
	for _, name := range []string{"SIGNARI_RETENTION_SESSIONS", "SIGNARI_RETENTION_REFRESH_FAMILIES",
		"SIGNARI_RETENTION_DELIVERED", "SIGNARI_RETENTION_RECEIVED_EVENTS", "SIGNARI_RETENTION_SIGNIN_LOCATIONS",
		"SIGNARI_RETENTION_CREDENTIAL_NONCES"} {
		for _, raw := range []string{"30m", "a month"} {
			if _, err := retentionFromEnv(env(map[string]string{name: raw})); err == nil ||
				!strings.Contains(err.Error(), fmt.Sprintf("%s=%q", name, raw)) {
				t.Errorf("%s=%q: %v", name, raw, err)
			}
		}
	}
}

// A listener behind a TCP balancer reads the PROXY header only when the
// operator names it, and then only from the balancers they trust; a listener
// name that does not exist is refused. The authority for mutual-TLS clients is
// optional: without one, or with one that cannot be read, serve starts and those
// clients are refused, and with one their certificates verify.
func TestServeTakesBalancerAndClientCertificateSettingsAsNamed(t *testing.T) {
	t.Setenv("SIGNARI_PROXY_PROTOCOL", "")
	if got, err := proxyProtocolListeners(); err != nil || len(got) != 0 {
		t.Errorf("none named: %v %v", got, err)
	}
	t.Setenv("SIGNARI_PROXY_PROTOCOL", " HTTP , ldap ")
	if got, err := proxyProtocolListeners(); err != nil || len(got) != 2 || !got["http"] || !got["ldap"] {
		t.Errorf("both named: %v %v", got, err)
	}
	t.Setenv("SIGNARI_PROXY_PROTOCOL", "http,smtp")
	if got, err := proxyProtocolListeners(); err == nil || got != nil || !strings.Contains(err.Error(), `"smtp"`) {
		t.Errorf("a listener that does not exist: %v %v", got, err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	if withProxyProtocol(ln, false, nil) != ln {
		t.Error("a listener not named was wrapped")
	}
	ips, err := clientip.ParseFor("", "10.0.0.0/8", true)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, ok := withProxyProtocol(ln, true, ips).(*proxyproto.Listener)
	if !ok || wrapped.Listener != ln || wrapped.Trusted == nil ||
		!wrapped.Trusted(netip.MustParseAddr("10.1.2.3")) || wrapped.Trusted(netip.MustParseAddr("192.0.2.1")) {
		t.Errorf("a named listener: %T", withProxyProtocol(ln, true, ips))
	}

	dir := t.TempDir()
	ca := serveNewAuthority(t)
	caFile := serveWrite(t, dir, "clients.pem", ca.pemBytes)
	for _, path := range []string{"", filepath.Join(dir, "missing.pem"), serveWrite(t, dir, "empty.pem", []byte("x\n"))} {
		t.Setenv("SIGNARI_TLS_CLIENT_CA", path)
		if clientCAPool() != nil {
			t.Errorf("SIGNARI_TLS_CLIENT_CA=%q gave an authority", path)
		}
	}
	t.Setenv("SIGNARI_TLS_CLIENT_CA", caFile)
	pool := clientCAPool()
	certPEM, _ := ca.issue(t, serveLeaf("client.serve.test", time.Now().Add(-time.Hour), time.Now().Add(time.Hour),
		x509.ExtKeyUsageClientAuth))
	block, _ := pem.Decode(certPEM)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if pool == nil {
		t.Fatal("a readable authority gave no pool")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Errorf("a client certificate the authority signed does not verify: %v", err)
	}
}
