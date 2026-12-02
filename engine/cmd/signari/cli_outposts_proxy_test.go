package main

import (
	"context"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"signari.dev/engine/internal/hmacsig"
	"signari.dev/engine/internal/provider"
	"signari.dev/engine/internal/safedial"
)

// outpTrust lets the commands this test runs reach srv, a TLS server on
// loopback: its certificate goes into SIGNARI_CA_BUNDLE and loopback into
// SIGNARI_OUTBOUND_ALLOW_PRIVATE, both of which run() reads on every call.
func outpTrust(t *testing.T, srv *httptest.Server) {
	t.Helper()
	bundle := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}),
		0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SIGNARI_CA_BUNDLE", bundle)
	t.Setenv("SIGNARI_OUTBOUND_ALLOW_PRIVATE", "127.0.0.1")
	t.Cleanup(func() {
		_ = safedial.AllowPrivate("")
		_ = safedial.TrustBundle("")
	})
}

// outpSigned reports whether header is Signari-Signature over body under secret.
func outpSigned(secret, header string, body []byte) bool {
	stamp, _, ok := strings.Cut(strings.TrimPrefix(header, "t="), ",")
	if !ok || secret == "" {
		return false
	}
	at, err := strconv.ParseInt(stamp, 10, 64)
	if err != nil {
		return false
	}
	return hmacsig.Sign(secret, time.Unix(at, 0), body) == header
}

var outpSecret = regexp.MustCompile(`signing secret \(shown once\): (\S+)`)

// An operator registers a token hook provider and is shown its signing secret
// once; registering it again keeps that secret. They list it, say which claims
// it may add, and test it against a service that checks every call is signed
// with the secret it was given. After a rotation the old secret no longer
// verifies, and the test says so until the service holds the new one. A service
// that answers badly or not at all is reported as such; the provider is removed.
func TestAProviderIsRegisteredTestedRotatedAndRemoved(t *testing.T) {
	dsn, db, org := outpOrg(t)
	ctx := context.Background()

	var secret, answer atomic.Value
	secret.Store("")
	answer.Store(`{"decision":true}`)
	var answered atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get(provider.TestHeader) != "1" || !outpSigned(secret.Load().(string), r.Header.Get(hmacsig.Header), body) {
			http.Error(w, "not signed by the provider's secret", http.StatusForbidden)
			return
		}
		a := answer.Load().(string)
		if a == "" {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		answered.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(a))
	}))
	t.Cleanup(srv.Close)
	outpTrust(t, srv)

	for _, c := range []struct {
		args []string
		says string
	}{
		{[]string{"-hook", "token_issue", "-mode", "fail_open", "-provider-url", srv.URL}, "-org is required"},
		{[]string{"-org", org, "-mode", "fail_open", "-provider-url", srv.URL}, "-hook is required"},
		{[]string{"-org", org, "-hook", "token_issue", "-provider-url", srv.URL}, "-mode is required"},
		{[]string{"-org", org, "-hook", "nonsense", "-mode", "fail_open", "-provider-url", srv.URL},
			"is not a hook this engine calls"},
		{[]string{"-org", org, "-hook", "token_issue", "-mode", "fail_open",
			"-provider-url", strings.Replace(srv.URL, "https", "http", 1)}, "must be https"},
		{[]string{"-org", org, "-hook", "token_issue", "-mode", "fail_open", "-provider-url", srv.URL,
			"-provider-timeout", "10s"}, "ceiling"},
		{[]string{"-org", org, "-hook", "password_verify", "-mode", "fail_open", "-provider-url", srv.URL},
			"must be fail_closed"},
	} {
		_, err := outpCLI(t, dsn, append([]string{"provider", "add"}, c.args...)...)
		outpRefused(t, "provider add "+strings.Join(c.args, " "), err, c.says)
	}

	out, err := outpCLI(t, dsn, "provider", "add", "-org", org, "-hook", "token_issue", "-mode", "fail_open",
		"-provider-url", srv.URL)
	outpSays(t, "provider add", out, err, "registered token_issue provider provider-token_issue (",
		"endpoint : "+srv.URL, "decision proceeds WITHOUT it")
	m := outpSecret.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no signing secret printed:\n%s", out)
	}
	first := m[1]

	out, err = outpCLI(t, dsn, "provider", "add", "-org", org, "-hook", "token_issue", "-mode", "fail_open",
		"-provider-url", srv.URL, "-provider-timeout", "3s")
	outpSays(t, "provider add again", out, err, "It keeps the signing secret it had")
	if outpSecret.MatchString(out) {
		t.Error("registering the provider again printed a new secret")
	}
	var timeoutMS int
	if err := db.QueryRow(ctx, `SELECT timeout_ms FROM core.providers WHERE org_id = $1::uuid
		AND hook = 'token_issue' AND name = 'provider-token_issue'`, org).Scan(&timeoutMS); err != nil || timeoutMS != 3000 {
		t.Errorf("the provider's timeout is %dms (%v), want 3000", timeoutMS, err)
	}

	out, err = outpCLI(t, dsn, "provider", "list", "-org", org)
	outpSays(t, "provider list", out, err, "token_issue", "provider-token_issue", srv.URL, "fail_open")
	out, err = outpCLI(t, dsn, "provider", "list", "-org", org, "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	rows := outpRows(t, out)
	if len(rows) != 1 || rows[0]["hook"] != "token_issue" || rows[0]["timeout"] != "3s" || rows[0]["signed"] != true ||
		rows[0]["enabled"] != true || rows[0]["called"] != true || rows[0]["url"] != srv.URL {
		t.Errorf("provider list -o json shows %v", rows)
	}
	_, err = outpCLI(t, dsn, "provider", "list", "-org", org, "-o", "yaml")
	outpRefused(t, "provider list -o yaml", err, "-o is text or json")
	_, err = outpCLI(t, dsn, "provider", "list")
	outpRefused(t, "provider list with no org", err, "-org is required")

	// What it may add to a token.
	out, err = outpCLI(t, dsn, "provider", "claims", "-org", org, "-hook", "token_issue", "-claims", "department, cost_centre")
	outpSays(t, "provider claims", out, err, "token_issue may add: department, cost_centre")
	var claims []string
	if err := db.QueryRow(ctx, `SELECT allowed_claims FROM core.providers WHERE org_id = $1::uuid
		AND hook = 'token_issue'`, org).Scan(&claims); err != nil || strings.Join(claims, ",") != "department,cost_centre" {
		t.Errorf("the provider may add %v (%v)", claims, err)
	}
	_, err = outpCLI(t, dsn, "provider", "claims", "-org", org, "-hook", "token_issue", "-claims", "department,sub")
	outpRefused(t, "provider claims naming sub", err, "may not be allowed to set a protocol claim")
	_, err = outpCLI(t, dsn, "provider", "claims", "-org", org, "-hook", "authorize", "-claims", "department")
	outpRefused(t, "provider claims for a hook that adds nothing", err, "adds nothing")
	_, err = outpCLI(t, dsn, "provider", "claims", "-org", org, "-hook", "authorize")
	outpRefused(t, "provider claims for a hook with no provider", err, `has no "authorize" provider`)
	_, err = outpCLI(t, dsn, "provider", "claims", "-org", org)
	outpRefused(t, "provider claims with no hook", err, "give -org and -hook")
	out, err = outpCLI(t, dsn, "provider", "claims", "-org", org, "-hook", "token_issue")
	outpSays(t, "provider claims cleared", out, err, "allowed claims cleared")

	// A test call, signed with the secret it was given.
	secret.Store(first)
	out, err = outpCLI(t, dsn, "provider", "test", "-org", org, "-hook", "token_issue")
	outpSays(t, "provider test", out, err, srv.URL+" answered in ", "under contract "+provider.ContractVersion+": decision true")
	if answered.Load() != 1 {
		t.Errorf("the service answered %d signed test calls, want 1", answered.Load())
	}

	out, err = outpCLI(t, dsn, "provider", "rotate", "-org", org, "-hook", "token_issue")
	outpSays(t, "provider rotate", out, err, "rotated the token_issue provider's signing secret")
	m = outpSecret.FindStringSubmatch(out)
	if m == nil || m[1] == first {
		t.Fatalf("rotate printed no new secret:\n%s", out)
	}
	_, err = outpCLI(t, dsn, "provider", "test", "-org", org, "-hook", "token_issue")
	outpRefused(t, "provider test signed with the new secret, checked with the old", err,
		"did not answer, so a real decision would go by its fail_open mode")
	secret.Store(m[1])
	out, err = outpCLI(t, dsn, "provider", "test", "-org", org, "-hook", "token_issue")
	outpSays(t, "provider test after the service took the new secret", out, err, "decision true")

	answer.Store(`{"decision":"maybe"}`)
	_, err = outpCLI(t, dsn, "provider", "test", "-org", org, "-hook", "token_issue")
	outpRefused(t, "provider test answered with no boolean", err, "with no boolean decision")
	answer.Store("")
	_, err = outpCLI(t, dsn, "provider", "test", "-org", org, "-hook", "token_issue")
	outpRefused(t, "provider test of a service that fails", err, "status 500")
	answer.Store(`{"decision":false}`)
	out, err = outpCLI(t, dsn, "provider", "test", "-org", org, "-hook", "token_issue")
	outpSays(t, "provider test answered no", out, err, "decision false")

	// Two on one hook: a change has to say which.
	if _, err := outpCLI(t, dsn, "provider", "add", "-org", org, "-hook", "token_issue", "-name", "second",
		"-mode", "fail_closed", "-provider-url", srv.URL, "-position", "2"); err != nil {
		t.Fatal(err)
	}
	_, err = outpCLI(t, dsn, "provider", "test", "-org", org, "-hook", "token_issue")
	outpRefused(t, "provider test of a hook with two providers", err, "say which by name")
	_, err = outpCLI(t, dsn, "provider", "rotate", "-org", org, "-hook", "token_issue")
	outpRefused(t, "provider rotate of a hook with two providers", err, "say which by name")
	out, err = outpCLI(t, dsn, "provider", "remove", "-org", org, "-hook", "token_issue", "-name", "second")
	outpSays(t, "provider remove by name", out, err, "removed the token_issue provider")

	for _, c := range []struct {
		args []string
		says string
	}{
		{[]string{"test", "-org", org}, "-org and -hook are both required"},
		{[]string{"test", "-org", org, "-hook", "nonsense"}, `unknown hook "nonsense"`},
		{[]string{"test", "-org", org, "-hook", "authorize"}, "no enabled provider is registered for authorize"},
		{[]string{"rotate", "-org", org}, "-org and -hook are required"},
		{[]string{"rotate", "-org", org, "-hook", "authorize"}, "no authorize provider is registered"},
		{[]string{"remove", "-org", org}, "-org and -hook are required"},
	} {
		_, err := outpCLI(t, dsn, append([]string{"provider"}, c.args...)...)
		outpRefused(t, "provider "+strings.Join(c.args, " "), err, c.says)
	}

	out, err = outpCLI(t, dsn, "provider", "remove", "-org", org, "-hook", "token_issue")
	outpSays(t, "provider remove", out, err, "removed the token_issue provider. It is no longer asked.")
	out, err = outpCLI(t, dsn, "provider", "remove", "-org", org, "-hook", "token_issue")
	outpSays(t, "provider remove again", out, err, "no token_issue provider was registered")
	out, err = outpCLI(t, dsn, "provider", "list", "-org", org)
	outpSays(t, "provider list after removal", out, err, "no extension providers registered")
}

// An operator protects an application's host behind forward auth: registers
// it (told when the proxy cookie's domain will not reach it), sets its rules,
// what it is told about the person, and where its cookie lives, takes it out of
// service and back, and removes it. Each change is checked in the database.
func TestAProtectedHostIsRegisteredConfiguredAndRemoved(t *testing.T) {
	dsn, db, org := outpOrg(t)
	ctx := context.Background()
	stamp := time.Now().UnixNano()
	host := fmt.Sprintf("app-%d.outp.example.test", stamp)
	slug := outpSlug(t, db, org)
	column := func(expr string) any {
		t.Helper()
		var v any
		if err := db.QueryRow(ctx, `SELECT `+expr+` FROM core.proxy_hosts WHERE org_id = $1::uuid AND host = $2`,
			org, host).Scan(&v); err != nil {
			t.Fatalf("reading %s: %v", expr, err)
		}
		return v
	}

	_, err := outpCLI(t, dsn, "proxy", "add-host", "-host", host)
	outpRefused(t, "add-host with no org", err, "give -org")
	_, err = outpCLI(t, dsn, "proxy", "add-host", "-org", org, "-host", "https://"+host)
	outpRefused(t, "add-host given a URL", err, "-host: a protected host is a host name, not a URL")
	_, err = outpCLI(t, dsn, "proxy", "add-host", "-org", org)
	outpRefused(t, "add-host with no host", err, "-host: a protected host is required")
	_, err = outpCLI(t, dsn, "proxy", "add-host", "-org", org, "-host", host+"/admin")
	outpRefused(t, "add-host given a path", err, "give the host alone")

	t.Setenv("SIGNARI_PROXY_COOKIE_DOMAIN", "")
	out, err := outpCLI(t, dsn, "proxy", "add-host", "-org", org, "-host", strings.ToUpper(host)+".")
	outpSays(t, "add-host", out, err, "protected host "+host+" registered", "SIGNARI_PROXY_COOKIE_DOMAIN is not set")
	_, err = outpCLI(t, dsn, "proxy", "add-host", "-org", org, "-host", host)
	outpRefused(t, "add-host twice", err, "is already a protected host")
	t.Setenv("SIGNARI_PROXY_COOKIE_DOMAIN", "elsewhere.test")
	out, err = outpCLI(t, dsn, "proxy", "add-host", "-org", org, "-host", "second-"+host)
	outpSays(t, "add-host outside the cookie domain", out, err, "is not under SIGNARI_PROXY_COOKIE_DOMAIN (elsewhere.test)")
	t.Setenv("SIGNARI_PROXY_COOKIE_DOMAIN", ".outp.example.test")
	out, err = outpCLI(t, dsn, "proxy", "add-host", "-org", org, "-host", "third-"+host+":8443")
	outpSays(t, "add-host under the cookie domain", out, err, "registered")
	if strings.Contains(out, "SIGNARI_PROXY_COOKIE_DOMAIN") {
		t.Errorf("a host under the cookie domain was warned about it:\n%s", out)
	}

	out, err = outpCLI(t, dsn, "proxy", "list")
	outpSays(t, "proxy list", out, err, host, slug)
	listed := func() map[string]any {
		t.Helper()
		out, err := outpCLI(t, dsn, "proxy", "list", "-o", "json")
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range outpRows(t, out) {
			if r["host"] == host {
				return r
			}
		}
		t.Fatalf("proxy list -o json leaves out %s", host)
		return nil
	}
	if r := listed(); r["enabled"] != true || r["org"] != slug {
		t.Errorf("proxy list -o json shows %v", r)
	}

	// Rules, from a file and shown back.
	out, err = outpCLI(t, dsn, "proxy", "rules", "-org", org, "-host", host)
	if err != nil || strings.TrimSpace(out) != "" {
		t.Errorf("rules of a host with none answered %v and printed %q", err, out)
	}
	dir := t.TempDir()
	rules := filepath.Join(dir, "rules")
	if err := os.WriteFile(rules, []byte("# the application's own\npublic GET,HEAD /static/**\n\n"+
		"deny * /internal/**\nauth:console * /console/**\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = outpCLI(t, dsn, "proxy", "rules", "-org", org, "-host", host, "-file", rules)
	outpSays(t, "proxy rules", out, err, host+": 3 rules, in force on commit")
	out, err = outpCLI(t, dsn, "proxy", "rules", "-org", org, "-host", host)
	outpSays(t, "proxy rules shown", out, err, "public GET,HEAD /static/**\n", "deny * /internal/**\n",
		"auth:console * /console/**\n")
	broken := filepath.Join(dir, "broken")
	if err := os.WriteFile(broken, []byte("public /static/**\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = outpCLI(t, dsn, "proxy", "rules", "-org", org, "-host", host, "-file", broken)
	outpRefused(t, "proxy rules with two fields", err, "line 1: a rule is an effect")
	_, err = outpCLI(t, dsn, "proxy", "rules", "-org", org, "-host", host, "-file", filepath.Join(dir, "absent"))
	outpRefused(t, "proxy rules from a file that is not there", err, "no such file")
	_, err = outpCLI(t, dsn, "proxy", "rules", "-org", org, "-host", "nowhere.outp.example.test", "-file", rules)
	outpRefused(t, "proxy rules of a host that is not there", err, `no protected host "nowhere.outp.example.test"`)
	_, err = outpCLI(t, dsn, "proxy", "rules", "-host", host)
	outpRefused(t, "proxy rules with no org", err, "give -org")
	_, err = outpCLI(t, dsn, "proxy", "rules", "-org", org, "-host", "https://"+host)
	outpRefused(t, "proxy rules given a URL", err, "-host:")

	// What the application is told.
	out, err = outpCLI(t, dsn, "proxy", "release", "-org", org, "-host", host, "-groups", "admins, ops",
		"-signed-identity", "on")
	outpSays(t, "proxy release", out, err, host+": what it is told has been set", "X-Forwarded-Groups")
	if fmt.Sprint(column("release_groups")) != "[admins ops]" || column("signed_identity") != true {
		t.Errorf("the host releases %v, signed %v", column("release_groups"), column("signed_identity"))
	}
	out, err = outpCLI(t, dsn, "proxy", "release", "-org", org, "-host", host, "-signed-identity", "off")
	outpSays(t, "proxy release signed identity off", out, err, "what it is told has been set")
	if fmt.Sprint(column("release_groups")) != "[admins ops]" || column("signed_identity") != false {
		t.Errorf("switching the signed identity off left groups %v, signed %v",
			column("release_groups"), column("signed_identity"))
	}
	_, err = outpCLI(t, dsn, "proxy", "release", "-org", org, "-host", host, "-signed-identity", "maybe")
	outpRefused(t, "proxy release -signed-identity maybe", err, `-signed-identity is on or off, not "maybe"`)
	_, err = outpCLI(t, dsn, "proxy", "release", "-org", org, "-host", host)
	outpRefused(t, "proxy release of nothing", err, "give -groups, -signed-identity or both")
	_, err = outpCLI(t, dsn, "proxy", "release", "-host", host, "-groups", "admins")
	outpRefused(t, "proxy release with no org", err, "give -org")
	_, err = outpCLI(t, dsn, "proxy", "release", "-org", org, "-host", "", "-groups", "admins")
	outpRefused(t, "proxy release with no host", err, "-host:")

	// Where its cookie lives.
	out, err = outpCLI(t, dsn, "proxy", "cookie", "-org", org, "-host", host, "-cookie", "own")
	outpSays(t, "proxy cookie own", out, err, host+" keeps a cookie of its own", "/.signari/")
	if column("own_cookie") != true {
		t.Error("the host does not keep a cookie of its own")
	}
	out, err = outpCLI(t, dsn, "proxy", "cookie", "-org", org, "-host", host, "-cookie", "outp.example.test")
	outpSays(t, "proxy cookie parent", out, err, host+": its proxy cookie is set for outp.example.test")
	if column("own_cookie") != false || column("cookie_domain") != "outp.example.test" {
		t.Errorf("the cookie is own %v, for %q", column("own_cookie"), column("cookie_domain"))
	}
	out, err = outpCLI(t, dsn, "proxy", "cookie", "-org", org, "-host", host, "-cookie", "deployment")
	outpSays(t, "proxy cookie deployment", out, err, "its proxy cookie is set for the deployment's domain")
	if column("cookie_domain") != "" {
		t.Errorf("the deployment's cookie left the domain %q", column("cookie_domain"))
	}
	_, err = outpCLI(t, dsn, "proxy", "cookie", "-org", org, "-host", host, "-cookie", ".example.test")
	outpRefused(t, "proxy cookie with a leading dot", err, "is not a parent domain")
	_, err = outpCLI(t, dsn, "proxy", "cookie", "-org", org, "-host", host)
	outpRefused(t, "proxy cookie with no scope", err, "give -org and -cookie")
	_, err = outpCLI(t, dsn, "proxy", "cookie", "-org", org, "-host", "", "-cookie", "own")
	outpRefused(t, "proxy cookie with no host", err, "-host:")

	// Out of service and back.
	out, err = outpCLI(t, dsn, "proxy", "disable-host", "-org", org, "-host", host)
	outpSays(t, "disable-host", out, err, "protected host "+host+" disabled")
	if listed()["enabled"] != false {
		t.Error("the host is still enabled")
	}
	_, err = outpCLI(t, dsn, "proxy", "rules", "-org", org, "-host", host)
	outpRefused(t, "rules of a disabled host", err, "no enabled protected host")
	out, err = outpCLI(t, dsn, "proxy", "enable-host", "-org", org, "-host", host)
	outpSays(t, "enable-host", out, err, "protected host "+host+" enabled")
	if listed()["enabled"] != true {
		t.Error("the host is still disabled")
	}
	_, err = outpCLI(t, dsn, "proxy", "enable-host", "-org", org, "-host", "nowhere.outp.example.test")
	outpRefused(t, "enable-host of a host that is not there", err, "no protected host")
	_, err = outpCLI(t, dsn, "proxy", "disable-host", "-org", org, "-host", "")
	outpRefused(t, "disable-host with no host", err, "-host:")
	// With no -org each is refused before it reaches the database, and changes
	// nothing.
	for _, command := range []string{"disable-host", "enable-host", "remove-host"} {
		_, err = outpCLI(t, dsn, "proxy", command, "-host", host)
		outpRefused(t, command+" with no org", err, "give -org")
	}
	if listed()["enabled"] != true {
		t.Error("disable-host with no -org disabled the host")
	}

	out, err = outpCLI(t, dsn, "proxy", "remove-host", "-org", org, "-host", host)
	outpSays(t, "remove-host", out, err, "protected host "+host+" removed")
	var left int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM core.proxy_hosts WHERE lower(host) = $1`, host).
		Scan(&left); err != nil || left != 0 {
		t.Errorf("%d rows for the removed host (%v)", left, err)
	}
	_, err = outpCLI(t, dsn, "proxy", "remove-host", "-org", org, "-host", host)
	outpRefused(t, "remove-host twice", err, "no protected host")
	_, err = outpCLI(t, dsn, "proxy", "remove-host", "-org", org, "-host", "a b")
	outpRefused(t, "remove-host with a space", err, "-host:")
	_, err = outpCLI(t, dsn, "proxy", "list", "-o", "yaml")
	outpRefused(t, "proxy list -o yaml", err, "-o is text or json")
}

// `proxy check` against applications set up each way an operator meets: one
// that sends everybody to the identity provider, one that serves anybody, one
// that refuses a browser without sending it to sign in, and an address where
// nothing answers. Only the first passes; each of the others says why not.
func TestAProxyCheckTellsAProtectedApplicationFromAnOpenOne(t *testing.T) {
	const issuer = "https://id.outp.example.test"
	protected := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, issuer+"/proxy/start?rd=x", http.StatusFound)
	}))
	t.Cleanup(protected.Close)
	open := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello, whoever you are"))
	}))
	t.Cleanup(open.Close)
	stranded := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "sign in first", http.StatusUnauthorized)
	}))
	t.Cleanup(stranded.Close)
	gone, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	nowhere := "http://" + gone.Addr().String()
	_ = gone.Close()

	check := func(args ...string) (string, error) {
		t.Helper()
		return captureStdout(t, func() error { return run(append([]string{"proxy", "check"}, args...)) })
	}

	out, err := check("-app", protected.URL, "-issuer", issuer, "-insecure")
	outpSays(t, "proxy check of a protected application", out, err, "forward-auth check: "+protected.URL,
		"No probe reached the application unauthenticated", "DISABLED by -insecure", "-> ")

	out, err = check("-app", open.URL, "-origin", open.URL, "-path", "extra, /custom")
	outpRefused(t, "proxy check of an open application", err, "probes reached the application unauthenticated")
	for _, want := range []string{"[ OPEN ] unauthenticated GET /extra", "unauthenticated GET /custom",
		"path(s) served content to an anonymous request", "method(s) bypassed authentication",
		"the application answers directly, so the proxy is optional", "a forged identity header was accepted"} {
		if !strings.Contains(out, want) {
			t.Errorf("the open application's report has no %q:\n%s", want, out)
		}
	}

	out, err = check("-app", stranded.URL, "-issuer", issuer)
	outpRefused(t, "proxy check of an application that strands a browser", err,
		"browsers are stopped or sent round before they reach the sign-in page")
	if !strings.Contains(out, "STUCK") {
		t.Errorf("the stranding application's report marks nothing STUCK:\n%s", out)
	}

	out, err = check("-app", nowhere)
	outpRefused(t, "proxy check where nothing answers", err, "the application never answered")
	if !strings.Contains(out, "so nothing here was tested") {
		t.Errorf("the unanswered report does not say nothing was tested:\n%s", out)
	}

	_, err = check()
	outpRefused(t, "proxy check with no -app", err, "give -app")
	_, err = check("-app", "n8n.example.test")
	outpRefused(t, "proxy check of a relative address", err, "must be absolute")
}
