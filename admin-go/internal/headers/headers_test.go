package headers_test

// Spike S5, what can be checked without a browser: does the policy hold?
//
// It passes when every response, a 404 included, carries the strict policy, and no view
// contains anything that policy would block: an inline script, an inline style, an
// event-handler attribute or a javascript: URL. The browser half, a page loading in
// Chrome with no console error, runs with the first real screens in Phase 1.

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"

	"signari.dev/console/internal/headers"
	"signari.dev/console/internal/spiketest"
	"signari.dev/console/resources"
)

func TestEveryResponseCarriesThePolicy(t *testing.T) {
	client := spiketest.App(t, nil, nil)
	for _, path := range []string{"/", "/no-such-page"} {
		res := client.Get(path)
		if got := res.Header.Get("Content-Security-Policy"); got != headers.Policy {
			t.Errorf("%s (%d): Content-Security-Policy %q", path, res.Status, got)
		}
		for name, want := range map[string]string{
			"X-Frame-Options":        "DENY",
			"X-Content-Type-Options": "nosniff",
			"Referrer-Policy":        "same-origin",
		} {
			if got := res.Header.Get(name); got != want {
				t.Errorf("%s: %s %q, want %q", path, name, got, want)
			}
		}
	}
	if !strings.HasPrefix(headers.Policy, "default-src 'none'") {
		t.Errorf("the policy does not start from nothing: %s", headers.Policy)
	}
}

// The twin of admin/tests/Feature/ConsoleHardeningTest.php's
// test_every_response_carries_the_security_headers and the script-src half of
// test_an_inline_script_runs_only_with_the_responses_nonce, on the policy as served:
// each directive PHP's has, or a stricter one (README), and no script or style allowed
// inline or by eval, since no page here carries either. HSTS is pinned over HTTPS only.
func TestThePolicyServedHoldsEachDirective(t *testing.T) {
	client := spiketest.App(t, nil, nil)
	res := client.Get("/sign-in").AssertOK()
	directives := map[string]string{}
	for _, d := range strings.Split(res.Header.Get("Content-Security-Policy"), ";") {
		name, value, _ := strings.Cut(strings.TrimSpace(d), " ")
		directives[name] = value
	}
	for name, want := range map[string]string{
		"default-src":     "'none'", // PHP's 'self', and object-src 'none' with it
		"script-src":      "'self'",
		"style-src":       "'self'",
		"img-src":         "'self' data:",
		"connect-src":     "'self'",
		"font-src":        "'self'",
		"frame-ancestors": "'none'",
		"base-uri":        "'none'", // PHP's 'self'
		"form-action":     "'self'",
	} {
		if got, ok := directives[name]; !ok || got != want {
			t.Errorf("%s is %q, want %q", name, got, want)
		}
	}
	if object, ok := directives["object-src"]; ok && object != "'none'" {
		t.Errorf("object-src is %q: default-src 'none' is meant to cover it", object)
	}
	for _, name := range []string{"script-src", "style-src", "default-src"} {
		for _, unsafe := range []string{"'unsafe-inline'", "'unsafe-eval'", "'unsafe-hashes'", "*", "data:"} {
			if strings.Contains(" "+directives[name]+" ", " "+unsafe+" ") {
				t.Errorf("%s allows %s", name, unsafe)
			}
		}
	}
	if hsts := res.Header.Get("Strict-Transport-Security"); hsts != "" {
		t.Errorf("over plain HTTP, Strict-Transport-Security is %q: there is nothing to pin", hsts)
	}
	if got := client.Get("https://localhost/sign-in").Header.Get("Strict-Transport-Security"); got != "max-age=31536000" {
		t.Errorf("over HTTPS, Strict-Transport-Security is %q, want max-age=31536000", got)
	}
}

// The twin of ConsoleHardeningTest.php's
// test_hsts_is_sent_behind_a_trusted_proxy_and_only_a_trusted_one: behind a proxy that
// ends TLS, the request reaches the console over HTTP, and only the proxy's
// X-Forwarded-Proto says it was HTTPS. That is believed from the proxies TRUSTED_PROXIES
// names, as on the PHP console, and from nobody else.
func TestHSTSIsSentBehindATrustedProxyAndOnlyATrustedOne(t *testing.T) {
	const hsts = "Strict-Transport-Security"
	untrusting := spiketest.App(t, nil, nil)
	if got := untrusting.WithIP("10.1.2.3").WithHeader("X-Forwarded-Proto", "https").Get("/sign-in").Header.Get(hsts); got != "" {
		t.Errorf("a forwarded https was believed with no proxy trusted: %s %q", hsts, got)
	}

	trusting := spiketest.App(t, nil, map[string]string{"TRUSTED_PROXIES": "127.0.0.1, 10.0.0.0/8"})
	if got := trusting.WithIP("10.1.2.3").WithHeader("X-Forwarded-Proto", "https").Get("/sign-in").Header.Get(hsts); got != "max-age=31536000" {
		t.Errorf("a trusted proxy's forwarded https gave %s %q, want max-age=31536000", hsts, got)
	}
	if got := trusting.WithIP("203.0.113.9").WithHeader("X-Forwarded-Proto", "https").Get("/sign-in").Header.Get(hsts); got != "" {
		t.Errorf("a forwarded https from an untrusted address was believed: %s %q", hsts, got)
	}
	if got := trusting.WithIP("10.1.2.3").WithHeader("X-Forwarded-Proto", "http").Get("/sign-in").Header.Get(hsts); got != "" {
		t.Errorf("a trusted proxy's forwarded http gave %s %q", hsts, got)
	}
}

// In production the framework refuses a Host header that is not APP_URL's before any route
// runs. That refusal is a response too.
func TestARefusedHostCarriesThePolicy(t *testing.T) {
	client := spiketest.App(t, nil, map[string]string{"APP_ENV": "production", "APP_URL": "https://console.example.test"})
	res := client.Get("http://forged.example.test/sign-in")
	if res.Status != 400 {
		t.Fatalf("a forged Host answered %d, want 400: the refusal this checks did not happen", res.Status)
	}
	if got := res.Header.Get("Content-Security-Policy"); got != headers.Policy {
		t.Errorf("the refusal's Content-Security-Policy is %q", got)
	}
	if got := res.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("the refusal's X-Frame-Options is %q, want DENY", got)
	}
}

// The session holds the person's Signari tokens, encrypted, and its cookie names it: outside
// development the cookie is sent over HTTPS only, even when the request seems to be plain HTTP,
// as one is behind a proxy that ends TLS.
func TestTheSessionCookieIsHTTPSOnlyOutsideDevelopment(t *testing.T) {
	client := spiketest.App(t, nil, map[string]string{"APP_ENV": "production", "APP_URL": "https://console.example.test"})
	res := client.Get("http://console.example.test/sign-in").AssertOK()
	cookies := res.Header.Values("Set-Cookie")
	if len(cookies) == 0 {
		t.Fatal("the sign-in page set no cookie, so this checks nothing")
	}
	for _, c := range cookies {
		if !strings.Contains(c, "; Secure") {
			t.Errorf("a cookie is sent over plain HTTP: %s", c[:strings.Index(c, "=")])
		}
	}
}

// What a policy with no 'unsafe-inline' and no nonce blocks. A <script> or <style> with
// any content between its tags is inline; one with a src or an href is not.
var blocked = map[string]*regexp.Regexp{
	"an inline script":        regexp.MustCompile(`(?is)<script\b[^>]*>\s*[^<\s]`),
	"a style element":         regexp.MustCompile(`(?i)<style\b`),
	"a style attribute":       regexp.MustCompile(`(?i)\sstyle\s*=`),
	"an event-handler":        regexp.MustCompile(`(?i)\son[a-z]+\s*=`),
	"a javascript: URL":       regexp.MustCompile(`(?i)javascript:`),
	"a resource off the site": regexp.MustCompile(`(?i)\s(src|href)\s*=\s*"(https?:)?//`),
}

func TestNoViewNeedsAnythingThePolicyBlocks(t *testing.T) {
	err := fs.WalkDir(resources.Views, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		body, err := fs.ReadFile(resources.Views, path)
		if err != nil {
			return err
		}
		for what, pattern := range blocked {
			if loc := pattern.FindIndex(body); loc != nil {
				t.Errorf("%s has %s at byte %d", path, what, loc[0])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
