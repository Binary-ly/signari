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
