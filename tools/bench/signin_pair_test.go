package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func TestLoginPlanNeedsNoInput(t *testing.T) {
	var out bytes.Buffer
	if err := pairedSignins([]string{"-plan"}, nil, &out); err != nil {
		t.Fatal(err)
	}
	var windows []loginWindow
	dec := json.NewDecoder(&out)
	for {
		var w loginWindow
		if err := dec.Decode(&w); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		windows = append(windows, w)
	}
	if len(windows) != 48 {
		t.Fatalf("got %d windows", len(windows))
	}
	var total int
	for i, w := range windows {
		reverse := windows[len(windows)-1-i]
		if reverse.Target != w.Target || reverse.Order == w.Order || reverse.Mode != w.Mode || reverse.Warmup != w.Warmup || reverse.Seconds != w.Seconds ||
			w.Target != w.Order[i%2:i%2+1] || w.Workers != 12 {
			t.Fatalf("unbalanced visit %d", i)
		}
		total += w.Seconds + w.Warmup
	}
	if total != 5792 {
		t.Fatalf("expected 5792 scheduled seconds, got %d", total)
	}
	for _, args := range [][]string{nil, {"-run", "-check"}, {"-plan", "-run"}, {"-plan", "-ca", "missing"}} {
		if pairedSignins(args, nil, io.Discard) == nil {
			t.Fatalf("accepted ambiguous mode %v", args)
		}
	}
}

func TestLoginWindowNeedsTheExpectedTLSWork(t *testing.T) {
	phase := loginPhase{Seconds: 25.1, Ops: 100, Handshakes: 12}
	if !phase.complete("reused", 25) || phase.complete("fresh", 25) || phase.complete("reused", 65) {
		t.Fatal("accepted incorrect transport or length")
	}
	phase.Handshakes = 100
	if !phase.complete("fresh", 25) || phase.complete("split", 25) || phase.complete("reused", 25) {
		t.Fatal("one new connection per operation must be counted separately")
	}
	phase.Handshakes = 200
	if !phase.complete("split", 25) || phase.complete("fresh", 25) {
		t.Fatal("two fresh connections per operation must be counted separately")
	}
	phase.Errors = 1
	if phase.complete("split", 25) {
		t.Fatal("a failed attempt must invalidate the visit")
	}
}

func TestLoginInputIsLimitedToLocalFixtures(t *testing.T) {
	good := `[{"issuer":"https://a.test","version":"abcdef123456","client":"demo","secret":"test-secret","password":"test-only"},{"issuer":"https://b.test/realm","version":"1.2.3","client":"demo","secret":"test-secret","password":"test-only"}]`
	if _, err := readLoginPair(strings.NewReader(good)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"http://a.test", "https://example.com", "https://a.test:443", "https://x@a.test", "https://b.test", "https://a.test?x"} {
		_, err := readLoginPair(strings.NewReader(strings.Replace(good, "https://a.test", bad, 1)))
		if err == nil || strings.Contains(err.Error(), "test-secret") {
			t.Fatalf("bad input handling for %s", bad)
		}
	}
	for _, bad := range []string{good + "{}", strings.Replace(good, "1.2.3", "main", 1), strings.Replace(good, `"password"`, `"username"`, 1)} {
		if _, err := readLoginPair(strings.NewReader(bad)); err == nil {
			t.Fatal("accepted malformed fixtures")
		}
	}
}

// A local OIDC test double issues a new nonce-bound token for each code.
// Require a password and PKCE even on the second visit over a connection.
func mockLoginPair(t *testing.T) (loginFixture, func() *http.Transport, *atomic.Value) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub := jose.JSONWebKey{Key: &k.PublicKey, KeyID: "local", Algorithm: "RS256", Use: "sig"}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: k}, (&jose.SignerOptions{}).WithHeader("kid", "local"))
	if err != nil {
		t.Fatal(err)
	}
	var fault atomic.Value
	fault.Store("")
	var issued sync.Map
	f := loginFixture{"1.2.3", "https://a.test", "client", "test-only-secret", "test-only-password"}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bad := fault.Load().(string)
		if r.Host != "a.test" || r.TLS == nil {
			http.Error(w, "unexpected host", 400)
			return
		}
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			md := discovery{Issuer: f.Issuer, AuthorizationEndpoint: f.Issuer + "/authorize", TokenEndpoint: f.Issuer + "/token", UserinfoEndpoint: f.Issuer + "/me", JWKSURI: f.Issuer + "/keys"}
			if bad == "external" {
				md.UserinfoEndpoint = "https://b.test/me"
			}
			_ = json.NewEncoder(w).Encode(md)
		case "/keys":
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{pub}})
		case "/authorize":
			q := r.URL.Query()
			if len(r.Cookies()) != 0 || q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" || q.Get("redirect_uri") != pairCallback {
				http.Error(w, "expected a clean browser and PKCE", 400)
				return
			}
			if bad == "limited" {
				http.Error(w, "test-only-secret", http.StatusTooManyRequests)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "browser", Value: "only", Secure: true, Path: "/"})
			action := "/login"
			if bad == "offsite" {
				action = "https://b.test/login"
			}
			_, _ = fmt.Fprintf(w, `<form action="%s"><input name="username"><input type="password" name="password"><input type="hidden" name="state" value="%s"></form>`, action, q.Get("state"))
			issued.Store(q.Get("state"), q)
		case "/login":
			_, err := r.Cookie("browser")
			state := r.FormValue("state")
			v, ok := issued.LoadAndDelete(state)
			if err != nil || !ok || !strings.HasSuffix(r.FormValue("username"), "@bench.invalid") || r.FormValue("password") != f.Password {
				http.Error(w, "bad form", 400)
				return
			}
			code := randomString(24)
			issued.Store(code, v)
			callback := pairCallback
			if bad == "callback" {
				callback += "-wrong"
			}
			if bad == "state" {
				state = "wrong"
			}
			loc := callback + "?state=" + state + "&code=" + code
			if bad == "duplicate" {
				loc += "&code=second"
			}
			http.Redirect(w, r, loc, http.StatusSeeOther)
		case "/token":
			id, secret, ok := r.BasicAuth()
			v, issuedCode := issued.LoadAndDelete(r.FormValue("code"))
			if !ok || id != f.Client || secret != f.Secret || !issuedCode || len(r.Cookies()) != 0 ||
				pkceChallenge(r.FormValue("code_verifier")) != v.(url.Values).Get("code_challenge") {
				http.Error(w, "incomplete flow", 400)
				return
			}
			q := v.(url.Values)
			claims := map[string]any{"iss": f.Issuer, "sub": "one", "aud": id, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(), "nonce": q.Get("nonce")}
			switch bad {
			case "nonce", "iss", "aud", "azp", "at_hash":
				claims[bad] = "unexpected"
			case "expired":
				claims["exp"] = time.Now().Add(-time.Hour).Unix()
			}
			token, err := jwt.Signed(signer).Claims(claims).Serialize()
			if err != nil {
				http.Error(w, "signing failed", 500)
				return
			}
			if bad == "unsigned" {
				token = "invalid"
			}
			_ = json.NewEncoder(w).Encode(tokenResponse{IDToken: token, AccessToken: "profile-token"})
		case "/me":
			if r.Header.Get("Authorization") != "Bearer profile-token" || len(r.Cookies()) != 0 {
				http.Error(w, "missing bearer", http.StatusUnauthorized)
				return
			}
			sub := "one"
			if bad == "sub" {
				sub = "different"
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"sub": sub})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	factory := func() *http.Transport {
		tr := srv.Client().Transport.(*http.Transport).Clone()
		tr.TLSClientConfig.ServerName = "example.com" // httptest certificate
		tr.Proxy = nil
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != "a.test:443" {
				t.Error("unexpected dial")
				return nil, errLoginResponse
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
		}
		return tr
	}
	return f, factory, &fault
}

func TestVerifiedSignInRequiresTheWholeFlow(t *testing.T) {
	f, factory, fault := mockLoginPair(t)
	ctx := t.Context()
	fault.Store("external")
	if _, err := prepareLogin(ctx, f, factory()); err == nil {
		t.Fatal("accepted an external profile URL")
	}
	fault.Store("")
	p, err := prepareLogin(ctx, f, factory())
	if err != nil {
		t.Fatal(err)
	}
	if err := p.preflight(ctx, factory); err != nil {
		t.Fatal(err)
	}
	tr := factory()
	defer tr.CloseIdleConnections()
	for _, bad := range []string{"offsite", "state", "duplicate", "callback", "nonce", "iss", "aud", "azp", "expired", "at_hash", "unsigned", "sub", "limited"} {
		fault.Store(bad)
		_, err := p.login(ctx, 1, "reused", tr, factory)
		if err == nil || strings.Contains(err.Error(), f.Secret) || (err == errLoginLimited) != (bad == "limited") {
			t.Errorf("unexpected outcome for %s", bad)
		}
	}
}

func TestSignInTimingCountsCompletionsAndStopsOnRefusal(t *testing.T) {
	f, factory, fault := mockLoginPair(t)
	p, err := prepareLogin(t.Context(), f, factory())
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"reused", "fresh", "split"} {
		got, err := p.timeLogins(t.Context(), mode, 150*time.Millisecond, factory)
		if err != nil || got.Resources != nil || !got.valid() || got.Seconds < .15 || got.Completions[0] != got.Ops || got.Total.P99 <= 0 ||
			(mode == "split" && got.Handshakes != 2*got.Ops) || (mode == "fresh" && got.Handshakes != got.Ops) ||
			(mode == "reused" && got.Handshakes > pairWorkers) {
			t.Errorf("wrong %s result: %+v", mode, got)
		}
	}
	fault.Store("limited")
	got, err := p.timeLogins(t.Context(), "fresh", time.Second, factory)
	if err != nil || got.valid() || got.Shed == 0 || got.Ops > 0 || got.Shed+got.Errors > pairWorkers {
		t.Errorf("refusals counted as success: %+v", got)
	}
}
