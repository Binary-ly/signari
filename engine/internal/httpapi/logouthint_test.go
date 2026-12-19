package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/store"
	"signari.dev/engine/internal/tokens"
)

// An id_token_hint stands in for asking the person only when it is this server's, for
// a session this browser holds, from the client the request names, and asks to land
// where that client registered (specs/oidc-rp-initiated-logout.txt:213-216, 292-295).
// The first two requests below meet all of that and are signed out without a question.
// Every other request is one condition short, and the person is asked with their
// session left as it was.
//
// A hint verified only for its signature used to be enough. Sent with an unregistered
// return address, or one with a query added, it signed the person out without asking
// and left them on a signed-out page they never asked for (the OpenID Foundation's
// RP-Initiated Logout certification, December 2026).
func TestOnlyAHintForThisBrowsersSessionSignsOutWithoutAsking(t *testing.T) {
	f := newSignInFixture(t)
	ctx := context.Background()
	h := f.srv.Routes()

	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	registered := []string{"https://rp.test/bye"}
	if err := store.SetClientLogout(ctx, tx, f.clientID, store.ClientLogout{PostLogoutRedirectURIs: &registered}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	signedIn := func() (cookie, hint string) {
		t.Helper()
		cookie = f.signInAndReturnCookie(t)
		hint, _ = f.redeemPlain(t, f.authorizePlain(t, cookie))["id_token"].(string)
		if hint == "" {
			t.Fatal("no ID token to hint with")
		}
		return cookie, hint
	}
	logout := func(cookie string, q url.Values) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/oauth2/logout?"+q.Encode(), nil)
		req.Header.Set("Accept", "text/html")
		req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: cookie})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	asked := func(rec *httptest.ResponseRecorder) bool {
		return rec.Code == http.StatusOK && strings.Contains(rec.Body.String(), `<form method="post"`)
	}
	live := func(cookie string) bool {
		t.Helper()
		_, ok, err := store.ResolveSessionCookie(ctx, f.pool, store.HashToken(cookie), f.srv.instanceID)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}

	// This session's hint, returning where the client registered: signed out and sent back.
	cookie, hint := signedIn()
	rec := logout(cookie, url.Values{"id_token_hint": {hint}, "post_logout_redirect_uri": {"https://rp.test/bye"},
		"client_id": {f.clientID}, "state": {"s1"}})
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "https://rp.test/bye?state=s1" {
		t.Fatalf("this session's hint with a registered return answered %d to %q: %.300s",
			rec.Code, rec.Header().Get("Location"), rec.Body)
	}
	if live(cookie) {
		t.Error("the session outlived a sign-out it was sent back from")
	}

	// And with nowhere to return to: signed out, and told so here.
	cookie, hint = signedIn()
	if rec := logout(cookie, url.Values{"id_token_hint": {hint}}); asked(rec) || rec.Header().Get("Location") != "" || live(cookie) {
		t.Errorf("this session's hint and no return answered %d to %q, asked %v, still live %v",
			rec.Code, rec.Header().Get("Location"), asked(rec), live(cookie))
	}

	cookie, hint = signedIn()
	_, elsewhere := signedIn()
	parts := strings.Split(hint, ".")
	algNone := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + parts[1] + "."
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims tokens.IDTokenClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	stranger, err := keys.Generate(keys.NewKID(), keys.ES256)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := tokens.NewSigner(stranger).SignIDToken(claims)
	if err != nil {
		t.Fatal(err)
	}
	noSID := claims
	noSID.SessionID = ""
	active, err := f.srv.cfg.Keys.Active(keys.ES256)
	if err != nil {
		t.Fatal(err)
	}
	unbound, err := tokens.NewSigner(active).SignIDToken(noSID)
	if err != nil {
		t.Fatal(err)
	}

	for name, q := range map[string]url.Values{
		"to an unregistered return address": {"id_token_hint": {hint}, "post_logout_redirect_uri": {"https://rp.test/elsewhere"}},
		"to a registered one with a query added": {"id_token_hint": {hint},
			"post_logout_redirect_uri": {"https://rp.test/bye?foo=bar"}},
		"naming another client beside the hint": {"id_token_hint": {hint}, "client_id": {"another-client"},
			"post_logout_redirect_uri": {"https://rp.test/bye"}},
		"with another session's hint":         {"id_token_hint": {elsewhere}, "post_logout_redirect_uri": {"https://rp.test/bye"}},
		"with the hint altered to alg none":   {"id_token_hint": {algNone}, "post_logout_redirect_uri": {"https://rp.test/bye"}},
		"with the hint signed by another key": {"id_token_hint": {foreign}, "post_logout_redirect_uri": {"https://rp.test/bye"}},
		"with a hint naming no session":       {"id_token_hint": {unbound}, "post_logout_redirect_uri": {"https://rp.test/bye"}},
		"with no hint":                        {"client_id": {f.clientID}, "post_logout_redirect_uri": {"https://rp.test/bye"}},
		"with nothing at all":                 {},
	} {
		rec := logout(cookie, q)
		if !asked(rec) || rec.Header().Get("Location") != "" {
			t.Errorf("a sign-out %s was not asked: %d to %q", name, rec.Code, rec.Header().Get("Location"))
		}
		if !live(cookie) {
			t.Fatalf("a sign-out %s ended the session without asking", name)
		}
	}
}
