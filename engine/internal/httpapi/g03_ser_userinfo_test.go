package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"signari.dev/engine/internal/oauth"
	"signari.dev/engine/internal/oidc"
	"signari.dev/engine/internal/store"
)

func TestG03SerUserinfoParityAndLiveRevocation(t *testing.T) {
	f := newSignInFixture(t)
	ctx := context.Background()
	clearSignInBucket(t, f.pool)

	secret, hash := newTestSecret(t)
	if _, err := f.pool.Exec(ctx, `
		UPDATE core.clients
		   SET client_type = 'confidential',
		       client_secret_hash = $2,
		       first_party = true,
		       scopes = ARRAY['openid','profile','email']
		 WHERE client_id = $1`, f.clientID, hash); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `
		UPDATE core.users SET display_name = 'Serial User', email_verified_at = now()
		 WHERE id = $1::uuid`, f.userID); err != nil {
		t.Fatal(err)
	}
	h := f.srv.Routes()
	cookie := f.signInAndReturnCookie(t)

	v := "verifier-g03-ser-userinfo-check-0123456789-abcd"
	q := url.Values{
		"response_type": {"code"}, "client_id": {f.clientID}, "redirect_uri": {"https://rp.test/cb"},
		"scope": {"openid profile email"}, "state": {"st3"}, "nonce": {"n3"},
		"code_challenge": {oauth.Challenge(v)}, "code_challenge_method": {"S256"},
	}.Encode()
	reqA := httptest.NewRequest(http.MethodGet, oidc.PathAuthorize+"?"+q, nil)
	reqA.AddCookie(&http.Cookie{Name: SessionCookieName, Value: cookie})
	recA := httptest.NewRecorder()
	h.ServeHTTP(recA, reqA)
	code := redirected(t, recA).Get("code")

	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"client_id": {f.clientID}, "client_secret": {secret},
		"redirect_uri": {"https://rp.test/cb"}, "code_verifier": {v},
	}
	reqTok := httptest.NewRequest(http.MethodPost, oidc.PathToken, strings.NewReader(form.Encode()))
	reqTok.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recTok := httptest.NewRecorder()
	h.ServeHTTP(recTok, reqTok)
	if recTok.Code != http.StatusOK {
		t.Fatalf("exchange got %d: %s", recTok.Code, recTok.Body.String())
	}
	var tok map[string]any
	if err := json.Unmarshal(recTok.Body.Bytes(), &tok); err != nil {
		t.Fatal(err)
	}
	at, _ := tok["access_token"].(string)

	callUI := func() (int, map[string]any) {
		req := httptest.NewRequest(http.MethodGet, oidc.PathUserinfo, nil)
		req.Header.Set("Authorization", "Bearer "+at)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var m map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &m)
		return rec.Code, m
	}
	if st, body := callUI(); st != http.StatusOK || body["sub"] != f.userID || body["name"] != "Serial User" || body["email_verified"] != true {
		t.Fatalf("fast userinfo mismatch: %d %v", st, body)
	}

	// Non-ASCII display_name must fall back cleanly to encoding/json.
	if _, err := f.pool.Exec(ctx, `UPDATE core.users SET display_name = 'Ümlaut User' WHERE id = $1::uuid`, f.userID); err != nil {
		t.Fatal(err)
	}
	if st, body := callUI(); st != http.StatusOK || body["name"] != "Ümlaut User" {
		t.Fatalf("fallback userinfo mismatch: %d %v", st, body)
	}

	// Live session revocation must immediately reject UserInfo on next call.
	rtx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.TerminateSessions(ctx, rtx, "", f.userID, store.ReasonAdminRevoke); err != nil {
		_ = rtx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := rtx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if st, _ := callUI(); st != http.StatusUnauthorized {
		t.Fatalf("revoked session accepted at userinfo: %d, want 401", st)
	}
}

func TestPasswordVerifyConcurrencyDeployedDefaultBounds(t *testing.T) {
	cases := []struct {
		n    int
		want int
	}{
		{0, 1},
		{1, 1},
		{2, 2},
		{3, 2},
		{4, 3},
		{8, 7},
		{16, 15},
	}
	for _, tc := range cases {
		if got := passwordVerifyConcurrencyFor(tc.n); got != tc.want {
			t.Errorf("passwordVerifyConcurrencyFor(%d) = %d, want %d (deployed n-1 default)", tc.n, got, tc.want)
		}
	}
}
