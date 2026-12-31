package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"signari.dev/engine/internal/oauth"
	"signari.dev/engine/internal/store"
	"signari.dev/engine/internal/tokens"
)

// Treat the guide as data. All requests use fixed paths on this test server.
func TestDeviceGuideFromStartThroughSingleUse(t *testing.T) {
	f, cookie := receiptFixture(t)
	page, err := os.ReadFile("../../../docs/device-flow.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, found := strings.Cut(string(page), "```json\n")
	example, _, closed := strings.Cut(rest, "\n```")
	var want map[string]any
	if !found || !closed || json.Unmarshal([]byte(example), &want) != nil {
		t.Fatal("missing device authorization example")
	}
	ctx := t.Context()
	if _, err := f.pool.Exec(ctx, `UPDATE core.clients SET display_name='Example TV',
	    grant_types=ARRAY['authorization_code',$2], scopes=ARRAY['openid','profile']
	    WHERE client_id=$1`, f.clientID, oauth.GrantTypeDeviceCode); err != nil {
		t.Fatal(err)
	}
	remote := freshAddress() + ":443"
	post := func(path string, form url.Values, status int) map[string]any {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = remote
		rec := httptest.NewRecorder()
		f.srv.Routes().ServeHTTP(rec, req)
		var body map[string]any
		if json.Unmarshal(rec.Body.Bytes(), &body) != nil || rec.Code != status {
			t.Fatalf("%s gave HTTP %d, error %v, expected JSON and HTTP %d", path, rec.Code, body["error"], status)
		}
		return body
	}

	first := post("/oauth2/device_authorization", url.Values{"client_id": {f.clientID}, "scope": {"openid profile"}}, http.StatusOK)
	device, _ := first["device_code"].(string)
	code, _ := first["user_code"].(string)
	if device == "" || device == code || !oauth.ValidUserCodeShape(oauth.NormalizeUserCode(code)) ||
		code != oauth.FormatUserCode(oauth.NormalizeUserCode(code)) {
		t.Fatal("invalid private device code or user code")
	}
	// Only the issuer and the two randomly generated values vary.
	sample, _ := want["user_code"].(string)
	sampleDevice, _ := want["device_code"].(string)
	if !oauth.ValidUserCodeShape(oauth.NormalizeUserCode(sample)) || sampleDevice == "" || sampleDevice == sample {
		t.Fatal("invalid example codes")
	}
	for _, k := range []string{"verification_uri", "verification_uri_complete"} {
		uri, _ := want[k].(string)
		want[k] = strings.NewReplacer("https://auth.example.com", f.srv.cfg.Issuer, sample, code).Replace(uri)
	}
	want["user_code"], want["device_code"] = code, device
	if !reflect.DeepEqual(first, want) {
		t.Fatal("device response fields, verification addresses or timing differ from the guide")
	}

	poll := func(value, expected string) map[string]any {
		t.Helper()
		status := http.StatusOK
		if expected != "" {
			status = http.StatusBadRequest
		}
		body := post("/oauth2/token", url.Values{
			"client_id": {f.clientID}, "grant_type": {oauth.GrantTypeDeviceCode}, "device_code": {value},
		}, status)
		if expected != "" && body["error"] != expected {
			t.Fatalf("got %v, want %s", body["error"], expected)
		}
		if expected != "" && (body["id_token"] != nil || body["access_token"] != nil) {
			t.Fatal("an unsuccessful poll returned credentials")
		}
		return body
	}
	poll(device+"-unknown", "expired_token")
	poll(device, "authorization_pending")
	poll(device, "slow_down")
	typed := strings.ToLower(strings.ReplaceAll(code, "-", " "))
	confirm := f.formPost(t, cookie, "/device", "/device", url.Values{"user_code": {typed}})
	html := confirm.Body.String()
	proof := regexp.MustCompile(`name="device_receipt" value="([^"]+)"`).FindStringSubmatch(html)
	if confirm.Code != 200 || proof == nil || !strings.Contains(html, "Example TV") ||
		!strings.Contains(html, "openid") || !strings.Contains(html, "profile") {
		t.Fatal("confirmation should identify the application and requested scopes")
	}
	trips := countRoundTripsOf(t, f.srv)
	checkNoDelivery := func() {
		t.Helper()
		sql := trips.String()
		if strings.Contains(sql, "UPDATE core.outbox") || strings.Contains(sql, "DELETE FROM core.outbox") {
			t.Fatal("device confirmation touched backchannel deliveries")
		}
	}
	f.formPost(t, cookie, "/device", "/device", url.Values{
		"user_code": {code}, "decision": {"approve"}, "device_receipt": {proof[1]},
	})
	checkNoDelivery()
	receiptCharges(t, f, 1, 1)
	// Move only this fixture past the new ten-second wait. Keep the real
	// interval and prove a premature second poll increased it by five.
	var sid string
	if err := f.pool.QueryRow(ctx, `UPDATE core.device_authorizations SET last_polled_at=now()-interval '11 seconds'
		WHERE device_code_hash=$1 AND status='approved' AND interval_s=10 RETURNING sid`, store.HashToken(device)).Scan(&sid); err != nil {
		t.Fatal(err)
	}
	result := poll(device, "")
	id, _ := result["id_token"].(string)
	access, _ := result["access_token"].(string)
	claims, err := tokens.VerifyIDTokenHintClaims(f.srv.cfg.Keys, f.srv.cfg.Issuer, id)
	if err != nil || claims.Subject != f.userID || claims.Audience != f.clientID || claims.SessionID != sid ||
		!slices.Equal(claims.AMR, []string{"pwd"}) || claims.Expiry <= f.srv.now().Unix() {
		t.Fatal("ID token does not match the approving user, session and authentication method")
	}
	at, err := tokens.VerifyAccessTokenAny(f.srv.cfg.Keys, []string{f.srv.cfg.Issuer}, access)
	if err != nil || at.Subject != f.userID || at.ClientID != f.clientID || at.SessionID != sid ||
		!slices.Contains(strings.Fields(at.Scope), "profile") {
		t.Fatal("access token does not match the approved session and scopes")
	}
	poll(device, "expired_token")

	denied := post("/oauth2/device_authorization", url.Values{"client_id": {f.clientID}, "scope": {"openid"}}, http.StatusOK)
	public, _ := denied["user_code"].(string)
	private, _ := denied["device_code"].(string)
	receipt := receiptPage(t, f, cookie, public)
	trips.reset()
	f.formPost(t, cookie, "/device", "/device", url.Values{
		"user_code": {public}, "decision": {"deny"}, "device_receipt": {receipt},
	})
	checkNoDelivery()
	poll(private, "access_denied")
	receiptCharges(t, f, 2, 2)
}
