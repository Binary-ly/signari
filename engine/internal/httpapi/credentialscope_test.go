package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"signari.dev/engine/internal/store"
)

func (c *credentialFlow) byScope(ids ...string) url.Values {
	q := c.request("", "")
	q.Del("authorization_details")
	var names []string
	for _, id := range ids {
		names = append(names, c.f.srv.cfg.Issuer+"/oid4vci/scope/"+id)
	}
	q.Set("scope", strings.Join(names, " "))
	return q
}

func (c *credentialFlow) scopePage(t *testing.T, q url.Values) *httptest.ResponseRecorder {
	t.Helper()
	page := c.authorize(q)
	if page.Code != 200 || !strings.Contains(page.Body.String(), "OpenCredential") || !consentAuthz.MatchString(page.Body.String()) {
		t.Fatalf("expected credential consent, got HTTP %d", page.Code)
	}
	return page
}

func (c *credentialFlow) publishedScope(t *testing.T, id string) string {
	t.Helper()
	rec := httptest.NewRecorder()
	c.f.srv.handleCredentialIssuerMetadata(rec, httptest.NewRequest("GET", "/.well-known/openid-credential-issuer", nil))
	var md struct {
		Supported map[string]struct{ Scope string } `json:"credential_configurations_supported"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &md); err != nil {
		t.Fatal(err)
	}
	return md.Supported[id].Scope
}

func TestWalletScopeFromIssuerMetadata(t *testing.T) {
	c := newCredentialFlow(t)
	scope := c.publishedScope(t, "OpenCredential")
	if scope != c.byScope("OpenCredential").Get("scope") || c.publishedScope(t, "ClosedCredential") != c.byScope("ClosedCredential").Get("scope") {
		t.Fatalf("missing or ambiguous scope %q", scope)
	}
	q := c.byScope("OpenCredential", "NotOffered", "OpenCredential")
	q.Set("resource", c.f.srv.cfg.Issuer)
	q.Set("prompt", "consent")
	page := c.scopePage(t, q)
	if strings.Contains(page.Body.String(), `name="scope" value="`+scope) {
		t.Error("credential also presented as a reusable permission")
	}
	body := c.redeem(t, c.approve(q, page))
	if body["scope"] != scope || body["id_token"] != nil {
		t.Fatalf("unexpected scope %v or ID token", body["scope"])
	}
	checkScopeDetails(t, body, "OpenCredential")
	if status, _ := c.credential(t, body["access_token"].(string), `"credential_identifier":"OpenCredential"`); status != 200 {
		t.Fatalf("credential HTTP %d", status)
	}
	q.Del("prompt")
	q.Set("claims", `{"id_token":{}}`)
	c.scopePage(t, q)
	c.removePermission(t)
	if c.publishedScope(t, "OpenCredential") != "" {
		t.Fatal("advertised a scope with no permitted wallet")
	}
}

func checkScopeDetails(t *testing.T, body map[string]any, want ...string) {
	t.Helper()
	details, _ := body["authorization_details"].([]any)
	if len(details) != len(want) {
		t.Fatalf("got %d credential details, want %d", len(details), len(want))
	}
	for i, id := range want {
		d := details[i].(map[string]any)
		ids, _ := d["credential_identifiers"].([]any)
		if d["credential_configuration_id"] != id || len(ids) != 1 || ids[0] != id || d["signari_credential_scope"] != nil {
			t.Errorf("wrong grant for %s", id)
		}
	}
}

func TestWalletScopeKeepsExplicitClaimSelection(t *testing.T) {
	c := newCredentialFlow(t)
	q := walletSelection(t, c)
	q.Set("scope", c.byScope("OpenCredential").Get("scope"))
	page := c.scopePage(t, q)
	if !strings.Contains(page.Body.String(), "Required by wallet") || strings.Contains(page.Body.String(), "email_verified") {
		t.Fatal("scope overrode selected claims")
	}
	checkScopeDetails(t, c.redeem(t, c.approve(q, page)), "OpenCredential")
}

func TestWalletScopePromptWithOnlyDetails(t *testing.T) {
	c := newCredentialFlow(t)
	q := c.request(detailsFor("OpenCredential"), "")
	q.Del("scope")
	q.Set("prompt", "consent")
	checkScopeDetails(t, c.redeem(t, c.approve(q, c.scopePage(t, q))), "OpenCredential")
}

func TestWalletScopeBoundaries(t *testing.T) {
	c := newCredentialFlow(t)
	refuse := func(q url.Values, code string) {
		t.Helper()
		loc := c.authorize(q).Header().Get("Location")
		if !strings.Contains(loc, "error="+code) {
			t.Fatalf("expected %s on the redirect", code)
		}
	}
	refuse(c.byScope("ClosedCredential"), "access_denied")
	refuse(c.byScope("missing"), "invalid_scope")
	refuse(c.byScope("%4FpenCredential"), "invalid_scope")
	bad := c.byScope("OpenCredential")
	bad.Set("redirect_uri", "https://wrong.test/cb")
	if c.authorize(bad).Header().Get("Location") != "" {
		t.Fatal("redirected to an unregistered application")
	}
	q := c.byScope("OpenCredential")
	q.Set("resource", "https://other.test")
	refuse(q, "invalid_target")
	q.Del("resource")
	q.Set("scope", "openid unregistered "+q.Get("scope"))
	refuse(q, "invalid_scope")
	q.Set("scope", "https://other.test/oid4vci/scope/OpenCredential")
	refuse(q, "invalid_scope")
	q = c.byScope("OpenCredential")
	q.Set("authorization_details", detailsFor("OpenCredential", "OpenCredential"))
	refuse(q, "invalid_authorization_details")
	c.removePermission(t)
	refuse(c.byScope("OpenCredential"), "invalid_authorization_details")
}

func (c *credentialFlow) scopePost(t *testing.T, path string, q url.Values, status int) map[string]any {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(q.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	c.f.srv.Routes().ServeHTTP(rec, req)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != status {
		t.Fatalf("%s HTTP %d, want %d (%v)", path, rec.Code, status, out["error"])
	}
	return out
}

func TestWalletScopePushedAndRechecked(t *testing.T) {
	c := newCredentialFlow(t)
	q := c.byScope("OpenCredential")
	q.Set("resource", c.f.srv.cfg.Issuer)
	push := c.scopePost(t, "/oauth2/par", q, 201)
	handle := url.Values{"client_id": {c.f.clientID}, "request_uri": {push["request_uri"].(string)}}
	checkScopeDetails(t, c.redeem(t, c.approve(handle, c.scopePage(t, handle))), "OpenCredential")
	push = c.scopePost(t, "/oauth2/par", q, 201)
	handle.Set("request_uri", push["request_uri"].(string))
	c.removePermission(t)
	if !strings.Contains(c.authorize(handle).Header().Get("Location"), "error=invalid_authorization_details") {
		t.Fatal("a removed permission was honored")
	}
}

func TestWalletScopeNarrowRefresh(t *testing.T) {
	c := newCredentialFlow(t)
	if _, err := c.f.pool.Exec(t.Context(), `UPDATE core.clients SET grant_types=ARRAY['authorization_code','refresh_token'], scopes=ARRAY['openid','offline_access'] WHERE client_id=$1`, c.f.clientID); err != nil {
		t.Fatal(err)
	}
	if _, err := c.f.pool.Exec(t.Context(), `UPDATE core.credential_configurations SET wallet_initiated=true WHERE org_id=$1`, c.f.orgID); err != nil {
		t.Fatal(err)
	}
	q := c.byScope("OpenCredential", "ClosedCredential")
	q.Set("scope", "openid offline_access "+q.Get("scope"))
	body := c.redeem(t, c.approve(q, c.scopePage(t, q)))
	checkScopeDetails(t, body, "OpenCredential", "ClosedCredential")
	form := url.Values{"grant_type": {"refresh_token"}, "client_id": {c.f.clientID}, "refresh_token": {body["refresh_token"].(string)}, "scope": {"openid offline_access"}}
	if c.scopePost(t, "/oauth2/token", form, 400)["error"] != "invalid_scope" {
		t.Fatal("dropped the last credential")
	}
	form.Set("scope", "openid offline_access "+c.byScope("OpenCredential").Get("scope"))
	form.Set("resource", "https://other.test")
	if c.scopePost(t, "/oauth2/token", form, 400)["error"] != "invalid_target" {
		t.Fatal("wrong refresh resource")
	}
	form.Set("resource", c.f.srv.cfg.Issuer)
	c.removePermission(t)
	if c.scopePost(t, "/oauth2/token", form, 400)["error"] != "invalid_grant" {
		t.Fatal("withdrawn permission allowed refresh")
	}
	c.restorePermission(t)
	narrowed := c.scopePost(t, "/oauth2/token", form, 200)
	checkScopeDetails(t, narrowed, "OpenCredential")
	form.Set("refresh_token", narrowed["refresh_token"].(string))
	form.Set("scope", q.Get("scope"))
	if c.scopePost(t, "/oauth2/token", form, 400)["error"] != "invalid_scope" {
		t.Fatal("widened the grant")
	}
	form.Del("scope")
	next := c.scopePost(t, "/oauth2/token", form, 200)
	checkScopeDetails(t, next, "OpenCredential")
	if _, out := c.credential(t, next["access_token"].(string), `"credential_identifier":"ClosedCredential"`); out["error"] != "unknown_credential_identifier" {
		t.Error("restored dropped credential")
	}
}

func (c *credentialFlow) removePermission(t *testing.T) {
	t.Helper()
	if _, err := c.f.pool.Exec(t.Context(), `DELETE FROM core.client_authorization_detail_types WHERE client_id=$1`, c.f.clientID); err != nil {
		t.Fatal(err)
	}
}

func (c *credentialFlow) restorePermission(t *testing.T) {
	t.Helper()
	if err := store.AllowClientDetailType(t.Context(), c.f.pool, c.f.clientID, "openid_credential"); err != nil {
		t.Fatal(err)
	}
}

func TestWalletScopeWithdrawnAfterConsent(t *testing.T) {
	c := newCredentialFlow(t)
	q := c.byScope("OpenCredential")
	code := redirected(t, c.approve(q, c.scopePage(t, q))).Get("code")
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {c.f.clientID}, "redirect_uri": {"https://rp.test/cb"},
		"code_verifier": {"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"}, "resource": {"https://other.test"}}
	if c.scopePost(t, "/oauth2/token", form, 400)["error"] != "invalid_target" {
		t.Fatal("wrong resource")
	}
	form.Set("resource", c.f.srv.cfg.Issuer)
	c.removePermission(t)
	if c.scopePost(t, "/oauth2/token", form, 400)["error"] != "invalid_grant" {
		t.Fatal("withdrawn permission allowed redemption")
	}
	c.restorePermission(t)
	body := c.scopePost(t, "/oauth2/token", form, 200)
	c.removePermission(t)
	if status, _ := c.credential(t, body["access_token"].(string), `"credential_identifier":"OpenCredential"`); status != 401 {
		t.Fatalf("collection after withdrawal HTTP %d", status)
	}
}

func TestWalletScopeAndExplicitDetailForDifferentCredentials(t *testing.T) {
	c := newCredentialFlow(t)
	if _, err := c.f.pool.Exec(t.Context(), `UPDATE core.credential_configurations SET wallet_initiated=true WHERE org_id=$1`, c.f.orgID); err != nil {
		t.Fatal(err)
	}
	q := walletSelection(t, c)
	q.Set("scope", c.byScope("ClosedCredential", "not-offered").Get("scope"))
	page := c.scopePage(t, q)
	if !strings.Contains(page.Body.String(), "ClosedCredential") {
		t.Fatal("missing second credential")
	}
	checkScopeDetails(t, c.redeem(t, c.approve(q, page)), "OpenCredential", "ClosedCredential")
}
