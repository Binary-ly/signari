package httpapi

import (
	"net/url"
	"strings"
	"testing"

	"signari.dev/engine/internal/sdjwt"
)

func walletSelection(t *testing.T, c *credentialFlow) url.Values {
	t.Helper()
	if _, err := c.f.pool.Exec(t.Context(), `UPDATE core.credential_configurations SET selective_claims=ARRAY['email','preferred_username','email_verified'] WHERE org_id=$1 AND config_id='OpenCredential'`, c.f.orgID); err != nil {
		t.Fatal(err)
	}
	q := c.request(`[{"type":"openid_credential","credential_configuration_id":"OpenCredential","claims":[{"path":["email"],"mandatory":true}]}]`, "")
	q.Del("scope")
	return q
}

func TestOnlySelectedDisclosuresReachTheWallet(t *testing.T) {
	c := newCredentialFlow(t)
	q := walletSelection(t, c)
	page := c.authorize(q)
	html := page.Body.String()
	for _, item := range []string{"OpenCredential", "Always visible", "Holder chooses", "Required by wallet", ">email<", ">sub<"} {
		if !strings.Contains(html, item) {
			t.Errorf("consent omitted %q", item)
		}
	}
	if strings.Contains(html, "preferred_username") || strings.Contains(html, "email_verified") {
		t.Error("consent included fields the wallet did not request")
	}
	body := c.redeem(t, c.approve(q, page))
	token, _ := body["access_token"].(string)
	status, resp := c.credential(t, token, `"credential_identifier":"OpenCredential"`)
	if status != 200 {
		t.Fatalf("credential HTTP %d (%v)", status, resp["error"])
	}
	raw := resp["credentials"].([]any)[0].(map[string]any)["credential"].(string)
	jwt, disclosures, _, err := sdjwt.Split(raw)
	if err != nil {
		t.Fatal(err)
	}
	if claimsOfJWT(t, jwt)["sub"] == nil {
		t.Error("lost the fixed subject")
	}
	if len(disclosures) != 1 {
		t.Fatalf("wallet received %d disclosures, want 1", len(disclosures))
	}
	d, err := sdjwt.Parse(disclosures[0])
	if err != nil || d.Name != "email" || d.Value != c.f.email {
		t.Error("no matching email disclosure")
	}
}

func TestWalletConsentFollowsTheVersionOnScreen(t *testing.T) {
	c := newCredentialFlow(t)
	q := walletSelection(t, c)
	page := c.authorize(q)
	if _, err := c.f.pool.Exec(t.Context(), `UPDATE core.credential_configurations SET always_claims=ARRAY['sub','email'],selective_claims=ARRAY['preferred_username'] WHERE org_id=$1 AND config_id='OpenCredential'`, c.f.orgID); err != nil {
		t.Fatal(err)
	}
	changed := c.approve(q, page)
	if changed.Code != 200 || !strings.Contains(changed.Body.String(), "sub, email") || changed.Header().Get("Location") != "" {
		t.Fatalf("changed visibility did not prompt again: HTTP %d", changed.Code)
	}
	body := c.redeem(t, c.approve(q, changed))
	token, _ := body["access_token"].(string)
	if token == "" {
		t.Fatal("no token after new approval")
	}
	if _, err := c.f.pool.Exec(t.Context(), `UPDATE core.credential_configurations SET always_claims=ARRAY['sub','email','email_verified'] WHERE org_id=$1 AND config_id='OpenCredential'`, c.f.orgID); err != nil {
		t.Fatal(err)
	}
	status, out := c.credential(t, token, `"credential_identifier":"OpenCredential"`)
	if status != 400 || out["error"] != "credential_request_denied" || out["credentials"] != nil {
		t.Errorf("a changed configuration after consent gave HTTP %d", status)
	}
}

func TestWalletSelectionUsesOneCompletePath(t *testing.T) {
	c := newCredentialFlow(t)
	for _, detail := range []string{
		`[{"type":"openid_credential","credential_configuration_id":"OpenCredential","claims":[{"path":["email","other"],"mandatory":true}]}]`,
		detailsFor("OpenCredential", "OpenCredential"),
		`[{"type":"openid_credential","credential_configuration_id":"OpenCredential","locations":["` + c.f.srv.cfg.Issuer + `","https://different.example"]}]`,
	} {
		page := c.authorize(c.request(detail, ""))
		if !strings.Contains(page.Header().Get("Location"), "error=invalid_authorization_details") {
			t.Errorf("expected invalid_authorization_details, received HTTP %d", page.Code)
		}
	}
}

func TestWalletDisclosureConsentInArabic(t *testing.T) {
	c := newCredentialFlow(t)
	q := walletSelection(t, c)
	q.Set("ui_locales", "ar")
	html := c.authorize(q).Body.String()
	for _, field := range []string{"بيانات الاعتماد", "ظاهرة دائمًا", "تختار ما تشاركه", "تطلبها المحفظة", ">email<", ">sub<"} {
		if !strings.Contains(html, field) {
			t.Errorf("missing Arabic consent item %q", field)
		}
	}
}

func TestWalletVersionComesFromTheIssuer(t *testing.T) {
	c := newCredentialFlow(t)
	q := walletSelection(t, c)
	q.Set("authorization_details", strings.Replace(q.Get("authorization_details"), `"claims":`, `"signari_credential_version":"client-value","claims":`, 1))
	body := c.redeem(t, c.approve(q, c.authorize(q)))
	detail := body["authorization_details"].([]any)[0].(map[string]any)
	if _, exists := detail["signari_credential_version"]; exists {
		t.Error("internal marker returned as part of the requested fields")
	}
	token := body["access_token"].(string)
	if status, _ := c.credential(t, token, `"credential_identifier":"OpenCredential"`); status != 200 {
		t.Fatalf("issuer did not supply its own version: HTTP %d", status)
	}
}
