package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"signari.dev/engine/internal/oauth"
	"signari.dev/engine/internal/oidc"
	"signari.dev/engine/internal/store"
)

// The standard claims OpenID Connect Core §5.1 names, released by §5.4's scopes, one way
// for the ID token and userinfo (store.PersonClaims.Released): what one says, the other
// says the same.

// standardClaimsFixture is a token fixture whose person holds every standard claim and
// whose client may ask for every scope that releases one.
func standardClaimsFixture(t *testing.T) *tokenFixture {
	t.Helper()
	f := newTokenFixture(t)
	ctx := context.Background()
	if _, err := f.pool.Exec(ctx, `
		UPDATE core.users SET username = 'ada', display_name = 'Ada Lovelace', given_name = 'Ada',
		       surname = 'Lovelace', middle_name = 'Augusta', nickname = 'Countess',
		       profile_url = 'https://ada.example/', picture_url = 'https://ada.example/ada.png',
		       website_url = 'https://ada.example/notes', gender = 'female', birthdate = '1815-12-10',
		       zoneinfo = 'Europe/London', locale = 'en-GB', phone_number = '+15555550100',
		       phone_number_verified_at = now(), address = '{"locality": "London", "country": "GB"}'
		 WHERE id = $1::uuid`, f.userID); err != nil {
		t.Fatalf("setting the person's claims: %v", err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE core.clients
		SET scopes = ARRAY['openid','offline_access','profile','email','address','phone'] WHERE client_id = $1`,
		f.clientID); err != nil {
		t.Fatal(err)
	}
	return f
}

// issueCodeAsking plants a code for the scopes given whose claims parameter asked for
// idTokenClaims in its id_token member, as the authorization endpoint records it.
func (f *tokenFixture) issueCodeAsking(t *testing.T, verifier string, idTokenClaims []string, scopes ...string) string {
	t.Helper()
	ctx := context.Background()
	code, hash, err := store.NewCode()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(verifier))
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	grant := oauth.GrantRecord{
		ClientID: f.clientID, RedirectURI: "https://rp.test/cb",
		CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]), CodeChallengeMethod: "S256",
		Nonce: "nonce-1", Scopes: scopes, ExpiresAt: time.Now().Add(time.Minute), IDTokenClaims: idTokenClaims,
	}
	if err := store.IssueCode(ctx, tx, f.orgID, f.clientID, f.sid, f.userID, grant, hash, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := store.TouchSessionClient(ctx, tx, f.sid, f.clientID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return code
}

// userinfoOf is the userinfo answer for an access token, as JSON.
func (f *tokenFixture) userinfoOf(t *testing.T, access string) map[string]any {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, oidc.PathUserinfo, nil)
	r.Header.Set("Authorization", "Bearer "+access)
	rec := httptest.NewRecorder()
	f.srv.Routes().ServeHTTP(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("userinfo answered %d: %s", rec.Code, rec.Body)
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// tokensFor redeems a code and returns the ID token's claims and userinfo's answer.
func (f *tokenFixture) tokensFor(t *testing.T, code, verifier string) (idToken, userinfo, body map[string]any) {
	t.Helper()
	status, body := f.post(t, f.redeem(code, verifier))
	if status != http.StatusOK {
		t.Fatalf("redeeming the code gave %d: %v", status, body)
	}
	raw, _ := body["id_token"].(string)
	access, _ := body["access_token"].(string)
	return decodeJWTPayload(t, raw), f.userinfoOf(t, access), body
}

var standardClaimNames = []string{"email", "email_verified", "name", "given_name", "family_name",
	"middle_name", "nickname", "preferred_username", "profile", "picture", "website", "gender",
	"birthdate", "zoneinfo", "locale", "updated_at", "address", "phone_number", "phone_number_verified"}

// present is which of the standard claims a payload carries.
func present(payload map[string]any) map[string]bool {
	out := map[string]bool{}
	for _, name := range standardClaimNames {
		if _, ok := payload[name]; ok {
			out[name] = true
		}
	}
	return out
}

func setOf(names ...string) map[string]bool {
	out := map[string]bool{}
	for _, n := range names {
		out[n] = true
	}
	return out
}

func TestEachScopeReleasesItsStandardClaimsAndNoOthers(t *testing.T) {
	f := standardClaimsFixture(t)
	profile := setOf("name", "given_name", "family_name", "middle_name", "nickname", "preferred_username",
		"profile", "picture", "website", "gender", "birthdate", "zoneinfo", "locale", "updated_at")
	for _, c := range []struct {
		scope string
		want  map[string]bool
	}{
		{"profile", profile},
		{"email", setOf("email", "email_verified")},
		{"address", setOf("address")},
		{"phone", setOf("phone_number", "phone_number_verified")},
		{"", setOf()},
	} {
		t.Run("scope "+c.scope, func(t *testing.T) {
			verifier := strings.Repeat("s", 64)
			scopes := []string{"openid"}
			if c.scope != "" {
				scopes = append(scopes, c.scope)
			}
			idToken, userinfo, _ := f.tokensFor(t, f.issueCodeFor(t, verifier, scopes...), verifier)
			if got := present(idToken); !reflect.DeepEqual(got, c.want) {
				t.Errorf("the ID token carries %v, want %v", got, c.want)
			}
			if got := present(userinfo); !reflect.DeepEqual(got, c.want) {
				t.Errorf("userinfo answers %v, want %v", got, c.want)
			}
			for name := range c.want {
				if !reflect.DeepEqual(idToken[name], userinfo[name]) {
					t.Errorf("%s is %v in the ID token and %v at userinfo", name, idToken[name], userinfo[name])
				}
			}
		})
	}

	verifier := strings.Repeat("s", 64)
	idToken, _, _ := f.tokensFor(t, f.issueCodeFor(t, verifier, "openid", "profile", "address", "phone"), verifier)
	if idToken["birthdate"] != "1815-12-10" || idToken["zoneinfo"] != "Europe/London" ||
		idToken["locale"] != "en-GB" || idToken["phone_number"] != "+15555550100" ||
		idToken["phone_number_verified"] != true || idToken["picture"] != "https://ada.example/ada.png" {
		t.Errorf("the claims did not come back as stored: %v", idToken)
	}
	if updated, ok := idToken["updated_at"].(float64); !ok || updated < float64(time.Now().Add(-time.Hour).Unix()) {
		t.Errorf("updated_at is %v, not the seconds of the last change", idToken["updated_at"])
	}
	if address, _ := idToken["address"].(map[string]any); !reflect.DeepEqual(address,
		map[string]any{"locality": "London", "country": "GB"}) {
		t.Errorf("address is %v", idToken["address"])
	}
}

// A claim the person has no value for is left out, not sent empty, and a phone
// number nobody vouched for says so rather than going quiet.
func TestAnUnsetClaimIsLeftOutAndAnUnverifiedNumberSaysSo(t *testing.T) {
	f := standardClaimsFixture(t)
	if _, err := f.pool.Exec(context.Background(), `UPDATE core.users SET middle_name = NULL, address = NULL,
		phone_number_verified_at = NULL WHERE id = $1::uuid`, f.userID); err != nil {
		t.Fatal(err)
	}
	verifier := strings.Repeat("u", 64)
	idToken, userinfo, _ := f.tokensFor(t, f.issueCodeFor(t, verifier, "openid", "profile", "address", "phone"), verifier)
	for _, payload := range []map[string]any{idToken, userinfo} {
		for _, gone := range []string{"middle_name", "address"} {
			if v, ok := payload[gone]; ok {
				t.Errorf("%s was released with no value: %v", gone, v)
			}
		}
		if payload["phone_number_verified"] != false {
			t.Errorf("an unverified number's phone_number_verified is %v, want false", payload["phone_number_verified"])
		}
	}
}

// With scope_claims_in_id_token off the ID token carries only what the claims
// parameter asked of it, the first one and every one a refresh brings, and
// userinfo carries everything the scopes release.
func TestAnApplicationCanKeepScopeClaimsToUserinfo(t *testing.T) {
	f := standardClaimsFixture(t)
	ctx := context.Background()
	if _, err := f.pool.Exec(ctx, `UPDATE core.clients SET scope_claims_in_id_token = false WHERE client_id = $1`,
		f.clientID); err != nil {
		t.Fatal(err)
	}
	scopes := []string{"openid", "offline_access", "profile", "email", "address", "phone"}
	everything := setOf(standardClaimNames...)

	verifier := strings.Repeat("k", 64)
	idToken, userinfo, _ := f.tokensFor(t, f.issueCodeFor(t, verifier, scopes...), verifier)
	if got := present(idToken); len(got) != 0 {
		t.Errorf("asked for nothing in the ID token, it carries %v", got)
	}
	if got := present(userinfo); !reflect.DeepEqual(got, everything) {
		t.Errorf("userinfo answers %v, want every standard claim", got)
	}

	asked := []string{"birthdate", "email"}
	idToken, _, body := f.tokensFor(t, f.issueCodeAsking(t, verifier, asked, scopes...), verifier)
	if got := present(idToken); !reflect.DeepEqual(got, setOf(asked...)) {
		t.Errorf("asked for %v in the ID token, it carries %v", asked, got)
	}

	refresh, _ := body["refresh_token"].(string)
	status, refreshed := f.post(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh},
		"client_id": {f.clientID}})
	if status != http.StatusOK {
		t.Fatalf("the refresh gave %d: %v", status, refreshed)
	}
	raw, _ := refreshed["id_token"].(string)
	if raw == "" {
		t.Fatal("the refresh issued no ID token; the rest proves nothing")
	}
	if got := present(decodeJWTPayload(t, raw)); !reflect.DeepEqual(got, setOf(asked...)) {
		t.Errorf("the refreshed ID token carries %v, want what the authorization asked for, %v", got, asked)
	}

	// Back on, the same request's ID token carries every claim the scopes release.
	if _, err := f.pool.Exec(ctx, `UPDATE core.clients SET scope_claims_in_id_token = true WHERE client_id = $1`,
		f.clientID); err != nil {
		t.Fatal(err)
	}
	idToken, _, _ = f.tokensFor(t, f.issueCodeAsking(t, verifier, asked, scopes...), verifier)
	if got := present(idToken); !reflect.DeepEqual(got, everything) {
		t.Errorf("with the setting on the ID token carries %v, want every standard claim", got)
	}
}

// Discovery names every claim and scope that releases one, and nothing it does not honour.
func TestDiscoveryAdvertisesTheStandardClaims(t *testing.T) {
	f := newTokenFixture(t)
	r := httptest.NewRequest(http.MethodGet, oidc.PathDiscovery, nil)
	rec := httptest.NewRecorder()
	f.srv.Routes().ServeHTTP(rec, r)
	var md struct {
		Scopes []string `json:"scopes_supported"`
		Claims []string `json:"claims_supported"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &md); err != nil {
		t.Fatalf("discovery answered %d: %v", rec.Code, err)
	}
	for _, scope := range []string{"profile", "email", "address", "phone"} {
		if !slices.Contains(md.Scopes, scope) {
			t.Errorf("scopes_supported leaves out %s: %v", scope, md.Scopes)
		}
	}
	for _, claim := range standardClaimNames {
		if !slices.Contains(md.Claims, claim) {
			t.Errorf("claims_supported leaves out %s", claim)
		}
	}
}
