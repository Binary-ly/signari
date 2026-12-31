package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"signari.dev/engine/internal/abca"
	"signari.dev/engine/internal/clients"
	"signari.dev/engine/internal/oidc"
	"signari.dev/engine/internal/store"
)

func TestG02NarrowLookupsPolicyParityFAPI2AndStockCombinerConcurrency(t *testing.T) {
	f := newTokenFixture(t)
	ctx := context.Background()
	clearOfWindowEdge(t, time.Minute)
	clearOfWindowEdge(t, clientAuthPerPairWindow)

	secret, hash := newTestSecret(t)
	if _, err := f.pool.Exec(ctx, `
		UPDATE core.clients
		   SET client_type = 'confidential',
		       client_secret_hash = $2,
		       first_party = true,
		       grant_types = ARRAY['authorization_code','refresh_token','client_credentials'],
		       scopes = ARRAY['api.read','openid','profile','email']
		 WHERE client_id = $1`, f.clientID, hash); err != nil {
		t.Fatal(err)
	}
	budgetKey := "org:" + f.orgID + ":tokens"
	t.Cleanup(func() {
		_, _ = f.pool.Exec(context.Background(), `DELETE FROM core.rate_limits WHERE bucket_key = $1`, budgetKey)
		_, _ = f.pool.Exec(context.Background(), `DELETE FROM core.rate_limits WHERE bucket_key LIKE 'clientauth:fail:%'`)
		_, _ = f.pool.Exec(context.Background(), `DELETE FROM core.providers WHERE org_id = $1::uuid AND name = 'g02-parity-hook'`, f.orgID)
		_, _ = f.pool.Exec(context.Background(), `DELETE FROM core.claim_mappers WHERE org_id = $1::uuid AND claim_name = 'g02_parity_claim'`, f.orgID)
	})
	_, _ = f.pool.Exec(ctx, `DELETE FROM core.rate_limits WHERE bucket_key = $1`, budgetKey)

	h := f.srv.Routes()
	postForm := func(form url.Values, ip string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, oidc.PathToken, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = ip + ":44001"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Direct field-for-field policy parity between LookupAuthorizationCodeWithTwoRates,
	// LookupClientCredentialsWithTwoRates, and full LookupWithTwoRates across signing,
	// encryption, roles, claim mapping, hooks, pairwise subject, and lifetimes.
	if _, err := f.pool.Exec(ctx, `
		UPDATE core.clients
		   SET access_token_ttl_s = 600,
		       refresh_token_ttl_s = 172800,
		       roles_claim = 'roles',
		       scope_claims_in_id_token = false,
		       subject_type = 'pairwise',
		       sector = 'rp.test',
		       id_token_encrypted_response_alg = 'RSA-OAEP-256',
		       id_token_encrypted_response_enc = 'A256GCM',
		       jwks = '{"keys":[{"kty":"RSA","kid":"k1","use":"enc"}]}'::jsonb
		 WHERE client_id = $1`, f.clientID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `
		INSERT INTO core.claim_mappers (org_id, claim_name, destination, source, source_value)
		VALUES ($1::uuid, 'g02_parity_claim', 'id_token', 'constant', 'ok')`, f.orgID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `
		INSERT INTO core.providers (org_id, name, hook, url, mode, timeout_ms)
		VALUES ($1::uuid, 'g02-parity-hook', 'token_issue', 'https://provider.test/g02', 'fail_closed', 1000)`, f.orgID); err != nil {
		t.Fatal(err)
	}

	fullC, f1, f2, err := clients.LookupWithTwoRates(ctx, f.pool, f.clientID, "k1", 600, "k2", 600)
	if err != nil {
		t.Fatal(err)
	}
	acC, a1, a2, err := clients.LookupAuthorizationCodeWithTwoRates(ctx, f.pool, f.clientID, "k1", 600, "k2", 600)
	if err != nil {
		t.Fatal(err)
	}
	ccC, c1, c2, err := clients.LookupClientCredentialsWithTwoRates(ctx, f.pool, f.clientID, "k1", 600, "k2", 600)
	if err != nil {
		t.Fatal(err)
	}
	if fullC.ClientID != f.clientID || acC.ClientID != f.clientID || ccC.ClientID != f.clientID {
		t.Fatal("all three lookups must return the registered client ID")
	}
	if a1 != f1 || a2 != f2 || c1 != f1 || c2 != f2 {
		t.Fatalf("rate counts diverged: full=(%d,%d) ac=(%d,%d) cc=(%d,%d)", f1, f2, a1, a2, c1, c2)
	}
	if acC.OrgID != fullC.OrgID || acC.Type != fullC.Type || acC.SecretHash != fullC.SecretHash ||
		acC.Enabled != fullC.Enabled || !slices.Equal(acC.GrantTypes, fullC.GrantTypes) ||
		acC.RequirePKCE != fullC.RequirePKCE || acC.IDTokenAlg != fullC.IDTokenAlg ||
		acC.AccessAlg != fullC.AccessAlg || acC.RolesClaim != fullC.RolesClaim ||
		acC.AccessFormat != fullC.AccessFormat || acC.SubjectType != fullC.SubjectType ||
		acC.Sector != fullC.Sector || acC.SecurityProfile != fullC.SecurityProfile ||
		acC.RefreshTTL != fullC.RefreshTTL || acC.AccessTTL != fullC.AccessTTL ||
		acC.IDTokenEncryption != fullC.IDTokenEncryption || acC.EncryptionKeys != fullC.EncryptionKeys ||
		acC.ScopeClaimsOutOfIDToken != fullC.ScopeClaimsOutOfIDToken ||
		acC.HasClaimMappers != fullC.HasClaimMappers || acC.HasTokenHook != fullC.HasTokenHook ||
		!acC.HasClaimMappers || !acC.HasTokenHook || acC.RolesClaim != "roles" ||
		acC.AccessTTL != 600 || acC.RefreshTTL != 172800 || !acC.ScopeClaimsOutOfIDToken ||
		acC.IDTokenEncryption.Alg != "RSA-OAEP-256" || acC.EncryptionKeys == "" {
		t.Fatalf("authorization_code narrow lookup diverged from full lookup:\nnarrow=%+v\nfull  =%+v", acC, fullC)
	}
	if ccC.OrgID != fullC.OrgID || ccC.SecretHash != fullC.SecretHash || ccC.Enabled != fullC.Enabled ||
		!slices.Equal(ccC.GrantTypes, fullC.GrantTypes) || !slices.Equal(ccC.Scopes, fullC.Scopes) ||
		ccC.AccessTTL != fullC.AccessTTL || ccC.AccessAlg != fullC.AccessAlg ||
		ccC.IDTokenAlg != fullC.IDTokenAlg || ccC.HasTokenHook != fullC.HasTokenHook ||
		ccC.OrgSuspended != fullC.OrgSuspended || ccC.InstanceID != fullC.InstanceID ||
		ccC.AdminAPI != fullC.AdminAPI {
		t.Fatalf("client_credentials narrow lookup diverged from full lookup:\nnarrow=%+v\nfull  =%+v", ccC, fullC)
	}

	// Restore default fixture settings for HTTP flow checks below (NOT NULL TTL defaults 300/2592000).
	if _, err := f.pool.Exec(ctx, `DELETE FROM core.providers WHERE org_id = $1::uuid AND name = 'g02-parity-hook'`, f.orgID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `DELETE FROM core.claim_mappers WHERE org_id = $1::uuid AND claim_name = 'g02_parity_claim'`, f.orgID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `
		UPDATE core.clients
		   SET access_token_ttl_s = 300,
		       refresh_token_ttl_s = 2592000,
		       roles_claim = NULL,
		       scope_claims_in_id_token = true,
		       subject_type = 'public',
		       sector = '',
		       id_token_encrypted_response_alg = NULL,
		       id_token_encrypted_response_enc = NULL,
		       jwks = NULL
		 WHERE client_id = $1`, f.clientID); err != nil {
		t.Fatal(err)
	}

	// 2. Wrong secret on client_credentials must fail 401 and spend zero org budget.
	wrongSecret := strings.Repeat("W", 43)
	if rec := postForm(url.Values{
		"grant_type": {"client_credentials"}, "client_id": {f.clientID},
		"client_secret": {wrongSecret}, "scope": {"api.read"},
	}, "198.51.100.10"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong secret CC got %d, want 401", rec.Code)
	}
	var count int
	if err := f.pool.QueryRow(ctx, `SELECT COALESCE(SUM(count), 0) FROM core.rate_limits WHERE bucket_key = $1`, budgetKey).Scan(&count); err != nil || count != 0 {
		t.Fatalf("wrong secret spent budget: count=%d err=%v", count, err)
	}

	// 3. Disabled client refused on BOTH client_credentials AND authorization_code narrow paths.
	verifierDis := "verifier-disabled-narrow-authcode-0123456789-ab"
	codeDis := f.issueCodeWithScopes(t, verifierDis, []string{"openid", "profile"})
	if _, err := f.pool.Exec(ctx, `UPDATE core.clients SET enabled = false WHERE client_id = $1`, f.clientID); err != nil {
		t.Fatal(err)
	}
	if rec := postForm(url.Values{
		"grant_type": {"client_credentials"}, "client_id": {f.clientID},
		"client_secret": {secret}, "scope": {"api.read"},
	}, "198.51.100.12"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("disabled CC got %d, want 401", rec.Code)
	}
	if rec := postForm(url.Values{
		"grant_type": {"authorization_code"}, "code": {codeDis},
		"client_id": {f.clientID}, "client_secret": {secret},
		"redirect_uri": {"https://rp.test/cb"}, "code_verifier": {verifierDis},
	}, "198.51.100.12"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("disabled authcode got %d, want 401", rec.Code)
	}
	if err := f.pool.QueryRow(ctx, `SELECT COALESCE(SUM(count), 0) FROM core.rate_limits WHERE bucket_key = $1`, budgetKey).Scan(&count); err != nil || count != 0 {
		t.Fatalf("disabled client spent budget: count=%d err=%v", count, err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE core.clients SET enabled = true WHERE client_id = $1`, f.clientID); err != nil {
		t.Fatal(err)
	}

	// 4. Valid authorization_code through narrow lookup -> UserInfo 200 -> replay 400 + UserInfo 401.
	verifierOK := "verifier-narrow-authcode-ok-0123456789-abcdefgh"
	codeOK := f.issueCodeWithScopes(t, verifierOK, []string{"openid", "profile", "email"})
	acForm := url.Values{
		"grant_type": {"authorization_code"}, "code": {codeOK},
		"client_id": {f.clientID}, "client_secret": {secret},
		"redirect_uri": {"https://rp.test/cb"}, "code_verifier": {verifierOK},
	}
	recOK := postForm(acForm, "198.51.100.14")
	if recOK.Code != http.StatusOK {
		t.Fatalf("narrow authcode got %d: %s", recOK.Code, recOK.Body.String())
	}
	var tokBody map[string]any
	if err := json.Unmarshal(recOK.Body.Bytes(), &tokBody); err != nil {
		t.Fatal(err)
	}
	at, _ := tokBody["access_token"].(string)
	if at == "" || asString(tokBody["id_token"]) == "" {
		t.Fatalf("missing tokens: %v", tokBody)
	}
	callUI := func() int {
		req := httptest.NewRequest(http.MethodGet, oidc.PathUserinfo, nil)
		req.Header.Set("Authorization", "Bearer "+at)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if st := callUI(); st != http.StatusOK {
		t.Fatalf("userinfo before replay got %d, want 200", st)
	}
	if recRep := postForm(acForm, "198.51.100.14"); recRep.Code != http.StatusBadRequest {
		t.Fatalf("narrow authcode replay got %d, want 400", recRep.Code)
	}
	if st := callUI(); st != http.StatusUnauthorized {
		t.Fatalf("userinfo after replay got %d, want 401", st)
	}

	// 5. Defensive fallback to full lookup for FAPI 2.0, FAPI 2.0 Message Signing,
	// OpenID Federation, and extension auth methods (private_key_jwt, attest_jwt_client_auth).
	probeReq := httptest.NewRequest(http.MethodPost, oidc.PathToken, nil)
	probeReq.RemoteAddr = "198.51.100.16:44001"
	for _, tc := range []struct {
		name string
		sql  string
	}{
		{"fapi2", `UPDATE core.clients SET security_profile = 'fapi2', token_endpoint_auth_method = 'client_secret_basic', jwks = NULL, federation_expires_at = NULL, require_pushed_authorization = true WHERE client_id = $1`},
		{"fapi2_msg", `UPDATE core.clients SET security_profile = 'fapi2-message-signing', token_endpoint_auth_method = 'client_secret_basic', jwks = NULL, federation_expires_at = NULL, require_pushed_authorization = true WHERE client_id = $1`},
		{"private_key_jwt", `UPDATE core.clients SET security_profile = 'none', token_endpoint_auth_method = 'private_key_jwt', jwks = '{"keys":[{"kty":"RSA","kid":"k1","use":"sig"}]}'::jsonb, federation_expires_at = NULL, require_pushed_authorization = true WHERE client_id = $1`},
		{"abca_attestation", `UPDATE core.clients SET security_profile = 'none', token_endpoint_auth_method = '` + abca.MethodPoP + `', jwks = NULL, federation_expires_at = NULL, require_pushed_authorization = true WHERE client_id = $1`},
		{"federation", `UPDATE core.clients SET security_profile = 'none', token_endpoint_auth_method = 'client_secret_basic', jwks = NULL, federation_expires_at = now() + interval '1 hour', require_pushed_authorization = true WHERE client_id = $1`},
	} {
		if _, err := f.pool.Exec(ctx, tc.sql, f.clientID); err != nil {
			t.Fatalf("setup %s: %v", tc.name, err)
		}
		_, fullFallback, ferr := f.srv.lookupClientForToken(ctx, probeReq, f.clientID, "authorization_code")
		if ferr != nil || fullFallback == nil || !fullFallback.RequirePAR || len(fullFallback.RedirectURIs) != 1 {
			t.Fatalf("%s fallback did not materialize full client fields: client=%+v err=%v", tc.name, fullFallback, ferr)
		}
	}
	// Out-of-profile FAPI 2.0 client on CC must be refused 400 unauthorized_client.
	if _, err := f.pool.Exec(ctx, `
		UPDATE core.clients
		   SET security_profile = 'fapi2',
		       token_endpoint_auth_method = 'client_secret_post',
		       jwks = NULL,
		       federation_expires_at = NULL,
		       require_pushed_authorization = true
		 WHERE client_id = $1`, f.clientID); err != nil {
		t.Fatal(err)
	}
	recFAPI := postForm(url.Values{
		"grant_type": {"client_credentials"}, "client_id": {f.clientID},
		"client_secret": {secret}, "scope": {"api.read"},
	}, "198.51.100.16")
	if recFAPI.Code != http.StatusBadRequest {
		t.Fatalf("out-of-profile FAPI2 client on CC got %d: %s, want 400 unauthorized_client", recFAPI.Code, recFAPI.Body.String())
	}
	if _, err := f.pool.Exec(ctx, `
		UPDATE core.clients
		   SET security_profile = 'none',
		       token_endpoint_auth_method = 'client_secret_basic',
		       jwks = NULL,
		       federation_expires_at = NULL,
		       require_pushed_authorization = false
		 WHERE client_id = $1`, f.clientID); err != nil {
		t.Fatal(err)
	}

	// 6. High-concurrency 16-worker stock combiner race with tight budget (60) + invalid secrets.
	lim60 := 60
	if err := store.SetBudgets(ctx, f.pool, f.orgID, store.OrgBudgets{TokensPerMinute: &lim60}); err != nil {
		t.Fatal(err)
	}
	_, _ = f.pool.Exec(ctx, `DELETE FROM core.rate_limits WHERE bucket_key = $1`, budgetKey)

	var ok200, rl429, unauth401, other atomic.Int32
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 8 {
				rec := postForm(url.Values{
					"grant_type": {"client_credentials"}, "client_id": {f.clientID},
					"client_secret": {secret}, "scope": {"api.read"},
				}, "198.51.100.20")
				switch rec.Code {
				case http.StatusOK:
					ok200.Add(1)
				case http.StatusTooManyRequests:
					rl429.Add(1)
				default:
					other.Add(1)
				}
			}
		}()
	}
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 5 {
				rec := postForm(url.Values{
					"grant_type": {"client_credentials"}, "client_id": {f.clientID},
					"client_secret": {wrongSecret}, "scope": {"api.read"},
				}, "198.51.100.21")
				if rec.Code == http.StatusUnauthorized {
					unauth401.Add(1)
				} else {
					other.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if ok200.Load() != 60 || rl429.Load() != 36 || unauth401.Load() != 20 || other.Load() != 0 {
		t.Fatalf("16w combiner race: 200=%d 429=%d 401=%d other=%d, want 60/36/20/0",
			ok200.Load(), rl429.Load(), unauth401.Load(), other.Load())
	}

	f.srv.clientAuthReads.mu.Lock()
	heldAuth := len(f.srv.clientAuthReads.keys)
	f.srv.clientAuthReads.mu.Unlock()
	if heldAuth != 0 {
		t.Fatalf("clientAuthCombiner still holds %d keys after idle", heldAuth)
	}
	if acq := f.pool.Stat().AcquiredConns(); acq != 0 {
		t.Fatalf("pool leaked %d acquired connections after combiner race", acq)
	}
}
