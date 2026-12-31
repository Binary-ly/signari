package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"signari.dev/engine/internal/abca"
	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/oid4vci"
	"signari.dev/engine/internal/oidc"
)

func TestPARAttestationSurvivesADPoPNonceRetry(t *testing.T) {
	c := newCredentialFlow(t)
	f := c.f
	f.srv.SetRootKey(nonceRoot(t))
	f.srv.SetDPoPNonces(true)
	wallet := useAttestedClient(t, &tokenFixture{srv: f.srv, pool: f.pool, orgID: f.orgID, clientID: f.clientID, userID: f.userID})
	sender := newProofKey(t)
	att := wallet.attestation(t)
	q := c.byScope("OpenCredential")
	push := func(challenge, nonce string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/oauth2/par", strings.NewReader(q.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set(abca.HeaderAttestation, att)
		req.Header.Set(abca.HeaderPoP, wallet.pop(t, challenge, keys.NewKID()))
		req.Header.Set("DPoP", sender.proofWithNonceAt(t, nonce, f.srv.cfg.Issuer+"/oauth2/par"))
		rec := httptest.NewRecorder()
		f.srv.Routes().ServeHTTP(rec, req)
		return rec
	}
	first := wallet.fetchChallenge(t)
	retry := push(first, "")
	next, nonce := retry.Header().Get(abca.HeaderChallenge), retry.Header().Get("DPoP-Nonce")
	if retry.Code != http.StatusBadRequest || !strings.Contains(retry.Body.String(), "use_dpop_nonce") ||
		next == "" || next == first || nonce == "" || retry.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("PAR nonce response must replace the spent challenge, HTTP %d", retry.Code)
	}
	if replay := push(first, nonce); replay.Code != http.StatusUnauthorized || !strings.Contains(replay.Body.String(), abca.ErrUseChallenge) {
		t.Fatal("a DPoP nonce must not make the first attestation challenge reusable")
	}
	if rec := push(next, nonce); rec.Code != http.StatusCreated || rec.Header().Get(abca.HeaderChallenge) == "" {
		t.Fatalf("fresh proof with both values returned HTTP %d", rec.Code)
	}
}

// An attested wallet requests the scope from the issuer's metadata. The client
// instance, DPoP sender and credential holder have three different keys.
func TestAttestedWalletCollectsACertificateBackedCredential(t *testing.T) {
	attestedCredentialFlow(t, false)
}

func TestWalletSessionRefresh(t *testing.T) {
	attestedCredentialFlow(t, true)
}

func attestedCredentialFlow(t *testing.T, online bool) {
	t.Helper()
	c := newCredentialFlow(t)
	f := c.f
	if _, err := f.pool.Exec(t.Context(), `UPDATE core.clients SET grant_types=ARRAY['authorization_code','refresh_token'],
		dpop_bound_access_tokens=true, require_pkce=true, require_pushed_authorization=true WHERE client_id=$1`, f.clientID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(t.Context(), `UPDATE core.organizations SET offline_lifetime_s=3600 WHERE id=$1`, f.orgID); err != nil {
		t.Fatal(err)
	}
	f.srv.SetWalletSessionRefresh(online)
	wallet := useAttestedClient(t, &tokenFixture{srv: f.srv, pool: f.pool, orgID: f.orgID, clientID: f.clientID, userID: f.userID})
	issuer := f.srv.cfg.Issuer
	key, err := f.srv.cfg.Keys.Active(keys.ES256)
	if err != nil {
		t.Fatal(err)
	}
	path := credentialPathFor(t, key, issuer)
	chains, err := oid4vci.NewSigningChains(issuer, [][]byte{path.bundle()}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.srv.SetCredentialSigningChains(chains); err != nil {
		t.Fatal(err)
	}
	sender := newProofKey(t)
	att := wallet.attestation(t)
	challenge := wallet.fetchChallenge(t)
	post := func(endpoint string, form url.Values, status int) map[string]any {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set(abca.HeaderAttestation, att)
		req.Header.Set(abca.HeaderPoP, wallet.pop(t, challenge, keys.NewKID()))
		req.Header.Set("DPoP", sender.postProofFor(t, jose.ES256, keys.NewKID(), issuer+endpoint))
		rec := httptest.NewRecorder()
		f.srv.Routes().ServeHTTP(rec, req)
		var response map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil || rec.Code != status {
			t.Fatalf("%s HTTP %d, error %v", endpoint, rec.Code, response["error"])
		}
		next := rec.Header().Get(abca.HeaderChallenge)
		if next == "" || next == challenge {
			t.Fatalf("%s did not supply a new attestation challenge", endpoint)
		}
		challenge = next
		return response
	}
	q := c.byScope("OpenCredential")
	q.Set("scope", c.publishedScope(t, "OpenCredential"))
	q.Set("resource", issuer)
	par := post("/oauth2/par", q, http.StatusCreated)
	handle := url.Values{"client_id": {f.clientID}, "request_uri": {par["request_uri"].(string)}}
	page := c.scopePage(t, handle)
	if strings.Contains(page.Body.String(), "This wallet can renew access") != online {
		t.Fatal("consent did not describe the requested session lifetime")
	}
	code := redirected(t, c.approve(handle, page)).Get("code")
	// The hosted wallet identifies itself in the attestation alone at /token.
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {q.Get("redirect_uri")}, "code_verifier": {"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"}}
	granted := post(oidc.PathToken, form, http.StatusOK)
	if granted["token_type"] != "DPoP" || granted["scope"] != q.Get("scope") {
		t.Fatal("expected a DPoP token for the requested credential")
	}
	checkScopeDetails(t, granted, "OpenCredential")
	token := granted["access_token"].(string)
	_, nonce := wallet.postJSON(t, "/oid4vci/nonce", "", "")
	proof := c.wa.proof(t, issuer, nonce["c_nonce"].(string))
	body := `{"credential_identifier":"OpenCredential","proofs":{"jwt":[` + mustJSONString(t, proof) + `]}}`
	collect := func(k *proofKey, want int) map[string]any {
		t.Helper()
		const endpoint = "/oid4vci/credential"
		req := httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "DPoP "+token)
		req.Header.Set("DPoP", k.resourceProof(t, issuer+endpoint, token))
		rec := httptest.NewRecorder()
		f.srv.Routes().ServeHTTP(rec, req)
		if want == http.StatusUnauthorized {
			if rec.Code != want || !strings.Contains(rec.Header().Get("WWW-Authenticate"), "DPoP") {
				t.Fatalf("wrong sender key gave HTTP %d without the expected DPoP challenge", rec.Code)
			}
			return nil
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != want {
			t.Fatalf("credential HTTP %d, error %v", rec.Code, out["error"])
		}
		return out
	}
	collect(newProofKey(t), http.StatusUnauthorized)
	out := collect(sender, http.StatusOK)
	cred := out["credentials"].([]any)[0].(map[string]any)["credential"].(string)
	checkCredentialChain(t, cred, "dc+sd-jwt", &path)
	if collect(sender, http.StatusBadRequest)["error"] != "invalid_nonce" {
		t.Fatal("expected a single-use nonce")
	}
	rt, _ := granted["refresh_token"].(string)
	if !online {
		if rt != "" {
			t.Fatal("issued a refresh token without explicit session policy")
		}
		return
	}
	wire, err := json.Marshal(granted["authorization_details"])
	if err != nil || rt == "" || strings.Contains(string(wire), "signari_session_refresh") {
		t.Fatal("missing refresh token or private grant fields exposed")
	}
	var sid string
	err = f.pool.QueryRow(t.Context(), `SELECT sid FROM core.refresh_token_families WHERE client_id=$1 AND offline_not_after IS NULL`, f.clientID).Scan(&sid)
	if err != nil || sid == "" {
		t.Fatal("wallet grant can outlive the session")
	}
	refresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}
	// An incomplete request cannot spend the challenge needed on the next
	// complete request. The proof ID changes on each request.
	incomplete := httptest.NewRequest(http.MethodPost, oidc.PathToken, strings.NewReader(refresh.Encode()))
	incomplete.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	incomplete.Header.Set(abca.HeaderAttestation, att)
	incomplete.Header.Set(abca.HeaderPoP, wallet.pop(t, challenge, keys.NewKID()))
	missing := httptest.NewRecorder()
	f.srv.Routes().ServeHTTP(missing, incomplete)
	if missing.Code != http.StatusBadRequest || !strings.Contains(missing.Body.String(), "invalid_dpop_proof") ||
		missing.Header().Get(abca.HeaderChallenge) != "" {
		t.Fatal("missing DPoP did not leave the wallet challenge intact")
	}
	checkScopeDetails(t, post(oidc.PathToken, refresh, 200), "OpenCredential")
	denied := func() {
		t.Helper()
		if post(oidc.PathToken, refresh, 400)["error"] != "invalid_grant" {
			t.Fatal("wanted invalid_grant")
		}
	}
	f.srv.SetWalletSessionRefresh(false)
	denied()
	f.srv.SetWalletSessionRefresh(true)
	c.removePermission(t)
	denied()
	c.restorePermission(t)
	firstInstance := wallet.instance
	spent := challenge
	checkScopeDetails(t, post(oidc.PathToken, refresh, 200), "OpenCredential")
	wallet.instance = newABCAKey(t)
	att = wallet.attestation(t)
	// A fresh challenge cannot fix another instance's grant. This stays
	// invalid even when the second instance also sent a stale challenge.
	challenge = spent
	denied()
	denied()
	wallet.instance = firstInstance
	att = wallet.attestation(t)
	challenge = spent
	if post(oidc.PathToken, refresh, 401)["error"] != abca.ErrUseChallenge {
		t.Fatal("spent challenge accepted for the original instance")
	}
	// A pre-upgrade family cannot be claimed by presenting the first proof.
	var binding string
	if err := f.pool.QueryRow(t.Context(), `SELECT client_instance_jkt FROM core.refresh_token_families WHERE client_id=$1`, f.clientID).Scan(&binding); err != nil || binding == "" {
		t.Fatal("missing verified wallet binding")
	}
	if _, err := f.pool.Exec(t.Context(), `UPDATE core.refresh_token_families SET client_instance_jkt=NULL WHERE client_id=$1`, f.clientID); err != nil {
		t.Fatal(err)
	}
	denied()
	if _, err := f.pool.Exec(t.Context(), `UPDATE core.refresh_token_families SET client_instance_jkt=$2 WHERE client_id=$1`, f.clientID, binding); err != nil {
		t.Fatal(err)
	}
	// A new sender key is legitimate. The wallet's attested key is unchanged.
	sender = newProofKey(t)
	next := post(oidc.PathToken, refresh, 200)
	checkScopeDetails(t, next, "OpenCredential")
	if next["scope"] != q.Get("scope") || next["refresh_token"] != nil {
		t.Fatal("session renewal changed permission or replaced the instance-bound refresh token")
	}
	again := post(oidc.PathToken, refresh, 200)
	if again["refresh_token"] != nil || again["access_token"] == next["access_token"] {
		t.Fatal("a fresh proof must renew access without rotating the refresh token")
	}
	c.removePermission(t)
	denied()
	c.restorePermission(t)
	if _, err = f.pool.Exec(t.Context(), `UPDATE core.sessions SET revoked_at=now(), revocation_reason='logout' WHERE sid=$1`, sid); err != nil {
		t.Fatal(err)
	}
	denied()
}
