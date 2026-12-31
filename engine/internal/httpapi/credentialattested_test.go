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
	c := newCredentialFlow(t)
	f := c.f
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
	code := redirected(t, c.approve(handle, c.scopePage(t, handle))).Get("code")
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
}
