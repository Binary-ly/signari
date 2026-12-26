package httpapi

import (
	"compress/gzip"
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"signari.dev/engine/internal/audit"
	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/oauth"
	"signari.dev/engine/internal/oidc"
	"signari.dev/engine/internal/store"
	"signari.dev/engine/internal/tokens"
)

func TestClientCredentialsConcurrentBudget(t *testing.T) {
	f := newTokenFixture(t)
	ctx := context.Background()
	clearOfWindowEdge(t, time.Minute)

	secret, hash := newTestSecret(t)
	kRS, err := keys.Generate(keys.NewKID(), keys.RS256)
	if err != nil {
		t.Fatal(err)
	}
	kRS, err = keys.WithState(kRS, keys.StateActive)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.srv.cfg.Keys.Replace(append(append([]keys.Key(nil), f.srv.cfg.Keys.Keys()...), kRS)...); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `
		UPDATE core.clients
		   SET client_type = 'confidential',
		       client_secret_hash = $2,
		       id_token_signed_alg = 'RS256',
		       grant_types = ARRAY['authorization_code','client_credentials'],
		       scopes = ARRAY['api.read','openid']
		 WHERE client_id = $1`, f.clientID, hash); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.pool.Exec(context.Background(), `DELETE FROM core.rate_limits WHERE bucket_key = $1`,
			"org:"+f.orgID+":tokens")
	})

	h := f.srv.Routes()
	doCC := func(scope string) *httptest.ResponseRecorder {
		form := url.Values{
			"grant_type":    {"client_credentials"},
			"client_id":     {f.clientID},
			"client_secret": {secret},
		}
		if scope != "" {
			form.Set("scope", scope)
		}
		req := httptest.NewRequest(http.MethodPost, oidc.PathToken, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "127.0.0.1:41001"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Tight budget: the server enforces exact ceiling and invalid_scope charges budget.
	lim3 := 3
	if err := store.SetBudgets(ctx, f.pool, f.orgID, store.OrgBudgets{TokensPerMinute: &lim3}); err != nil {
		t.Fatal(err)
	}
	_, _ = f.pool.Exec(ctx, `DELETE FROM core.rate_limits WHERE bucket_key = $1`, "org:"+f.orgID+":tokens")

	if r := doCC("api.read"); r.Code != http.StatusOK {
		t.Fatalf("1st tight budget call: %d %s", r.Code, r.Body.String())
	}
	if r := doCC("unknown.scope"); r.Code != http.StatusBadRequest {
		t.Fatalf("invalid_scope within budget: %d %s", r.Code, r.Body.String())
	}
	if r := doCC("api.read"); r.Code != http.StatusOK {
		t.Fatalf("3rd tight budget call: %d %s", r.Code, r.Body.String())
	}
	if r := doCC("api.read"); r.Code != http.StatusTooManyRequests || r.Header().Get("Retry-After") == "" {
		t.Fatalf("4th over-budget call: code=%d ra=%q body=%s", r.Code, r.Header().Get("Retry-After"), r.Body.String())
	}
	if r := doCC("unknown.scope"); r.Code != http.StatusTooManyRequests {
		t.Fatalf("over-budget invalid_scope must return 429, got %d", r.Code)
	}

	// All workers share the same durable quota.
	lim72 := 72
	if err := store.SetBudgets(ctx, f.pool, f.orgID, store.OrgBudgets{TokensPerMinute: &lim72}); err != nil {
		t.Fatal(err)
	}
	_, _ = f.pool.Exec(ctx, `DELETE FROM core.rate_limits WHERE bucket_key = $1`, "org:"+f.orgID+":tokens")

	var ok200, rl429, other atomic.Int32
	var sampleTok string
	var tokMu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				rec := doCC("api.read")
				switch rec.Code {
				case http.StatusOK:
					ok200.Add(1)
					var body map[string]any
					if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
						t.Errorf("bad token json: %v", err)
						continue
					}
					if tok, _ := body["access_token"].(string); tok != "" {
						tokMu.Lock()
						if sampleTok == "" {
							sampleTok = tok
						}
						tokMu.Unlock()
					}
				case http.StatusTooManyRequests:
					rl429.Add(1)
				default:
					other.Add(1)
					t.Errorf("unexpected status %d: %s", rec.Code, rec.Body.String())
				}
			}
		}()
	}
	wg.Wait()
	if ok200.Load() != 72 || rl429.Load() != 28 || other.Load() != 0 {
		t.Fatalf("concurrent budget enforcement: 200=%d 429=%d other=%d, want 72/28/0",
			ok200.Load(), rl429.Load(), other.Load())
	}
	// Verify issued token cryptographically.
	claims, err := tokens.VerifyAccessTokenAny(f.srv.cfg.Keys, []string{f.srv.cfg.Issuer}, sampleTok)
	if err != nil || claims.Subject != f.clientID || claims.Scope != "api.read" {
		t.Fatalf("issued token verification failed: claims=%+v err=%v", claims, err)
	}
}

// Exercise the normal crypto.Signer interface with a transient backend
// failure. Failing the second signature also exercises a partial mint.
type unavailableSigningKey struct {
	keys.Key
	signer *transientSigner
}

func (k unavailableSigningKey) Signer() crypto.Signer { return k.signer }

type transientSigner struct {
	crypto.Signer
	calls  atomic.Int32
	failAt int32
}

func (s *transientSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if s.calls.Add(1) == s.failAt {
		return nil, errors.New("signer temporarily unavailable")
	}
	return s.Signer.Sign(random, digest, opts)
}

func TestAuthorizationCodeSigningRollbackRetryAndReplay(t *testing.T) {
	f := newSignInFixture(t)
	ctx := context.Background()
	clearSignInBucket(t, f.pool)

	if _, err := f.pool.Exec(ctx, `UPDATE core.clients SET first_party = true, scopes = ARRAY['openid','profile','email'] WHERE client_id = $1`,
		f.clientID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE core.users SET display_name = 'Fast Path User', email_verified_at = now() WHERE id = $1::uuid`,
		f.userID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.pool.Exec(context.Background(), `DELETE FROM core.revoked_jtis WHERE client_id = $1`, f.clientID)
		_, _ = f.pool.Exec(context.Background(), `DELETE FROM core.authorization_codes WHERE org_id = $1::uuid`, f.orgID)
	})

	h := f.srv.Routes()
	verifier := "verifier-fast-e2e-0123456789-abcdefghijklmnopqrstuvwxyz"
	challenge := oauth.Challenge(verifier)
	authzQ := url.Values{
		"response_type":         {"code"},
		"client_id":             {f.clientID},
		"redirect_uri":          {"https://rp.test/cb"},
		"scope":                 {"openid profile email"},
		"state":                 {"st-e2e"},
		"nonce":                 {"nonce-e2e"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}.Encode()

	// 1. GET /oauth2/authorize (unauthenticated -> login page with CSRF).
	req1 := httptest.NewRequest(http.MethodGet, oidc.PathAuthorize+"?"+authzQ, nil)
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("authorize GET: %d", rec1.Code)
	}
	var csrfCookie *http.Cookie
	for _, c := range rec1.Result().Cookies() {
		if c.Name == CSRFCookieName {
			csrfCookie = c
		}
	}
	if csrfCookie == nil {
		t.Fatal("missing CSRF cookie")
	}
	body1 := rec1.Body.String()
	const marker = `name="` + csrfFormField + `" value="`
	idx := strings.Index(body1, marker)
	if idx < 0 {
		t.Fatal("missing CSRF form field")
	}
	rest := body1[idx+len(marker):]
	csrfTok := rest[:strings.Index(rest, `"`)]

	// 2. POST /login (batched credential lookup, single HasSecondFactor, batched audit_append).
	loginForm := url.Values{
		"username":    {f.email},
		"password":    {signInTestPassword},
		"authz":       {authzQ},
		csrfFormField: {csrfTok},
	}
	req2 := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(loginForm.Encode()))
	req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req2.AddCookie(csrfCookie)
	req2.RemoteAddr = "127.0.0.1:42001"
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusSeeOther {
		t.Fatalf("POST /login: %d %s", rec2.Code, rec2.Body.String())
	}
	var sessCookie *http.Cookie
	for _, c := range rec2.Result().Cookies() {
		if c.Name == SessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil {
		t.Fatal("missing session cookie")
	}

	// Verify audit chain integrity after batched login audit append.
	vtx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	brokenAt, checked, verr := audit.Verify(ctx, vtx)
	_ = vtx.Rollback(ctx)
	if verr != nil || brokenAt != 0 || checked == 0 {
		t.Fatalf("audit.Verify after batched login: brokenAt=%d checked=%d err=%v", brokenAt, checked, verr)
	}

	// 3. GET /oauth2/authorize with session cookie (exercises IssueCodeAtomic).
	req3 := httptest.NewRequest(http.MethodGet, rec2.Header().Get("Location"), nil)
	req3.AddCookie(sessCookie)
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	code := redirected(t, rec3).Get("code")
	if code == "" {
		t.Fatalf("missing authorization code: %d %q", rec3.Code, rec3.Header().Get("Location"))
	}

	// 4. POST /oauth2/token.
	tokenForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"client_id":     {f.clientID},
		"redirect_uri":  {"https://rp.test/cb"},
		"code_verifier": {verifier},
	}
	redeem := func() (int, map[string]any) {
		r := httptest.NewRequest(http.MethodPost, oidc.PathToken, strings.NewReader(tokenForm.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var m map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &m)
		return rec.Code, m
	}
	// The code, JTI and expiry must all roll back if either signature fails.
	original := f.srv.cfg.Keys.Keys()
	if len(original) != 1 {
		t.Fatalf("expected one fixture signing key, got %d", len(original))
	}
	for _, failAt := range []int32{1, 2} {
		signer := &transientSigner{Signer: original[0].Signer(), failAt: failAt}
		if err := f.srv.cfg.Keys.Replace(unavailableSigningKey{original[0], signer}); err != nil {
			t.Fatal(err)
		}
		status, rejected := redeem()
		if status != http.StatusInternalServerError || rejected["error"] != "server_error" ||
			rejected["access_token"] != nil || rejected["id_token"] != nil || signer.calls.Load() != failAt {
			t.Fatalf("signature %d: HTTP %d, error %v, calls %d", failAt, status, rejected["error"], signer.calls.Load())
		}
		var retryable bool
		if err := f.pool.QueryRow(ctx, `SELECT consumed_at IS NULL AND access_token_jti IS NULL
			AND access_token_expires_at IS NULL FROM core.authorization_codes WHERE code_hash = $1`,
			store.HashToken(code)).Scan(&retryable); err != nil || !retryable {
			t.Fatalf("signature %d: code and token record did not roll back: %v", failAt, err)
		}
	}
	if err := f.srv.cfg.Keys.Replace(original...); err != nil {
		t.Fatal(err)
	}
	status, tokBody := redeem()
	if status != http.StatusOK {
		t.Fatalf("token redemption: %d %v", status, tokBody)
	}
	accessTok, _ := tokBody["access_token"].(string)
	idTok, _ := tokBody["id_token"].(string)
	if accessTok == "" || idTok == "" {
		t.Fatalf("missing access_token or id_token: %v", tokBody)
	}

	// 5. GET /oauth2/userinfo must succeed with expected claims.
	callUI := func(tok string) (int, map[string]any) {
		r := httptest.NewRequest(http.MethodGet, oidc.PathUserinfo, nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var m map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &m)
		return rec.Code, m
	}
	uiCode, uiBody := callUI(accessTok)
	if uiCode != http.StatusOK || uiBody["sub"] != f.userID || uiBody["email"] != f.email || uiBody["name"] != "Fast Path User" {
		t.Fatalf("userinfo before replay: code=%d body=%v", uiCode, uiBody)
	}

	// 6. Replay the SAME code -> must fail with invalid_grant AND revoke the minted access token!
	replayStatus, replayBody := redeem()
	if replayStatus != http.StatusBadRequest || replayBody["error"] != "invalid_grant" {
		t.Fatalf("code replay: status=%d body=%v, want 400 invalid_grant", replayStatus, replayBody)
	}
	if uiAfter, _ := callUI(accessTok); uiAfter != http.StatusUnauthorized {
		t.Fatalf("access token still accepted at /userinfo after code replay: status=%d, want 401", uiAfter)
	}

	// 7. Concurrent 8-way redemption race on a second fresh code (no offline_access):
	// exactly 1 wins, 7 fail, AND the winning access token is revoked by the racing replays.
	req3b := httptest.NewRequest(http.MethodGet, rec2.Header().Get("Location"), nil)
	req3b.AddCookie(sessCookie)
	rec3b := httptest.NewRecorder()
	h.ServeHTTP(rec3b, req3b)
	code2 := redirected(t, rec3b).Get("code")
	if code2 == "" {
		t.Fatal("missing second authorization code")
	}
	tokenForm.Set("code", code2)
	var wins atomic.Int32
	var winAccess string
	var mu sync.Mutex
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			st, b := redeem()
			if st == http.StatusOK {
				wins.Add(1)
				mu.Lock()
				winAccess, _ = b["access_token"].(string)
				mu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()
	if wins.Load() != 1 || winAccess == "" {
		t.Fatalf("concurrent code redemption: wins=%d, want 1", wins.Load())
	}
	if uiRace, _ := callUI(winAccess); uiRace != http.StatusUnauthorized {
		t.Fatalf("winning access token survived concurrent code replay: status=%d, want 401", uiRace)
	}
}

func TestLoginBatchedAuditFallsBackWhenEventSubscriptionEnabled(t *testing.T) {
	f := newSignInFixture(t)
	ctx := context.Background()
	clearSignInBucket(t, f.pool)

	root, err := keys.NewRootKey("test", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := store.CreateSubscription(ctx, tx, root, f.orgID, "login-sub", "https://hooks.example.test/events",
		[]string{audit.EventLoginSucceeded})
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.pool.Exec(context.Background(), `DELETE FROM core.event_deliveries WHERE subscription_id = $1::uuid`, sub.ID)
		_, _ = f.pool.Exec(context.Background(), `DELETE FROM core.event_subscriptions WHERE id = $1::uuid`, sub.ID)
	})

	audit.SetPublisher(store.AuditPublisher)
	t.Cleanup(func() { audit.SetPublisher(nil) })

	if got := f.attempt(t, f.email, signInTestPassword); !got.signedIn() {
		t.Fatalf("sign-in with active event subscription failed: %+v", got)
	}

	var deliveries int
	if err := f.pool.QueryRow(ctx, `
		SELECT count(*) FROM core.event_deliveries
		 WHERE subscription_id = $1::uuid AND event_type = $2`,
		sub.ID, audit.EventLoginSucceeded).Scan(&deliveries); err != nil {
		t.Fatal(err)
	}
	if deliveries != 1 {
		t.Fatalf("event subscription deliveries = %d, want 1 (batched audit skipped fan-out)", deliveries)
	}
}

func TestVerifyPasswordConcurrencyIsolationAndCancel(t *testing.T) {
	f := newSignInFixture(t)
	clearSignInBucket(t, f.pool)
	s := f.srv
	if cap(s.verifySlots) < 1 {
		t.Fatalf("verifySlots cap = %d, want >= 1", cap(s.verifySlots))
	}
	// Hold all verifySlots and verify a canceled context returns context.Canceled immediately.
	s.verifySlots = make(chan struct{}, 2)
	s.verifySlots <- struct{}{}
	s.verifySlots <- struct{}{}
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.verifyPassword(cctx, dummyHash, "wrong"); err != context.Canceled {
		t.Fatalf("canceled verifyPassword err = %v, want context.Canceled", err)
	}
	<-s.verifySlots
	<-s.verifySlots
	// Real verification succeeds normally through the FIFO slot gate.
	if got := f.attempt(t, f.email, signInTestPassword); !got.signedIn() {
		t.Fatalf("sign-in through verifySlots failed: %+v", got)
	}
}

func TestDiscoveryAtomicCacheAndKeyRotationRace(t *testing.T) {
	f := newTokenFixture(t)
	ctx := context.Background()
	h := f.srv.Routes()

	fetch := func(accept, inm string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, oidc.PathDiscovery, nil)
		if accept != "" {
			req.Header.Set("Accept-Encoding", accept)
		}
		if inm != "" {
			req.Header.Set("If-None-Match", inm)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	plain := fetch("", "")
	if plain.Code != http.StatusOK || plain.Header().Get("Content-Encoding") != "" {
		t.Fatalf("plain discovery: code=%d ce=%q", plain.Code, plain.Header().Get("Content-Encoding"))
	}
	plainETag := plain.Header().Get("ETag")
	if r304 := fetch("", plainETag); r304.Code != http.StatusNotModified || r304.Body.Len() != 0 {
		t.Fatalf("plain 304: code=%d len=%d", r304.Code, r304.Body.Len())
	}

	gz := fetch("gzip", "")
	if gz.Code != http.StatusOK || gz.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("gzip discovery: code=%d ce=%q", gz.Code, gz.Header().Get("Content-Encoding"))
	}
	gzETag := gz.Header().Get("ETag")
	if gzETag == plainETag {
		t.Fatalf("gzip ETag %q must differ from plain ETag %q", gzETag, plainETag)
	}
	if r304 := fetch("gzip", gzETag); r304.Code != http.StatusNotModified {
		t.Fatalf("gzip 304: code=%d", r304.Code)
	}
	gr, err := gzip.NewReader(gz.Body)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(gr)
	_ = gr.Close()
	if err != nil || string(raw) != plain.Body.String() {
		t.Fatalf("gzip decoded body mismatch (err=%v)", err)
	}

	// Concurrent reads + config_version bumps + key rotation under -race.
	kRS, err := keys.Generate(keys.NewKID(), keys.RS256)
	if err != nil {
		t.Fatal(err)
	}
	kRS, err = keys.WithState(kRS, keys.StateActive)
	if err != nil {
		t.Fatal(err)
	}
	origKeys := f.srv.cfg.Keys.Keys()

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					if id%3 == 0 {
						r := fetch("gzip", "")
						if r.Code != http.StatusOK {
							t.Errorf("concurrent gzip discovery: %d", r.Code)
						}
					} else if id%3 == 1 {
						r := fetch("", plainETag)
						if r.Code != http.StatusOK && r.Code != http.StatusNotModified {
							t.Errorf("concurrent conditional discovery: %d", r.Code)
						}
					} else {
						r := fetch("", "")
						if r.Code != http.StatusOK {
							t.Errorf("concurrent plain discovery: %d", r.Code)
						}
					}
				}
			}
		}(i)
	}

	for i := 0; i < 10; i++ {
		if _, err := f.pool.Exec(ctx, `UPDATE core.config_version SET version = version + 1, bumped_at = now()`); err != nil {
			t.Errorf("bump config_version: %v", err)
		}
		if i%2 == 0 {
			_ = f.srv.cfg.Keys.Replace(append(append([]keys.Key(nil), origKeys...), kRS)...)
		} else {
			_ = f.srv.cfg.Keys.Replace(origKeys...)
		}
	}
	_ = f.srv.cfg.Keys.Replace(append(append([]keys.Key(nil), origKeys...), kRS)...)
	close(stop)
	wg.Wait()

	// Final fetch must immediately include RS256.
	after := fetch("", "")
	var doc struct {
		Algs []string `json:"id_token_signing_alg_values_supported"`
	}
	if err := json.Unmarshal(after.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(doc.Algs, "RS256") {
		t.Fatalf("RS256 missing after rotation: %v", doc.Algs)
	}
}
