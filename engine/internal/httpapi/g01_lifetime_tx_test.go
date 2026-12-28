package httpapi

import (
	"context"
	"crypto"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/oidc"
	"signari.dev/engine/internal/store"
)

type clockAdvancingKey struct {
	keys.Key
	signer *clockAdvancingSigner
}

func (k clockAdvancingKey) Signer() crypto.Signer { return k.signer }

type clockAdvancingSigner struct {
	crypto.Signer
	onCall func(callNum int32)
	calls  atomic.Int32
}

func (s *clockAdvancingSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	n := s.calls.Add(1)
	if s.onCall != nil {
		s.onCall(n)
	}
	return s.Signer.Sign(random, digest, opts)
}

type commitClockTracer struct {
	onCommit func()
}

type commitClockKey struct{}

func (t *commitClockTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	if strings.EqualFold(strings.TrimSpace(d.SQL), "commit") {
		return context.WithValue(ctx, commitClockKey{}, true)
	}
	return ctx
}

func (t *commitClockTracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryEndData) {
	if d.Err == nil && ctx.Value(commitClockKey{}) == true && t.onCommit != nil {
		t.onCommit()
	}
}

func TestDelayedIssuanceCoherenceAcrossGrantsAndStorage(t *testing.T) {
	f := newTokenFixture(t)
	ctx := context.Background()
	secret := revocableClient(t, f)
	if _, err := f.pool.Exec(ctx, `
		UPDATE core.clients
		   SET grant_types = ARRAY['authorization_code','refresh_token','client_credentials'],
		       scopes = ARRAY['openid','profile','email','offline_access','api.read'],
		       first_party = true
		 WHERE client_id = $1`, f.clientID); err != nil {
		t.Fatal(err)
	}

	origKeys := f.srv.cfg.Keys.Keys()
	if len(origKeys) != 1 {
		t.Fatalf("expected 1 signing key, got %d", len(origKeys))
	}

	// 1. Real PostgreSQL row-lock delay before ConsumeCodeWithContext:
	// signed iat/exp, persisted access_token_expires_at, and expires_in must be
	// stamped AFTER the lock clears rather than before acquiring a DB connection.
	verifierLock := "verifier-delayed-lock-coherence-0123456789-abcdef"
	codeLock := f.issueCodeWithScopes(t, verifierLock, []string{"openid", "profile"})
	lockHash := store.HashToken(codeLock)

	lockTx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var locked bool
	if err := lockTx.QueryRow(ctx,
		`SELECT true FROM core.authorization_codes WHERE code_hash = $1 FOR UPDATE`, lockHash).
		Scan(&locked); err != nil || !locked {
		_ = lockTx.Rollback(ctx)
		t.Fatalf("locking code row: locked=%v err=%v", locked, err)
	}

	var (
		lockRespStatus int
		lockRespBody   map[string]any
		lockWG         sync.WaitGroup
	)
	lockWG.Add(1)
	go func() {
		defer lockWG.Done()
		lockRespStatus, lockRespBody = f.post(t, url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {codeLock},
			"client_id":     {f.clientID},
			"client_secret": {secret},
			"redirect_uri":  {"https://rp.test/cb"},
			"code_verifier": {verifierLock},
		})
	}()

	time.Sleep(1200 * time.Millisecond)
	releasedAt := time.Now().Truncate(time.Second)
	if err := lockTx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	lockWG.Wait()

	if lockRespStatus != http.StatusOK {
		t.Fatalf("delayed lock redemption got %d %v", lockRespStatus, lockRespBody)
	}
	atLock, _ := lockRespBody["access_token"].(string)
	expLock, iatLock := tokenTimes(t, atLock)
	if iatLock < releasedAt.Unix() {
		t.Fatalf("signed iat %d precedes lock release %d; timestamp was captured before DB work", iatLock, releasedAt.Unix())
	}
	if expLock-iatLock != 300 || int(lockRespBody["expires_in"].(float64)) != 300 {
		t.Fatalf("delayed lock lifetime mismatch: exp-iat=%d expires_in=%v", expLock-iatLock, lockRespBody["expires_in"])
	}
	claimsLock := decodeJWTPayload(t, atLock)
	var dbJTI string
	var dbExp time.Time
	if err := f.pool.QueryRow(ctx,
		`SELECT access_token_jti, access_token_expires_at FROM core.authorization_codes WHERE code_hash = $1`,
		lockHash).Scan(&dbJTI, &dbExp); err != nil {
		t.Fatal(err)
	}
	if dbJTI != asString(claimsLock["jti"]) || dbExp.Unix() != expLock {
		t.Fatalf("persisted code token mismatch: db=(%q,%d) jwt=(%q,%d)",
			dbJTI, dbExp.Unix(), asString(claimsLock["jti"]), expLock)
	}

	// Virtual clock helpers for deterministic boundary, fractional, near-expiry,
	// pre-commit rollback, and during-commit expiry tests below.
	var clkMu sync.Mutex
	curTime := time.Now().Truncate(time.Second)
	f.srv.clock = func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return curTime
	}
	t.Cleanup(func() { f.srv.clock = nil })
	setClock := func(ts time.Time) {
		clkMu.Lock()
		curTime = ts
		clkMu.Unlock()
	}
	advanceClock := func(d time.Duration) {
		clkMu.Lock()
		curTime = curTime.Add(d)
		clkMu.Unlock()
	}
	readClock := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return curTime
	}

	// 2. Deterministic delayed token hook on authorization_code:
	// hook advances virtual clock by 20s; signed iat/exp and stored expiration
	// must reflect post-hook issuance time.
	if _, err := f.pool.Exec(ctx, `
		INSERT INTO core.providers (org_id, name, hook, url, mode, timeout_ms, allowed_claims)
		VALUES ($1::uuid, 'delay-hook', 'token_issue', 'https://provider.test/delay', 'fail_closed', 2000, ARRAY['dept'])`,
		f.orgID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.pool.Exec(context.Background(),
			`DELETE FROM core.providers WHERE org_id = $1::uuid AND name = 'delay-hook'`, f.orgID)
	})
	f.srv.outboundHTTP = func(time.Duration) *http.Client {
		return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			advanceClock(20 * time.Second)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"decision":true,"claims":{"dept":"eng"}}`)),
			}, nil
		})}
	}

	tBeforeHook := readClock()
	verifierHook := "verifier-delayed-hook-coherence-0123456789-abcdef"
	codeHook := f.issueCodeWithScopes(t, verifierHook, []string{"openid", "profile"})
	stHook, bodyHook := f.post(t, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {codeHook},
		"client_id":     {f.clientID},
		"client_secret": {secret},
		"redirect_uri":  {"https://rp.test/cb"},
		"code_verifier": {verifierHook},
	})
	if stHook != http.StatusOK {
		t.Fatalf("delayed hook redemption got %d %v", stHook, bodyHook)
	}
	expHook, iatHook := tokenTimes(t, bodyHook["access_token"].(string))
	if iatHook != tBeforeHook.Add(20*time.Second).Unix() {
		t.Fatalf("hook-delayed iat=%d, want %d (post-hook)", iatHook, tBeforeHook.Add(20*time.Second).Unix())
	}
	if expHook-iatHook != 300 || int(bodyHook["expires_in"].(float64)) != 300 {
		t.Fatalf("hook-delayed lifetime mismatch: exp-iat=%d expires_in=%v", expHook-iatHook, bodyHook["expires_in"])
	}
	var dbHookExp time.Time
	if err := f.pool.QueryRow(ctx,
		`SELECT access_token_expires_at FROM core.authorization_codes WHERE code_hash = $1`,
		store.HashToken(codeHook)).Scan(&dbHookExp); err != nil {
		t.Fatal(err)
	}
	if dbHookExp.Unix() != expHook {
		t.Fatalf("hook-delayed persisted exp=%d != jwt exp=%d", dbHookExp.Unix(), expHook)
	}

	// Remove hook for deterministic signing/commit delay checks below.
	if _, err := f.pool.Exec(ctx, `DELETE FROM core.providers WHERE org_id = $1::uuid AND name = 'delay-hook'`, f.orgID); err != nil {
		t.Fatal(err)
	}
	f.srv.outboundHTTP = nil

	// 3. Deterministic sub-second boundary crossing during normal fast issuance:
	// issuedAt = T + 995ms, signing advances 10ms across second boundary to T + 1005ms.
	// Must preserve full expires_in == 300 (no flakiness on fast issuance).
	baseSec := time.Now().Truncate(time.Second)
	setClock(baseSec.Add(995 * time.Millisecond))
	delayCross10ms := &clockAdvancingSigner{
		Signer: origKeys[0].Signer(),
		onCall: func(n int32) {
			if n == 2 {
				advanceClock(10 * time.Millisecond)
			}
		},
	}
	if err := f.srv.cfg.Keys.Replace(clockAdvancingKey{origKeys[0], delayCross10ms}); err != nil {
		t.Fatal(err)
	}
	verifierCross := "verifier-subsec-cross-boundary-0123456789-abcdef"
	codeCross := f.issueCodeWithScopes(t, verifierCross, []string{"openid", "profile"})
	stCross, bodyCross := f.post(t, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {codeCross},
		"client_id":     {f.clientID},
		"client_secret": {secret},
		"redirect_uri":  {"https://rp.test/cb"},
		"code_verifier": {verifierCross},
	})
	if stCross != http.StatusOK || int(bodyCross["expires_in"].(float64)) != 300 {
		t.Fatalf("fast sub-second boundary crossing got status=%d expires_in=%v, want 200/300", stCross, bodyCross["expires_in"])
	}

	// 4. Deterministic fractional delayed issuance crossing a second boundary:
	// issuedAt = T + 600ms -> exp = T + 300.000s; signing advances 12.5s -> now = T + 13.100s
	// -> remaining = 286.900s -> conservative floor expires_in MUST be 286 (never overstating).
	baseSec = time.Now().Truncate(time.Second)
	setClock(baseSec.Add(600 * time.Millisecond))
	delayFrac := &clockAdvancingSigner{
		Signer: origKeys[0].Signer(),
		onCall: func(n int32) {
			if n == 2 {
				advanceClock(12500 * time.Millisecond)
			}
		},
	}
	if err := f.srv.cfg.Keys.Replace(clockAdvancingKey{origKeys[0], delayFrac}); err != nil {
		t.Fatal(err)
	}
	verifierFrac := "verifier-fractional-delay-floor-0123456789-abcd"
	codeFrac := f.issueCodeWithScopes(t, verifierFrac, []string{"openid", "profile"})
	stFrac, bodyFrac := f.post(t, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {codeFrac},
		"client_id":     {f.clientID},
		"client_secret": {secret},
		"redirect_uri":  {"https://rp.test/cb"},
		"code_verifier": {verifierFrac},
	})
	if stFrac != http.StatusOK {
		t.Fatalf("fractional delayed signing got %d %v", stFrac, bodyFrac)
	}
	expFrac, iatFrac := tokenTimes(t, bodyFrac["access_token"].(string))
	if iatFrac != baseSec.Unix() || expFrac != baseSec.Add(300*time.Second).Unix() {
		t.Fatalf("fractional delay claims: iat=%d exp=%d want=(%d,%d)",
			iatFrac, expFrac, baseSec.Unix(), baseSec.Add(300*time.Second).Unix())
	}
	if gotIn := int(bodyFrac["expires_in"].(float64)); gotIn != 286 {
		t.Fatalf("fractional delay (remaining=286.9s) expires_in=%d, want 286", gotIn)
	}
	var dbFracExp time.Time
	if err := f.pool.QueryRow(ctx,
		`SELECT access_token_expires_at FROM core.authorization_codes WHERE code_hash = $1`,
		store.HashToken(codeFrac)).Scan(&dbFracExp); err != nil {
		t.Fatal(err)
	}
	if dbFracExp.Unix() != expFrac {
		t.Fatalf("fractional delay persisted exp=%d != jwt exp=%d", dbFracExp.Unix(), expFrac)
	}

	// 5. Deterministic near-expiry (>= 1s left: 1.5s remaining -> expires_in=1)
	// vs <1s left BEFORE tx.Commit (0.6s remaining -> MUST refuse & roll back BEFORE commit!).
	baseSec = time.Now().Truncate(time.Second)
	setClock(baseSec)
	delay1500Left := &clockAdvancingSigner{
		Signer: origKeys[0].Signer(),
		onCall: func(n int32) {
			if n == 2 {
				advanceClock(298500 * time.Millisecond)
			}
		},
	}
	if err := f.srv.cfg.Keys.Replace(clockAdvancingKey{origKeys[0], delay1500Left}); err != nil {
		t.Fatal(err)
	}
	verifierNearOK := "verifier-near-expiry-1500ms-left-0123456789-ab"
	codeNearOK := f.issueCodeWithScopes(t, verifierNearOK, []string{"openid", "profile"})
	stNearOK, bodyNearOK := f.post(t, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {codeNearOK},
		"client_id":     {f.clientID},
		"client_secret": {secret},
		"redirect_uri":  {"https://rp.test/cb"},
		"code_verifier": {verifierNearOK},
	})
	if stNearOK != http.StatusOK || int(bodyNearOK["expires_in"].(float64)) != 1 {
		t.Fatalf("1.5s remaining got status=%d expires_in=%v, want 200/1", stNearOK, bodyNearOK["expires_in"])
	}

	// Now 0.6s left (< 1s) BEFORE tx.Commit: MUST refuse 500 and roll back BEFORE commit!
	baseSec = time.Now().Truncate(time.Second)
	setClock(baseSec)
	delay600msLeft := &clockAdvancingSigner{
		Signer: origKeys[0].Signer(),
		onCall: func(n int32) {
			if n == 2 {
				advanceClock(299400 * time.Millisecond)
			}
		},
	}
	if err := f.srv.cfg.Keys.Replace(clockAdvancingKey{origKeys[0], delay600msLeft}); err != nil {
		t.Fatal(err)
	}
	verifierSub1s := "verifier-sub-1s-precommit-rollback-0123456789ab"
	codeSub1s := f.issueCodeWithScopes(t, verifierSub1s, []string{"openid", "profile"})
	stSub1s, bodySub1s := f.post(t, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {codeSub1s},
		"client_id":     {f.clientID},
		"client_secret": {secret},
		"redirect_uri":  {"https://rp.test/cb"},
		"code_verifier": {verifierSub1s},
	})
	if stSub1s != http.StatusInternalServerError || bodySub1s["access_token"] != nil || bodySub1s["id_token"] != nil {
		t.Fatalf("<1s left before commit must fail 500 without tokens: status=%d body=%v", stSub1s, bodySub1s)
	}
	var sub1sRetryable bool
	if err := f.pool.QueryRow(ctx, `
		SELECT consumed_at IS NULL AND access_token_jti IS NULL AND access_token_expires_at IS NULL
		  FROM core.authorization_codes WHERE code_hash = $1`,
		store.HashToken(codeSub1s)).Scan(&sub1sRetryable); err != nil || !sub1sRetryable {
		t.Fatalf("<1s pre-commit refusal did not roll back code state: retryable=%v err=%v", sub1sRetryable, err)
	}

	// Restore normal key & clock -> retry of exact same code succeeds!
	if err := f.srv.cfg.Keys.Replace(origKeys...); err != nil {
		t.Fatal(err)
	}
	setClock(time.Now().Truncate(time.Second))
	stSub1sRetry, bodySub1sRetry := f.post(t, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {codeSub1s},
		"client_id":     {f.clientID},
		"client_secret": {secret},
		"redirect_uri":  {"https://rp.test/cb"},
		"code_verifier": {verifierSub1s},
	})
	if stSub1sRetry != http.StatusOK || asString(bodySub1sRetry["access_token"]) == "" || int(bodySub1sRetry["expires_in"].(float64)) != 300 {
		t.Fatalf("retry after <1s pre-commit rollback failed: status=%d body=%v", stSub1sRetry, bodySub1sRetry)
	}

	// 6. Deterministic non-positive remaining (305s delay > 300s TTL) BEFORE commit on
	// authorization_code, client_credentials, and refresh_token.
	setClock(time.Now().Truncate(time.Second))
	delay305 := &clockAdvancingSigner{
		Signer: origKeys[0].Signer(),
		onCall: func(n int32) {
			if n == 2 {
				advanceClock(305 * time.Second)
			}
		},
	}
	if err := f.srv.cfg.Keys.Replace(clockAdvancingKey{origKeys[0], delay305}); err != nil {
		t.Fatal(err)
	}
	verifierStale := "verifier-stale-refusal-rollback-0123456789-abcd"
	codeStale := f.issueCodeWithScopes(t, verifierStale, []string{"openid", "profile"})
	stStale, bodyStale := f.post(t, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {codeStale},
		"client_id":     {f.clientID},
		"client_secret": {secret},
		"redirect_uri":  {"https://rp.test/cb"},
		"code_verifier": {verifierStale},
	})
	if stStale != http.StatusInternalServerError || bodyStale["access_token"] != nil || bodyStale["id_token"] != nil {
		t.Fatalf("stale code exchange must fail 500 without tokens: status=%d body=%v", stStale, bodyStale)
	}
	var retryable bool
	if err := f.pool.QueryRow(ctx, `
		SELECT consumed_at IS NULL AND access_token_jti IS NULL AND access_token_expires_at IS NULL
		  FROM core.authorization_codes WHERE code_hash = $1`,
		store.HashToken(codeStale)).Scan(&retryable); err != nil || !retryable {
		t.Fatalf("stale refusal did not roll back code state: retryable=%v err=%v", retryable, err)
	}

	// Delayed client_credentials: 15s -> 285; 299.5s (<1s left) -> 500; 305s -> 500.
	for _, tc := range []struct {
		name   string
		delay  time.Duration
		wantSt int
		wantIn int
	}{
		{"15s", 15 * time.Second, http.StatusOK, 285},
		{"299.5s_sub1s", 299500 * time.Millisecond, http.StatusInternalServerError, 0},
		{"305s_expired", 305 * time.Second, http.StatusInternalServerError, 0},
	} {
		setClock(time.Now().Truncate(time.Second))
		d := tc.delay
		ccDelay := &clockAdvancingSigner{
			Signer: origKeys[0].Signer(),
			onCall: func(int32) { advanceClock(d) },
		}
		if err := f.srv.cfg.Keys.Replace(clockAdvancingKey{origKeys[0], ccDelay}); err != nil {
			t.Fatal(err)
		}
		st, body := f.post(t, url.Values{
			"grant_type":    {"client_credentials"},
			"client_id":     {f.clientID},
			"client_secret": {secret},
			"scope":         {"api.read"},
		})
		if st != tc.wantSt {
			t.Fatalf("client_credentials %s got status=%d body=%v, want %d", tc.name, st, body, tc.wantSt)
		}
		if tc.wantSt == http.StatusOK {
			if int(body["expires_in"].(float64)) != tc.wantIn {
				t.Fatalf("client_credentials %s expires_in=%v, want %d", tc.name, body["expires_in"], tc.wantIn)
			}
		} else if body["access_token"] != nil {
			t.Fatalf("client_credentials %s emitted token on refusal: %v", tc.name, body)
		}
	}

	// Delayed refresh_token: 299.4s (<1s left before commit) -> 500 & rolled back (RT stays usable);
	// then 15s delay -> 200 with expires_in=285.
	if err := f.srv.cfg.Keys.Replace(origKeys...); err != nil {
		t.Fatal(err)
	}
	setClock(time.Now().Truncate(time.Second))
	rt := f.firstRefreshTokenWithSecret(t, secret)

	delayRTSub1s := &clockAdvancingSigner{
		Signer: origKeys[0].Signer(),
		onCall: func(n int32) {
			if n == 2 {
				advanceClock(299400 * time.Millisecond)
			}
		},
	}
	if err := f.srv.cfg.Keys.Replace(clockAdvancingKey{origKeys[0], delayRTSub1s}); err != nil {
		t.Fatal(err)
	}
	stRTSub1s, bodyRTSub1s := f.post(t, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {rt},
		"client_id":     {f.clientID},
		"client_secret": {secret},
	})
	if stRTSub1s != http.StatusInternalServerError || bodyRTSub1s["access_token"] != nil || bodyRTSub1s["refresh_token"] != nil {
		t.Fatalf("<1s refresh before commit must fail 500 without tokens: status=%d body=%v", stRTSub1s, bodyRTSub1s)
	}

	delayRT15 := &clockAdvancingSigner{
		Signer: origKeys[0].Signer(),
		onCall: func(n int32) {
			if n == 2 {
				advanceClock(15 * time.Second)
			}
		},
	}
	if err := f.srv.cfg.Keys.Replace(clockAdvancingKey{origKeys[0], delayRT15}); err != nil {
		t.Fatal(err)
	}
	setClock(time.Now().Truncate(time.Second))
	stRT15, bodyRT15 := f.post(t, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {rt},
		"client_id":     {f.clientID},
		"client_secret": {secret},
	})
	if stRT15 != http.StatusOK || int(bodyRT15["expires_in"].(float64)) != 285 {
		t.Fatalf("retry 15s delayed refresh got status=%d expires_in=%v, want 200/285", stRT15, bodyRT15["expires_in"])
	}

	// 7. Deterministic expiry DURING a successful COMMIT:
	// Pre-commit check passes (300s left), COMMIT succeeds in PostgreSQL, then
	// virtual clock advances +305s as COMMIT completes. A committed transaction
	// CANNOT be rolled back; the handler MUST fail closed with 500 and zero tokens,
	// leaving the code committed (consumed_at IS NOT NULL) so any replay revokes
	// the recorded JTI.
	if err := f.srv.cfg.Keys.Replace(origKeys...); err != nil {
		t.Fatal(err)
	}
	cfgCommit, err := pgxpool.ParseConfig(os.Getenv("SIGNARI_TEST_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	cfgCommit.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, "SET ROLE signari_maintenance")
		return err
	}
	var armed, fired atomic.Bool
	cfgCommit.ConnConfig.Tracer = &commitClockTracer{
		onCommit: func() {
			if armed.CompareAndSwap(true, false) {
				fired.Store(true)
				advanceClock(305 * time.Second)
			}
		},
	}
	tracedPool, err := pgxpool.NewWithConfig(ctx, cfgCommit)
	if err != nil {
		t.Fatal(err)
	}
	defer tracedPool.Close()

	origDB := f.srv.db
	f.srv.db = tracedPool
	defer func() { f.srv.db = origDB }()

	setClock(time.Now().Truncate(time.Second))
	verifierPostCommit := "verifier-expiry-during-commit-failclosed-012345"
	codePostCommit := f.issueCodeWithScopes(t, verifierPostCommit, []string{"openid", "profile"})
	postCommitHash := store.HashToken(codePostCommit)
	armed.Store(true)

	stPostCommit, bodyPostCommit := f.post(t, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {codePostCommit},
		"client_id":     {f.clientID},
		"client_secret": {secret},
		"redirect_uri":  {"https://rp.test/cb"},
		"code_verifier": {verifierPostCommit},
	})
	if !fired.Load() {
		t.Fatal("commitClockTracer did not observe COMMIT")
	}
	if stPostCommit != http.StatusInternalServerError || bodyPostCommit["access_token"] != nil || bodyPostCommit["id_token"] != nil {
		t.Fatalf("expiry during successful COMMIT must fail closed 500 with zero tokens: status=%d body=%v",
			stPostCommit, bodyPostCommit)
	}
	// Verify honestly that COMMIT persisted (cannot be rolled back) and recorded the JTI.
	var committedJTI string
	var consumedPresent bool
	if err := f.pool.QueryRow(ctx, `
		SELECT consumed_at IS NOT NULL, COALESCE(access_token_jti, '')
		  FROM core.authorization_codes WHERE code_hash = $1`, postCommitHash).
		Scan(&consumedPresent, &committedJTI); err != nil || !consumedPresent || committedJTI == "" {
		t.Fatalf("expected committed code state after post-commit expiry: consumed=%v jti=%q err=%v",
			consumedPresent, committedJTI, err)
	}
	// Replaying the committed code must return 400 invalid_grant and revoke the recorded JTI.
	setClock(time.Now().Truncate(time.Second))
	stRep, bodyRep := f.post(t, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {codePostCommit},
		"client_id":     {f.clientID},
		"client_secret": {secret},
		"redirect_uri":  {"https://rp.test/cb"},
		"code_verifier": {verifierPostCommit},
	})
	if stRep != http.StatusBadRequest || bodyRep["error"] != "invalid_grant" {
		t.Fatalf("replay of post-commit-expired code got %d %v, want 400 invalid_grant", stRep, bodyRep)
	}
	var jtiRevoked bool
	if err := f.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM core.revoked_jtis WHERE jti = $1)`, committedJTI).
		Scan(&jtiRevoked); err != nil || !jtiRevoked {
		t.Fatalf("replay did not revoke recorded JTI %q: revoked=%v err=%v", committedJTI, jtiRevoked, err)
	}
}

func TestStandardTxAbortedCommitAndNestedSavepointSemantics(t *testing.T) {
	f := newTokenFixture(t)
	ctx := context.Background()
	secret := revocableClient(t, f)
	if _, err := f.pool.Exec(ctx, `
		UPDATE core.clients
		   SET scopes = ARRAY['openid','profile','email'],
		       first_party = true
		 WHERE client_id = $1`, f.clientID); err != nil {
		t.Fatal(err)
	}

	// 1. Real aborted PostgreSQL transaction COMMIT MUST return pgx.ErrTxCommitRollback
	// (never nil when PG answers CommandTag "ROLLBACK") and safely release the pool conn.
	cfg1, err := pgxpool.ParseConfig(os.Getenv("SIGNARI_TEST_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	cfg1.MaxConns = 1
	onePool, err := pgxpool.NewWithConfig(ctx, cfg1)
	if err != nil {
		t.Fatal(err)
	}
	defer onePool.Close()

	abortedTx, err := onePool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, qerr := abortedTx.Exec(ctx, `SELECT 1 / 0`); qerr == nil {
		_ = abortedTx.Rollback(ctx)
		t.Fatal("expected division by zero to abort transaction")
	}
	if cerr := abortedTx.Commit(ctx); !errors.Is(cerr, pgx.ErrTxCommitRollback) {
		t.Fatalf("aborted tx Commit err = %v, want pgx.ErrTxCommitRollback", cerr)
	}
	var probe int
	if err := onePool.QueryRow(ctx, `SELECT 42`).Scan(&probe); err != nil || probe != 42 {
		t.Fatalf("1-conn pool unhealthy after aborted tx Commit: probe=%d err=%v", probe, err)
	}

	// 2. Nested savepoint transaction semantics on standard pgx.Tx:
	// rolling back a failed nested tx leaves the outer tx intact and committable.
	outerTx, err := onePool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	nestedTx, err := outerTx.Begin(ctx)
	if err != nil {
		_ = outerTx.Rollback(ctx)
		t.Fatalf("nested Begin failed: %v", err)
	}
	if _, qerr := nestedTx.Exec(ctx, `SELECT 1 / 0`); qerr == nil {
		_ = outerTx.Rollback(ctx)
		t.Fatal("expected nested failure")
	}
	if err := nestedTx.Rollback(ctx); err != nil {
		_ = outerTx.Rollback(ctx)
		t.Fatalf("nested Rollback failed: %v", err)
	}
	var afterNested int
	if err := outerTx.QueryRow(ctx, `SELECT 7`).Scan(&afterNested); err != nil || afterNested != 7 {
		_ = outerTx.Rollback(ctx)
		t.Fatalf("outer tx unusable after nested rollback: val=%d err=%v", afterNested, err)
	}
	if err := outerTx.Commit(ctx); err != nil {
		t.Fatalf("outer tx Commit failed after nested rollback: %v", err)
	}

	// 3. End-to-end COMMIT-time failure on /oauth2/token using a real PostgreSQL
	// DEFERRABLE INITIALLY DEFERRED constraint trigger scoped strictly to this test's
	// code_hash: ConsumeCode + SignAccessToken + overlapped RecordCodeToken + SignIDToken
	// all succeed, then COMMIT fails -> HTTP 500, zero tokens emitted, code rolled back
	// and retryable once the trigger is removed, then replay revokes the minted token.
	verifier := "verifier-deferred-commit-fail-0123456789-abcdef"
	code := f.issueCodeWithScopes(t, verifier, []string{"openid", "profile", "email"})
	codeHash := store.HashToken(code)
	hashHex := hex.EncodeToString(codeHash)
	identSuffix := hashHex[:16]
	fnName := "core.test_abort_commit_" + identSuffix
	trgName := "test_abort_commit_trg_" + identSuffix

	owner, err := pgx.Connect(ctx, os.Getenv("SIGNARI_TEST_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = owner.Exec(cctx, fmt.Sprintf(`DROP TRIGGER IF EXISTS %s ON core.authorization_codes`, trgName))
		_, _ = owner.Exec(cctx, fmt.Sprintf(`DROP FUNCTION IF EXISTS %s()`, fnName))
		_ = owner.Close(cctx)
	}()

	if _, err := owner.Exec(ctx, fmt.Sprintf(`
		CREATE OR REPLACE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF NEW.code_hash = decode('%s', 'hex') AND NEW.access_token_jti IS NOT NULL THEN
				RAISE EXCEPTION 'simulated deferred commit failure' USING ERRCODE = '23514';
			END IF;
			RETURN NEW;
		END;
		$$`, fnName, hashHex)); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, fmt.Sprintf(`
		CREATE CONSTRAINT TRIGGER %s
		AFTER UPDATE ON core.authorization_codes
		DEFERRABLE INITIALLY DEFERRED
		FOR EACH ROW EXECUTE FUNCTION %s()`, trgName, fnName)); err != nil {
		t.Fatal(err)
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"client_id":     {f.clientID},
		"client_secret": {secret},
		"redirect_uri":  {"https://rp.test/cb"},
		"code_verifier": {verifier},
	}
	stFail, bodyFail := f.post(t, form)
	if stFail != http.StatusInternalServerError || bodyFail["access_token"] != nil || bodyFail["id_token"] != nil {
		t.Fatalf("commit-time failure must emit 500 and zero tokens: status=%d body=%v", stFail, bodyFail)
	}
	var rolledBack bool
	if err := f.pool.QueryRow(ctx, `
		SELECT consumed_at IS NULL AND access_token_jti IS NULL AND access_token_expires_at IS NULL
		  FROM core.authorization_codes WHERE code_hash = $1`, codeHash).Scan(&rolledBack); err != nil || !rolledBack {
		t.Fatalf("commit-time failure left code dirty: rolledBack=%v err=%v", rolledBack, err)
	}

	if _, err := owner.Exec(ctx, fmt.Sprintf(`DROP TRIGGER %s ON core.authorization_codes`, trgName)); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, fmt.Sprintf(`DROP FUNCTION %s()`, fnName)); err != nil {
		t.Fatal(err)
	}

	stOK, bodyOK := f.post(t, form)
	if stOK != http.StatusOK {
		t.Fatalf("retry after commit failure got %d %v", stOK, bodyOK)
	}
	at, _ := bodyOK["access_token"].(string)
	if at == "" || asString(bodyOK["id_token"]) == "" {
		t.Fatalf("missing tokens on retry: %v", bodyOK)
	}

	h := f.srv.Routes()
	callUI := func() int {
		req := httptest.NewRequest(http.MethodGet, oidc.PathUserinfo, nil)
		req.Header.Set("Authorization", "Bearer "+at)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if codeUI := callUI(); codeUI != http.StatusOK {
		t.Fatalf("userinfo before replay got %d, want 200", codeUI)
	}
	stRep, bodyRep := f.post(t, form)
	if stRep != http.StatusBadRequest || bodyRep["error"] != "invalid_grant" {
		t.Fatalf("code replay got %d %v, want 400 invalid_grant", stRep, bodyRep)
	}
	if codeUI := callUI(); codeUI != http.StatusUnauthorized {
		t.Fatalf("userinfo after code replay got %d, want 401", codeUI)
	}

	// 4. Bad PKCE consumes the code and leaves access_token_jti/expires_at NULL.
	verifierBad := "verifier-bad-pkce-stdtx-check-0123456789-abcdef"
	codeBad := f.issueCodeWithScopes(t, verifierBad, []string{"openid", "profile"})
	stBad, _ := f.post(t, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {codeBad},
		"client_id":     {f.clientID},
		"client_secret": {secret},
		"redirect_uri":  {"https://rp.test/cb"},
		"code_verifier": {"wrong-verifier-does-not-match-0123456789-abcdef"},
	})
	if stBad != http.StatusBadRequest {
		t.Fatalf("bad PKCE got %d, want 400", stBad)
	}
	var consumedOK, tokenNull bool
	if err := f.pool.QueryRow(ctx, `
		SELECT consumed_at IS NOT NULL, access_token_jti IS NULL AND access_token_expires_at IS NULL
		  FROM core.authorization_codes WHERE code_hash = $1`,
		store.HashToken(codeBad)).Scan(&consumedOK, &tokenNull); err != nil || !consumedOK || !tokenNull {
		t.Fatalf("bad PKCE state: consumed=%v tokenNull=%v err=%v", consumedOK, tokenNull, err)
	}
}
