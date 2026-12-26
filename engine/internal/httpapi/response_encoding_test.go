package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/oidc"
	"signari.dev/engine/internal/ratelimit"
	"signari.dev/engine/internal/store"
)

func TestIfNoneMatchRFC9110EdgeCases(t *testing.T) {
	const etag = `"abc123"`
	cases := []struct {
		name string
		hdrs []string
		want bool
	}{
		{"empty", nil, false},
		{"exact", []string{`"abc123"`}, true},
		{"weak validator", []string{`W/"abc123"`}, true},
		{"wildcard", []string{`*`}, true},
		{"wildcard with spaces", []string{` * `}, true},
		{"list second match", []string{`"other", "abc123", "third"`}, true},
		{"list weak match", []string{`"other", W/"abc123"`}, true},
		{"multiple header lines", []string{`"first"`, `"abc123"`}, true},
		{"gzip tag mismatch", []string{`"abc123-gzip"`}, false},
		{"malformed leading junk", []string{`junk"abc123"`}, false},
		{"malformed trailing junk", []string{`"abc123"junk`}, false},
		{"unclosed quote", []string{`"abc123`}, false},
		{"substring inside other tag", []string{`"xxabc123yy"`}, false},
		{"malformed wildcard", []string{`*abc`}, false},
	}
	for _, tc := range cases {
		if got := ifNoneMatch(tc.hdrs, etag); got != tc.want {
			t.Errorf("%s (%q): got %v, want %v", tc.name, tc.hdrs, got, tc.want)
		}
	}
}

func TestJWKSVersionRotationConditionalAndRateLimitRace(t *testing.T) {
	makeKey := func(alg keys.Algorithm, st keys.State) keys.Key {
		t.Helper()
		k, err := keys.Generate(keys.NewKID(), alg)
		if err != nil {
			t.Fatal(err)
		}
		ks, err := keys.WithState(k, st)
		if err != nil {
			t.Fatal(err)
		}
		return ks
	}
	k1 := makeKey(keys.ES256, keys.StateActive)
	k2 := makeKey(keys.RS256, keys.StateActive)
	k3 := makeKey(keys.RS256, keys.StatePassive)
	set, err := keys.NewSet(k1, k2, k3)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		cfg:  oidc.Config{Issuer: "https://jwks.test", Keys: set},
		log:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		jwks: ratelimit.New(0, 2),
	}

	req := func(accept, inm string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/oauth2/jwks", nil)
		if accept != "" {
			r.Header.Set("Accept-Encoding", accept)
		}
		if inm != "" {
			r.Header.Set("If-None-Match", inm)
		}
		rec := httptest.NewRecorder()
		srv.handleJWKS(rec, r)
		return rec
	}

	// 1st fetch: plain 200 (consumes token 1 of 2).
	r1 := req("", "")
	if r1.Code != http.StatusOK || !json.Valid(r1.Body.Bytes()) {
		t.Fatalf("r1: code=%d", r1.Code)
	}
	plainETag := r1.Header().Get("ETag")
	if plainETag == "" {
		t.Fatal("missing ETag")
	}

	// Conditional 304 must NOT consume rate-limit tokens.
	for i := 0; i < 10; i++ {
		r304 := req("", plainETag)
		if r304.Code != http.StatusNotModified || r304.Body.Len() != 0 {
			t.Fatalf("304 check %d: code=%d len=%d", i, r304.Code, r304.Body.Len())
		}
	}
	// Malformed If-None-Match must NOT return 304 (consumes token 2 of 2).
	rBad := req("", `junk`+plainETag)
	if rBad.Code != http.StatusOK {
		t.Fatalf("malformed If-None-Match returned %d, want 200", rBad.Code)
	}
	// Bucket is now empty: 3rd uncached fetch with Accept-Encoding: gzip must return
	// uncompressed JSON 429 with Retry-After: 1.
	r429 := req("gzip", "")
	if r429.Code != http.StatusTooManyRequests || r429.Header().Get("Content-Encoding") != "" ||
		r429.Header().Get("Retry-After") != "1" || !strings.Contains(r429.Body.String(), "rate_limited") {
		t.Fatalf("429 mismatch: code=%d ce=%q ra=%q body=%q",
			r429.Code, r429.Header().Get("Content-Encoding"), r429.Header().Get("Retry-After"), r429.Body.String())
	}

	// Rotate key set with fresh bucket: old ETag must immediately return 200 with new ETag.
	srv.jwks = ratelimit.New(5000, 10000)
	k4 := makeKey(keys.ES256, keys.StateNext)
	if err := set.Replace(k1, k2, k3, k4); err != nil {
		t.Fatal(err)
	}
	rRot := req("", plainETag)
	if rRot.Code != http.StatusOK {
		t.Fatalf("post-rotation request with old ETag returned %d, want 200", rRot.Code)
	}
	newETag := rRot.Header().Get("ETag")
	if newETag == plainETag || !strings.Contains(rRot.Body.String(), k4.KID()) {
		t.Fatalf("rotation not immediately visible: old=%s new=%s", plainETag, newETag)
	}

	// Concurrent 200/304 + Replace under -race.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					if id%2 == 0 {
						_ = req("gzip", "")
					} else {
						_ = req("", newETag)
					}
				}
			}
		}(i)
	}
	for i := 0; i < 30; i++ {
		if i%2 == 0 {
			_ = set.Replace(k1, k2, k3)
		} else {
			_ = set.Replace(k1, k2, k3, k4)
		}
	}
	close(stop)
	wg.Wait()
}

func TestClientAuthCombinerLinearizabilityAndImmediateDisablement(t *testing.T) {
	f := newTokenFixture(t)
	ctx := context.Background()
	secret, hash := newTestSecret(t)
	if _, err := f.pool.Exec(ctx, `
		UPDATE core.clients
		   SET client_type = 'confidential',
		       client_secret_hash = $2,
		       grant_types = ARRAY['authorization_code','refresh_token','client_credentials'],
		       scopes = ARRAY['profile']
		 WHERE client_id = $1`, f.clientID, hash); err != nil {
		t.Fatal(err)
	}
	// Raise org token budget for the concurrency burst.
	high := store.MaxOrgBudget
	if err := store.SetBudgets(ctx, f.pool, f.orgID, store.OrgBudgets{TokensPerMinute: &high}); err != nil {
		t.Fatal(err)
	}

	h := f.srv.Routes()
	doCC := func(sec string) int {
		form := url.Values{
			"grant_type":    {"client_credentials"},
			"client_id":     {f.clientID},
			"client_secret": {sec},
			"scope":         {"profile"},
		}
		req := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	// 32 concurrent valid requests must all succeed cleanly under -race.
	var okCount atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 4; j++ {
				if doCC(secret) == http.StatusOK {
					okCount.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if okCount.Load() != 128 {
		t.Fatalf("concurrent client_credentials: %d/128 succeeded", okCount.Load())
	}

	// Disabling the client must refuse the VERY NEXT request (ADR-007 linearizability).
	if _, err := f.pool.Exec(ctx, `UPDATE core.clients SET enabled = false WHERE client_id = $1`, f.clientID); err != nil {
		t.Fatal(err)
	}
	if code := doCC(secret); code != http.StatusUnauthorized {
		t.Fatalf("disabled client immediately after concurrent burst returned %d, want 401", code)
	}

	// Re-enable and suspend org: must also refuse immediately.
	if _, err := f.pool.Exec(ctx, `UPDATE core.clients SET enabled = true WHERE client_id = $1`, f.clientID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE core.organizations SET status = 'suspended' WHERE id = $1::uuid`, f.orgID); err != nil {
		t.Fatal(err)
	}
	if code := doCC(secret); code != http.StatusUnauthorized {
		t.Fatalf("suspended org client returned %d, want 401", code)
	}
}

func TestSignInBudgetCombinedAndDeferredThrottleClear(t *testing.T) {
	f := newSignInFixture(t)
	ctx := context.Background()
	clearSignInBucket(t, f.pool)

	// Configure a tight sign-in budget of 2/min and verify exact enforcement.
	lim := 2
	if err := store.SetBudgets(ctx, f.pool, f.orgID, store.OrgBudgets{SignInsPerMinute: &lim}); err != nil {
		t.Fatal(err)
	}
	// Reset any existing budget row for this org so the test starts at 0.
	_, _ = f.pool.Exec(ctx, `DELETE FROM core.rate_limits WHERE bucket_key = $1`, "org:"+f.orgID+":signins")

	// 1st attempt: wrong password (consumes 1 of 2 sign-in budget + increments failed_attempts to 1).
	if got := f.attempt(t, f.email, "wrong-password-1"); got.signedIn() {
		t.Fatal("wrong password succeeded")
	}
	var fails int
	if err := f.pool.QueryRow(ctx, `SELECT failed_attempts FROM core.password_credentials WHERE user_id = $1::uuid`, f.userID).Scan(&fails); err != nil {
		t.Fatal(err)
	}
	if fails != 1 {
		t.Fatalf("failed_attempts after wrong password = %d, want 1", fails)
	}

	// 2nd attempt: right password (consumes 2 of 2 sign-in budget + deferred ClearLoginThrottle commits in tx).
	if got := f.attempt(t, f.email, signInTestPassword); !got.signedIn() {
		t.Fatalf("valid password failed: %+v", got)
	}
	if err := f.pool.QueryRow(ctx, `SELECT failed_attempts FROM core.password_credentials WHERE user_id = $1::uuid`, f.userID).Scan(&fails); err != nil {
		t.Fatal(err)
	}
	if fails != 0 {
		t.Fatalf("failed_attempts not cleared on valid password: got %d", fails)
	}

	// 3rd attempt in same minute must be refused with 429 by combined BudgetSignIns.
	got3 := f.attempt(t, f.email, signInTestPassword)
	if got3.status != http.StatusTooManyRequests {
		t.Fatalf("3rd sign-in over budget 2/min returned %d, want 429", got3.status)
	}

	// Verify deferred throttle clear STILL clears failed_attempts when completeSignIn rolls back
	// (e.g., pending user status).
	high := store.MaxOrgBudget
	if err := store.SetBudgets(ctx, f.pool, f.orgID, store.OrgBudgets{SignInsPerMinute: &high}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE core.password_credentials SET failed_attempts = 2, last_failure_at = now() WHERE user_id = $1::uuid`, f.userID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE core.users SET status = 'pending' WHERE id = $1::uuid`, f.userID); err != nil {
		t.Fatal(err)
	}
	gotPending := f.attempt(t, f.email, signInTestPassword)
	if gotPending.signedIn() {
		t.Fatal("pending user should not sign in")
	}
	if err := f.pool.QueryRow(ctx, `SELECT failed_attempts FROM core.password_credentials WHERE user_id = $1::uuid`, f.userID).Scan(&fails); err != nil {
		t.Fatal(err)
	}
	if fails != 0 {
		t.Fatalf("deferred throttle clear missed rollback path: failed_attempts=%d, want 0", fails)
	}
}

func TestNewDeviceShortCircuitEquivalence(t *testing.T) {
	f := newSignInFixture(t)
	ctx := context.Background()
	uaChrome := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"
	uaFirefox := "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0"

	// Insert one historical Chrome session.
	if _, err := f.pool.Exec(ctx, `
		INSERT INTO core.sessions (sid, cookie_hash, org_id, user_id, acr, amr, auth_time,
		                           not_after, absolute_not_after, last_seen_at, user_agent)
		VALUES ('sid-nd-1', $1, $2::uuid, $3::uuid, '1', ARRAY['pwd'], now(),
		        now() + interval '1 hour', now() + interval '1 hour', now(), $4)`,
		store.HashToken("cookie-nd-1"), f.orgID, f.userID, uaChrome); err != nil {
		t.Fatal(err)
	}

	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	reqSame := httptest.NewRequest(http.MethodPost, "/login", nil)
	reqSame.Header.Set("User-Agent", uaChrome)
	if _, isNew := f.srv.newDeviceSignInWith(ctx, reqSame, tx, f.userID, f.orgID, true); isNew {
		t.Fatal("exact matching User-Agent reported as new device")
	}

	reqDiff := httptest.NewRequest(http.MethodPost, "/login", nil)
	reqDiff.Header.Set("User-Agent", uaFirefox)
	if dev, isNew := f.srv.newDeviceSignInWith(ctx, reqDiff, tx, f.userID, f.orgID, true); !isNew || dev != "Firefox on Linux" {
		t.Fatalf("different browser family gave (%q, %v), want (%q, true)", dev, isNew, "Firefox on Linux")
	}
}
