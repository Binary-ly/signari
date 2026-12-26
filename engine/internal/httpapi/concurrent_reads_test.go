package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/clientip"
	"signari.dev/engine/internal/clients"
	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/oidc"
	"signari.dev/engine/internal/rar"
	"signari.dev/engine/internal/store"
	"signari.dev/engine/internal/tokens"
)

// TestUserinfoLiveRevocationAndAuthorizationSameToken verifies that /userinfo
// enforces every live ADR-007 security-negative transition on the VERY NEXT
// request using the exact same valid synthetic access token.
func TestUserinfoLiveRevocationAndAuthorizationSameToken(t *testing.T) {
	f := newTokenFixture(t)
	ctx := context.Background()

	if _, err := f.pool.Exec(ctx,
		`UPDATE core.users SET email = 'live-ui@example.test', email_verified_at = now(), display_name = 'Live User'
		  WHERE id = $1::uuid`, f.userID); err != nil {
		t.Fatal(err)
	}
	sid := "sid-live-ui-revocation"
	if _, err := f.pool.Exec(ctx, `
		INSERT INTO core.sessions (sid, cookie_hash, org_id, user_id, acr, amr, auth_time,
		                           not_after, absolute_not_after, last_seen_at)
		VALUES ($1, $2, $3::uuid, $4::uuid, '1', ARRAY['pwd'], now(),
		        now() + interval '1 hour', now() + interval '2 hours', now())`,
		sid, store.HashToken("cookie-live-ui"), f.orgID, f.userID); err != nil {
		t.Fatal(err)
	}

	k, err := f.srv.cfg.Keys.Active(keys.RS256)
	if err != nil {
		k, err = f.srv.cfg.Keys.Active(keys.ES256)
		if err != nil {
			t.Fatal(err)
		}
	}
	mintToken := func(jti, scope string) string {
		t.Helper()
		now := time.Now()
		raw, err := tokens.NewSigner(k).SignJSON(tokens.AccessTokenClaims{
			Issuer:    f.srv.cfg.Issuer,
			Subject:   f.userID,
			Audience:  []string{f.clientID},
			Expiry:    now.Add(5 * time.Minute).Unix(),
			IssuedAt:  now.Unix(),
			JTI:       jti,
			ClientID:  f.clientID,
			Scope:     scope,
			SessionID: sid,
		}, tokens.TypAccessToken)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	h := f.srv.Routes()
	call := func(tok string) (int, map[string]any) {
		req := httptest.NewRequest(http.MethodGet, oidc.PathUserinfo, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var body map[string]any
		if rec.Code == http.StatusOK {
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("bad userinfo json %q: %v", rec.Body.String(), err)
			}
		}
		return rec.Code, body
	}

	tok := mintToken("jti-live-ui-1", "openid profile email")

	// 1. Valid active token -> 200 with exact claims.
	code, body := call(tok)
	if code != http.StatusOK || body["sub"] != f.userID || body["email"] != "live-ui@example.test" || body["email_verified"] != true {
		t.Fatalf("initial active call: code=%d body=%v", code, body)
	}

	// 2. Concurrent reads under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				if c, _ := call(tok); c != http.StatusOK {
					t.Errorf("concurrent active call returned %d", c)
				}
			}
		}()
	}
	wg.Wait()

	// 3. Deactivate user -> immediate 401 with same token.
	if _, err := f.pool.Exec(ctx, `UPDATE core.users SET status = 'deactivated' WHERE id = $1::uuid`, f.userID); err != nil {
		t.Fatal(err)
	}
	if c, _ := call(tok); c != http.StatusUnauthorized {
		t.Fatalf("after user deactivation: code=%d, want 401", c)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE core.users SET status = 'active' WHERE id = $1::uuid`, f.userID); err != nil {
		t.Fatal(err)
	}
	if c, _ := call(tok); c != http.StatusOK {
		t.Fatalf("after user reactivation: code=%d, want 200", c)
	}

	// 4. Disable client -> immediate 401 with same token.
	if _, err := f.pool.Exec(ctx, `UPDATE core.clients SET enabled = false WHERE client_id = $1`, f.clientID); err != nil {
		t.Fatal(err)
	}
	if c, _ := call(tok); c != http.StatusUnauthorized {
		t.Fatalf("after client disable: code=%d, want 401", c)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE core.clients SET enabled = true WHERE client_id = $1`, f.clientID); err != nil {
		t.Fatal(err)
	}

	// 5. Suspend organization -> immediate 401 with same token.
	if _, err := f.pool.Exec(ctx, `UPDATE core.organizations SET status = 'suspended' WHERE id = $1::uuid`, f.orgID); err != nil {
		t.Fatal(err)
	}
	if c, _ := call(tok); c != http.StatusUnauthorized {
		t.Fatalf("after org suspend: code=%d, want 401", c)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE core.organizations SET status = 'active' WHERE id = $1::uuid`, f.orgID); err != nil {
		t.Fatal(err)
	}
	if c, _ := call(tok); c != http.StatusOK {
		t.Fatalf("after org resume: code=%d, want 200", c)
	}

	// 6. Revoke JTI -> immediate 401 with same token.
	if _, err := f.pool.Exec(ctx,
		`INSERT INTO core.revoked_jtis (jti, client_id, expires_at) VALUES ('jti-live-ui-1', $1, now() + interval '1 hour')`,
		f.clientID); err != nil {
		t.Fatal(err)
	}
	if c, _ := call(tok); c != http.StatusUnauthorized {
		t.Fatalf("after jti revoke: code=%d, want 401", c)
	}

	// 7. Fresh JTI on same session -> 200, then revoke session -> immediate 401.
	tok2 := mintToken("jti-live-ui-2", "openid email")
	if c, b := call(tok2); c != http.StatusOK || b["name"] != nil || b["email"] != "live-ui@example.test" {
		t.Fatalf("fresh jti with openid email only: code=%d body=%v", c, b)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE core.sessions SET revoked_at = now(), revocation_reason = 'admin_revoke' WHERE sid = $1`, sid); err != nil {
		t.Fatal(err)
	}
	if c, _ := call(tok2); c != http.StatusUnauthorized {
		t.Fatalf("after session revoke: code=%d, want 401", c)
	}
}

type fakeClientAuthRow struct {
	err error
}

func (r fakeClientAuthRow) Scan(dest ...any) error {
	return r.err
}

type barrierClientQuerier struct {
	arrived atomic.Int32
	target  int32
	release chan struct{}
	calls   atomic.Int32
}

func (q *barrierClientQuerier) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return nil, nil
}

func (q *barrierClientQuerier) QueryRow(ctx context.Context, _ string, _ ...any) pgx.Row {
	q.calls.Add(1)
	if q.arrived.Add(1) == q.target {
		close(q.release)
	}
	select {
	case <-q.release:
	case <-ctx.Done():
		return fakeClientAuthRow{err: ctx.Err()}
	}
	return fakeClientAuthRow{err: pgx.ErrNoRows}
}

// TestClientAuthCombinerDirectConcurrency verifies that up to
// clientAuthDirectConcurrency (4) overlapping lookups for the same key run
// concurrently without serial waiting, and clean up completely once idle.
func TestClientAuthCombinerDirectConcurrency(t *testing.T) {
	cc := newClientAuthCombiner()
	q := &barrierClientQuerier{target: clientAuthDirectConcurrency, release: make(chan struct{})}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	for i := 0; i < clientAuthDirectConcurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, err := cc.lookup(ctx, q, "same-client", "127.0.0.1")
			if err != clients.ErrNotFound {
				t.Errorf("got err=%v, want clients.ErrNotFound", err)
			}
		}()
	}
	wg.Wait()
	if got := q.calls.Load(); got != clientAuthDirectConcurrency {
		t.Fatalf("direct queries = %d, want %d", got, clientAuthDirectConcurrency)
	}
	cc.mu.Lock()
	left := len(cc.keys)
	cc.mu.Unlock()
	if left != 0 {
		t.Fatalf("combiner leaked %d key entries when idle", left)
	}
}

func TestWriteTokenResponseEquivalence(t *testing.T) {
	cases := []*tokenResponse{
		{AccessToken: "eyJ.abc.def", TokenType: "Bearer", ExpiresIn: 900, Scope: "profile"},
		{AccessToken: "eyJ.abc.def", TokenType: "DPoP", ExpiresIn: 300, IDToken: "eyJ.id.tok", RefreshToken: "rt_123", Scope: "openid profile email", GrantID: "g-1"},
		{AccessToken: `tok"<\>&`, TokenType: "Bearer", ExpiresIn: 60, Scope: "a b"},
		{AccessToken: "eyJ.rar.tok", TokenType: "Bearer", ExpiresIn: 60, AuthorizationDetails: []rar.Detail{{Type: "payment_initiation"}}},
	}
	for i, tc := range cases {
		recFast := httptest.NewRecorder()
		writeTokenResponse(recFast, tc)
		recRef := httptest.NewRecorder()
		writeJSON(recRef, http.StatusOK, tc)
		if recFast.Code != http.StatusOK || recFast.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("case %d: code=%d ct=%q", i, recFast.Code, recFast.Header().Get("Content-Type"))
		}
		var a, b map[string]any
		if err := json.Unmarshal(recFast.Body.Bytes(), &a); err != nil {
			t.Fatalf("case %d fast json: %v (%q)", i, err, recFast.Body.String())
		}
		if err := json.Unmarshal(recRef.Body.Bytes(), &b); err != nil {
			t.Fatalf("case %d ref json: %v", i, err)
		}
		na, _ := json.Marshal(a)
		nb, _ := json.Marshal(b)
		if !bytes.Equal(na, nb) {
			t.Fatalf("case %d mismatch:\nfast: %s\nref:  %s", i, na, nb)
		}
	}
}

func TestWithEdgeContextAndPooledRecoveryRace(t *testing.T) {
	res, err := clientip.Parse("x-forwarded-for", "127.0.0.1/32")
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		cfg:       oidc.Config{Issuer: "https://edge.test"},
		log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		clientIPs: res,
	}

	var seenAddr, seenCorr string
	h := srv.withEdgeContext(srv.withRecovery(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAddr = r.RemoteAddr
		seenCorr = correlationID(r.Context())
		if r.URL.Path == "/panic" {
			panic("boom")
		}
		w.WriteHeader(http.StatusNoContent)
	})))

	req := httptest.NewRequest(http.MethodGet, "/ok", nil)
	req.RemoteAddr = "127.0.0.1:44444"
	req.Header.Set("X-Forwarded-For", "198.51.100.7")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("ok status = %d", rec.Code)
	}
	if seenAddr != "198.51.100.7:0" || seenCorr == "" || rec.Header().Get("X-Correlation-Id") != seenCorr {
		t.Fatalf("edge context mismatch: addr=%q corr=%q hdr=%q", seenAddr, seenCorr, rec.Header().Get("X-Correlation-Id"))
	}
	// Original request must not have been mutated.
	if req.RemoteAddr != "127.0.0.1:44444" {
		t.Fatalf("original req.RemoteAddr mutated to %q", req.RemoteAddr)
	}

	// Panic recovery must return 500 with reference and keep pool healthy.
	preq := httptest.NewRequest(http.MethodGet, "/panic", nil)
	preq.RemoteAddr = "127.0.0.1:44445"
	prec := httptest.NewRecorder()
	h.ServeHTTP(prec, preq)
	if prec.Code != http.StatusInternalServerError || !strings.Contains(prec.Body.String(), "Reference:") {
		t.Fatalf("panic recovery: code=%d body=%q", prec.Code, prec.Body.String())
	}

	// Concurrent requests under -race exercising pooled startedWriter + withEdgeContext.
	var wg sync.WaitGroup
	hRace := srv.withEdgeContext(srv.withRecovery(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Panic") == "1" {
			panic("race-panic")
		}
		w.WriteHeader(http.StatusOK)
	})))
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				r := httptest.NewRequest(http.MethodGet, "/race", nil)
				r.RemoteAddr = "127.0.0.1:50000"
				r.Header.Set("X-Forwarded-For", "203.0.113.9")
				if j%7 == 0 {
					r.Header.Set("X-Panic", "1")
				}
				w := httptest.NewRecorder()
				hRace.ServeHTTP(w, r)
				if j%7 == 0 && w.Code != http.StatusInternalServerError {
					t.Errorf("panic request got %d", w.Code)
				}
				if j%7 != 0 && w.Code != http.StatusOK {
					t.Errorf("normal request got %d", w.Code)
				}
			}
		}(i)
	}
	wg.Wait()
}
