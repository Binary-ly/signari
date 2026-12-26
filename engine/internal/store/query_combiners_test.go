package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"signari.dev/engine/internal/oauth"
	"signari.dev/engine/internal/risk"
	"signari.dev/engine/internal/tokens"
)

func openCombinerPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("SIGNARI_TEST_DSN")
	if dsn == "" {
		t.Skip("SIGNARI_TEST_DSN not set")
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func TestLocationCombinerDurabilityAndConcurrency(t *testing.T) {
	pool := openCombinerPool(t)
	ctx := context.Background()

	tag := fmt.Sprintf("loc-comb-%d", time.Now().UnixNano())
	var orgID, userID string
	if err := pool.QueryRow(ctx, `
		WITH i AS (
			INSERT INTO core.instances (issuer, display_name)
			VALUES ($1, 'loc-test') RETURNING id
		), o AS (
			INSERT INTO core.organizations (instance_id, slug, display_name)
			SELECT id, $2, 'loc-test' FROM i RETURNING id
		)
		INSERT INTO core.users (org_id, user_handle, email, status)
		SELECT id, sha256(convert_to(gen_random_uuid()::text, 'UTF8')) || sha256(convert_to(gen_random_uuid()::text, 'UTF8')), $3, 'active' FROM o RETURNING org_id::text, id::text`,
		"https://"+tag+".invalid", tag, tag+"@example.invalid").Scan(&orgID, &userID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM core.auth_locations WHERE org_id = $1::uuid`, orgID)
		_, _ = pool.Exec(context.Background(), `DELETE FROM core.users WHERE org_id = $1::uuid`, orgID)
		_, _ = pool.Exec(context.Background(), `DELETE FROM core.organizations WHERE id = $1::uuid`, orgID)
		_, _ = pool.Exec(context.Background(), `DELETE FROM core.instances WHERE issuer = $1`, "https://"+tag+".invalid")
	})

	// Nil combiner falls back directly.
	var nilComb *LocationCombiner
	if err := nilComb.Record(ctx, pool, userID, orgID, risk.Location{Known: false}); err != nil {
		t.Fatalf("nil combiner Record: %v", err)
	}

	lc := NewLocationCombiner()
	const workers = 32
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			loc := risk.Location{Known: false}
			if idx%2 == 0 {
				loc = risk.Location{
					Known: true, Country: "LY", Region: "Tripoli",
					Latitude: 32.8872123, Longitude: 13.1913456,
				}
			}
			if err := lc.Record(ctx, pool, userID, orgID, loc); err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("LocationCombiner.Record failed: %v", err)
	}

	var total, geoCount int
	if err := pool.QueryRow(ctx, `
		SELECT count(*), count(*) FILTER (WHERE source = 'geoip')
		  FROM core.auth_locations WHERE user_id = $1::uuid`, userID).Scan(&total, &geoCount); err != nil {
		t.Fatal(err)
	}
	if total != workers+1 || geoCount != workers/2 {
		t.Fatalf("got total=%d geo=%d, want %d and %d", total, geoCount, workers+1, workers/2)
	}

	// Verify coordinates were rounded identically to RecordAuthLocation.
	var lat, lon float64
	if err := pool.QueryRow(ctx, `
		SELECT latitude, longitude FROM core.auth_locations
		 WHERE user_id = $1::uuid AND source = 'geoip' LIMIT 1`, userID).Scan(&lat, &lon); err != nil {
		t.Fatal(err)
	}
	if lat != risk.RoundCoarse(32.8872123) || lon != risk.RoundCoarse(13.1913456) {
		t.Fatalf("coordinates not coarsely rounded: got (%v,%v)", lat, lon)
	}
}

func TestConsumeCodeWithContextAndTokenStandingLateral(t *testing.T) {
	pool := openCombinerPool(t)
	ctx := context.Background()

	tag := fmt.Sprintf("ctx-code-%d", time.Now().UnixNano())
	var orgID, userID string
	clientID := "cli-" + tag
	if err := pool.QueryRow(ctx, `
		WITH i AS (
			INSERT INTO core.instances (issuer, display_name)
			VALUES ($1, 'ctx-test') RETURNING id
		), o AS (
			INSERT INTO core.organizations (instance_id, slug, display_name)
			SELECT id, $2, 'ctx-test' FROM i RETURNING id
		)
		INSERT INTO core.users (org_id, user_handle, email, display_name, status)
		SELECT id, sha256(convert_to(gen_random_uuid()::text, 'UTF8')) || sha256(convert_to(gen_random_uuid()::text, 'UTF8')), $3, 'Ada', 'active' FROM o RETURNING org_id::text, id::text`,
		"https://"+tag+".invalid", tag, tag+"@example.invalid").Scan(&orgID, &userID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM core.authorization_codes WHERE org_id = $1::uuid`, orgID)
		_, _ = pool.Exec(context.Background(), `DELETE FROM core.sessions WHERE org_id = $1::uuid`, orgID)
		_, _ = pool.Exec(context.Background(), `DELETE FROM core.clients WHERE org_id = $1::uuid`, orgID)
		_, _ = pool.Exec(context.Background(), `DELETE FROM core.users WHERE org_id = $1::uuid`, orgID)
		_, _ = pool.Exec(context.Background(), `DELETE FROM core.organizations WHERE id = $1::uuid`, orgID)
		_, _ = pool.Exec(context.Background(), `DELETE FROM core.instances WHERE issuer = $1`, "https://"+tag+".invalid")
	})

	if _, err := pool.Exec(ctx, `
		INSERT INTO core.clients (client_id, org_id, display_name, client_type, client_secret_hash, enabled,
		                          grant_types, scopes)
		VALUES ($1, $2::uuid, 'Test', 'confidential', 'test-secret-hash', true,
		        ARRAY['authorization_code','client_credentials'], ARRAY['openid','profile','email'])`,
		clientID, orgID); err != nil {
		t.Fatal(err)
	}

	sid := "sid-" + tag
	if _, err := pool.Exec(ctx, `
		INSERT INTO core.sessions (sid, cookie_hash, org_id, user_id, acr, amr, auth_time, not_after, absolute_not_after, last_seen_at)
		VALUES ($1, $2, $3::uuid, $4::uuid, '1', ARRAY['pwd'], now(), now() + interval '1 hour', now() + interval '1 hour', now())`,
		sid, HashToken("cookie-"+tag), orgID, userID); err != nil {
		t.Fatal(err)
	}

	// TokenStandingOf live user token and live client-credentials token.
	stUser, err := TokenStandingOf(ctx, pool, &tokens.AccessTokenClaims{
		JTI: "jti-u-" + tag, SessionID: sid, ClientID: clientID, Subject: userID,
	})
	if err != nil || !stUser.Live() || stUser.HeldToProfile {
		t.Fatalf("live user token standing = %+v, err=%v", stUser, err)
	}
	stCC, err := TokenStandingOf(ctx, pool, &tokens.AccessTokenClaims{
		JTI: "jti-cc-" + tag, ClientID: clientID, Subject: clientID,
	})
	if err != nil || !stCC.Live() {
		t.Fatalf("live client-credentials token standing = %+v, err=%v", stCC, err)
	}

	// Issue a code and race 8 concurrent ConsumeCodeWithContext calls: exactly 1 succeeds, 7 see ErrCodeReused.
	_, codeHash, err := NewCode()
	if err != nil {
		t.Fatal(err)
	}
	tx0, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := IssueCode(ctx, tx0, orgID, clientID, sid, userID, oauth.GrantRecord{
		ClientID: clientID, RedirectURI: "https://rp.invalid/cb", Scopes: []string{"openid", "email"},
		ExpiresAt: time.Now().Add(time.Minute),
	}, codeHash, nil, nil); err != nil {
		_ = tx0.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx0.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	var won, reused atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Errorf("Begin: %v", err)
				return
			}
			defer func() { _ = tx.Rollback(ctx) }()
			c, sf, hasS, p, hasP, cerr := ConsumeCodeWithContext(ctx, tx, codeHash)
			switch {
			case cerr == nil:
				if c.UserID != userID || !hasS || sf.ACR != "1" || !hasP || p.Name != "Ada" {
					t.Errorf("unexpected context: c=%+v hasS=%v sf=%+v hasP=%v p=%+v", c, hasS, sf, hasP, p)
				}
				if err := tx.Commit(ctx); err != nil {
					t.Errorf("Commit: %v", err)
					return
				}
				won.Add(1)
			case errors.Is(cerr, ErrCodeReused):
				reused.Add(1)
			default:
				t.Errorf("unexpected error: %v", cerr)
			}
		}()
	}
	wg.Wait()
	if won.Load() != 1 || reused.Load() != 7 {
		t.Fatalf("code redemption race: won=%d reused=%d, want 1 and 7", won.Load(), reused.Load())
	}

	// Deactivate user: TokenStandingOf must report HolderGone and SessionEnded,
	// and ConsumeCodeWithContext must report hasPerson == false.
	if _, err := pool.Exec(ctx, `UPDATE core.users SET status = 'deactivated' WHERE id = $1::uuid`, userID); err != nil {
		t.Fatal(err)
	}
	stDead, err := TokenStandingOf(ctx, pool, &tokens.AccessTokenClaims{
		JTI: "jti-u-" + tag, SessionID: sid, ClientID: clientID, Subject: userID,
	})
	if err != nil || stDead.Live() || !stDead.HolderGone || !stDead.SessionEnded {
		t.Fatalf("deactivated user standing = %+v, err=%v", stDead, err)
	}

	_, codeHash2, err := NewCode()
	if err != nil {
		t.Fatal(err)
	}
	tx1, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := IssueCode(ctx, tx1, orgID, clientID, sid, userID, oauth.GrantRecord{
		ClientID: clientID, RedirectURI: "https://rp.invalid/cb", Scopes: []string{"openid", "email"},
		ExpiresAt: time.Now().Add(time.Minute),
	}, codeHash2, nil, nil); err != nil {
		_ = tx1.Rollback(ctx)
		t.Fatal(err)
	}
	_, _, _, _, hasP2, cerr2 := ConsumeCodeWithContext(ctx, tx1, codeHash2)
	_ = tx1.Rollback(ctx)
	if cerr2 != nil {
		t.Fatalf("ConsumeCodeWithContext deactivated: %v", cerr2)
	}
	if hasP2 {
		t.Fatal("deactivated user must not yield hasPerson=true")
	}

	// Disabled client must fail TokenStandingOf on client-credentials token too.
	if _, err := pool.Exec(ctx, `UPDATE core.clients SET enabled = false WHERE client_id = $1`, clientID); err != nil {
		t.Fatal(err)
	}
	stDis, err := TokenStandingOf(ctx, pool, &tokens.AccessTokenClaims{
		JTI: "jti-cc-" + tag, ClientID: clientID, Subject: clientID,
	})
	if err != nil || stDis.Live() || !stDis.HolderGone {
		t.Fatalf("disabled client standing = %+v, err=%v", stDis, err)
	}
}
