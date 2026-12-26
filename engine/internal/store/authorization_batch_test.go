package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"signari.dev/engine/internal/oauth"
)

func TestIssueCodeAtomicEquivalenceAndPKCEReuse(t *testing.T) {
	pool := openCombinerPool(t)
	ctx := context.Background()

	tag := fmt.Sprintf("issue-atomic-%d", time.Now().UnixNano())
	var orgID, userID string
	clientID := "cli-" + tag
	if err := pool.QueryRow(ctx, `
		WITH i AS (
			INSERT INTO core.instances (issuer, display_name)
			VALUES ($1, 'issue-atomic') RETURNING id
		), o AS (
			INSERT INTO core.organizations (instance_id, slug, display_name)
			SELECT id, $2, 'issue-atomic' FROM i RETURNING id
		)
		INSERT INTO core.users (org_id, user_handle, email, status)
		SELECT id, sha256(convert_to(gen_random_uuid()::text, 'UTF8')) || sha256(convert_to(gen_random_uuid()::text, 'UTF8')), $3, 'active'
		  FROM o RETURNING org_id::text, id::text`,
		"https://"+tag+".invalid", tag, tag+"@example.invalid").Scan(&orgID, &userID); err != nil {
		t.Fatal(err)
	}
	pkceKey := "pkce:test:" + tag
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM core.rate_limits WHERE bucket_key = $1`, pkceKey)
		_, _ = pool.Exec(context.Background(), `DELETE FROM core.authorization_codes WHERE org_id = $1::uuid`, orgID)
		_, _ = pool.Exec(context.Background(), `DELETE FROM core.session_clients WHERE client_id = $1`, clientID)
		_, _ = pool.Exec(context.Background(), `DELETE FROM core.sessions WHERE org_id = $1::uuid`, orgID)
		_, _ = pool.Exec(context.Background(), `DELETE FROM core.clients WHERE org_id = $1::uuid`, orgID)
		_, _ = pool.Exec(context.Background(), `DELETE FROM core.users WHERE org_id = $1::uuid`, orgID)
		_, _ = pool.Exec(context.Background(), `DELETE FROM core.organizations WHERE id = $1::uuid`, orgID)
		_, _ = pool.Exec(context.Background(), `DELETE FROM core.instances WHERE issuer = $1`, "https://"+tag+".invalid")
	})

	if _, err := pool.Exec(ctx, `
		INSERT INTO core.clients (client_id, org_id, display_name, client_type, enabled, grant_types, scopes)
		VALUES ($1, $2::uuid, 'Test', 'public', true, ARRAY['authorization_code'], ARRAY['openid','profile'])`,
		clientID, orgID); err != nil {
		t.Fatal(err)
	}
	sid := "sid-" + tag
	if _, err := pool.Exec(ctx, `
		INSERT INTO core.sessions (sid, cookie_hash, org_id, user_id, acr, amr, auth_time, not_after, absolute_not_after, last_seen_at)
		VALUES ($1, $2, $3::uuid, $4::uuid, '1', ARRAY['pwd'], now(), now() + interval '1 hour', now() + interval '2 hours', now())`,
		sid, HashToken("cookie-"+tag), orgID, userID); err != nil {
		t.Fatal(err)
	}

	grant := oauth.GrantRecord{
		ClientID:            clientID,
		RedirectURI:         "https://rp.invalid/cb",
		CodeChallenge:       oauth.Challenge("verifier-atomic-111111111111111111111111111111111111"),
		CodeChallengeMethod: "S256",
		Scopes:              []string{"openid", "profile"},
		ExpiresAt:           time.Now().Add(time.Minute),
	}

	// 1. Fresh code + PKCE challenge -> count=1, code + session_clients + rate_limits all committed.
	_, h1, err := NewCode()
	if err != nil {
		t.Fatal(err)
	}
	cnt, err := IssueCodeAtomic(ctx, pool, orgID, clientID, sid, userID, grant, h1, nil, nil, pkceKey, 24*time.Hour)
	if err != nil || cnt != 1 {
		t.Fatalf("first IssueCodeAtomic: cnt=%d err=%v, want 1 nil", cnt, err)
	}
	var scCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM core.session_clients WHERE sid = $1 AND client_id = $2`,
		sid, clientID).Scan(&scCount); err != nil || scCount != 1 {
		t.Fatalf("session_clients count=%d err=%v, want 1", scCount, err)
	}

	// 2. Reused PKCE challenge -> count=2.
	_, h2, err := NewCode()
	if err != nil {
		t.Fatal(err)
	}
	cnt2, err := IssueCodeAtomic(ctx, pool, orgID, clientID, sid, userID, grant, h2, nil, nil, pkceKey, 24*time.Hour)
	if err != nil || cnt2 != 2 {
		t.Fatalf("second IssueCodeAtomic: cnt=%d err=%v, want 2 nil", cnt2, err)
	}

	// 3. Empty PKCE key -> count=0.
	_, h3, err := NewCode()
	if err != nil {
		t.Fatal(err)
	}
	noPKCE := grant
	noPKCE.CodeChallenge, noPKCE.CodeChallengeMethod = "", ""
	cnt3, err := IssueCodeAtomic(ctx, pool, orgID, clientID, sid, userID, noPKCE, h3, nil, nil, "", 24*time.Hour)
	if err != nil || cnt3 != 0 {
		t.Fatalf("no-PKCE IssueCodeAtomic: cnt=%d err=%v, want 0 nil", cnt3, err)
	}

	// 4. FK failure (missing session) must abort atomically and leave pkceKey count at 2.
	_, h4, err := NewCode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := IssueCodeAtomic(ctx, pool, orgID, clientID, "no-such-sid-"+tag, userID, grant, h4, nil, nil, pkceKey, 24*time.Hour); err == nil {
		t.Fatal("expected FK failure for unknown session")
	}
	gotRate, err := CountRate(ctx, pool, pkceKey, 24*time.Hour)
	if err != nil || gotRate != 2 {
		t.Fatalf("rate counter after aborted IssueCodeAtomic = %d (err=%v), want 2", gotRate, err)
	}
}

func TestResolveBrowserSessionOrgJoinEquivalence(t *testing.T) {
	pool := openCombinerPool(t)
	ctx := context.Background()

	tag := fmt.Sprintf("sess-join-%d", time.Now().UnixNano())
	var instID, otherInstID, orgID, userID string
	if err := pool.QueryRow(ctx, `
		INSERT INTO core.instances (issuer, display_name)
		VALUES ($1, 'inst-a') RETURNING id::text`, "https://a-"+tag+".invalid").Scan(&instID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `
		INSERT INTO core.instances (issuer, display_name)
		VALUES ($1, 'inst-b') RETURNING id::text`, "https://b-"+tag+".invalid").Scan(&otherInstID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `
		WITH o AS (
			INSERT INTO core.organizations (instance_id, slug, display_name, session_idle_s)
			VALUES ($1::uuid, $2, 'sess-join', 1800) RETURNING id
		)
		INSERT INTO core.users (org_id, user_handle, email, status)
		SELECT id, sha256(convert_to(gen_random_uuid()::text, 'UTF8')) || sha256(convert_to(gen_random_uuid()::text, 'UTF8')), $3, 'active'
		  FROM o RETURNING org_id::text, id::text`, instID, tag, tag+"@example.invalid").Scan(&orgID, &userID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM core.sessions WHERE org_id = $1::uuid`, orgID)
		_, _ = pool.Exec(context.Background(), `DELETE FROM core.users WHERE org_id = $1::uuid`, orgID)
		_, _ = pool.Exec(context.Background(), `DELETE FROM core.organizations WHERE id = $1::uuid`, orgID)
		_, _ = pool.Exec(context.Background(), `DELETE FROM core.instances WHERE id IN ($1::uuid, $2::uuid)`, instID, otherInstID)
	})

	sid := "sid-" + tag
	cookieHash := HashToken("cookie-" + tag)
	if _, err := pool.Exec(ctx, `
		INSERT INTO core.sessions (sid, cookie_hash, org_id, user_id, acr, amr, auth_time, not_after, absolute_not_after, last_seen_at)
		VALUES ($1, $2, $3::uuid, $4::uuid, '1', ARRAY['pwd'], now() - interval '5 minutes',
		        now() + interval '25 minutes', now() + interval '2 hours', now() - interval '5 minutes')`,
		sid, cookieHash, orgID, userID); err != nil {
		t.Fatal(err)
	}

	// Wrong instance -> empty.
	bsOther, err := ResolveBrowserSession(ctx, pool, cookieHash, otherInstID)
	if err != nil || bsOther.SID != "" || bsOther.Live {
		t.Fatalf("other instance: got %+v err=%v", bsOther, err)
	}

	// Matching instance -> live and touches last_seen_at.
	bsLive, err := ResolveBrowserSession(ctx, pool, cookieHash, instID)
	if err != nil || bsLive.SID != sid || !bsLive.Live {
		t.Fatalf("matching instance: got %+v err=%v", bsLive, err)
	}
	var lastSeen time.Time
	if err := pool.QueryRow(ctx, `SELECT last_seen_at FROM core.sessions WHERE sid = $1`, sid).Scan(&lastSeen); err != nil {
		t.Fatal(err)
	}
	if time.Since(lastSeen) > 30*time.Second {
		t.Fatalf("live session was not touched: last_seen_at=%v", lastSeen)
	}

	// Suspended org -> Live=false while SID is still returned.
	if _, err := pool.Exec(ctx, `UPDATE core.organizations SET status = 'suspended' WHERE id = $1::uuid`, orgID); err != nil {
		t.Fatal(err)
	}
	bsSusp, err := ResolveBrowserSession(ctx, pool, cookieHash, instID)
	if err != nil || bsSusp.SID != sid || bsSusp.Live {
		t.Fatalf("suspended org: got %+v err=%v", bsSusp, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE core.organizations SET status = 'active' WHERE id = $1::uuid`, orgID); err != nil {
		t.Fatal(err)
	}

	// Deactivated user -> Live=false.
	if _, err := pool.Exec(ctx, `UPDATE core.users SET status = 'deactivated' WHERE id = $1::uuid`, userID); err != nil {
		t.Fatal(err)
	}
	bsDead, err := ResolveBrowserSession(ctx, pool, cookieHash, instID)
	if err != nil || bsDead.SID != sid || bsDead.Live {
		t.Fatalf("deactivated user: got %+v err=%v", bsDead, err)
	}
}
