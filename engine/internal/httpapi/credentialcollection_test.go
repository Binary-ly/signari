package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/store"
)

func TestDeferredApprovalCoversTheRequestedTerms(t *testing.T) {
	for name, clause := range map[string]string{
		"new key requirement":         "require_key_attestation=true",
		"different type":              "vct='https://issuer.example/other'",
		"different disclosure":        "always_claims=ARRAY['sub','email'],selective_claims=ARRAY['preferred_username']",
		"longer lifetime":             "lifetime=interval '90 days'",
		"different revocation policy": "revocable=true",
		"display label only":          "display_name='Updated label'",
	} {
		t.Run(name, func(t *testing.T) {
			d := newDeferredFixture(t)
			transaction := d.ask(t)
			d.decide(t, true)
			if _, err := d.f.pool.Exec(t.Context(), "UPDATE core.credential_configurations SET "+clause+" WHERE org_id=$1", d.f.orgID); err != nil {
				t.Fatal(err)
			}
			status, body := d.fetch(t, d.token, transaction)
			if name == "display label only" {
				if status != 200 {
					t.Errorf("renaming the label returned HTTP %d", status)
				}
			} else if status != 400 || body["error"] != "credential_request_denied" || body["credentials"] != nil {
				t.Errorf("after changing %s got HTTP %d, want credential_request_denied", name, status)
			}
		})
	}
}

func TestDeferredCollectionRechecksMandatoryClaims(t *testing.T) {
	c := newCredentialFlow(t)
	ctx := t.Context()
	if _, err := c.f.pool.Exec(ctx, `UPDATE core.credential_configurations SET deferred=true WHERE org_id=$1`, c.f.orgID); err != nil {
		t.Fatal(err)
	}
	q := c.request(`[{"type":"openid_credential","credential_configuration_id":"OpenCredential","claims":[{"path":["email"],"mandatory":true}]}]`, "")
	result := c.redeem(t, c.approve(q, c.authorize(q)))
	token, _ := result["access_token"].(string)
	status, out := c.credential(t, token, `"credential_identifier":"OpenCredential"`)
	txid, _ := out["transaction_id"].(string)
	if status != 202 || txid == "" {
		t.Fatalf("asking gave HTTP %d", status)
	}
	d := deferredFixture{f: &tokenFixture{srv: c.f.srv}, token: token}
	pending, err := store.PendingCredentialRequests(ctx, c.f.pool, c.f.orgID)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending: %d, %v", len(pending), err)
	}
	if err := store.DecideCredentialRequest(ctx, c.f.pool, c.f.orgID, pending[0].ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := c.f.pool.Exec(ctx, `UPDATE core.users SET username='no-address-'||substr(id::text,1,8),email=NULL WHERE id=$1`, c.f.userID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = c.f.pool.Exec(context.Background(), "UPDATE core.users SET email=$2 WHERE id=$1", c.f.userID, c.f.email)
	})
	status, out = d.fetch(t, token, txid)
	if status != 400 || out["error"] != "credential_request_denied" || out["credentials"] != nil {
		t.Fatalf("collection after losing mandatory email gave HTTP %d", status)
	}
}

func TestDeferredCollectionCommitsExactlyOneIssuance(t *testing.T) {
	collectWhileLocked(t, false)
}

func TestDeferredCollectionRechecksRevocationAfterWaiting(t *testing.T) {
	collectWhileLocked(t, true)
}

func collectWhileLocked(t *testing.T, revoke bool) {
	t.Helper()
	d := newDeferredFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	if _, err := d.f.pool.Exec(ctx, `UPDATE core.credential_configurations SET revocable=true WHERE org_id=$1`, d.f.orgID); err != nil {
		t.Fatal(err)
	}
	txid := d.ask(t)
	d.decide(t, true)
	claims, err := d.f.srv.verifyAccepted(ctx, d.token)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := d.f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Rollback(context.Background()) }()
	var pid int
	if err := lock.QueryRow(ctx, `SELECT pg_backend_pid() FROM core.credential_requests WHERE org_id=$1 FOR UPDATE`, d.f.orgID).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	const workers = 6
	results := make(chan int, workers)
	routes := d.f.srv.Routes()
	for range workers {
		go func() {
			request := httptest.NewRequestWithContext(ctx, http.MethodPost, "/oid4vci/deferred_credential", strings.NewReader(`{"transaction_id":"`+txid+`"}`))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Authorization", "Bearer "+d.token)
			rec := httptest.NewRecorder()
			routes.ServeHTTP(rec, request)
			results <- rec.Code
		}()
	}
	for {
		var waiting bool
		if err := lock.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted AND $1::integer = ANY(pg_blocking_pids(pid)))`, pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(time.Millisecond * 10):
		}
	}
	// Every other pool connection can be waiting for this lock.
	count := func(q interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}, want int) {
		t.Helper()
		var issued int
		if err := q.QueryRow(ctx, "SELECT count(*) FROM core.issued_credentials WHERE user_id=$1", d.f.userID).Scan(&issued); err != nil {
			t.Fatal(err)
		}
		if issued != want {
			t.Errorf("found %d issued credentials, want %d", issued, want)
		}
	}
	count(lock, 0)
	wantSuccess, wantRefusal := 1, http.StatusBadRequest
	if revoke {
		if err := store.RevokeJTI(ctx, lock, claims.JTI, d.f.clientID, time.Unix(claims.Expiry, 0)); err != nil {
			t.Fatal(err)
		}
		wantSuccess, wantRefusal = 0, http.StatusUnauthorized
	}
	if err := lock.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	successes := 0
	for range workers {
		select {
		case status := <-results:
			if status == 200 {
				successes++
			} else if status != wantRefusal {
				t.Errorf("HTTP %d", status)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if successes != wantSuccess {
		t.Errorf("%d successful responses, want %d", successes, wantSuccess)
	}
	count(d.f.pool, wantSuccess)
}

func TestDeferredCollectionRollsBackBeforeRetry(t *testing.T) {
	d := newDeferredFixture(t)
	ctx := t.Context()
	if _, err := d.f.pool.Exec(ctx, "UPDATE core.credential_configurations SET revocable=true WHERE org_id=$1", d.f.orgID); err != nil {
		t.Fatal(err)
	}
	id := d.ask(t)
	d.decide(t, true)
	claims, err := d.f.srv.verifyAccepted(ctx, d.token)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate an unavailable response key after the request is accepted.
	rec := httptest.NewRecorder()
	request := httptest.NewRequestWithContext(ctx, http.MethodPost, "/oid4vci/deferred_credential", nil)
	d.f.srv.completeCredential(rec, request, &credentialSeal{}, claims, credentialCollection{transaction: id})
	if rec.Code != 500 || strings.Contains(rec.Body.String(), `"credentials"`) {
		t.Fatalf("could not seal, HTTP %d", rec.Code)
	}
	for want := 0; want < 2; want++ {
		var issued, notices, waiting int
		err := d.f.pool.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM core.issued_credentials WHERE user_id=$1),
			(SELECT count(*) FROM core.credential_notifications WHERE user_id=$1),
			(SELECT count(*) FROM core.credential_requests WHERE user_id=$1 AND state='approved')`, d.f.userID).Scan(&issued, &notices, &waiting)
		if err != nil || issued != want || notices != want || waiting != 1-want {
			t.Fatalf("want %d successful issuances, got %d statuses, %d notifications, %d waiting: %v", want, issued, notices, waiting, err)
		}
		if want == 0 {
			if status, _ := d.fetch(t, d.token, id); status != http.StatusOK {
				t.Fatalf("retry gave HTTP %d", status)
			}
		}
	}
}

func TestDeferredCollectionNeedsTheOriginalTerms(t *testing.T) {
	d := newDeferredFixture(t)
	id := d.ask(t)
	d.decide(t, true)
	if _, err := d.f.pool.Exec(t.Context(), "UPDATE core.credential_requests SET issuance_terms=NULL WHERE user_id=$1", d.f.userID); err != nil {
		t.Fatal(err)
	}
	if status, body := d.fetch(t, d.token, id); status != 400 || body["error"] != "credential_request_denied" {
		t.Fatalf("a pre-upgrade request returned HTTP %d", status)
	}
}

func TestWalletNotificationIsOneUnambiguousObject(t *testing.T) {
	f := newTokenFixture(t)
	configureCredential(t, f)
	token := f.mintAccessToken(t)
	id := f.issueOne(t, token)["notification_id"].(string)
	prefix := `{"notification_id":"` + id + `","event":"credential_accepted"`
	for label, suffix := range map[string]string{
		"second document":  `} {}`,
		"repeated event":   `,"event":"credential_failure"}`,
		"null description": `,"event_description":null}`,
		"oversize":         `}` + strings.Repeat(" ", 16<<10),
	} {
		status, body := f.postJSON(t, "/oid4vci/notification", token, prefix+suffix)
		if status != 400 || body["error"] != "invalid_notification_request" {
			t.Errorf("%s: HTTP %d", label, status)
		}
	}
	if status, _ := f.postJSON(t, "/oid4vci/notification", token, prefix+`,"extension":true,"EVENT":"other"}`); status != 204 {
		t.Errorf("unknown extension: HTTP %d", status)
	}
	var total int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM core.audit_events WHERE event_type='oid4vci.credential_notified' AND subject_id=$1`, f.userID).Scan(&total); err != nil || total != 1 {
		t.Errorf("got %d events, want 1: %v", total, err)
	}
}
