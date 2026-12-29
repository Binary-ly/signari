package httpapi

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"signari.dev/engine/internal/store"
)

func pendingDevice(t testing.TB, f *cibaFixture, serial int) (string, string) {
	t.Helper()
	code := fmt.Sprintf("%s-device-%d", f.clientID, serial)
	id, err := store.CreateDeviceAuthorization(t.Context(), f.pool, f.orgID, f.clientID,
		"openid profile", nil, store.HashToken(code), store.HashToken("user-"+code), 5, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return id, code
}

func TestApprovedDeviceRedemptionWork(t *testing.T) {
	f := newCIBAFixture(t)
	id, code := pendingDevice(t, f, 1)
	sid := f.sessionFor(t, f.userID)
	if err := store.ApproveDeviceAuthorization(t.Context(), f.pool, id, f.userID, sid); err != nil {
		t.Fatal(err)
	}
	trips := countRoundTripsOf(t, f.srv)
	poll := func(client, flow string) (*store.DeviceAuthorization, error) {
		trips.reset()
		return store.PollDeviceCode(t.Context(), f.srv.db, store.HashToken(code), client, flow)
	}
	if d, err := poll(f.otherClient, "device"); d != nil || !errors.Is(err, store.ErrDeviceCodeWrongClient) || trips.n.Load() != 1 {
		t.Fatalf("wrong client: %v, calls %d", err, trips.n.Load())
	}
	if d, err := poll(f.clientID, "ciba"); d != nil || !errors.Is(err, store.ErrDeviceCodeUnknown) || trips.n.Load() != 1 {
		t.Fatalf("wrong flow: %v, calls %d", err, trips.n.Load())
	}
	d, err := poll(f.clientID, "device")
	if err != nil || d == nil || d.ID != id || d.SID != sid || d.OrgID != f.orgID || d.UserID != f.userID || d.Scope != "openid profile" {
		t.Fatalf("the approved device did not receive its own grant: %v", err)
	}
	// A non-authoritative check, BEGIN, the locked row, one guarded update and COMMIT.
	if got := trips.n.Load(); got != 5 {
		t.Fatalf("approved device took %d database calls, want 5:%s", got, trips)
	}
	if d, err := poll(f.clientID, "device"); d != nil || !errors.Is(err, store.ErrDeviceCodeUnknown) || trips.n.Load() != 1 {
		t.Fatalf("already collected: %v, calls %d", err, trips.n.Load())
	}
	var written bool
	if err := f.pool.QueryRow(t.Context(), "SELECT last_polled_at IS NOT NULL AND redeemed_at = last_polled_at FROM core.device_authorizations WHERE id=$1::uuid", id).Scan(&written); err != nil || !written {
		t.Fatalf("the poll and redemption were not recorded together: %v", err)
	}
}

func TestApprovalConcurrentCollection(t *testing.T) {
	f := newCIBAFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	peer, err := pgxpool.NewWithConfig(ctx, f.pool.Config())
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	pools := []*pgxpool.Pool{f.pool, peer}
	for _, flow := range []string{"device", "ciba"} {
		var code string
		if flow == "device" {
			var id string
			id, code = pendingDevice(t, f, 2)
			if err := store.ApproveDeviceAuthorization(ctx, f.pool, id, f.userID, f.sessionFor(t, f.userID)); err != nil {
				t.Fatal(err)
			}
		} else {
			code = f.request(t)
			if err := f.approve(t, code, f.userID); err != nil {
				t.Fatal(err)
			}
		}
		const readers = 16
		start := make(chan struct{})
		var wg sync.WaitGroup
		results := make([]error, readers)
		for i := range readers {
			wg.Go(func() {
				<-start
				d, err := store.PollDeviceCode(ctx, pools[i%2], store.HashToken(code), f.clientID, flow)
				if (d == nil) != (err != nil) || d != nil && (d.UserID != f.userID || d.OrgID != f.orgID) {
					t.Errorf("%s inconsistent grant", flow)
				}
				results[i] = err
			})
		}
		close(start)
		wg.Wait()
		granted := 0
		for _, err := range results {
			if err == nil {
				granted++
			} else if !errors.Is(err, store.ErrDeviceCodeUnknown) {
				t.Errorf("%s rejected with %v", flow, err)
			}
		}
		if granted != 1 {
			t.Fatalf("%s gave %d grants", flow, granted)
		}
	}
}

func TestDeviceRedemptionRequiresTheApproversOwnSession(t *testing.T) {
	f := newCIBAFixture(t)
	id, code := pendingDevice(t, f, 4)
	// Even a live session cannot authorize another account's grant.
	sid := f.sessionFor(t, f.otherUserID)
	if err := store.ApproveDeviceAuthorization(t.Context(), f.pool, id, f.userID, sid); err != nil {
		t.Fatal(err)
	}
	d, err := store.PollDeviceCode(t.Context(), f.pool, store.HashToken(code), f.clientID, "device")
	if !errors.Is(err, store.ErrDeviceCodeSessionGone) || d != nil {
		t.Fatalf("approval was not refused for a mismatched session: %v", err)
	}
	var untouched bool
	if err := f.pool.QueryRow(t.Context(),
		"SELECT redeemed_at IS NULL AND last_polled_at IS NOT NULL FROM core.device_authorizations WHERE id=$1::uuid", id).Scan(&untouched); err != nil || !untouched {
		t.Fatalf("expected a recorded poll without redemption: %v", err)
	}
}

func TestApprovalWaitsForCurrentState(t *testing.T) {
	for _, change := range []string{"approve", "signout", "expire", "interval", "cancel"} {
		t.Run(change, func(t *testing.T) {
			f := newCIBAFixture(t)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			id, code := pendingDevice(t, f, 3)
			sid := f.sessionFor(t, f.userID)
			if change != "approve" {
				if err := store.ApproveDeviceAuthorization(ctx, f.pool, id, f.userID, sid); err != nil {
					t.Fatal(err)
				}
			}
			lock, err := f.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = lock.Rollback(context.Background()) }()
			var owner int
			err = lock.QueryRow(ctx, "SELECT pg_backend_pid() FROM core.device_authorizations WHERE id=$1::uuid FOR UPDATE", id).Scan(&owner)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				d, err := store.PollDeviceCode(ctx, f.pool, store.HashToken(code), f.clientID, "device")
				if (err == nil) != (d != nil) {
					err = errors.New("grant and error disagree")
				}
				done <- err
			}()
			// Wait for the poll to reach this transaction's lock. A timer
			// alone would miss a stale session read on a slow test host.
			for {
				var blocked bool
				if err := lock.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks
				    WHERE NOT granted AND $1::integer = ANY(pg_blocking_pids(pid)))`, owner).Scan(&blocked); err != nil {
					t.Fatal(err)
				}
				if blocked {
					break
				}
				select {
				case err := <-done:
					t.Fatalf("poll returned before the lock was released: %v", err)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				case <-time.After(10 * time.Millisecond):
				}
			}
			var want error
			switch change {
			case "cancel":
				// The device gave up while waiting for the row. Its next
				// request must still be able to collect the approval once.
				cancel()
				if err := <-done; !errors.Is(err, context.Canceled) {
					t.Fatalf("poll canceled at the lock: %v", err)
				}
				if err := lock.Rollback(t.Context()); err != nil {
					t.Fatal(err)
				}
				d, err := store.PollDeviceCode(t.Context(), f.pool, store.HashToken(code), f.clientID, "device")
				if err != nil || d == nil || d.ID != id {
					t.Fatalf("retry after cancellation lost the approval: %v", err)
				}
				return
			case "approve":
				_, err = lock.Exec(ctx, "UPDATE core.device_authorizations SET status='approved',user_id=$2::uuid,sid=$3 WHERE id=$1::uuid", id, f.userID, sid)
			case "signout":
				_, err = store.TerminateSessions(ctx, lock, sid, "", store.ReasonAdminRevoke)
				want = store.ErrDeviceCodeSessionGone
			case "expire":
				_, err = lock.Exec(ctx, "UPDATE core.device_authorizations SET expires_at=now()-interval '1 second' WHERE id=$1::uuid", id)
				want = store.ErrDeviceCodeUnknown
			case "interval":
				_, err = lock.Exec(ctx, "UPDATE core.device_authorizations SET last_polled_at=clock_timestamp() WHERE id=$1::uuid", id)
				want = store.ErrDeviceCodeSlowDown
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := lock.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; !errors.Is(err, want) {
				t.Fatalf("got %v, want %v", err, want)
			}
			var polled, spent bool
			var interval int
			if err := f.pool.QueryRow(ctx, "SELECT last_polled_at IS NOT NULL, redeemed_at IS NOT NULL, interval_s FROM core.device_authorizations WHERE id=$1::uuid", id).Scan(&polled, &spent, &interval); err != nil {
				t.Fatal(err)
			}
			if polled != (change != "expire") || spent != (change == "approve") || (change == "interval" && interval != 10) {
				t.Fatalf("polled %v, spent %v, interval %d", polled, spent, interval)
			}
		})
	}
}
