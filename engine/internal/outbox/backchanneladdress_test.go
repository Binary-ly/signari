package outbox

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"signari.dev/engine/internal/store"
)

// A back-channel logout notice is sent where its application takes notices when it is
// sent, not where it took them when the notice was queued. Before v0.4.0 the address was
// copied into the notice, so an application that moved or removed its address kept being
// sent logout tokens at the old one until the notice parked.

func counting(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("logout_token") != "" {
			calls.Add(1)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func TestALogoutGoesWhereTheApplicationTakesItNow(t *testing.T) {
	pool := drainTestPool(t)
	ctx := context.Background()
	before, beforeCalls := counting(t)
	now, nowCalls := counting(t)
	_, clientID := instanceWithClient(t, pool, before.URL)
	notice := store.LogoutNotice{ClientID: clientID, Endpoint: before.URL, SessionID: "sid-moved"}

	// The application moves its address after the notice was queued.
	if _, err := pool.Exec(ctx, `UPDATE core.clients SET backchannel_logout_uri = $2 WHERE client_id = $1`,
		clientID, now.URL); err != nil {
		t.Fatal(err)
	}
	w := drainWorker(t, pool, 10)
	if err := w.deliver(ctx, notice); err != nil {
		t.Fatal(err)
	}
	if nowCalls.Load() != 1 || beforeCalls.Load() != 0 {
		t.Fatalf("the application's address now got %d logout tokens and the one it gave up got %d",
			nowCalls.Load(), beforeCalls.Load())
	}
}

func TestALogoutWithNobodyToTellIsClosed(t *testing.T) {
	pool := drainTestPool(t)
	ctx := context.Background()
	rp, calls := counting(t)
	_, clientID := instanceWithClient(t, pool, rp.URL)
	w := drainWorker(t, pool, 10)

	if _, err := pool.Exec(ctx, `UPDATE core.clients SET backchannel_logout_uri = NULL WHERE client_id = $1`,
		clientID); err != nil {
		t.Fatal(err)
	}
	var dropped *droppedError
	err := w.deliver(ctx, store.LogoutNotice{ClientID: clientID, Endpoint: rp.URL, SessionID: "sid-removed"})
	if !errors.As(err, &dropped) || !strings.Contains(dropped.reason, "no longer takes back-channel logout") {
		t.Errorf("a notice for an application that removed its address answered %v", err)
	}

	err = w.deliver(ctx, store.LogoutNotice{ClientID: "gone-" + clientID, Endpoint: rp.URL, SessionID: "sid-gone"})
	if !errors.As(err, &dropped) || !strings.Contains(dropped.reason, "no longer exists") {
		t.Errorf("a notice for an application that was deleted answered %v", err)
	}
	if calls.Load() != 0 {
		t.Errorf("%d logout tokens were sent to an address nobody takes them at any more", calls.Load())
	}
}

// Through the drain, the notice is closed with its reason on the first look rather than
// retried until it parks.
func TestTheDrainClosesALogoutWithNobodyToTell(t *testing.T) {
	pool := drainTestPool(t)
	ctx := context.Background()
	clearOutbox(t, pool)
	t.Cleanup(func() { clearOutbox(t, pool) })
	rp, calls := counting(t)
	clientID := logoutClients(t, pool, rp.URL, 1)[0]
	var id int64
	if err := pool.QueryRow(ctx, `INSERT INTO core.outbox (topic, payload)
		VALUES ('backchannel_logout', jsonb_build_object('client_id', $1::text, 'endpoint', $2::text,
		        'sid', 'sid-closed', 'reason', 'test')) RETURNING id`, clientID, rp.URL).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE core.clients SET backchannel_logout_uri = NULL WHERE client_id = $1`,
		clientID); err != nil {
		t.Fatal(err)
	}
	w := drainWorker(t, pool, 500)
	var closed bool
	var attempts int
	var reason string
	for i := 0; i < 10 && !closed; i++ {
		if _, err := w.drainOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if err := pool.QueryRow(ctx, `SELECT delivered_at IS NOT NULL, attempts, COALESCE(last_error, '')
			FROM core.outbox WHERE id = $1`, id).Scan(&closed, &attempts, &reason); err != nil {
			t.Fatal(err)
		}
	}
	if !closed || attempts != 0 || !strings.Contains(reason, "no longer takes back-channel logout") {
		t.Fatalf("the notice: closed %v, attempts %d, reason %q", closed, attempts, reason)
	}
	if calls.Load() != 0 {
		t.Errorf("%d logout tokens were sent", calls.Load())
	}
}
