package adminapi

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/store/storetest"
)

const testToken = "0123456789abcdef0123456789abcdef" // 32 chars

// routerOnly builds the route table with no database behind it, for tests that
// read the registrations rather than call them. A root key is set so the
// conditional attribute routes are registered too.
func routerOnly(t *testing.T) *Server {
	t.Helper()
	s, err := New(nil, slog.New(slog.NewTextHandler(os.Stderr, nil)), testToken)
	if err != nil {
		t.Fatal(err)
	}
	root, err := keys.NewRootKey("test", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	s.SetRootKey(root)
	s.Routes()
	return s
}

func newTestServer(t *testing.T) (*Server, *pgxpool.Pool) {
	t.Helper()
	dsn := os.Getenv("SIGNARI_TEST_DSN")
	if dsn == "" {
		t.Skip("SIGNARI_TEST_DSN not set")
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(context.Background(), "SET ROLE signari_maintenance"); err != nil {
		t.Fatalf("role: %v", err)
	}
	s, err := New(pool, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})), testToken)
	if err != nil {
		t.Fatal(err)
	}
	// Tests of how a request is answered call every route, some several times,
	// and on a fast database that is past the limit: a 429 says nothing about
	// what they ask. The limits have their own tests, which set their own.
	s.arrivals, s.perToken = nil, nil

	// A root key, so the user-attribute routes are registered.
	//
	// Without one they are absent and every request to them is a 404 — which the
	// route-drift test reports as "the route did not succeed, so this test
	// proves nothing", correctly. A fixed key rather than a random one: these
	// tests seal and unseal within a single run, and a per-test key would make a
	// value written by one test unreadable to another that shares a fixture.
	secret := make([]byte, 32)
	secret[0] = 0x5a
	root, err := keys.NewRootKey("test", secret)
	if err != nil {
		t.Fatal(err)
	}
	s.SetRootKey(root)

	return s, pool
}

// A short shared secret cannot be made safe by rate limiting, so it is refused
// where the mistake is cheapest to correct: at construction.
func TestShortTokenRefused(t *testing.T) {
	if _, err := New(nil, slog.Default(), "tooshort"); err == nil {
		t.Fatal("an 8-character admin token was accepted")
	}
	if _, err := New(nil, slog.Default(), strings.Repeat("x", 32)); err != nil {
		t.Fatalf("a 32-character token was refused: %v", err)
	}
}

func TestAuthRequired(t *testing.T) {
	s, _ := newTestServer(t)
	for _, h := range []string{"", "Bearer wrong", "Basic " + testToken, testToken} {
		req := httptest.NewRequest(http.MethodGet, "/admin/config-version", nil)
		if h != "" {
			req.Header.Set("Authorization", h)
		}
		rec := httptest.NewRecorder()
		s.Routes().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("Authorization=%q gave %d, want 401", h, rec.Code)
		}
		if rec.Header().Get("WWW-Authenticate") == "" {
			t.Errorf("Authorization=%q: 401 without a challenge header", h)
		}
	}
}

// The invariant. A mutation that does not move config_version is durable but
// invisible: every engine node keeps serving the old value with no signal.
func TestMutationBumpsConfigVersion(t *testing.T) {
	s, pool := newTestServer(t)
	ctx := context.Background()

	// Fixture: an instance, org and client to toggle.
	var orgID string
	if err := pool.QueryRow(ctx, `
		WITH i AS (
			INSERT INTO core.instances (issuer, display_name)
			VALUES ('https://admin-api-test-' || gen_random_uuid() || '.test', 'T')
			RETURNING id
		)
		INSERT INTO core.organizations (instance_id, slug, display_name)
		SELECT id, 'o' || substr(gen_random_uuid()::text, 1, 8), 'Org' FROM i
		RETURNING id::text`).Scan(&orgID); err != nil {
		t.Fatalf("fixture org: %v", err)
	}
	storetest.Forget(t, pool, orgID)
	clientID := "admin-api-" + orgID[:8]
	if _, err := pool.Exec(ctx, `
		INSERT INTO core.clients (client_id, org_id, display_name, client_type, client_secret_hash)
		VALUES ($1, $2, 'T', 'confidential', 'x')`, clientID, orgID); err != nil {
		t.Fatalf("fixture client: %v", err)
	}

	before := configVersionOf(t, pool)

	rec := doPatch(t, s, clientID, `{"enabled":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH gave %d: %s", rec.Code, rec.Body.String())
	}

	var body struct {
		Enabled       bool  `json:"enabled"`
		ConfigVersion int64 `json:"config_version"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Enabled {
		t.Error("response says enabled=true after disabling")
	}

	after := configVersionOf(t, pool)
	if after <= before {
		t.Fatalf("config_version did not advance: %d -> %d", before, after)
	}
	// The counter is the database's, and other packages' tests move it at the same
	// time, so the database may already be past this write's version when it is read.
	// What must hold is that the response names a version this write made: after the
	// one before it, and no later than the database's now.
	if body.ConfigVersion <= before || body.ConfigVersion > after {
		t.Errorf("response version %d is not one this write made (before %d, database now %d)",
			body.ConfigVersion, before, after)
	}

	// And the write actually landed.
	var enabled bool
	if err := pool.QueryRow(ctx,
		`SELECT enabled FROM core.clients WHERE client_id = $1`, clientID).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if enabled {
		t.Error("client is still enabled in the database")
	}
}

// A failed mutation must not advance the version either -- the bump shares the
// transaction, so a rollback takes it along.
func TestFailedMutationDoesNotBumpVersion(t *testing.T) {
	s, pool := newTestServer(t)

	// The version is one counter for the whole database, and other packages write to
	// it while this runs. A bump of this request's would move it every time, so one
	// attempt it stays still on is the answer.
	var before, after int64
	for range 5 {
		before = configVersionOf(t, pool)
		rec := doPatch(t, s, "no-such-client-"+strings.Repeat("z", 6), `{"enabled":false}`)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("unknown client gave %d, want 404", rec.Code)
		}
		if after = configVersionOf(t, pool); after == before {
			return
		}
	}
	t.Fatalf("version moved on a failed mutation: %d -> %d", before, after)
}

// Absent and false must be distinguishable, or a PATCH that does not mention
// `enabled` silently disables the client.
func TestAbsentFieldIsNotFalse(t *testing.T) {
	s, pool := newTestServer(t)

	// One attempt it stays still on is the answer, as for a failed mutation above.
	var before, after int64
	for range 5 {
		before = configVersionOf(t, pool)
		rec := doPatch(t, s, "irrelevant", `{}`)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("empty patch gave %d, want 400", rec.Code)
		}
		if after = configVersionOf(t, pool); after == before {
			return
		}
	}
	t.Fatalf("version moved on a no-op patch: %d -> %d", before, after)
}

// versionStays says the version held across a request that must not move it. It is one
// counter for the whole database and other packages write to it meanwhile, but a bump
// of the request's own would move it every time, so one attempt it holds on is the
// answer. The request must be one that can be repeated.
func versionStays(t *testing.T, s *Server, request func()) (from, to int64, held bool) {
	t.Helper()
	for range 5 {
		from = currentVersion(t, s)
		request()
		if to = currentVersion(t, s); to == from {
			return from, to, true
		}
	}
	return from, to, false
}

// versionBumpsOnce is versionStays for a write: a request that must move the
// version by exactly one, tried until an attempt saw no other writer. Packages run
// in parallel against one database, and one test elsewhere bumping the version
// inside this window made the single-shot check fail in CI ("696 -> 698"). A
// handler that bumps twice fails every attempt. request is called with the
// attempt's number, so it can make each one a real change.
func versionBumpsOnce(t *testing.T, s *Server, request func(attempt int)) (from, to int64, once bool) {
	t.Helper()
	for attempt := range 5 {
		from = currentVersion(t, s)
		request(attempt)
		if to = currentVersion(t, s); to == from+1 {
			return from, to, true
		}
	}
	return from, to, false
}

func doPatch(t *testing.T, s *Server, clientID, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPatch, "/admin/clients/"+clientID, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+testToken)
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, req)
	return rec
}

func configVersionOf(t *testing.T, pool *pgxpool.Pool) int64 {
	t.Helper()
	var v int64
	if err := pool.QueryRow(context.Background(),
		`SELECT version FROM core.config_version`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}
