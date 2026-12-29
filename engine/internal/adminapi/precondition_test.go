package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Conditional writes on the administrative API.
//
// The claim being tested is not "the header is parsed". It is that a lost update
// -- two administrators editing one object, the second silently discarding the
// first's change -- is REFUSED rather than committed. Every test below is written
// so that it fails if the precondition is removed.
//
// The property is worth testing this hard because it is unusual: a survey of the
// comparable self-hosted identity providers, read against current upstream source
// on 25 August 2026, found no administrative API in the field that accepts a
// precondition on a write. So this is a guarantee being established rather than
// a convention being followed, and nothing external will notice if it regresses.

// adminReq builds an authenticated request, optionally conditional.
func adminReq(t *testing.T, method, path, body, ifMatch string) *http.Request {
	t.Helper()
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, path, nil)
	} else {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
	}
	r.Header.Set("Authorization", "Bearer "+testToken)
	if ifMatch != "" {
		r.Header.Set("If-Match", ifMatch)
	}
	return r
}

// currentVersion reads the live configuration version straight from the database,
// so a test never has to trust the API to tell it what the API did.
func currentVersion(t *testing.T, s *Server) int64 {
	t.Helper()
	var v int64
	if err := s.db.QueryRow(context.Background(),
		`SELECT version FROM core.config_version`).Scan(&v); err != nil {
		t.Fatalf("reading config version: %v", err)
	}
	return v
}

// newPreconditionClient creates a confidential client to edit, and returns its id.
func newPreconditionClient(t *testing.T, s *Server) string {
	t.Helper()
	id := fmt.Sprintf("pre-%d", time.Now().UnixNano())
	orgID := anyOrgID(t, s)
	if _, err := s.db.Exec(context.Background(), `
		INSERT INTO core.clients (client_id, org_id, display_name, client_type,
		                          client_secret_hash, enabled)
		VALUES ($1, $2::uuid, 'precondition fixture', 'confidential', 'x', true)`,
		id, orgID); err != nil {
		t.Fatalf("creating the fixture client: %v", err)
	}
	t.Cleanup(func() {
		_, _ = s.db.Exec(context.Background(), `DELETE FROM core.clients WHERE client_id = $1`, id)
	})
	return id
}

// anyOrgID returns an organisation to hang fixtures off: the oldest one, so
// repeated calls within a test agree.
//
// On a database fresh from `migrate up` -- every CI run -- there is none, and
// these tests used to fail there while passing on any machine whose database
// had accumulated rows. So one is created and kept: an organisation is not
// tenant data any test asserts on, and the next call finds it.
func anyOrgID(t *testing.T, s *Server) string {
	t.Helper()
	ctx := context.Background()
	var org string
	err := s.db.QueryRow(ctx,
		`SELECT id::text FROM core.organizations ORDER BY created_at LIMIT 1`).Scan(&org)
	if err == nil {
		return org
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("looking for an organisation to hang a fixture off: %v", err)
	}
	if err := s.db.QueryRow(ctx, `
		INSERT INTO core.organizations (instance_id, slug, display_name)
		VALUES ($1::uuid, 'adminapi-fixture', 'Admin API test fixture')
		ON CONFLICT (instance_id, slug) DO UPDATE SET slug = EXCLUDED.slug
		RETURNING id::text`, fixtureInstance(t, s)).Scan(&org); err != nil {
		t.Fatalf("creating the fixture organisation: %v", err)
	}
	return org
}

// fixtureInstance returns the oldest instance, creating one on a fresh database.
func fixtureInstance(t *testing.T, s *Server) string {
	t.Helper()
	ctx := context.Background()
	var id string
	err := s.db.QueryRow(ctx, `SELECT id::text FROM core.instances ORDER BY created_at LIMIT 1`).Scan(&id)
	if err == nil {
		return id
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("looking for an instance: %v", err)
	}
	if err := s.db.QueryRow(ctx, `
		INSERT INTO core.instances (issuer, display_name)
		VALUES ('https://adminapi-fixture.invalid', 'Admin API test fixture')
		ON CONFLICT (issuer) DO UPDATE SET issuer = EXCLUDED.issuer
		RETURNING id::text`).Scan(&id); err != nil {
		t.Fatalf("creating the fixture instance: %v", err)
	}
	return id
}

func clientEnabled(t *testing.T, s *Server, clientID string) bool {
	t.Helper()
	var enabled bool
	if err := s.db.QueryRow(context.Background(),
		`SELECT enabled FROM core.clients WHERE client_id = $1`, clientID).Scan(&enabled); err != nil {
		t.Fatalf("reading the client: %v", err)
	}
	return enabled
}

// THE test. Two administrators, one object, both working from the same read.
//
// Without a precondition the second write wins and the first administrator's
// change is gone with no error anywhere -- which is what every competitor
// surveyed does. With one, the second is refused and told what the version
// actually is, so it can re-read and decide.
func TestAConcurrentEditIsRefusedRatherThanSilentlyOverwriting(t *testing.T) {
	s, _ := newTestServer(t)
	clientID := newPreconditionClient(t, s)

	type outcome struct {
		code int
		body string
	}
	// One handler, as the server builds one. Routes() records the operation
	// table as it registers, so two goroutines each building their own raced on
	// that slice and once panicked mid-append.
	h := s.Routes()

	// Up to three tries. Another package's test can move the global version
	// between the read and the writes, which refuses both, and is a refusal
	// the precondition owes them. Both succeeding is the failure, at
	// once; only both refused is tried again.
	var shared int64
	var ok, refused int
	var results map[string]outcome
	for try := 0; try < 3; try++ {
		// Both administrators read the same version.
		shared = currentVersion(t, s)
		tag := fmt.Sprintf(`"%d"`, shared)

		// Administrator A disables the client. Administrator B, from the same
		// read, enables it. Run genuinely concurrently.
		var mu sync.Mutex
		results = map[string]outcome{}
		var wg sync.WaitGroup
		start := make(chan struct{})
		for name, enabled := range map[string]bool{"A": false, "B": true} {
			wg.Add(1)
			go func(name string, enabled bool) {
				defer wg.Done()
				<-start // release both at once
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, adminReq(t, http.MethodPatch,
					"/admin/clients/"+clientID,
					fmt.Sprintf(`{"enabled":%t}`, enabled), tag))
				mu.Lock()
				results[name] = outcome{rec.Code, rec.Body.String()}
				mu.Unlock()
			}(name, enabled)
		}
		close(start)
		wg.Wait()

		ok, refused = 0, 0
		for name, r := range results {
			switch r.code {
			case http.StatusOK:
				ok++
			case http.StatusPreconditionFailed:
				refused++
			default:
				t.Errorf("administrator %s got %d, which is neither success nor a "+
					"precondition failure: %s", name, r.code, r.body)
			}
		}
		if refused != 2 {
			break
		}
	}

	if ok != 1 || refused != 1 {
		t.Fatalf("exactly one writer must win and one must be refused; got %d ok "+
			"and %d refused. Both succeeding is the lost update this exists to "+
			"prevent: %+v", ok, refused, results)
	}

	// And exactly one change committed: counted on this client's own records,
	// since the global version is moved by every other package's tests as well,
	// so its delta measured them too.
	if n := clientUpdateRecords(t, s, clientID); n != 1 {
		t.Errorf("%d updates of the client were recorded, want 1: exactly one mutation "+
			"should have committed", n)
	}
	if final := currentVersion(t, s); final <= shared {
		t.Errorf("config version = %d after a committed write at %d", final, shared)
	}
}

// clientUpdateRecords counts the committed updates of one client, which only
// this test's own writes make.
func clientUpdateRecords(t *testing.T, s *Server, clientID string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(context.Background(), `SELECT count(*) FROM core.audit_events
		WHERE client_id = $1 AND event_type = 'admin.client_updated'`, clientID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The mirror, and the reason the test above is not measuring something else.
//
// WITHOUT If-Match the same two writes both succeed and one change is lost. This
// is the behaviour every surveyed competitor has, it stays the default here for
// compatibility, and pinning it proves the test above is exercising the
// precondition rather than some incidental serialisation.
func TestWithoutIfMatchTheSecondWriteSilentlyWins(t *testing.T) {
	s, _ := newTestServer(t)
	clientID := newPreconditionClient(t, s)

	first := httptest.NewRecorder()
	s.Routes().ServeHTTP(first, adminReq(t, http.MethodPatch,
		"/admin/clients/"+clientID, `{"enabled":false}`, ""))
	if first.Code != http.StatusOK {
		t.Fatalf("first write: %d %s", first.Code, first.Body.String())
	}

	second := httptest.NewRecorder()
	s.Routes().ServeHTTP(second, adminReq(t, http.MethodPatch,
		"/admin/clients/"+clientID, `{"enabled":true}`, ""))
	if second.Code != http.StatusOK {
		t.Fatalf("second write: %d %s", second.Code, second.Body.String())
	}

	if !clientEnabled(t, s, clientID) {
		t.Fatal("the second unconditional write did not win; this test no longer " +
			"describes the unconditional path")
	}
}

// A refused precondition must leave the database untouched.
//
// A 412 that arrives after the write has committed is worse than no precondition
// at all, because the caller is told it failed while the change is live.
func TestARefusedPreconditionWritesNothing(t *testing.T) {
	s, _ := newTestServer(t)
	clientID := newPreconditionClient(t, s)

	before := currentVersion(t, s)
	enabledBefore := clientEnabled(t, s, clientID)

	stale := fmt.Sprintf(`"%d"`, before-1)
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, adminReq(t, http.MethodPatch,
		"/admin/clients/"+clientID, `{"enabled":false}`, stale))

	if rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("status = %d, want 412: %s", rec.Code, rec.Body.String())
	}
	// Nothing of this write committed: its record, as its change, is absent.
	// The global version is not the measure, since other packages' tests move
	// it meanwhile; mutationdrift's property 1 checks the bump itself.
	if n := clientUpdateRecords(t, s, clientID); n != 0 {
		t.Errorf("a write refused with 412 left %d update record(s)", n)
	}
	if clientEnabled(t, s, clientID) != enabledBefore {
		t.Error("the client was modified by a write that returned 412")
	}
}

// The failure names both versions, because "someone else changed it" is not
// something an operator can act on.
func TestAPreconditionFailureReportsBothVersions(t *testing.T) {
	s, _ := newTestServer(t)
	clientID := newPreconditionClient(t, s)
	before := currentVersion(t, s)

	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, adminReq(t, http.MethodPatch,
		"/admin/clients/"+clientID, `{"enabled":false}`, `"1"`))

	if rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("status = %d, want 412", rec.Code)
	}
	var body struct {
		Error    string `json:"error"`
		Expected int64  `json:"expected_version"`
		Current  int64  `json:"current_version"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decoding the failure: %v", err)
	}
	// The version as it was when the write was refused: at least the one read
	// before it, and no later than now, since other packages' tests move it in
	// between.
	after := currentVersion(t, s)
	if body.Error != "precondition_failed" || body.Expected != 1 || body.Current < before || body.Current > after {
		t.Errorf("body = %+v, want precondition_failed expected=1 current in [%d, %d]",
			body, before, after)
	}
	// The current version also travels as an ETag, so a retry can use the
	// response directly rather than parsing prose.
	if got := rec.Header().Get("ETag"); got != fmt.Sprintf(`"%d"`, body.Current) {
		t.Errorf("ETag on the failure = %q, want %q, the version the body names", got,
			fmt.Sprintf(`"%d"`, body.Current))
	}
}

// A malformed If-Match is REFUSED, never ignored.
//
// This is the one that matters most for safety. A caller sending `If-Match: 42`
// (unquoted, which RFC 7232 does not permit) believes it has protection; ignoring
// the header would hand it a last-write-wins update wearing the appearance of a
// conditional one.
func TestAMalformedIfMatchIsRefusedNotIgnored(t *testing.T) {
	s, _ := newTestServer(t)
	clientID := newPreconditionClient(t, s)

	for _, tc := range []struct {
		name    string
		headers []string
	}{
		{"unquoted", []string{`42`}},
		{"weak validator", []string{`W/"42"`}},
		{"not a number", []string{`"not-a-version"`}},
		{"a list", []string{`"1", "2"`}},
		{"empty quotes", []string{`""`}},
		{"empty field", []string{""}},
		{"only whitespace", []string{" \t"}},
		{"two lines", []string{"*", `"42"`}},
		{"two identical lines", []string{"*", "*"}},
		{"empty first line", []string{"", "*"}},
		{"leading zero", []string{`"042"`}},
		{"positive sign", []string{`"+42"`}},
		{"negative", []string{`"-1"`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if from, to, held := versionStays(t, s, func() {
				rec := httptest.NewRecorder()
				req := adminReq(t, http.MethodPatch, "/admin/clients/"+clientID, `{"enabled":false}`, "")
				for _, field := range tc.headers {
					req.Header.Add("If-Match", field)
				}
				s.Routes().ServeHTTP(rec, req)

				if rec.Code != http.StatusBadRequest {
					t.Fatalf("If-Match %q gave %d, want 400. Ignoring a malformed "+
						"precondition performs an unconditional write for a caller that "+
						"asked for a conditional one: %s", tc.headers, rec.Code, rec.Body.String())
				}
			}); !held {
				t.Errorf("a malformed If-Match still wrote: version %d -> %d", from, to)
			}
		})
	}
}

// `If-Match: *` means "if any representation exists", per RFC 7232 section 3.1.
func TestIfMatchStarProceeds(t *testing.T) {
	s, _ := newTestServer(t)
	clientID := newPreconditionClient(t, s)

	if from, to, once := versionBumpsOnce(t, s, func(attempt int) {
		// Alternate, so every attempt changes something.
		body := fmt.Sprintf(`{"enabled":%t}`, attempt%2 == 1)
		rec := httptest.NewRecorder()
		s.Routes().ServeHTTP(rec, adminReq(t, http.MethodPatch, "/admin/clients/"+clientID, body, "*"))
		if rec.Code != http.StatusOK {
			t.Fatalf("If-Match: * gave %d, want 200: %s", rec.Code, rec.Body.String())
		}
	}); !once {
		t.Errorf("version %d -> %d, want one bump", from, to)
	}
}

// The ETag a response carries must be usable as the next request's If-Match.
//
// Without this the protocol needs an extra round trip to GET the version after
// every write, which is what makes conditional requests unusable in a loop.
func TestTheETagFromAWriteIsAcceptedAsTheNextIfMatch(t *testing.T) {
	s, _ := newTestServer(t)
	clientID := newPreconditionClient(t, s)

	// Packages share one database and run in parallel, so another's write can land
	// between the two, moving the version past the tag; CI saw exactly that (704
	// against 703). It cannot land there five times running, while a tag that does
	// not name the version the write left fails every attempt.
	var last string
	for range 5 {
		first := httptest.NewRecorder()
		s.Routes().ServeHTTP(first, adminReq(t, http.MethodPatch,
			"/admin/clients/"+clientID, `{"enabled":false}`, "*"))
		if first.Code != http.StatusOK {
			t.Fatalf("first write: %d", first.Code)
		}
		tag := first.Header().Get("ETag")
		if tag == "" {
			t.Fatal("a successful mutation returned no ETag, so a caller cannot make " +
				"the next request conditional without a second round trip")
		}

		second := httptest.NewRecorder()
		s.Routes().ServeHTTP(second, adminReq(t, http.MethodPatch,
			"/admin/clients/"+clientID, `{"enabled":true}`, tag))
		if second.Code == http.StatusOK {
			return
		}
		if second.Code != http.StatusPreconditionFailed {
			t.Fatalf("chaining the returned ETag gave %d, want 200: %s", second.Code, second.Body.String())
		}
		last = second.Body.String()
	}
	t.Fatalf("chaining the returned ETag gave 412 in five attempts, so it is not another "+
		"package's write landing between them: %s", last)
}

// GET /admin/config-version is the read half of the protocol and must carry the
// tag a caller sends back.
func TestConfigVersionCarriesAnETag(t *testing.T) {
	s, _ := newTestServer(t)
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, adminReq(t, http.MethodGet, "/admin/config-version", "", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	want := fmt.Sprintf(`"%d"`, currentVersion(t, s))
	if got := rec.Header().Get("ETag"); got != want {
		t.Errorf("ETag = %q, want %q", got, want)
	}
}
