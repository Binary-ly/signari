package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/oauth"
	"signari.dev/engine/internal/store"
)

func receiptFixture(t *testing.T) (*signInFixture, string) {
	t.Helper()
	f := newSignInFixture(t)
	root, err := keys.NewRootKey("test", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	f.srv.cfg.Root = root
	clear := func() {
		_, err := f.pool.Exec(context.Background(), `DELETE FROM core.rate_limits WHERE bucket_key=ANY($1)`,
			[]string{"device:ip:" + budgetIP(testClientIP(t)), "device:user:" + f.userID, "device:confirm:" + f.userID})
		if err != nil {
			t.Fatal(err)
		}
	}
	clear()
	t.Cleanup(clear)
	return f, f.signInAndReturnCookie(t)
}

func receiptCode(t *testing.T, f *signInFixture) (string, string) {
	t.Helper()
	code, err := oauth.NewUserCode()
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.CreateDeviceAuthorization(t.Context(), f.pool, f.orgID, f.clientID, "openid", nil,
		store.HashToken("device-"+code), store.HashToken(code), 5, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return id, oauth.FormatUserCode(code)
}

func receiptPage(t *testing.T, f *signInFixture, cookie, code string) string {
	t.Helper()
	rec := f.formPost(t, cookie, "/device", "/device", url.Values{"user_code": {code}})
	m := regexp.MustCompile(`name="device_receipt" value="([^"]+)"`).FindStringSubmatch(rec.Body.String())
	if rec.Code != 200 || m == nil {
		t.Fatalf("expected confirmation form, got HTTP %d", rec.Code)
	}
	return m[1]
}

func receiptCharges(t *testing.T, f *signInFixture, expectedUser, expectedConfirm int) {
	t.Helper()
	for key, want := range map[string]int{
		"device:user:" + f.userID: expectedUser, "device:confirm:" + f.userID: expectedConfirm,
		"device:ip:" + budgetIP(testClientIP(t)): expectedUser + expectedConfirm,
	} {
		var got int
		if err := f.pool.QueryRow(t.Context(), "SELECT COALESCE(sum(count),0) FROM core.rate_limits WHERE bucket_key=$1", key).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("budget %s recorded %d, want %d", key, got, want)
		}
	}
}

func TestDeviceReceiptCountsEachEntryOnce(t *testing.T) {
	f, cookie := receiptFixture(t)
	for i := range deviceAttemptsPerUser {
		id, code := receiptCode(t, f)
		proof := receiptPage(t, f, cookie, code)
		decision, want := "approve", "approved"
		if i == deviceAttemptsPerUser-1 {
			decision, want = "deny", "denied"
		}
		f.formPost(t, cookie, "/device", "/device", url.Values{"user_code": {code}, "device_receipt": {proof}, "decision": {decision}})
		if status := f.requestStatus(t, id); status != want {
			t.Fatalf("decision %d left %s, want %s", i+1, status, want)
		}
		receiptCharges(t, f, i+1, i+1)
	}
	// A request without proof is still a code attempt. Ensure the test
	// account is at its limit even if the fixed window just rolled over.
	id, code := receiptCode(t, f)
	fullReceiptBudget(t, f, "device:user:")
	rec := f.formPost(t, cookie, "/device", "/device", url.Values{"user_code": {code}, "decision": {"approve"}})
	if !strings.Contains(rec.Body.String(), "Too many attempts") || f.requestStatus(t, id) != "pending" {
		t.Fatal("a bare decision evaded the code limit")
	}
}

// Leave an observed full window alone. If the clock has rolled over or
// is about to, also cover the boundary for this test account.
func fullReceiptBudget(t *testing.T, f *signInFixture, prefix string) {
	t.Helper()
	var full bool
	err := f.pool.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM core.rate_limits
		WHERE bucket_key=$1 AND count=$3
		AND window_start=to_timestamp(floor(extract(epoch FROM now())/$2::float8)*$2)
		AND window_start + $2::float8 * interval '1 second' > now() + interval '3 seconds')`,
		prefix+f.userID, deviceAttemptWindow.Seconds(), deviceAttemptsPerUser).Scan(&full)
	if err != nil {
		t.Fatal(err)
	}
	if full {
		return
	}
	if _, err := f.pool.Exec(t.Context(), `INSERT INTO core.rate_limits (bucket_key,window_start,count)
		SELECT $1::text,to_timestamp((floor(extract(epoch FROM now()) / $2::float8)+i)*$2),$3::integer
		FROM generate_series(0,1) AS i
		ON CONFLICT (bucket_key,window_start) DO UPDATE SET count = EXCLUDED.count`,
		prefix+f.userID, deviceAttemptWindow.Seconds(), deviceAttemptsPerUser); err != nil {
		t.Fatal(err)
	}
}

func TestDeviceReceiptLegacyFormsStillSpendBothAttempts(t *testing.T) {
	f, cookie := receiptFixture(t)
	for i := range deviceAttemptsPerUser / 2 {
		id, code := receiptCode(t, f)
		receiptPage(t, f, cookie, code)
		// An existing theme only posts the code, CSRF field and decision.
		f.formPost(t, cookie, "/device", "/device", url.Values{"user_code": {code}, "decision": {"approve"}})
		if f.requestStatus(t, id) != "approved" {
			t.Fatalf("legacy approval %d failed", i+1)
		}
		receiptCharges(t, f, 2*(i+1), 0)
	}
	id, code := receiptCode(t, f)
	fullReceiptBudget(t, f, "device:user:")
	rec := f.formPost(t, cookie, "/device", "/device", url.Values{"user_code": {code}})
	if !strings.Contains(rec.Body.String(), "Too many attempts") || f.requestStatus(t, id) != "pending" {
		t.Fatal("expected the fifth entry to hit the account limit")
	}
}

func TestDeviceConfirmationRejectsAmbiguousForms(t *testing.T) {
	f, cookie := receiptFixture(t)
	id, code := receiptCode(t, f)
	proof := receiptPage(t, f, cookie, code)
	_, other := receiptCode(t, f)
	for i, form := range []url.Values{
		{"decision": {"approve", "deny"}, "user_code": {code}},
		{"decision": {"approve"}, "user_code": {code, other}},
		{"decision": {"approve"}, "user_code": {code}, "device_receipt": {proof, proof}},
		{"decision": {"approve"}, "user_code": {code}, "device_receipt": {""}},
	} {
		f.formPost(t, cookie, "/device", "/device", form)
		if f.requestStatus(t, id) != "pending" {
			t.Fatalf("ambiguous form %d changed a pending decision", i)
		}
		receiptCharges(t, f, i+2, 0)
	}
}

func TestDeviceReceiptIsBoundToTheDisplayedRequest(t *testing.T) {
	f, cookie := receiptFixture(t)
	id, code := receiptCode(t, f)
	proof := receiptPage(t, f, cookie, code)
	otherID, otherCode := receiptCode(t, f)
	for i, form := range []url.Values{
		{"decision": {"approve"}, "device_receipt": {proof}, "user_code": {otherCode}},
		{"decision": {"deny"}, "device_receipt": {proof + "!"}, "user_code": {code}},
		{"decision": {"approve"}, "device_receipt": {proof}, "user_code": {code, otherCode}},
		{"decision": {"approve", "deny"}, "device_receipt": {proof}, "user_code": {code}},
	} {
		f.formPost(t, cookie, "/device", "/device", form)
		if f.requestStatus(t, id) != "pending" || f.requestStatus(t, otherID) != "pending" {
			t.Fatalf("invalid form %d changed a request", i)
		}
		receiptCharges(t, f, i+2, 0)
	}
	// A valid form does not freeze a policy decision.
	applyPolicy(t, f.srv, f.pool, f.orgID, denyClient(f.clientID))
	decision := url.Values{"decision": {"approve"}, "device_receipt": {proof}, "user_code": {code}}
	f.formPost(t, cookie, "/device", "/device", decision)
	if f.requestStatus(t, id) != "denied" {
		t.Fatal("a previously displayed approval ignored the new policy")
	}
	receiptCharges(t, f, 5, 1)
	f.formPost(t, cookie, "/device", "/device", decision)
	if f.requestStatus(t, id) != "denied" {
		t.Fatal("a settled decision changed on resubmission")
	}
	receiptCharges(t, f, 5, 2)
	otherProof := receiptPage(t, f, cookie, otherCode)
	fullReceiptBudget(t, f, "device:confirm:")
	rec := f.formPost(t, cookie, "/device", "/device", url.Values{"user_code": {otherCode}, "device_receipt": {otherProof}, "decision": {"deny"}})
	if !strings.Contains(rec.Body.String(), "Too many attempts") || f.requestStatus(t, otherID) != "pending" {
		t.Fatal("a receipt evaded the confirmation limit")
	}
}

func TestDeviceReceiptRequiresTheOriginalSessionAndExpiry(t *testing.T) {
	f, _ := receiptFixture(t)
	id, code := receiptCode(t, f)
	d := &store.DeviceAuthorization{ID: id, OrgID: f.orgID, ClientID: f.clientID, ExpiresAt: time.Now().Add(time.Minute)}
	seal := func() url.Values {
		proof, err := f.srv.deviceReceipt(d, code, "session", f.userID)
		if err != nil {
			t.Fatal(err)
		}
		return url.Values{"decision": {"approve"}, "user_code": {code}, "device_receipt": {proof}}
	}
	form := seal()
	read := func(sid, user, org string) bool { return f.srv.readDeviceReceipt(form, sid, user, org) != nil }
	if !read("session", f.userID, f.orgID) || read("other", f.userID, f.orgID) || read("session", "other", f.orgID) || read("session", f.userID, "other") {
		t.Fatal("incorrect account or session binding")
	}
	d.ExpiresAt = time.Now().Add(-time.Minute)
	form = seal()
	if read("session", f.userID, f.orgID) {
		t.Fatal("a receipt outlived the device request")
	}
}

func TestDeviceReceiptAcrossRootRotation(t *testing.T) {
	f, cookie := receiptFixture(t)
	first, code := receiptCode(t, f)
	firstProof := receiptPage(t, f, cookie, code)
	second, otherCode := receiptCode(t, f)
	secondProof := receiptPage(t, f, cookie, otherCode)

	next, err := keys.NewRootKey("next", []byte(strings.Repeat("x", 32)))
	if err != nil {
		t.Fatal(err)
	}
	both, err := next.WithAccepted(f.srv.cfg.Root)
	if err != nil {
		t.Fatal(err)
	}
	approve := func(code, proof string) {
		t.Helper()
		f.formPost(t, cookie, "/device", "/device", url.Values{
			"user_code": {code}, "decision": {"approve"}, "device_receipt": {proof},
		})
	}

	// A form displayed just before a rolling change is still usable.
	f.srv.cfg.Root = both
	approve(code, firstProof)
	if f.requestStatus(t, first) != "approved" {
		t.Fatal("a receipt from the accepted key should still work")
	}
	receiptCharges(t, f, 2, 1)

	// Once retired, the old form must leave the request pending. The
	// user can still enter that code and confirm with a new form.
	f.srv.cfg.Root = next
	approve(otherCode, secondProof)
	if f.requestStatus(t, second) != "pending" {
		t.Fatal("a retired key was accepted")
	}
	receiptCharges(t, f, 3, 1)
	approve(otherCode, receiptPage(t, f, cookie, otherCode))
	if f.requestStatus(t, second) != "approved" {
		t.Fatal("the pending request could not be confirmed after rotation")
	}
	receiptCharges(t, f, 4, 2)
}

func TestDeviceConfirmationAcrossReplicas(t *testing.T) {
	f, cookie := receiptFixture(t)
	ctx := t.Context()
	pool, err := pgxpool.NewWithConfig(ctx, f.pool.Config())
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	peer := *f
	peer.pool = pool
	peer.srv, err = New(f.srv.cfg, pool, f.srv.log, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Enter on the first replica, approve on the second. The same proof
	// should work with the same session and a shared key on either node.
	id, code := receiptCode(t, f)
	proof := receiptPage(t, f, cookie, code)
	peer.formPost(t, cookie, "/device", "/device", url.Values{
		"user_code": {code}, "decision": {"approve"}, "device_receipt": {proof},
	})
	if f.requestStatus(t, id) != "approved" {
		t.Fatal("the original node did not see the peer's decision")
	}
	receiptCharges(t, f, 1, 1)

	// The receipt does not keep a browser session alive after sign-out.
	nextID, nextCode := receiptCode(t, f)
	nextProof := receiptPage(t, f, cookie, nextCode)
	submit := f.signedInForm(t, cookie, "/device", "/device", url.Values{
		"user_code": {nextCode}, "decision": {"approve"}, "device_receipt": {nextProof},
	})
	var sid string
	if err := f.pool.QueryRow(ctx, "SELECT sid FROM core.sessions WHERE cookie_hash=$1",
		store.HashToken(cookie)).Scan(&sid); err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(ctx, f.pool, func(tx pgx.Tx) error {
		_, err := store.TerminateSessions(ctx, tx, sid, "", store.ReasonAdminRevoke)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	deviceHash := store.HashToken("device-" + oauth.NormalizeUserCode(code))
	if grant, err := store.PollDeviceCode(ctx, pool, deviceHash, f.clientID, "device"); grant != nil || err != store.ErrDeviceCodeSessionGone {
		t.Fatalf("the peer did not see sign-out at collection: %v", err)
	}
	result := httptest.NewRecorder()
	peer.srv.Routes().ServeHTTP(result, submit)
	if result.Code != http.StatusSeeOther || peer.requestStatus(t, nextID) != "pending" {
		t.Fatal("the second request must still await a signed-in user")
	}
}

// Count only the additional form work for a representative request.
// HTTP, database I/O and session validation are measured separately.
func BenchmarkDeviceReceipt(b *testing.B) {
	root, err := keys.NewRootKey("test", make([]byte, 32))
	if err != nil {
		b.Fatal(err)
	}
	s := &Server{}
	s.cfg.Root = root
	s.cfg.Issuer = "https://signin-test.example"
	d := &store.DeviceAuthorization{
		ID: "00000000-0000-4000-8000-000000000001", OrgID: "00000000-0000-4000-8000-000000000002",
		ClientID: "sample-television", ExpiresAt: time.Now().Add(10 * time.Minute),
	}
	const user = "00000000-0000-4000-8000-000000000003"
	const sid = "00000000-0000-4000-8000-000000000004"
	const code = "VEUY-LEJF"
	form := url.Values{"decision": {"approve"}, "user_code": {code}}
	b.ReportAllocs()
	for b.Loop() {
		receipt, err := s.deviceReceipt(d, code, sid, user)
		if err != nil {
			b.Fatal(err)
		}
		form.Set("device_receipt", receipt)
		if got := s.readDeviceReceipt(form, sid, user, d.OrgID); got == nil || got.Request != d.ID {
			b.Fatal("could not read the confirmation")
		}
	}
	b.ReportMetric(float64(len(form.Get("device_receipt"))), "value-bytes")
}
