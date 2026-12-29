package httpapi

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/provider"
	"signari.dev/engine/internal/store"
	"signari.dev/engine/internal/tokens"
)

// CIBA ping and push, through the page a person actually decides on.
//
// Every earlier CIBA test approved by calling store.DecideBackchannel, which is
// why none of them noticed that the page around it never delivered anything:
// ping and push parked a delivery at the request, and the decision -- made here
// and only here -- released neither, so neither mode ever told its client.

// signedInCookie gives the fixture's user a live session reachable by cookie.
func (f *cibaFixture) signedInCookie(t *testing.T) string {
	t.Helper()
	cookie := fmt.Sprintf("ciba-cookie-%d", time.Now().UnixNano())
	if _, err := f.pool.Exec(context.Background(), `
		INSERT INTO core.sessions (sid, cookie_hash, org_id, user_id, acr, amr, auth_time, not_after)
		VALUES ($1, $2, $3::uuid, $4::uuid, '1', ARRAY['pwd'], now(), now() + interval '1 hour')`,
		"sid-"+cookie, store.HashToken(cookie), f.orgID, f.userID); err != nil {
		t.Fatal(err)
	}
	return cookie
}

// decide answers a request on /account/requests, as the person would.
func (f *cibaFixture) decide(t *testing.T, cookie, authReqID, decision string) {
	t.Helper()
	if status := f.decisionStatus(t, cookie, authReqID, decision); status != http.StatusSeeOther {
		t.Fatalf("deciding answered %d", status)
	}
}

func (f *cibaFixture) decisionStatus(t *testing.T, cookie, authReqID, decision string) int {
	t.Helper()
	return f.postDecision(f.decisionForm(t, cookie, authReqID, decision))
}

func (f *cibaFixture) decisionForm(t *testing.T, cookie, authReqID, decision string) *http.Request {
	t.Helper()
	var id string
	if err := f.pool.QueryRow(context.Background(),
		`SELECT id::text FROM core.device_authorizations WHERE device_code_hash = $1`,
		store.HashToken(authReqID)).Scan(&id); err != nil {
		t.Fatal(err)
	}

	get := httptest.NewRequest(http.MethodGet, "/account/requests", nil)
	get.AddCookie(&http.Cookie{Name: SessionCookieName, Value: cookie})
	page := httptest.NewRecorder()
	f.srv.Routes().ServeHTTP(page, get)
	m := csrfValue.FindStringSubmatch(page.Body.String())
	if m == nil {
		t.Fatalf("the requests page carries no CSRF field (status %d)", page.Code)
	}
	var csrfCookie string
	for _, c := range page.Result().Cookies() {
		if c.Name == CSRFCookieName {
			csrfCookie = c.Value
		}
	}

	form := url.Values{"id": {id}, "decision": {decision}, csrfFormField: {m[1]}}
	post := httptest.NewRequest(http.MethodPost, "/account/requests", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: SessionCookieName, Value: cookie})
	post.AddCookie(&http.Cookie{Name: CSRFCookieName, Value: csrfCookie})
	return post
}

func (f *cibaFixture) postDecision(post *http.Request) int {
	rec := httptest.NewRecorder()
	f.srv.Routes().ServeHTTP(rec, post)
	return rec.Code
}

// parked reports the outbox row for one request on one topic: whether it is due
// now, whether it carries sealed tokens, and whether it exists at all.
func (f *cibaFixture) parked(t *testing.T, topic, authReqID string) (due, sealed, exists bool) {
	t.Helper()
	err := f.pool.QueryRow(context.Background(), `
		SELECT o.next_attempt_at <= now(), (o.payload::jsonb ? 'sealed')
		  FROM core.outbox o
		  JOIN core.device_authorizations d ON d.id::text = o.subject_key
		 WHERE o.topic = $1 AND d.device_code_hash = $2`,
		topic, store.HashToken(authReqID)).Scan(&due, &sealed)
	if err != nil {
		return false, false, false
	}
	return due, sealed, true
}

func (f *cibaFixture) deliveryClient(t *testing.T, mode string) {
	t.Helper()
	if _, err := f.pool.Exec(context.Background(), `
		UPDATE core.clients
		   SET backchannel_token_delivery_mode = $2,
		       backchannel_client_notification_endpoint = 'https://rp.test/ciba'
		 WHERE client_id = $1`, f.clientID, mode); err != nil {
		t.Fatal(err)
	}
}

func (f *cibaFixture) notifiedRequest(t *testing.T) string {
	t.Helper()
	form := f.goodRequest()
	form.Set("client_notification_token", fmt.Sprintf("notify-%d-abcdefghijklmnop", time.Now().UnixNano()))
	code, body := f.backchannel(t, f.clientID, f.secret, form)
	if code != http.StatusOK {
		t.Fatalf("backchannel request: %d %v", code, body)
	}
	id, _ := body["auth_req_id"].(string)
	return id
}

func TestApprovingAPingRequestNotifiesTheClient(t *testing.T) {
	f := newCIBAFixture(t)
	f.deliveryClient(t, "ping")
	cookie := f.signedInCookie(t)

	approved := f.notifiedRequest(t)
	if due, _, ok := f.parked(t, "ciba_ping", approved); !ok || due {
		t.Fatalf("the ping was not parked before the decision (exists %v, due %v)", ok, due)
	}
	f.decide(t, cookie, approved, "approve")
	if due, _, ok := f.parked(t, "ciba_ping", approved); !ok || !due {
		t.Fatalf("approving did not release the ping (exists %v, due %v): the client is never told", ok, due)
	}

	// §10 notifies on the result, so a refusal is announced too.
	denied := f.notifiedRequest(t)
	f.decide(t, cookie, denied, "deny")
	if due, _, ok := f.parked(t, "ciba_ping", denied); !ok || !due {
		t.Fatalf("refusing did not release the ping (exists %v, due %v)", ok, due)
	}
}

func TestApprovingAPushRequestDeliversTheTokens(t *testing.T) {
	f := newCIBAFixture(t)
	// Push seals the tokens it parks under the root key, as every deployment
	// has one.
	root, err := keys.NewRootKey("test", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	f.srv.cfg.Root = root
	f.deliveryClient(t, "push")
	cookie := f.signedInCookie(t)

	approved := f.notifiedRequest(t)
	f.decide(t, cookie, approved, "approve")
	due, sealed, ok := f.parked(t, store.CIBAPushTopicName, approved)
	if !ok || !due || !sealed {
		t.Fatalf("approving did not seal and release the push (exists %v, due %v, sealed %v)",
			ok, due, sealed)
	}

	// CIBA §12 requires an error payload containing no credentials.
	denied := f.notifiedRequest(t)
	f.decide(t, cookie, denied, "deny")
	body := f.pushResponse(t, denied)
	if len(body) != 1 || body["error"] != "access_denied" {
		t.Fatal("the sealed denial must contain only access_denied before the worker adds the request ID")
	}
}

func (f *cibaFixture) pushResponse(t *testing.T, id string) map[string]any {
	t.Helper()
	var raw []byte
	if err := f.pool.QueryRow(t.Context(), `
		SELECT o.payload FROM core.outbox o
		JOIN core.device_authorizations d ON o.subject_key=d.id::text
		WHERE d.device_code_hash=$1 AND o.topic='ciba_push' AND o.next_attempt_at <= now()`,
		store.HashToken(id)).Scan(&raw); err != nil {
		t.Fatalf("no released push: %v", err)
	}
	var p store.CIBAPush
	if json.Unmarshal(raw, &p) != nil || p.Open(f.srv.cfg.Root) != nil || p.AuthReqID != id ||
		strings.Contains(string(raw), id) || strings.Contains(string(raw), p.Token) {
		t.Fatal("push credentials were missing, in the clear or for a different request")
	}
	data, err := f.srv.cfg.Root.Open(p.Sealed, store.SealContextCIBAPush)
	var body map[string]any
	if err != nil || json.Unmarshal(data, &body) != nil {
		t.Fatal("could not open the sealed response")
	}
	return body
}

func TestCIBAPushBindsTheDeliveredCredentials(t *testing.T) {
	for _, tc := range []struct {
		alg     keys.Algorithm
		offline bool
	}{{keys.ES256, false}, {keys.ES256, true}, {keys.EdDSA, true}} {
		t.Run(fmt.Sprintf("%s/offline=%t", tc.alg, tc.offline), func(t *testing.T) {
			f := newCIBAFixture(t)
			f.deliveryClient(t, "push")
			if tc.alg == keys.EdDSA {
				k, err := keys.Generate(keys.NewKID(), tc.alg)
				if err != nil {
					t.Fatal(err)
				}
				active, err := keys.WithState(k, keys.StateActive)
				if err != nil {
					t.Fatal(err)
				}
				f.srv.cfg.Keys, err = keys.NewSet(active)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := f.pool.Exec(t.Context(), `UPDATE core.clients SET id_token_signed_alg='EdDSA' WHERE client_id=$1`, f.clientID); err != nil {
					t.Fatal(err)
				}
			}
			form := f.goodRequest()
			if tc.offline {
				if _, err := f.pool.Exec(t.Context(), `UPDATE core.clients SET scopes=array_append(scopes, 'offline_access')
					WHERE client_id=$1`, f.clientID); err != nil {
					t.Fatal(err)
				}
				form.Set("scope", "openid profile offline_access")
			}
			form.Set("client_notification_token", "synthetic-notification-token-123456789")
			status, body := f.backchannel(t, f.clientID, f.secret, form)
			id, _ := body["auth_req_id"].(string)
			if status != 200 || id == "" {
				t.Fatalf("start returned %d", status)
			}
			if _, ok := body["interval"]; ok {
				t.Error("a push client was given a polling interval")
			}
			f.decide(t, f.signedInCookie(t), id, "approve")
			payload := f.pushResponse(t, id)
			access, _ := payload["access_token"].(string)
			refresh, _ := payload["refresh_token"].(string)
			signed, _ := payload["id_token"].(string)
			claims, err := tokens.VerifyIDToken(f.srv.cfg.Keys, []string{f.srv.cfg.Issuer}, signed, time.Now())
			if err != nil || claims.Audience != f.clientID || claims.Subject != f.userID {
				t.Fatal("the signed response does not identify this user and application")
			}
			half := func(value string) string {
				if tc.alg == keys.EdDSA {
					digest := sha512.Sum512([]byte(value))
					return base64.RawURLEncoding.EncodeToString(digest[:len(digest)/2])
				}
				digest := sha256.Sum256([]byte(value))
				return base64.RawURLEncoding.EncodeToString(digest[:len(digest)/2])
			}
			if claims.BackchannelAuthReqID != id || access == "" || claims.AccessTokenHash != half(access) {
				t.Error("ID token does not bind this request and access token")
			}
			if tc.offline && (refresh == "" || claims.RefreshTokenHash != half(refresh)) ||
				!tc.offline && (refresh != "" || claims.RefreshTokenHash != "") {
				t.Error("refresh token binding does not match the delivered credentials")
			}
			var spent bool
			if err := f.pool.QueryRow(t.Context(), `SELECT redeemed_at IS NOT NULL FROM core.device_authorizations
				WHERE device_code_hash=$1`, store.HashToken(id)).Scan(&spent); err != nil || !spent {
				t.Error("a pushed approval is still redeemable after a client mode change")
			}
		})
	}
}

func TestCIBAFailedParkingLeavesNoPrompt(t *testing.T) {
	for _, mode := range []string{"ping", "push"} {
		t.Run(mode, func(t *testing.T) {
			f := newCIBAFixture(t)
			f.deliveryClient(t, mode)
			f.srv.cfg.Root = nil
			form := f.goodRequest()
			form.Set("client_notification_token", "synthetic-notification-token-123456789")
			status, body := f.backchannel(t, f.clientID, f.secret, form)
			if status != http.StatusInternalServerError || body["auth_req_id"] != nil {
				t.Fatal("failed to reject unsealable credentials")
			}
			requests, err := store.PendingBackchannelFor(t.Context(), f.pool, f.userID)
			if err != nil || len(requests) != 0 {
				t.Fatalf("failed start left %d prompts: %v", len(requests), err)
			}
		})
	}
}

func TestCIBAPushDecisionCanBeRetriedAfterDeliveryFailure(t *testing.T) {
	f := newCIBAFixture(t)
	f.deliveryClient(t, "push")
	cookie := f.signedInCookie(t)
	id := f.notifiedRequest(t)
	f.pushClient(t, "https://other.test/receive")
	if status := f.decisionStatus(t, cookie, id, "approve"); status != http.StatusServiceUnavailable {
		t.Fatalf("changed endpoint returned %d", status)
	}
	if due, sealed, ok := f.parked(t, store.CIBAPushTopicName, id); !ok || due || sealed {
		t.Fatal("a changed endpoint released credentials")
	}
	f.deliveryClient(t, "push")
	stale := f.decisionForm(t, cookie, id, "deny")
	f.decide(t, cookie, id, "approve")
	first := f.pushResponse(t, id)
	if status := f.postDecision(stale); status != http.StatusSeeOther {
		t.Fatalf("old tab returned %d", status)
	}
	second := f.pushResponse(t, id)
	if first["id_token"] == nil || first["id_token"] != second["id_token"] {
		t.Fatal("a late refusal replaced a committed push")
	}
}

func TestCIBAPushVetoDeliversOnlyADenial(t *testing.T) {
	f := newCIBAFixture(t)
	f.deliveryClient(t, "push")
	hook := registerHook(t, f.srv, f.pool, f.orgID, provider.HookTokenIssue)
	hook.says(`{"decision":false,"reason":"private policy detail"}`)
	id := f.notifiedRequest(t)
	if status := f.decisionStatus(t, f.signedInCookie(t), id, "approve"); status != http.StatusOK {
		t.Fatalf("expected a refusal on the approval page, got %d", status)
	}
	if got := f.pushResponse(t, id); len(got) != 1 || got["error"] != "access_denied" {
		t.Fatal("a veto must deliver only a generic refusal")
	}
}

func TestCIBAPushRollsBackIssuanceWhenSessionEnds(t *testing.T) {
	f := newCIBAFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	f.deliveryClient(t, "push")
	if _, err := f.pool.Exec(ctx, `UPDATE core.clients SET scopes=array_append(scopes,'offline_access')
		WHERE client_id=$1`, f.clientID); err != nil {
		t.Fatal(err)
	}
	form := f.goodRequest()
	form.Set("scope", "openid offline_access")
	form.Set("client_notification_token", "synthetic-notification-token-123456789")
	status, body := f.backchannel(t, f.clientID, f.secret, form)
	id, _ := body["auth_req_id"].(string)
	if status != http.StatusOK || id == "" {
		t.Fatalf("start returned %d", status)
	}
	sid := f.sessionFor(t, f.userID)
	var request string
	if err := f.pool.QueryRow(ctx, `SELECT id::text FROM core.device_authorizations WHERE device_code_hash=$1`,
		store.HashToken(id)).Scan(&request); err != nil {
		t.Fatal(err)
	}
	d, err := store.PendingBackchannelRequest(ctx, f.pool, request, f.userID)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Rollback(context.Background()) }()
	var owner int
	if err := lock.QueryRow(ctx, `SELECT pg_backend_pid() FROM core.outbox WHERE topic='ciba_push'
		AND subject_key=$1 FOR UPDATE`, request).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := f.srv.commitBackchannelDecision(ctx, d, sid, f.userID, true)
		done <- err
	}()
	waitForDeviceLock(t, ctx, lock, owner, done)
	if _, err := store.TerminateSessions(ctx, lock, sid, "", store.ReasonAdminRevoke); err != nil {
		t.Fatal(err)
	}
	if err := lock.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil {
		t.Fatal("the approving session ended while waiting but the push succeeded")
	}
	var pending bool
	if err := f.pool.QueryRow(ctx, `SELECT status='pending' AND redeemed_at IS NULL AND
		NOT EXISTS (SELECT 1 FROM core.refresh_token_families WHERE client_id=$2)
		FROM core.device_authorizations WHERE id=$1::uuid`, request, f.clientID).Scan(&pending); err != nil || !pending {
		t.Fatalf("decision, redemption or refresh family survived rollback: %v", err)
	}
	if due, sealed, ok := f.parked(t, store.CIBAPushTopicName, id); !ok || due || sealed {
		t.Fatal("released a stale session's push")
	}
	f.decide(t, f.signedInCookie(t), id, "approve")
	if f.pushResponse(t, id)["refresh_token"] == nil {
		t.Fatal("a new session could not retry the approval")
	}
}

func TestCIBADecisionExpiresWhileWaitingForTheRequest(t *testing.T) {
	f := newCIBAFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	id := f.request(t)
	sid := f.sessionFor(t, f.userID)
	var request string
	if err := f.pool.QueryRow(ctx, `UPDATE core.device_authorizations SET expires_at=clock_timestamp()+interval '1 second'
		WHERE device_code_hash=$1 RETURNING id::text`, store.HashToken(id)).Scan(&request); err != nil {
		t.Fatal(err)
	}
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	var owner int
	if err := tx.QueryRow(ctx, `SELECT pg_backend_pid() FROM core.device_authorizations WHERE id=$1::uuid FOR UPDATE`, request).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- store.DecideBackchannel(ctx, f.pool, request, f.userID, sid, true) }()
	waitForDeviceLock(t, ctx, tx, owner, done)
	if _, err := tx.Exec(ctx, `SELECT pg_sleep_until(expires_at) FROM core.device_authorizations WHERE id=$1::uuid`, request); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, store.ErrDeviceCodeUnknown) {
		t.Fatalf("late decision: %v", err)
	}
}
