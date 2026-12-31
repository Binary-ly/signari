package httpapi

import (
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/store"
	"signari.dev/engine/internal/uma"
)

// Test the actual successor from request_submitted. Obtaining another ticket
// from the permission endpoint starts a new authorization process.
func ownerFixture(t *testing.T, interval time.Duration) *cibaFixture {
	t.Helper()
	f := newCIBAFixture(t)
	f.allowUserOn(t, "document", "42", "viewer", "nobody@example.test")
	if err := store.SetUMASettings(t.Context(), f.pool, f.orgID, store.UMASettings{OwnerIntervention: true, PollInterval: interval}); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *cibaFixture) askOwner(t *testing.T, permissions string) (int, map[string]any) {
	t.Helper()
	code, out := f.permission(t, f.otherClient, f.otherSecret, permissions)
	ticket, _ := out["ticket"].(string)
	if code != 201 || ticket == "" {
		t.Fatalf("permission endpoint returned %d", code)
	}
	return f.exchange(t, f.clientID, ticket, url.Values{
		"claim_token":        {f.idTokenFor(t, f.userID, f.clientID, time.Hour)},
		"claim_token_format": {uma.ClaimTokenFormatIDToken},
	})
}

func submittedTicket(t *testing.T, code int, out map[string]any) string {
	t.Helper()
	ticket, _ := out["ticket"].(string)
	if code != 403 || out["error"] != "request_submitted" || ticket == "" || out["access_token"] != nil {
		t.Fatalf("expected a polling ticket, got %d %v", code, out["error"])
	}
	return ticket
}

func (f *cibaFixture) waiting(t *testing.T) (*store.PendingRequest, string) {
	t.Helper()
	code, body := f.askOwner(t, onePermission)
	ticket := submittedTicket(t, code, body)
	rows, err := store.ListPendingRequests(t.Context(), f.pool, f.orgID)
	if err != nil || len(rows) != 1 {
		t.Fatalf("waiting requests %d: %v", len(rows), err)
	}
	return rows[0], ticket
}

func (f *cibaFixture) decideRequest(t *testing.T, id string, approve bool) error {
	t.Helper()
	return pgx.BeginFunc(t.Context(), f.pool, func(tx pgx.Tx) error {
		if !approve {
			return store.DenyUMARequest(t.Context(), tx, f.orgID, id, "")
		}
		_, err := store.ApproveUMARequest(t.Context(), tx, f.orgID, id, "viewer", "", nil)
		return err
	})
}

func TestUMADenialEndsOnlyTheOriginalRequest(t *testing.T) {
	f := ownerFixture(t, 30*time.Second)
	p, ticket := f.waiting(t)
	code, body := f.exchange(t, f.clientID, ticket, nil)
	next := submittedTicket(t, code, body)
	if ticket == next || body["interval"] != float64(30) {
		t.Fatal("poll did not rotate the ticket or keep the interval")
	}
	if err := f.decideRequest(t, p.ID, false); err != nil {
		t.Fatal(err)
	}
	code, body = f.exchange(t, f.clientID, next, nil)
	if code != 403 || body["error"] != "request_denied" || body["ticket"] != nil || body["access_token"] != nil {
		t.Errorf("poll after denial returned %d %v", code, body["error"])
	}
	if rows, err := store.ListPendingRequests(t.Context(), f.pool, f.orgID); err != nil || len(rows) != 0 {
		t.Errorf("poll reopened the decision: %d pending, %v", len(rows), err)
	}
	if code, out := f.exchange(t, f.clientID, next, nil); code != 400 || out["error"] != "invalid_grant" {
		t.Error("denied ticket was reusable")
	}
	fresh, newTicket := f.waiting(t)
	if fresh.ID == p.ID || newTicket == next {
		t.Error("new authorization did not start a separate decision")
	}
}

func TestUMAPollingIntervalLeavesTimeToPoll(t *testing.T) {
	f := ownerFixture(t, time.Hour)
	_, ticket := f.waiting(t)
	for range 2 {
		var valid bool
		err := f.pool.QueryRow(t.Context(), `SELECT expires_at > now()+interval '1 hour'
			AND expires_at <= now()+interval '61 minutes' FROM core.uma_permission_tickets
			WHERE ticket_hash=$1`, store.HashToken(ticket)).Scan(&valid)
		if err != nil || !valid {
			t.Errorf("the ticket must last through the poll but no longer than 61 minutes: %v", err)
		}
		code, body := f.exchange(t, f.clientID, ticket, nil)
		ticket = submittedTicket(t, code, body)
		if body["interval"] != float64(3600) {
			t.Fatal("wrong interval")
		}
	}
}

func TestUMAExpiredRequestCannotBeDecidedOrRevived(t *testing.T) {
	f := ownerFixture(t, 30*time.Second)
	p, ticket := f.waiting(t)
	if _, err := f.pool.Exec(t.Context(), `UPDATE core.uma_pending_requests SET expires_at=now()-interval '1 minute' WHERE id=$1`, p.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.decideRequest(t, p.ID, true); !errors.Is(err, store.ErrPendingUnknown) {
		t.Errorf("expired approval: %v", err)
	}
	if err := f.decideRequest(t, p.ID, false); !errors.Is(err, store.ErrPendingUnknown) {
		t.Errorf("expired denial: %v", err)
	}
	if err := store.DecidePendingRequest(t.Context(), f.pool, p.ID, "denied", "", ""); !errors.Is(err, store.ErrPendingUnknown) {
		t.Errorf("expiry at the final write: %v", err)
	}
	code, answer := f.exchange(t, f.clientID, ticket, nil)
	if code != 400 || answer["error"] != "invalid_grant" {
		t.Errorf("poll after expiry returned %d %v", code, answer["error"])
	}
	fresh, _ := f.waiting(t)
	if fresh.ID == p.ID {
		t.Fatal("reused an expired request")
	}
}

func TestUMAWaitingTicketIsNotAnotherClaimsInteraction(t *testing.T) {
	f := ownerFixture(t, 30*time.Second)
	f.registerClaimsRedirect(t, f.clientID, claimsReturn)
	_, ticket := f.waiting(t)
	rec := f.claimsGet(t, f.browserSession(t, f.userID), url.Values{"client_id": {f.clientID}, "ticket": {ticket}, "claims_redirect_uri": {claimsReturn}})
	if rec.Code != 400 {
		t.Fatalf("owner ticket opened another identity prompt: %d", rec.Code)
	}
	code, answer := f.exchange(t, f.clientID, ticket, nil)
	next := submittedTicket(t, code, answer)

	// A confirmation page opened before an upgrade may still be submitted.
	handle, err := newSID()
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.BeginInteraction(t.Context(), f.pool, store.Interaction{
		OrgID: f.orgID, ClientID: f.clientID, TicketHash: store.HashToken(next),
		RequestingParty: f.userID, ClaimsRedirectURI: claimsReturn,
	}, store.HashToken(handle), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	rec = f.claimsPost(t, f.browserSession(t, f.userID), strings.Repeat("A", 43), handle)
	if rec.Code != 400 || rec.Header().Get("Location") != "" {
		t.Error("an earlier confirmation replaced the polling ticket")
	}
	if code, body := f.exchange(t, f.clientID, next, nil); code != 400 || body["error"] != "invalid_grant" {
		t.Error("a confirmation must spend its ticket even on refusal")
	}
}

func TestUMAOnePendingDecisionNeverCombinesDifferentPermissions(t *testing.T) {
	f := ownerFixture(t, 30*time.Second)
	p, _ := f.waiting(t)
	code, answer := f.askOwner(t, strings.Replace(onePermission, "42", "43", 1))
	if code != 403 || answer["error"] != "request_denied" || answer["ticket"] != nil {
		t.Errorf("a different resource joined the pending request: %d %v", code, answer["error"])
	}
	rows, err := store.ListPendingRequests(t.Context(), f.pool, f.orgID)
	if err != nil || len(rows) != 1 || rows[0].ID != p.ID || rows[0].Permissions[0].ResourceID != "42" {
		t.Fatal("the first request changed")
	}
}

func TestUMAApprovedPollUsesCurrentPolicy(t *testing.T) {
	f := ownerFixture(t, 30*time.Second)
	p, ticket := f.waiting(t)
	if err := f.decideRequest(t, p.ID, true); err != nil {
		t.Fatal(err)
	}
	ok, err := store.RevokeRelation(t.Context(), f.pool, f.orgID, store.Relation{SubjectType: "user", SubjectID: f.email, Relation: "viewer", ObjectType: "document", ObjectID: "42"})
	if !ok || err != nil {
		t.Fatalf("revoking: %v %v", ok, err)
	}
	code, out := f.exchange(t, f.clientID, ticket, nil)
	if code != 403 || out["error"] != "request_denied" || out["ticket"] != nil || out["access_token"] != nil {
		t.Errorf("poll after removal returned %d %v", code, out["error"])
	}
}

func TestUMADeniedTicketStaysDeniedAfterAnotherApproval(t *testing.T) {
	f := ownerFixture(t, 30*time.Second)
	p, denied := f.waiting(t)
	if err := f.decideRequest(t, p.ID, false); err != nil {
		t.Fatal(err)
	}
	second, approved := f.waiting(t)
	if err := f.decideRequest(t, second.ID, true); err != nil {
		t.Fatal(err)
	}
	if code, body := f.exchange(t, f.clientID, denied, nil); code != 403 || body["error"] != "request_denied" || body["access_token"] != nil {
		t.Error("the second approval changed the first decision")
	}
	if code, body := f.exchange(t, f.clientID, approved, nil); code != 200 || body["scope"] != "document:42#read" {
		t.Error("the second decision was lost")
	}
}

func TestUMAPollChecksTheDecisionAndTheClient(t *testing.T) {
	f := ownerFixture(t, 30*time.Second)
	p, ticket := f.waiting(t)
	if code, body := f.exchange(t, f.otherClient, ticket, nil); code != 400 || body["error"] != "invalid_grant" {
		t.Error("a different client could poll")
	}
	// Older builds could link different permissions to the same decision.
	repeated, legacy := f.waiting(t)
	if repeated.ID != p.ID {
		t.Fatal("the same request was queued twice")
	}
	if _, err := f.pool.Exec(t.Context(), `UPDATE core.uma_permission_tickets
		SET permissions=jsonb_set(permissions,'{0,resource_id}','"43"')
		WHERE ticket_hash=$1`, store.HashToken(legacy)); err != nil {
		t.Fatal(err)
	}
	if code, body := f.exchange(t, f.clientID, legacy, nil); code != 400 || body["error"] != "invalid_grant" {
		t.Error("a ticket with different permissions polled the original decision")
	}
}

func TestUMAConcurrentSubmissionsShareOneDecision(t *testing.T) {
	f := ownerFixture(t, 30*time.Second)
	ask := store.PendingRequest{OrgID: f.orgID, ClientID: f.clientID, ResourceServer: f.otherClient,
		RequestingParty: f.userID, Permissions: []uma.Permission{{ResourceType: "document", ResourceID: "42", ResourceScopes: []string{"read"}}}}
	type result struct {
		request *store.PendingRequest
		err     error
	}
	ctx := t.Context()
	start := make(chan struct{})
	results := make(chan result, 6)
	for range cap(results) {
		go func() {
			<-start
			p, err := store.SubmitRequest(ctx, f.pool, ask, PendingRequestLifetime)
			results <- result{p, err}
		}()
	}
	close(start)
	var id string
	for range cap(results) {
		r := <-results
		if r.err != nil || r.request == nil || r.request.ID == "" {
			t.Errorf("could not submit a duplicate: %v", r.err)
			continue
		}
		if id != "" && id != r.request.ID {
			t.Error("identical submissions created different decisions")
		}
		id = r.request.ID
	}
}
