package adminapi

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// A token scoped to one organisation reads nothing of another's and learns nothing about
// its people, on the routes that once forgot to ask: an application's ID-JAG audiences,
// an organisation's Kerberos realms and its keys toward a SAML upstream, and a password
// set for a person, which the policy checks against their address and past passwords.
func TestAScopedTokenLearnsNothingOfAnotherOrganisation(t *testing.T) {
	s, _ := newTestServer(t)
	ctx := context.Background()
	theirs := anyOrgID(t, s)
	client := newPreconditionClient(t, s)
	person := seedSubject(t, s, true)
	var personOrg, email string
	if err := s.db.QueryRow(ctx, `SELECT org_id::text, email FROM core.users WHERE id = $1::uuid`, person).
		Scan(&personOrg, &email); err != nil {
		t.Fatal(err)
	}
	outsider := approvalToken(t, s, newDriftMigrationOrg(t, s, false), "outsider",
		ScopeClientsRead, ScopeConfigRead, ScopeUsersWrite)

	for _, path := range []string{
		"/admin/clients/" + url.PathEscape(client) + "/id-jag-audiences",
		"/admin/organizations/" + theirs + "/kerberos-realms",
		"/admin/organizations/" + theirs + "/identity-providers/anything/saml-keys",
	} {
		rec := call(t, s, http.MethodGet, path, outsider, nil)
		if out := decoded(t, rec); rec.Code != http.StatusForbidden || out["error"] != "outside_token_organisation" {
			t.Errorf("GET %s with another organisation's token answered %d %s", path, rec.Code, rec.Body.String())
		}
	}

	// A password built on the person's address: the policy would say so, telling the
	// outsider their address one guess at a time, so the outsider is refused first.
	local, _, _ := strings.Cut(email, "@")
	built := map[string]any{"password": "violet harbour " + local + " lantern quietly"}
	rec := call(t, s, http.MethodPatch, "/admin/users/"+person, outsider, built)
	if out := decoded(t, rec); rec.Code != http.StatusForbidden || out["error"] != "outside_token_organisation" {
		t.Fatalf("a password set for another organisation's person answered %d %s", rec.Code, rec.Body.String())
	}
	// Their own organisation's token is still told what is wrong with it.
	own := approvalToken(t, s, personOrg, "own", ScopeUsersWrite)
	rec = call(t, s, http.MethodPatch, "/admin/users/"+person, own, built)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "username") {
		t.Fatalf("a password built on the person's address answered their own organisation %d %s", rec.Code, rec.Body.String())
	}
}
