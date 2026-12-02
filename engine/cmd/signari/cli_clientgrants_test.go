package main

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"signari.dev/engine/internal/oauth"
)

// An operator replaces the grants a client may use, then grants it token exchange for
// two audiences, narrows that to itself, and withdraws it. A grant the server does not
// dispatch, no grants at all, exchange for a public client and an audience with a
// space in it are refused, and a refusal leaves what was there.
func TestAClientsGrantsAndTokenExchangeAreSetWithTheirAudiences(t *testing.T) {
	db, dsn := clientsDB(t)
	cli := clientsCLI{t: t, dsn: dsn}
	d := clientsNewDeployment(t, db, false)
	stamp := time.Now().UnixNano()
	app, spa := fmt.Sprintf("grants-%d", stamp), fmt.Sprintf("grants-spa-%d", stamp)
	cli.client(d.org, app, "https://grants.example/cb", false)
	cli.client(d.org, spa, "http://127.0.0.1:8400/cb", true)

	wanted := []string{"authorization_code", "refresh_token", oauth.GrantTypeTokenExchange}
	out := cli.must("client set-grants", "-client-id", app, "-grant-types", strings.Join(wanted, ","))
	clientsSays(t, out, "grant types: "+strings.Join(wanted, ", "),
		"token exchange is authorised by its own permission", "signari client set-exchange")
	if got := clientsColumn[[]string](t, db, app, "grant_types"); !slices.Equal(got, wanted) {
		t.Errorf("grant_types = %v", got)
	}
	cli.refused("a client with no grant types can obtain no tokens at all", "client set-grants",
		"-client-id", app, "-grant-types", "")
	cli.refused(`"implicit" is not a grant type this server dispatches`, "client set-grants",
		"-client-id", app, "-grant-types", "authorization_code,implicit")
	cli.refused("give -client-id", "client set-grants", "-grant-types", "authorization_code")
	cli.refused(`no client "`, "client set-grants", "-client-id", app+"-gone", "-grant-types", "authorization_code")
	if got := clientsColumn[[]string](t, db, app, "grant_types"); !slices.Equal(got, wanted) {
		t.Errorf("a refused change moved grant_types to %v", got)
	}

	out = cli.must("client set-exchange", "-client-id", app,
		"-exchange-audiences", "https://api-a.example, https://api-b.example,https://api-a.example")
	clientsSays(t, out, app+" may exchange tokens for itself and https://api-a.example, https://api-b.example")
	if !clientsColumn[bool](t, db, app, "may_exchange") {
		t.Error("may_exchange is off")
	}
	if got := clientsColumn[[]string](t, db, app, "exchange_audiences"); !slices.Equal(got,
		[]string{"https://api-a.example", "https://api-b.example"}) {
		t.Errorf("exchange_audiences = %v, want them trimmed and once each", got)
	}
	clientsSays(t, cli.must("client set-exchange", "-client-id", app), app+" may exchange tokens for itself only")
	if got := clientsColumn[[]string](t, db, app, "exchange_audiences"); len(got) != 0 {
		t.Errorf("exchange for itself only kept %v", got)
	}

	cli.refused(spa+" is a public client", "client set-exchange", "-client-id", spa)
	cli.refused("contains whitespace", "client set-exchange", "-client-id", app, "-exchange-audiences", "https://api a.example")
	cli.refused("give -client-id", "client set-exchange")
	cli.refused(`no client "`, "client set-exchange", "-client-id", app+"-gone")
	if clientsColumn[bool](t, db, spa, "may_exchange") {
		t.Error("a public client was granted exchange")
	}

	clientsSays(t, cli.must("client set-exchange", "-client-id", app, "-may-exchange=false"),
		app+" may no longer exchange tokens")
	if clientsColumn[bool](t, db, app, "may_exchange") {
		t.Error("withdrawing exchange left may_exchange on")
	}
}

// An operator pairs a client with the identity providers whose assertions it may
// exchange: one that does not accept assertions yet and one that is disabled are
// paired with a note saying so, a provider of another organisation is refused, and an
// empty list pairs it with none, stored empty rather than NULL.
func TestAClientIsPairedWithAssertionIssuersOfItsOwnOrganisationOnly(t *testing.T) {
	db, dsn := clientsDB(t)
	cli := clientsCLI{t: t, dsn: dsn}
	d := clientsNewDeployment(t, db, false)
	elsewhere := clientsNewDeployment(t, db, false)
	ctx := context.Background()
	stamp := time.Now().UnixNano()
	app := fmt.Sprintf("assert-%d", stamp)
	corp, workloads, foreign := fmt.Sprintf("corp-%d", stamp), fmt.Sprintf("ci-%d", stamp), fmt.Sprintf("far-%d", stamp)
	cli.client(d.org, app, "https://assert.example/cb", false)
	for _, p := range []struct{ org, slug string }{{d.org, corp}, {elsewhere.org, foreign}} {
		if _, err := db.Exec(ctx, `INSERT INTO core.identity_providers
			(org_id, slug, display_name, kind, client_id, enabled, allow_jwt_bearer)
			VALUES ($1::uuid, $2, 'Corporate sign-in', 'oidc', 'signari', true, false)`, p.org, p.slug); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(ctx, `INSERT INTO core.identity_providers (org_id, slug, display_name, kind, client_id,
		issuer, jwks_url, allow_signup, allow_linking, enabled, allow_jwt_bearer)
		VALUES ($1::uuid, $2, 'CI workloads', 'assertion', '', $3, $3 || '/jwks', false, false, false, true)`,
		d.org, workloads, fmt.Sprintf("https://ci-%d.issuer.test", stamp)); err != nil {
		t.Fatal(err)
	}

	out := cli.must("client set-assertion-issuers", "-client-id", app, "-issuers", corp+", "+workloads)
	clientsSays(t, out, "NOTE: "+corp+" does not accept assertions yet",
		"signari idp assertions -slug "+corp+" -allow-assertions", "NOTE: "+workloads+" is disabled",
		app+" may exchange assertions from: "+corp+", "+workloads)
	if strings.Contains(out, "NOTE: "+workloads+" does not accept") {
		t.Errorf("a provider that accepts assertions was said not to:\n%s", out)
	}
	if got := clientsColumn[[]string](t, db, app, "jwt_bearer_providers"); !slices.Equal(got, []string{corp, workloads}) {
		t.Errorf("jwt_bearer_providers = %v", got)
	}

	cli.refused(`no identity provider "`+foreign+`" in this client's organisation`, "client set-assertion-issuers",
		"-client-id", app, "-issuers", foreign)
	cli.refused("`signari idp list` shows the registered ones", "client set-assertion-issuers",
		"-client-id", app, "-issuers", "nobody-"+corp)
	cli.refused("-client-id is required", "client set-assertion-issuers", "-issuers", corp)
	cli.refused(`no client "`, "client set-assertion-issuers", "-client-id", app+"-gone", "-issuers", corp)
	if got := clientsColumn[[]string](t, db, app, "jwt_bearer_providers"); len(got) != 2 {
		t.Errorf("a refused pairing changed the list to %v", got)
	}

	clientsSays(t, cli.must("client set-assertion-issuers", "-client-id", app, "-issuers", ""),
		app+" may no longer exchange assertions from any issuer")
	if !clientsColumn[bool](t, db, app, "jwt_bearer_providers IS NOT NULL AND cardinality(jwt_bearer_providers) = 0") {
		t.Error("pairing with none did not leave an empty list")
	}
}

// An operator lets a client that signed somebody in here have an Identity Assertion
// JWT Authorization Grant for another authorization server, lists it, replaces what it
// may carry, and forgets it. An audience that is not https, a server name left out, an
// algorithm grants are not signed with, and an instance with no key to sign one, are
// refused.
func TestAClientIsAllowedIdentityAssertionGrantsForAnotherServer(t *testing.T) {
	db, dsn := clientsDB(t)
	cli := clientsCLI{t: t, dsn: dsn}
	keyed := clientsNewDeployment(t, db, true)
	bare := clientsNewDeployment(t, db, false)
	stamp := time.Now().UnixNano()
	app, other := fmt.Sprintf("jag-%d", stamp), fmt.Sprintf("jag-bare-%d", stamp)
	cli.client(keyed.org, app, "https://jag.example/cb", false)
	cli.client(bare.org, other, "https://jag.example/cb", false)
	const partner = "https://as.partner.example"
	type entry struct {
		Audience       string   `json:"audience"`
		RemoteClientID string   `json:"remote_client_id"`
		Resources      []string `json:"resources"`
		Scopes         []string `json:"scopes"`
		Alg            string   `json:"alg"`
	}
	listed := func() []entry {
		t.Helper()
		return clientsJSON[[]entry](t, cli.must("client id-jag-audiences", "-client-id", app, "-o", "json"))
	}

	clientsSays(t, cli.must("client id-jag-audiences", "-client-id", app), app+" may have no grants")
	if got := listed(); len(got) != 0 {
		t.Fatalf("a new client may have grants: %v", got)
	}

	clientsSays(t, cli.must("client id-jag-allow", "-client-id", app, "-audience", partner,
		"-remote-client-id", "partner-crm", "-resources", "https://api.partner.example/", "-scopes", "read,write"),
		app+" may have a grant for "+partner+", where it is partner-crm")
	got := listed()
	if len(got) != 1 || got[0].Audience != partner || got[0].RemoteClientID != "partner-crm" || got[0].Alg != "RS256" ||
		!slices.Equal(got[0].Resources, []string{"https://api.partner.example/"}) ||
		!slices.Equal(got[0].Scopes, []string{"read", "write"}) {
		t.Errorf("listed %+v", got)
	}

	cli.must("client id-jag-allow", "-client-id", app, "-audience", partner, "-remote-client-id", "partner-crm-2",
		"-alg", "ES256")
	got = listed()
	if len(got) != 1 || got[0].RemoteClientID != "partner-crm-2" || got[0].Alg != "ES256" ||
		len(got[0].Resources) != 0 || len(got[0].Scopes) != 0 {
		t.Errorf("allowing again did not replace the entry whole: %+v", got)
	}
	clientsSays(t, cli.must("client id-jag-audiences", "-client-id", app), partner+"  as partner-crm-2")

	cli.refused("-client-id, -audience and -remote-client-id are required", "client id-jag-allow",
		"-client-id", app, "-audience", partner)
	cli.refused("an https URL", "client id-jag-allow", "-client-id", app, "-audience", "http://as.partner.example",
		"-remote-client-id", "partner-crm")
	cli.refused("a grant is signed with one of RS256, ES256", "client id-jag-allow", "-client-id", app,
		"-audience", partner, "-remote-client-id", "partner-crm", "-alg", "PS256")
	cli.refused("this instance holds no active RS256 key", "client id-jag-allow", "-client-id", other,
		"-audience", partner, "-remote-client-id", "partner-crm")
	cli.refused(`no client "`, "client id-jag-allow", "-client-id", app+"-gone", "-audience", partner,
		"-remote-client-id", "partner-crm")
	cli.refused("-client-id is required", "client id-jag-audiences")
	cli.refused("-o is text or json", "client id-jag-audiences", "-client-id", app, "-o", "yaml")

	clientsSays(t, cli.must("client id-jag-forget", "-client-id", app, "-audience", partner),
		app+" may no longer have a grant for "+partner)
	if got := listed(); len(got) != 0 {
		t.Errorf("a forgotten entry is still listed: %v", got)
	}
	cli.refused(app+" has no entry for "+partner, "client id-jag-forget", "-client-id", app, "-audience", partner)
	cli.refused("-client-id and -audience are required", "client id-jag-forget", "-client-id", app)
}

// An operator chooses how a client receives backchannel authentication results, lets
// a client being migrated in use the hybrid flow until a review date, and registers
// its UMA claims redirection URIs. Poll with an endpoint, ping or push without one, an
// http endpoint, a hybrid exemption with no date, and a claims URI that is not https
// or carries a fragment are refused.
func TestAClientsBackchannelHybridAndClaimsRedirectSettingsAreHeldToTheirRules(t *testing.T) {
	db, dsn := clientsDB(t)
	cli := clientsCLI{t: t, dsn: dsn}
	d := clientsNewDeployment(t, db, false)
	app := fmt.Sprintf("ciba-%d", time.Now().UnixNano())
	gone := app + "-gone"
	cli.client(d.org, app, "https://ciba.example/cb", false)
	const notify = "https://ciba.example/notify"

	out := cli.must("client set-ciba", "-client-id", app, "-delivery", "ping", "-notification-endpoint", " "+notify+" ")
	clientsSays(t, out, app+" delivers backchannel results by ping", "notification endpoint: "+notify)
	if got := clientsColumn[string](t, db, app, "backchannel_token_delivery_mode"); got != "ping" {
		t.Errorf("delivery mode = %s", got)
	}
	if got := clientsColumn[*string](t, db, app, "backchannel_client_notification_endpoint"); got == nil || *got != notify {
		t.Errorf("notification endpoint = %v", got)
	}
	clientsSays(t, cli.must("client set-ciba", "-client-id", app, "-delivery", "push", "-notification-endpoint", notify),
		"Push delivers the TOKENS to that endpoint")
	cli.refused("poll mode has the client collect the result itself", "client set-ciba", "-client-id", app,
		"-delivery", "poll", "-notification-endpoint", notify)
	cli.refused("push mode needs a notification endpoint", "client set-ciba", "-client-id", app, "-delivery", "push")
	cli.refused("the notification endpoint must be https", "client set-ciba", "-client-id", app,
		"-delivery", "ping", "-notification-endpoint", "http://ciba.example/notify")
	cli.refused(`the CIBA delivery mode is poll, ping or push, not "smoke"`, "client set-ciba", "-client-id", app,
		"-delivery", "smoke")
	cli.refused("give -client-id", "client set-ciba", "-delivery", "poll")
	cli.refused(`no client "`+gone, "client set-ciba", "-client-id", gone)
	if got := clientsColumn[string](t, db, app, "backchannel_token_delivery_mode"); got != "push" {
		t.Errorf("a refused change moved the delivery mode to %s", got)
	}
	cli.must("client set-ciba", "-client-id", app)
	if clientsColumn[string](t, db, app, "backchannel_token_delivery_mode") != "poll" ||
		clientsColumn[*string](t, db, app, "backchannel_client_notification_endpoint") != nil {
		t.Error("poll, the default, left a notification endpoint or another mode")
	}

	out = cli.must("client set-hybrid", "-client-id", app, "-review-by", "2027-06-30")
	clientsSays(t, out, app+` may now use response_type "code id_token"`, "review by 2027-06-30",
		"the access token still never crosses the front channel")
	if !clientsColumn[bool](t, db, app, "allow_hybrid") ||
		clientsColumn[string](t, db, app, "hybrid_review_by::text") != "2027-06-30" ||
		!clientsColumn[bool](t, db, app, "'code id_token' = ANY(response_types)") {
		t.Error("the hybrid exemption, its date or its response type was not stored")
	}
	cli.refused("give -review-by", "client set-hybrid", "-client-id", app)
	cli.refused(`the review date is YYYY-MM-DD, not "next spring"`, "client set-hybrid", "-client-id", app,
		"-review-by", "next spring")
	cli.refused("give -client-id", "client set-hybrid", "-review-by", "2027-06-30")
	cli.refused(`no client "`+gone, "client set-hybrid", "-client-id", gone, "-review-by", "2027-06-30")

	out = cli.must("client set-claims-redirects", "-client-id", app, "-claims-redirect-uris", "https://ciba.example/claims")
	clientsSays(t, out, app+" may send requesting parties back to:", "https://ciba.example/claims")
	if strings.Contains(out, "MUST now send") {
		t.Errorf("one registered URI was warned about as several:\n%s", out)
	}
	out = cli.must("client set-claims-redirects", "-client-id", app,
		"-claims-redirect-uris", "https://ciba.example/claims,https://ciba.example/claims-2")
	clientsSays(t, out, "MUST now send claims_redirect_uri explicitly")
	if got := clientsColumn[[]string](t, db, app, "claims_redirect_uris"); !slices.Equal(got,
		[]string{"https://ciba.example/claims", "https://ciba.example/claims-2"}) {
		t.Errorf("claims_redirect_uris = %v", got)
	}
	cli.refused("must use https", "client set-claims-redirects", "-client-id", app,
		"-claims-redirect-uris", "http://ciba.example/claims")
	cli.refused("must not contain a fragment", "client set-claims-redirects", "-client-id", app,
		"-claims-redirect-uris", "https://ciba.example/claims#top")
	cli.refused("-client-id is required", "client set-claims-redirects", "-claims-redirect-uris", "https://ciba.example/c")
	cli.refused(`no client "`+gone, "client set-claims-redirects", "-client-id", gone)
	clientsSays(t, cli.must("client set-claims-redirects", "-client-id", app, "-claims-redirect-uris", ""),
		app+" has no claims redirection URIs")
	if !clientsColumn[bool](t, db, app, "claims_redirect_uris IS NOT NULL AND cardinality(claims_redirect_uris) = 0") {
		t.Error("clearing the claims redirection URIs did not leave an empty list")
	}
}
