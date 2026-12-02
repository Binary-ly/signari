package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"signari.dev/engine/internal/store"
)

// An operator registers an RFC 9396 authorization details type, lets one client ask
// for it, and lists who may. The type is looked for in the client's own organisation:
// one of the same name in another organisation is that organisation's, and a type only
// another organisation registered cannot be allowed. A type with fields outside the
// RFC's common ones, or a required field it does not have, is refused.
func TestAnAuthorizationDetailsTypeIsAllowedOnlyForItsOwnOrganisationsClients(t *testing.T) {
	db, dsn := clientsDB(t)
	cli := clientsCLI{t: t, dsn: dsn}
	d := clientsNewDeployment(t, db, false)
	other := clientsNewDeployment(t, db, false)
	stamp := time.Now().UnixNano()
	app := fmt.Sprintf("rar-%d", stamp)
	typ, theirs := fmt.Sprintf("payment_initiation_%d", stamp), fmt.Sprintf("account_information_%d", stamp)
	cli.client(d.org, app, "https://rar.example/cb", false)
	type listed struct {
		Type        string   `json:"type"`
		Description string   `json:"description"`
		Fields      []string `json:"fields"`
		Required    []string `json:"required"`
		Clients     []string `json:"clients"`
	}
	named := func(name string) []listed {
		t.Helper()
		var out []listed
		for _, l := range clientsJSON[[]listed](t, cli.must("rar list", "-o", "json")) {
			if l.Type == name {
				out = append(out, l)
			}
		}
		return out
	}

	out := cli.must("rar register", "-org", d.org, "-type", typ, "-fields", "locations, actions,datatypes",
		"-required", "actions", "-describe", "Initiates a payment")
	clientsSays(t, out, "authorization details type "+typ, "required : actions", "No client may request it yet",
		"signari rar allow -client-id <id> -type "+typ)
	cli.must("rar register", "-org", other.org, "-type", typ, "-fields", "actions")
	cli.must("rar register", "-org", other.org, "-type", theirs, "-fields", "datatypes")
	got := named(typ)
	if len(got) != 2 {
		t.Fatalf("%d types named %s listed, want one for each organisation", len(got), typ)
	}
	for _, l := range got {
		if len(l.Clients) != 0 {
			t.Errorf("a type nobody was allowed lists %v", l.Clients)
		}
	}

	clientsSays(t, cli.must("rar allow", "-client-id", app, "-type", typ),
		"client "+app+" may now request authorization_details of type "+typ)
	cli.must("rar allow", "-client-id", app, "-type", typ)
	cli.refused("the client's organisation has no authorization details type", "rar allow", "-client-id", app,
		"-type", theirs)
	mine, others := 0, 0
	for _, l := range named(typ) {
		switch {
		case slices.Equal(l.Clients, []string{app}):
			mine++
			if l.Description != "Initiates a payment" || !slices.Equal(l.Fields, []string{"locations", "actions", "datatypes"}) ||
				!slices.Equal(l.Required, []string{"actions"}) {
				t.Errorf("listed %+v", l)
			}
		case len(l.Clients) == 0:
			others++
		default:
			t.Errorf("listed clients %v", l.Clients)
		}
	}
	if mine != 1 || others != 1 {
		t.Errorf("the client is allowed the type in %d organisations and not in %d; want 1 and 1", mine, others)
	}
	if n := clientsValue[int](t, db, `SELECT count(*) FROM core.client_authorization_detail_types
		WHERE client_id = $1 AND type = $2 AND org_id = $3::uuid`, app, typ, d.org); n != 1 {
		t.Errorf("%d permissions stored, want 1 in the client's own organisation", n)
	}
	clientsSays(t, cli.must("rar list"), typ, "Initiates a payment", "clients  : "+app,
		"clients  : none -- no client can request this yet")

	cli.must("rar register", "-org", d.org, "-type", typ, "-fields", "actions,identifier")
	if got := clientsValue[[]string](t, db, `SELECT fields FROM core.authorization_detail_types
		WHERE org_id = $1::uuid AND type = $2`, d.org, typ); !slices.Equal(got, []string{"actions", "identifier"}) {
		t.Errorf("registering again did not replace the fields: %v", got)
	}

	cli.refused("give -org", "rar register", "-type", typ, "-fields", "actions")
	cli.refused("give -type", "rar register", "-org", d.org, "-fields", "actions")
	cli.refused("a type with no fields carries no permission", "rar register", "-org", d.org, "-type", typ+"_x")
	cli.refused(`"amount" is not one of RFC 9396 section 2.2's common data fields`, "rar register", "-org", d.org,
		"-type", typ+"_x", "-fields", "actions,amount")
	cli.refused(`"privileges" is required and not one of the fields`, "rar register", "-org", d.org,
		"-type", typ+"_x", "-fields", "actions", "-required", "privileges")
	cli.refused("give -client-id and -type", "rar allow", "-client-id", app)
	cli.refused(`no client "`, "rar allow", "-client-id", app+"-gone", "-type", typ)
	cli.refused("-o is text or json", "rar list", "-o", "yaml")
	if n := clientsValue[int](t, db, `SELECT count(*) FROM core.authorization_detail_types WHERE type = $1`,
		typ+"_x"); n != 0 {
		t.Error("a refused type was stored")
	}
}

// An operator registers a resource server an organisation's tokens may be audienced
// to, lists it with the address of its metadata, renames it keeping its scopes, and
// removes it. A resource that is not an absolute http or https URI, carries a fragment,
// has a scope with a space, or is the deployment's own Admin API is refused, and each
// change is audited against the organisation.
func TestAResourceServerIsRegisteredListedRenamedAndRemoved(t *testing.T) {
	db, dsn := clientsDB(t)
	cli := clientsCLI{t: t, dsn: dsn}
	d := clientsNewDeployment(t, db, false)
	resource := fmt.Sprintf("https://api-%d.example/", time.Now().UnixNano())
	type listed struct {
		Resource    string   `json:"resource"`
		Name        string   `json:"name"`
		Scopes      []string `json:"scopes"`
		MetadataURL string   `json:"metadata_url"`
	}
	list := func() []listed {
		t.Helper()
		return clientsJSON[[]listed](t, cli.must("resource list", "-org", d.org, "-o", "json"))
	}

	clientsSays(t, cli.must("resource list", "-org", d.org), "no resource servers: every resource indicator is refused")
	clientsSays(t, cli.must("resource add", "-org", d.org, "-resource", resource, "-name", "Payments API",
		"-scopes", "payments:read, payments:write"), "registered "+resource)
	got := list()
	if len(got) != 1 || got[0].Resource != resource || got[0].Name != "Payments API" ||
		!slices.Equal(got[0].Scopes, []string{"payments:read", "payments:write"}) {
		t.Fatalf("listed %+v", got)
	}
	if prefix := d.issuer + store.ResourceMetadataPath; !strings.HasPrefix(got[0].MetadataURL, prefix) ||
		len(got[0].MetadataURL) == len(prefix) {
		t.Errorf("the metadata URL %q is not under %s", got[0].MetadataURL, prefix)
	}

	cli.must("resource add", "-org", d.org, "-resource", resource, "-name", "Payments")
	if got := list(); len(got) != 1 || got[0].Name != "Payments" || len(got[0].Scopes) != 2 {
		t.Errorf("renaming without -scopes gave %+v; the scopes should stay", got)
	}
	clientsSays(t, cli.must("resource list", "-org", d.org), resource+"  Payments", "metadata "+d.issuer)
	if n := clientsValue[int](t, db, `SELECT count(*) FROM core.audit_events WHERE event_type = 'admin.cli_command'
		AND org_id = $1::uuid AND detail->>'command' = 'resource add'`, d.org); n != 2 {
		t.Errorf("%d audit records of resource add in the organisation, want 2", n)
	}

	cli.refused("resource add needs -org and -resource", "resource add", "-org", d.org)
	cli.refused("must be an absolute URI", "resource add", "-org", d.org, "-resource", "api.example")
	cli.refused("must be an http or https URI", "resource add", "-org", d.org, "-resource", "urn:example:api")
	cli.refused("must not contain a fragment", "resource add", "-org", d.org, "-resource", resource+"#v1")
	cli.refused("a scope is one word", "resource add", "-org", d.org, "-resource", resource, "-scopes", "read all")
	cli.refused("Admin API audience", "resource add", "-org", d.org, "-resource", d.issuer+"/admin")
	cli.refused("resource list needs -org", "resource list")
	cli.refused("-o is text or json", "resource list", "-org", d.org, "-o", "yaml")
	if got := list(); len(got) != 1 {
		t.Errorf("a refused resource was registered: %+v", got)
	}

	clientsSays(t, cli.must("resource remove", "-org", d.org, "-resource", resource), "removed "+resource)
	if got := list(); len(got) != 0 {
		t.Errorf("a removed resource is still listed: %+v", got)
	}
	cli.refused("is not registered in that organisation", "resource remove", "-org", d.org, "-resource", resource)
	cli.refused("resource remove needs -org and -resource", "resource remove", "-org", d.org)
}

// An operator turns dynamic registration on behind initial access tokens, then opens
// it, which takes confidential registration off again unless repeated. Tokens are
// minted with a use limit and an expiry, their secret printed once and kept only as a
// hash, and revoked by id, or by name when one live token has it. Another
// organisation cannot revoke them.
func TestDynamicRegistrationIsEnabledAndItsTokensMintedAndRevoked(t *testing.T) {
	db, dsn := clientsDB(t)
	cli := clientsCLI{t: t, dsn: dsn}
	d := clientsNewDeployment(t, db, false)
	other := clientsNewDeployment(t, db, false)
	type policy struct {
		Enabled, Open, Confidential bool
		Max                         int
		Scopes                      []string
	}
	stored := func() policy {
		t.Helper()
		var p policy
		if err := db.QueryRow(t.Context(), `SELECT enabled, open, allow_confidential, max_clients, allowed_scopes
			FROM core.registration_policies WHERE org_id = $1::uuid`, d.org).
			Scan(&p.Enabled, &p.Open, &p.Confidential, &p.Max, &p.Scopes); err != nil {
			t.Fatal(err)
		}
		return p
	}

	out := cli.must("registration enable", "-org", d.org, "-scopes", "openid, email", "-max-clients", "5",
		"-allow-confidential")
	clientsSays(t, out, "scopes  : openid, email", "ceiling : 5 clients", "a registrant asking for a secret gets one",
		"Callers need an initial access token")
	if p := stored(); !p.Enabled || p.Open || !p.Confidential || p.Max != 5 || !slices.Equal(p.Scopes, []string{"openid", "email"}) {
		t.Errorf("stored %+v", p)
	}
	out = cli.must("registration enable", "-org", d.org, "-open")
	clientsSays(t, out, "OPEN: anybody who can reach /oauth2/register may create a client", "public only",
		"ceiling : 100 clients")
	if p := stored(); !p.Open || p.Confidential || p.Max != 100 || !slices.Equal(p.Scopes, store.DefaultRegistrationScopes) {
		t.Errorf("reopening stored %+v; confidential registration should be off unless repeated", p)
	}
	cli.refused("give -org, the organisation to enable registration for", "registration enable", "-open")

	mint := func(flags ...string) (secret, id string) {
		t.Helper()
		out := cli.must("registration token", append([]string{"-org", d.org, "-name", "partner"}, flags...)...)
		secret, id = clientsLine(out, "sgnreg_"), clientsLine(out, "id   :")
		if secret == "" || id == "" {
			t.Fatalf("no secret or id printed:\n%s", out)
		}
		return "sgnreg_" + secret, id
	}
	out = cli.must("registration token", "-org", d.org, "-name", "spare")
	clientsSays(t, out, "uses : unlimited -- consider -uses to bound it", "Shown once")
	spare := clientsLine(out, "id   :")
	secret, first := mint("-uses", "3", "-expires-in", "1h")
	sum := sha256.Sum256([]byte(secret))
	if n := clientsValue[int](t, db, `SELECT count(*) FROM core.registration_tokens
		WHERE id = $1::uuid AND org_id = $2::uuid AND token_hash = $3 AND remaining = 3
		  AND expires_at BETWEEN now() + interval '50 minutes' AND now() + interval '70 minutes'`,
		first, d.org, sum[:]); n != 1 {
		t.Error("the token is not stored as the hash of the secret printed, with its uses and expiry")
	}
	_, second := mint()

	cli.refused(`2 unrevoked tokens are named "partner"`, "registration revoke", "-org", d.org, "-name", "partner")
	cli.refused("give -org, and -name or -token-id (one of them)", "registration revoke", "-org", d.org,
		"-name", "partner", "-token-id", first)
	cli.refused("give -org, and -name or -token-id (one of them)", "registration revoke", "-org", d.org)
	cli.refused("no unrevoked registration token matches in that organisation", "registration revoke",
		"-org", other.org, "-token-id", spare)
	clientsSays(t, cli.must("registration revoke", "-org", d.org, "-token-id", first),
		"registration token "+first+" is revoked")
	clientsSays(t, cli.must("registration revoke", "-org", d.org, "-name", "partner"),
		"registration token "+second+" is revoked")
	cli.refused("no unrevoked registration token matches", "registration revoke", "-org", d.org, "-name", "partner")
	cli.refused("give -org and -name", "registration token", "-org", d.org)
	if n := clientsValue[int](t, db, `SELECT count(*) FROM core.registration_tokens
		WHERE org_id = $1::uuid AND revoked_at IS NULL`, d.org); n != 1 {
		t.Errorf("%d live tokens, want only the spare one", n)
	}
}

// An operator lists, adds and forgets the rules that let a client_id URL sign people
// in. A prefix that is not an https URL ending in a slash, or a scope with a space, is
// refused before anything is read; and with several instances in the database and
// none named, each command refuses rather than act on whichever came first.
func TestClientMetadataRulesRefuseABadPrefixAndNeverGuessTheInstance(t *testing.T) {
	db, dsn := clientsDB(t)
	cli := clientsCLI{t: t, dsn: dsn}
	d := clientsNewDeployment(t, db, false)
	t.Setenv("SIGNARI_ISSUER", "")
	prefix := fmt.Sprintf("https://apps-%d.example/clients/", time.Now().UnixNano())

	cli.refused("-url-prefix and -org are required", "client-metadata allow", "-url-prefix", prefix)
	cli.refused("the prefix is an https URL with a host and a path ending in /", "client-metadata allow",
		"-org", d.org, "-url-prefix", strings.TrimSuffix(prefix, "/"))
	cli.refused("the prefix is an https URL with a host and a path ending in /", "client-metadata allow",
		"-org", d.org, "-url-prefix", "http"+strings.TrimPrefix(prefix, "https"))
	cli.refused(`"read all" is not a scope`, "client-metadata allow", "-org", d.org, "-url-prefix", prefix,
		"-scopes", "openid,read all")
	cli.refused("-url-prefix is required", "client-metadata forget")
	cli.refused("-o is text or json", "client-metadata rules", "-o", "yaml")

	cli.refused("instances; set SIGNARI_ISSUER", "client-metadata allow", "-org", d.org, "-url-prefix", prefix,
		"-scopes", "openid")
	cli.refused("instances; set SIGNARI_ISSUER", "client-metadata rules")
	cli.refused("instances; set SIGNARI_ISSUER", "client-metadata forget", "-url-prefix", prefix)
	if n := clientsValue[int](t, db, `SELECT count(*) FROM core.client_metadata_rules WHERE org_id = $1::uuid`,
		d.org); n != 0 {
		t.Errorf("%d rules stored for an instance nobody named", n)
	}
}

// An operator names an instance with SIGNARI_ISSUER and lets client_id URLs under a
// prefix sign people in to one of its organisations, lists the rule, and changes the
// scopes it allows. An organisation of another instance is refused. Forgetting the
// rule deletes the clients it admitted and leaves a client somebody made by hand.
func TestAClientMetadataRuleIsKeptForTheInstanceSIGNARIISSUERNames(t *testing.T) {
	db, dsn := clientsDB(t)
	cli := clientsCLI{t: t, dsn: dsn}
	d := clientsNewDeployment(t, db, false)
	elsewhere := clientsNewDeployment(t, db, false)
	t.Setenv("SIGNARI_ISSUER", d.issuer)
	stamp := time.Now().UnixNano()
	prefix := fmt.Sprintf("https://apps-%d.example/clients/", stamp)
	admitted, made := fmt.Sprintf("admitted-%d", stamp), fmt.Sprintf("made-%d", stamp)
	type rule struct {
		URLPrefix string   `json:"url_prefix"`
		OrgID     string   `json:"org_id"`
		Scopes    []string `json:"scopes"`
	}
	stored := func() []rule {
		t.Helper()
		rows, err := db.Query(context.Background(), `SELECT url_prefix, org_id::text, scopes
			FROM core.client_metadata_rules WHERE instance_id = $1::uuid ORDER BY url_prefix`, d.instance)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []rule
		for rows.Next() {
			var r rule
			if err := rows.Scan(&r.URLPrefix, &r.OrgID, &r.Scopes); err != nil {
				t.Fatal(err)
			}
			out = append(out, r)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}

	clientsSays(t, cli.must("client-metadata rules"), "no rules, so no metadata document is ever fetched")
	clientsSays(t, cli.must("client-metadata allow", "-org", d.org, "-url-prefix", prefix, "-scopes", "openid"),
		"a client_id under "+prefix+" may sign people in to organisation "+d.org)
	if got := stored(); len(got) != 1 || got[0].URLPrefix != prefix || got[0].OrgID != d.org ||
		!slices.Equal(got[0].Scopes, []string{"openid"}) {
		t.Fatalf("stored %+v", got)
	}

	cli.must("client-metadata allow", "-org", d.org, "-url-prefix", prefix, "-scopes", "openid, profile")
	want := rule{URLPrefix: prefix, OrgID: d.org, Scopes: []string{"openid", "profile"}}
	if got := stored(); len(got) != 1 || !slices.Equal(got[0].Scopes, want.Scopes) {
		t.Errorf("allowing the prefix again did not replace its scopes: %+v", got)
	}
	listed := clientsJSON[[]rule](t, cli.must("client-metadata rules", "-o", "json"))
	if len(listed) != 1 || listed[0].URLPrefix != want.URLPrefix || listed[0].OrgID != want.OrgID ||
		!slices.Equal(listed[0].Scopes, want.Scopes) {
		t.Errorf("listed %+v, want only %+v", listed, want)
	}
	clientsSays(t, cli.must("client-metadata rules"), prefix+"  organisation "+d.org)

	cli.refused("is not in this instance", "client-metadata allow", "-org", elsewhere.org,
		"-url-prefix", fmt.Sprintf("https://other-%d.example/clients/", stamp))
	if n := clientsValue[int](t, db, `SELECT count(*) FROM core.client_metadata_rules WHERE org_id = $1::uuid`,
		elsewhere.org); n != 0 {
		t.Errorf("%d rules stored for an organisation of another instance", n)
	}

	// A client the rule let in carries its prefix; one an operator made does not.
	cli.client(d.org, admitted, "https://apps.example/cb", false)
	cli.client(d.org, made, "https://apps.example/cb", false)
	if _, err := db.Exec(context.Background(), `UPDATE core.clients SET client_metadata_prefix = $2
		WHERE client_id = $1`, admitted, prefix); err != nil {
		t.Fatal(err)
	}
	clientsSays(t, cli.must("client-metadata forget", "-url-prefix", prefix),
		"no longer fetching under "+prefix+"; 1 clients it admitted are gone")
	if got := stored(); len(got) != 0 {
		t.Errorf("a forgotten rule is still stored: %+v", got)
	}
	if n := clientsValue[int](t, db, `SELECT count(*) FROM core.clients WHERE client_id = $1`, admitted); n != 0 {
		t.Error("a client the forgotten rule admitted was kept")
	}
	if n := clientsValue[int](t, db, `SELECT count(*) FROM core.clients WHERE client_id = $1`, made); n != 1 {
		t.Error("forgetting a rule deleted a client somebody made by hand")
	}
	cli.refused("no rule for "+prefix, "client-metadata forget", "-url-prefix", prefix)
	clientsSays(t, cli.must("client-metadata rules"), "no rules, so no metadata document is ever fetched")
}
