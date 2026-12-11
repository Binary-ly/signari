package spiketest

import (
	"crypto/rand"
	"database/sql"
	"fmt"
	"testing"
)

// The display names of the planted directory and SCIM source: in no slug, so a search
// that finds them found them by name.
const (
	DirectoryName = "Head office"
	ScimName      = "HR system"
)

// Configuration is one of each row the configuration screens list, as planted: the
// name each screen shows for it.
type Configuration struct {
	Scope, Attribute, Claim, Directory, Scim string
	// ScopeDescription is longer than the Scopes screen shows of it.
	ScopeDescription string
}

// PlantConfiguration plants a scope, an attribute, a claim mapper over it, a Google
// directory and a SCIM source in the organisation, as admin/tests/Feature/
// ConsoleScreensTest.php's plantScreens does, each name ending in suffix. Removing the
// organisation removes them.
func PlantConfiguration(t testing.TB, m *sql.DB, org, suffix string) Configuration {
	t.Helper()
	tg := tag()
	c := Configuration{
		Scope:            "console.scope." + tg + suffix,
		Attribute:        "console_attribute_" + tg + suffix,
		Claim:            "console_claim_" + tg + suffix,
		Directory:        "console-directory-" + tg + suffix,
		Scim:             "console-scim-" + tg + suffix,
		ScopeDescription: "Reads the console's own test rows, which nothing outside these tests ever sees " + tg,
	}
	var attribute string
	if err := m.QueryRow(`insert into core.user_attribute_schema (org_id, name) values ($1::uuid, $2) returning id::text`,
		org, c.Attribute).Scan(&attribute); err != nil {
		t.Fatalf("planting an attribute: %v", err)
	}
	plant := func(what, query string, args ...any) {
		t.Helper()
		if _, err := m.Exec(query, args...); err != nil {
			t.Fatalf("planting %s: %v", what, err)
		}
	}
	plant("a scope", `insert into core.scopes (org_id, name, display_name, description)
		values ($1::uuid, $2, 'Console scope', $3)`, org, c.Scope, c.ScopeDescription)
	plant("a claim mapper", `insert into core.claim_mappers (org_id, attribute_id, claim_name, destination)
		values ($1::uuid, $2::uuid, $3, 'id_token')`, org, attribute, c.Claim)
	plant("a directory", `insert into core.directory_sources (org_id, kind, slug, display_name, credentials_enc, on_missing, dry_run)
		values ($1::uuid, 'google', $2, $3, '\x00'::bytea, 'deactivate', true)`, org, c.Directory, DirectoryName)
	plant("a SCIM source", `insert into core.scim_sources (org_id, slug, display_name, token_hash, on_delete)
		values ($1::uuid, $2, $3, '\x00'::bytea, 'deactivate')`, org, c.Scim, ScimName)
	return c
}

// planter runs one insert, failing the test with what was being planted.
func planter(t testing.TB, m *sql.DB) func(what, query string, args ...any) {
	return func(what, query string, args ...any) {
		t.Helper()
		if _, err := m.Exec(query, args...); err != nil {
			t.Fatalf("planting %s: %v", what, err)
		}
	}
}

// Authorization is the organisation's access policy and authorization model, and the
// relations held in it, as planted: the text each screen shows for them.
type Authorization struct {
	// Policy is the first of the policy's three lines; Model is the model's one line.
	Policy, Model string
	// Subject holds a relation for good; Lapsed held one that has run out.
	Subject, Lapsed string
}

// PlantAuthorization plants the organisation's access policy, closed by default, its
// authorization model, a relation held for good and one that ran out, as
// admin/tests/Feature/ConfigurationScreensTest.php plants them, each name ending in suffix.
// An organisation has one policy and one model, so plant into an organisation once.
// Removing the organisation removes them.
func PlantAuthorization(t testing.TB, m *sql.DB, org, suffix string) Authorization {
	t.Helper()
	tg := tag()
	a := Authorization{
		Policy:  "# console test policy " + tg + suffix,
		Model:   "console test model " + tg + suffix,
		Subject: "holds-it-" + tg + suffix,
		Lapsed:  "held-it-" + tg + suffix,
	}
	plant := planter(t, m)
	plant("an access policy", `insert into core.access_policies (org_id, document) values ($1::uuid, $2)`,
		org, a.Policy+"\nrules: []\ndefault: deny")
	plant("an authorization model", `insert into core.authorization_models (org_id, source, compiled)
		values ($1::uuid, $2, '{}'::jsonb)`, org, a.Model)
	plant("a relation", `insert into core.relations (org_id, subject_type, subject_id, relation, object_type, object_id)
		values ($1::uuid, 'user', $2, 'viewer', 'document', '42')`, org, a.Subject)
	plant("a lapsed relation", `insert into core.relations (org_id, subject_type, subject_id, relation, object_type, object_id, expires_at)
		values ($1::uuid, 'user', $2, 'viewer', 'document', '42', '2020-01-01T00:00:00Z')`, org, a.Lapsed)
	return a
}

// Connections are the organisation's ties to other systems, as planted: what each screen
// shows for them.
type Connections struct {
	// Token is an admin token in use; Expiring is one with three days left.
	Token, Expiring string
	// Provider is a sign-in provider's slug. Saml is a SAML service provider's entity ID,
	// and Unsigned one that wants signed requests with no certificate to check them by.
	Provider, Saml, Unsigned string
	// Radius is a RADIUS client's name and Network its source range.
	Radius, Network string
	// Target is a provisioning target's name, which is what its screen shows. One person
	// is linked to it, whom it still has active although they should no longer be.
	Target string
	// Client is a relying party with no back-channel logout endpoint, owed a delivered, a
	// pending and a parked notice: Pending and Parked are the last errors of the two
	// still owed. Registered is a relying party with an endpoint, owed one notice whose
	// last error is Waiting.
	Client, Pending, Parked, Registered, Waiting string
}

// PlantConnections plants into the organisation two admin tokens, a sign-in provider, two
// SAML service providers, a RADIUS client, a provisioning target with a person linked
// to it, and two relying parties with the logout notices owed to them, as admin/tests'
// ConfigurationScreensTest.php and LogoutDeliveryTest.php plant them, each name ending
// in suffix. Removing the organisation removes the rest; the relying parties and their
// notices are removed here, since a client holds its organisation and a notice has none.
func PlantConnections(t testing.TB, m *sql.DB, org, suffix string) Connections {
	t.Helper()
	tg := tag()
	b := make([]byte, 2)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	c := Connections{
		Token:      "console-token-" + tg + suffix,
		Expiring:   "console-token-expiring-" + tg + suffix,
		Provider:   "console-idp-" + tg + suffix,
		Saml:       "https://console-sp-" + tg + suffix + ".test/metadata",
		Unsigned:   "https://console-sp-unsigned-" + tg + suffix + ".test/metadata",
		Radius:     "console-radius-" + tg + suffix,
		Network:    fmt.Sprintf("10.%d.%d.0/24", b[0], b[1]),
		Target:     "Console target " + tg + suffix,
		Client:     "console-rp-" + tg + suffix,
		Registered: "console-rp-registered-" + tg + suffix,
		Pending:    "connection refused " + tg,
		Parked:     "502 Bad Gateway " + tg,
		Waiting:    "timed out " + tg,
	}
	plant := planter(t, m)
	plant("an admin token", `insert into core.admin_tokens (org_id, name, token_hash, scopes)
		values ($1::uuid, $2, sha256(convert_to($2, 'UTF8')), array['clients:read', 'users:read'])`, org, c.Token)
	plant("an expiring admin token", `insert into core.admin_tokens (org_id, name, token_hash, scopes, expires_at)
		values ($1::uuid, $2, sha256(convert_to($2, 'UTF8')), array['clients:read'], now() + interval '3 days')`, org, c.Expiring)
	plant("a sign-in provider", `insert into core.identity_providers (org_id, slug, display_name, kind, client_id)
		values ($1::uuid, $2, 'Console sign-in provider', 'oidc', 'c')`, org, c.Provider)
	plant("a SAML service provider", `insert into core.saml_providers (org_id, entity_id, display_name)
		values ($1::uuid, $2, 'Console service provider')`, org, c.Saml)
	plant("an unsigned SAML service provider", `insert into core.saml_providers (org_id, entity_id, display_name, want_authn_requests_signed)
		values ($1::uuid, $2, 'Console unsigned provider', true)`, org, c.Unsigned)
	plant("a RADIUS client", `insert into core.radius_clients (org_id, name, network, secret_enc)
		values ($1::uuid, $2, $3::cidr, '\x00'::bytea)`, org, c.Radius, c.Network)

	var target string
	if err := m.QueryRow(`insert into core.scim_targets (org_id, slug, display_name, base_url, token, kind)
		values ($1::uuid, $2, $3, 'https://t.test/scim/v2', 'x'::bytea, 'scim') returning id::text`,
		org, "console-target-"+tg+suffix, c.Target).Scan(&target); err != nil {
		t.Fatalf("planting a provisioning target: %v", err)
	}
	person, _ := PlantPerson(t, m, org, "active")
	plant("a provisioning link", `insert into core.scim_links (target_id, user_id, org_id, remote_id, last_synced_at, should_be_active)
		values ($1::uuid, $2::uuid, $3::uuid, $4, now(), false)`, target, person, org, "remote-"+tg)

	var notices []int64
	t.Cleanup(func() {
		if _, err := m.Exec(`delete from core.outbox where id = any($1)`, notices); err != nil {
			t.Errorf("removing what was planted: %v", err)
		}
		if _, err := m.Exec(`delete from core.clients where client_id in ($1, $2)`, c.Client, c.Registered); err != nil {
			t.Errorf("removing what was planted: %v", err)
		}
	})
	plant("a relying party", `insert into core.clients (client_id, org_id, display_name, client_type, enabled)
		values ($1, $2::uuid, 'Console relying party', 'public', true)`, c.Client, org)
	plant("a relying party with an endpoint", `insert into core.clients (client_id, org_id, display_name, client_type, enabled, backchannel_logout_uri)
		values ($1, $2::uuid, 'Console registered party', 'public', true, 'https://rp.test/logout')`, c.Registered, org)
	queue := func(client string, attempts int, delivered bool, lastError string) {
		t.Helper()
		var id int64
		if err := m.QueryRow(`insert into core.outbox (topic, payload, attempts, delivered_at, last_error)
			values ('backchannel_logout', jsonb_build_object('client_id', $1::text, 'sid', $2::text), $3,
				case when $4::boolean then now() end, nullif($5::text, '')) returning id`,
			client, "sid-"+tag(), attempts, delivered, lastError).Scan(&id); err != nil {
			t.Fatalf("queueing a logout notice: %v", err)
		}
		notices = append(notices, id)
	}
	queue(c.Client, 1, true, "")
	queue(c.Client, 2, false, c.Pending)
	// Eight attempts is the retry budget. Past it, nobody is coming back.
	queue(c.Client, 8, false, c.Parked)
	queue(c.Registered, 1, false, c.Waiting)
	return c
}

// PlantSession plants a live sign-in of the person, an hour long, made with amr and from
// agent (none when empty), and returns its sid. Removing the person removes it.
func PlantSession(t testing.TB, m *sql.DB, org, person, agent string, amr ...string) string {
	t.Helper()
	sid := "console-go-test-" + tag()
	if amr == nil {
		amr = []string{}
	}
	if _, err := m.Exec(`insert into core.sessions (sid, org_id, user_id, auth_time, not_after, amr, user_agent)
		values ($1, $2::uuid, $3::uuid, now(), now() + interval '1 hour', $4, nullif($5, ''))`,
		sid, org, person, amr, agent); err != nil {
		t.Fatalf("planting a session: %v", err)
	}
	return sid
}
