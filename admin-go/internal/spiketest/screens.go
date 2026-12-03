package spiketest

import (
	"database/sql"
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
