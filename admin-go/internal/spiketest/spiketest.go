// Package spiketest is what the console's tests share: its two database connections, the
// engine state they plant, and the application under test.
//
// The console's own connection is DATABASE_URL, which must name signari_admin: it reads
// core only through core_v1 and only inside an organisation's transaction. Fixtures are
// planted through a second, superuser connection, CONSOLE_MAINTENANCE_URL, that no code
// under test ever uses, as admin/tests/Concerns/SeedsEngineState.php does for the PHP
// console. Each test plants organisations of its own under instances of their own, and
// removes exactly them, so nothing depends on or disturbs what the database already holds.
//
// A test with neither variable set fails rather than skips: a suite that passes having
// run nothing proves nothing.
package spiketest

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"maps"
	"os"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib" // the maintenance connection's driver
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"

	"signari.dev/console/bootstrap"
)

// ConsoleURL is the console's own connection, which must name signari_admin.
func ConsoleURL(t testing.TB) string {
	t.Helper()
	u := os.Getenv("DATABASE_URL")
	if u == "" {
		t.Fatal("DATABASE_URL is not set: point it at the suite database as signari_admin (admin-go/README.md)")
	}
	return u
}

// MaintenanceURL is the superuser connection fixtures are planted with.
func MaintenanceURL(t testing.TB) string {
	t.Helper()
	u := os.Getenv("CONSOLE_MAINTENANCE_URL")
	if u == "" {
		t.Fatal("CONSOLE_MAINTENANCE_URL is not set: point it at the suite database as a superuser (admin-go/README.md)")
	}
	return u
}

// Maintenance opens the fixture connection, closed when the test ends.
func Maintenance(t testing.TB) *sql.DB {
	t.Helper()
	m, err := sql.Open("pgx", MaintenanceURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if err := m.Ping(); err != nil {
		t.Fatalf("the maintenance connection: %v", err)
	}
	return m
}

func tag() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// PlantOrganisation plants an organisation under an instance of its own and returns its
// id. It and everything planted in it are removed when the test ends, children first:
// core.users references organizations with ON DELETE RESTRICT.
func PlantOrganisation(t testing.TB, m *sql.DB) string {
	t.Helper()
	tg := tag()
	var instance, org string
	if err := m.QueryRow(`insert into core.instances (issuer, display_name) values ($1, $2) returning id::text`,
		"https://console-go-test-"+tg+".invalid", "Console Go test "+tg).Scan(&instance); err != nil {
		t.Fatalf("planting an instance: %v", err)
	}
	if err := m.QueryRow(`insert into core.organizations (instance_id, slug, display_name) values ($1::uuid, $2, $3) returning id::text`,
		instance, "console-go-test-"+tg, "Console Go test "+tg).Scan(&org); err != nil {
		t.Fatalf("planting an organisation: %v", err)
	}
	t.Cleanup(func() {
		for _, q := range []string{
			`delete from core.clients where org_id = $1::uuid`,
			`delete from core.groups where org_id = $1::uuid`,
			`delete from core.users where org_id = $1::uuid`,
			`delete from core.organizations where id = $1::uuid`,
		} {
			if _, err := m.Exec(q, org); err != nil {
				t.Errorf("removing what was planted: %v", err)
			}
		}
		if _, err := m.Exec(`delete from core.instances where id = $1::uuid`, instance); err != nil {
			t.Errorf("removing what was planted: %v", err)
		}
	})

	return org
}

// PlantUser plants an active person in the organisation and returns their username.
func PlantUser(t testing.TB, m *sql.DB, org string) string {
	t.Helper()
	_, username := PlantPerson(t, m, org, "active")
	return username
}

// PlantPerson plants a person with status in the organisation and returns their id and
// username. Their address is <username>@example.test.
func PlantPerson(t testing.TB, m *sql.DB, org, status string) (id, username string) {
	t.Helper()
	username = "console-go-test-" + tag()
	handle := make([]byte, 64) // the WebAuthn user handle, which users_user_handle_check pins at 64 bytes
	if _, err := rand.Read(handle); err != nil {
		t.Fatal(err)
	}
	if err := m.QueryRow(`insert into core.users (org_id, user_handle, username, email, status) values ($1::uuid, $2, $3, $4, $5) returning id::text`,
		org, handle, username, username+"@example.test", status).Scan(&id); err != nil {
		t.Fatalf("planting a person: %v", err)
	}

	return id, username
}

// PlantGroup plants a group in the organisation with members, and returns its id.
func PlantGroup(t testing.TB, m *sql.DB, org string, members ...string) string {
	t.Helper()
	name := "console-go-test-" + tag()
	var id string
	if err := m.QueryRow(`insert into core.groups (org_id, name, display_name) values ($1::uuid, $2, $2) returning id::text`,
		org, name).Scan(&id); err != nil {
		t.Fatalf("planting a group: %v", err)
	}
	for _, member := range members {
		if _, err := m.Exec(`insert into core.group_members (group_id, user_id, org_id) values ($1::uuid, $2::uuid, $3::uuid)`,
			id, member, org); err != nil {
			t.Fatalf("adding a member: %v", err)
		}
	}

	return id
}

// PlantMessage plants the organisation's own words for one catalogue message in one
// language, as core_v1.org_messages shows them, and returns its ID there: locale/key. The
// organisation's removal takes it with it.
func PlantMessage(t testing.TB, m *sql.DB, org, locale, key, body string) string {
	t.Helper()
	if _, err := m.Exec(`insert into core.org_messages (org_id, locale, key, body) values ($1::uuid, $2, $3, $4)`,
		org, locale, key, body); err != nil {
		t.Fatalf("planting a message: %v", err)
	}
	return locale + "/" + key
}

// Client is an application to plant: confidential unless Public, enabled unless Disabled,
// requiring PKCE unless NoPKCE, with the redirect URIs and the back-channel logout endpoint
// given, and designated for the Admin API when AdminAPI.
type Client struct {
	Name                     string
	Public, Disabled, NoPKCE bool
	AdminAPI                 bool
	RedirectURIs             []string
	LogoutURI                string
	IDTokenAlg               string
	AccessTokenTTL           int
}

// PlantClient plants c in the organisation and returns its client_id, made unique to the
// test. The organisation's removal takes it with it. A confidential client's secret hash is
// SecretHash of "planted".
func PlantClient(t testing.TB, m *sql.DB, org string, c Client) string {
	t.Helper()
	id := "console-go-client-" + tag()
	kind, hash := "confidential", SecretHash("planted")
	if c.Public {
		kind, hash = "public", ""
	}
	alg, ttl := c.IDTokenAlg, c.AccessTokenTTL
	if alg == "" {
		alg = "ES256"
	}
	if ttl == 0 {
		ttl = 300
	}
	if _, err := m.Exec(`insert into core.clients (client_id, org_id, display_name, client_type, client_secret_hash, enabled,
			require_pkce, admin_api, backchannel_logout_uri, id_token_signed_alg, access_token_ttl_s, token_endpoint_auth_method)
		values ($1, $2::uuid, $3, $4, nullif($5, ''), $6, $7, $8, nullif($9, ''), $10, $11,
			case when $4 = 'public' then 'none' else 'client_secret_post' end)`,
		id, org, c.Name, kind, hash, !c.Disabled, !c.NoPKCE, c.AdminAPI, c.LogoutURI, alg, ttl); err != nil {
		t.Fatalf("planting a client: %v", err)
	}
	for _, u := range c.RedirectURIs {
		if _, err := m.Exec(`insert into core.client_redirect_uris (client_id, redirect_uri) values ($1, $2)`, id, u); err != nil {
			t.Fatalf("planting a client's redirect URI: %v", err)
		}
	}
	return id
}

// NestGroup puts the group child inside parent.
func NestGroup(t testing.TB, m *sql.DB, org, child, parent string) {
	t.Helper()
	if _, err := m.Exec(`insert into core.group_parents (group_id, parent_id, org_id) values ($1::uuid, $2::uuid, $3::uuid)`,
		child, parent, org); err != nil {
		t.Fatalf("nesting a group: %v", err)
	}
}

// App is the console under test, its web routes replaced by routes when that is not nil,
// with env on top of the process's environment. APP_DEBUG is off, so the views come from
// the binary, as in production, rather than from a path relative to the test.
func App(t testing.TB, routes func(route *routing.Router), env map[string]string) *laraveltest.Client {
	t.Helper()
	ConsoleURL(t)
	options := bootstrap.Options()
	if routes != nil {
		options.Routes.Web = func(route *routing.Router, cfg *config.Config) { routes(route) }
	}
	vars := map[string]string{
		"APP_ENV":   "testing",
		"APP_DEBUG": "false",
		// As the PHP console's phpunit.xml: a password and eight recovery codes hashed at
		// the cost production uses would make each sign-in test seconds slower.
		"BCRYPT_ROUNDS":        "4",
		"BROADCAST_CONNECTION": "discard",
		"CACHE_STORE":          "memory",
		"FEATURE_STORE":        "memory",
		"MAIL_MAILER":          "log",
		"OTEL_SDK_DISABLED":    "true",
		"QUEUE_CONNECTION":     "sync",
		"SESSION_DRIVER":       "memory",
		"SMS_SENDER":           "log",
		"WORKFLOW_STORE":       "memory",
	}
	maps.Copy(vars, env)

	return laraveltest.New(t, options, laraveltest.Env(vars))
}
