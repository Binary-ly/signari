package boundary_test

// Spike S4: can the suite run as the restricted role, and does it know when it is not?
//
// It passes when the console's connection is accepted and a superuser's is refused,
// naming what is wrong with it. The second half is the guard's own test: a check that
// accepted a superuser would let every other test here pass vacuously.

import (
	"context"
	"strings"
	"testing"

	"go.laravel.com/db"
	"go.laravel.com/db/postgres"

	"signari.dev/console/internal/boundary"
	"signari.dev/console/internal/spiketest"
)

func TestTheSuiteRunsAsTheConsolesRole(t *testing.T) {
	client := spiketest.App(t, nil, nil)
	if err := boundary.CheckRole(client.Context()); err != nil {
		t.Fatal(err)
	}
}

// The twin of admin/tests/Feature/DatabaseRoleTest.php's
// test_the_console_owns_its_own_tables: migrations run as a superuser leave admin.* owned
// by it, and the console then cannot write its own accounts or sessions, which looks like
// a console bug rather than a deployment one. Migrated as the suite's role, every table in
// schema admin is that role's, both consoles' alike.
func TestTheConsoleOwnsItsOwnTables(t *testing.T) {
	client := spiketest.App(t, nil, nil)
	client.Command("migrate").AssertSuccessful()
	type table struct {
		Name  string `db:"tablename"`
		Owner string `db:"tableowner"`
		Mine  bool   `db:"mine"`
	}
	tables, err := db.Select[table](client.Context(),
		`select tablename::text, tableowner::text, tableowner = current_user as mine from pg_tables where schemaname = 'admin'`)
	if err != nil {
		t.Fatal(err)
	}
	owned := 0
	for _, tb := range tables {
		if !tb.Mine {
			t.Errorf("admin.%s is owned by %s: run the console's migrations as signari_admin", tb.Name, tb.Owner)
			continue
		}
		owned++
	}
	// The sessions, the cache and the console's accounts at least: a schema the query does
	// not see would pass with nothing to say.
	if owned < 3 {
		t.Fatalf("schema admin has %d tables of the console's: this looked at nothing", owned)
	}
}

func TestASuperuserIsRefused(t *testing.T) {
	conn, err := db.Open(db.Config{URL: spiketest.MaintenanceURL(t)}, postgres.Driver)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	err = boundary.CheckRole(conn.Context(context.Background()))
	if err == nil {
		t.Fatal("a superuser connection was accepted as the console's")
	}
	for _, want := range []string{"is a superuser", "can reach schema core directly"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say the role %s: %v", want, err)
		}
	}
}
