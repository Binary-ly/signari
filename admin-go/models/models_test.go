package models_test

// Spike S2: can Laravel Go's ORM read the engine's views, and only read them?
//
// It passes when model queries, cursor pages included, return a view's rows as
// signari_admin inside an organisation's transaction, and every write through the ORM is
// refused by PostgreSQL for want of a privilege (SQLSTATE 42501), not by anything in the
// console's code. core_v1.organizations is a single-table view PostgreSQL could update
// on its own, so the only thing standing between the console and a write is the grant.

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"go.laravel.com/db"
	"go.laravel.com/model"
	"go.laravel.com/pagination"

	"signari.dev/console/internal/spiketest"
	"signari.dev/console/internal/tenancy"
	"signari.dev/console/models"
)

func TestTheORMPagesThroughAView(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	planted := map[string]bool{}
	for range 5 {
		planted[spiketest.PlantUser(t, m, org)] = true
	}
	client := spiketest.App(t, nil, nil)

	seen := map[string]bool{}
	err := tenancy.Within(client.Context(), org, func(ctx context.Context) error {
		page := pagination.Page{Size: 2}
		for pages := 0; ; pages++ {
			if pages > len(planted) {
				t.Fatal("the cursor never reached the last page")
			}
			p, err := model.Query[models.User]().OrderBy("id").CursorPaginate(ctx, page)
			if err != nil {
				return err
			}
			for _, u := range p.Items() {
				if u.Username == nil {
					t.Fatalf("%s came back without the username it was planted with", u.ID)
				}
				if seen[*u.Username] {
					t.Errorf("%s came back on two pages", *u.Username)
				}
				seen[*u.Username] = true
			}
			if !p.HasMorePages() {
				return nil
			}
			page.Cursor = p.NextCursor()
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) != len(planted) {
		t.Fatalf("paged through %d people, want the organisation's %d", len(seen), len(planted))
	}
	for username := range seen {
		if !planted[username] {
			t.Errorf("read %s, who is not in the organisation", username)
		}
	}
}

func TestEveryWriteThroughTheORMIsRefusedByTheDatabase(t *testing.T) {
	org := spiketest.PlantOrganisation(t, spiketest.Maintenance(t))
	client := spiketest.App(t, nil, nil)

	writes := map[string]func(ctx context.Context, o *models.Organization) error{
		"update": func(ctx context.Context, o *models.Organization) error {
			return model.Update(ctx, o, db.Values{"display_name": "renamed by the console"})
		},
		"delete": func(ctx context.Context, o *models.Organization) error {
			return model.Delete(ctx, o)
		},
		"insert": func(ctx context.Context, o *models.Organization) error {
			copied := *o
			copied.ID, copied.Slug = "00000000-0000-4000-8000-000000000001", o.Slug+"-copy"
			return model.Create(ctx, &copied)
		},
	}
	for name, write := range writes {
		t.Run(name, func(t *testing.T) {
			err := tenancy.Within(client.Context(), org, func(ctx context.Context) error {
				o, err := model.Find[models.Organization](ctx, org)
				if err != nil {
					t.Fatalf("reading the organisation: %v", err)
				}
				return write(ctx, &o)
			})
			var pg *pgconn.PgError
			if !errors.As(err, &pg) || pg.Code != "42501" {
				t.Fatalf("the %s was not refused for want of a privilege: %v", name, err)
			}
		})
	}
}

// The twin of admin/tests/Feature/LogoutDeliveryTest.php's
// test_the_console_cannot_write_delivery_state, and of the save() that PHP's other read
// models (AccessPolicy, AdminToken, Group, Relation, ScimTarget and the rest) refuse: the
// console's role may insert, update, delete or truncate nothing in core_v1 or core, so no
// model the console reads can write, whatever its code says. It does read every view a
// model names, so the check is not passing for want of seeing them. A logout delivery
// written through the ORM is refused by the database.
func TestTheConsoleRoleWritesNothingItReads(t *testing.T) {
	client := spiketest.App(t, nil, nil)
	ctx := client.Context()

	type relation struct {
		Name string `db:"name"`
	}
	writable, err := db.Select[relation](ctx, `select n.nspname || '.' || c.relname as name
		from pg_class c join pg_namespace n on n.oid = c.relnamespace
		where n.nspname in ('core', 'core_v1') and c.relkind in ('r', 'v', 'm', 'p', 'f')
		  and (has_table_privilege(c.oid, 'INSERT') or has_table_privilege(c.oid, 'UPDATE')
		    or has_table_privilege(c.oid, 'DELETE') or has_table_privilege(c.oid, 'TRUNCATE'))
		order by 1`)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range writable {
		t.Errorf("the console's role may write %s", r.Name)
	}
	for _, m := range every {
		readable, err := db.SelectOne[struct {
			OK bool `db:"ok"`
		}](ctx, "select has_table_privilege($1, 'SELECT') as ok", m.TableName())
		if err != nil {
			t.Fatal(err)
		}
		if !readable.OK {
			t.Errorf("the console's role cannot read %s", m.TableName())
		}
	}

	org := spiketest.PlantOrganisation(t, spiketest.Maintenance(t))
	err = tenancy.Within(ctx, org, func(ctx context.Context) error {
		delivered := "delivered"
		return model.Create(ctx, &models.LogoutDelivery{ClientID: &delivered, Status: "delivered", Attempts: 1})
	})
	var pg *pgconn.PgError
	if !errors.As(err, &pg) {
		t.Fatalf("a logout delivery written through the ORM was not refused by the database: %v", err)
	}
}
