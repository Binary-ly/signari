package tenancy_test

// Spike S1: does the row-level-security transaction wrap the whole request?
//
// It passes when a scoped request reads one organisation's rows and no other's, an
// unscoped one reads none, a page renders inside the transaction, and a request that
// fails leaves nothing behind on the pooled connection the next request gets. The pool
// is one connection, so every request below runs on the same PostgreSQL session; the
// tests check that by its process id rather than assume it.

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"signari.dev/console/internal/kit"
	"signari.dev/console/internal/spiketest"
	"signari.dev/console/internal/tenancy"
	"signari.dev/console/models"
)

// The tests' resolver reads a header. Production resolves the organisation from the
// signed-in operator's own record and never from anything a request can set; what is
// under test here is the transaction around the request, not where the id came from.
func fromHeader(r *web.Request) (string, bool) {
	org := r.Header.Get("X-Test-Organisation")
	return org, org != ""
}

type session struct {
	Org        string `db:"org" json:"org"`
	PID        int64  `db:"pid" json:"pid"`
	Committed  string `db:"committed" json:"committed"`
	RolledBack string `db:"rolled_back" json:"rolled_back"`
}

// What a request sees of its PostgreSQL session. spike.committed and spike.rolled_back
// are session-level settings (is_local false) made inside a request's transaction:
// PostgreSQL keeps such a setting when the transaction commits and undoes it when it
// rolls back, so they show which of the two happened.
const sessionQuery = `select coalesce(current_setting('app.org_id', true), '') as org, pg_backend_pid() as pid,
	coalesce(current_setting('spike.committed', true), '') as committed,
	coalesce(current_setting('spike.rolled_back', true), '') as rolled_back`

func routes(route *routing.Router) {
	scoped := route.Middleware(tenancy.Scope{Organisation: fromHeader})
	scoped.Get("/users", listUsers)
	scoped.Get("/users/page", usersPage)
	scoped.Get("/session", inSession)
	scoped.Get("/commits", func(r *web.Request) *web.Response {
		if _, err := db.Exec(r, "select set_config('spike.committed', 'kept', false)"); err != nil {
			return web.Fail(err)
		}
		return inSession(r)
	})
	scoped.Get("/fails", func(r *web.Request) *web.Response {
		if _, err := db.Exec(r, "select set_config('spike.rolled_back', 'kept', false)"); err != nil {
			return web.Fail(err)
		}
		return web.Fail(errors.New("spike: the handler failed after writing"))
	})
	scoped.Get("/panics", func(r *web.Request) *web.Response {
		if _, err := db.Exec(r, "select set_config('spike.rolled_back', 'kept', false)"); err != nil {
			return web.Fail(err)
		}
		panic("spike: the handler panicked after writing")
	})
	route.Get("/unscoped/users", listUsers)
	route.Get("/unscoped/session", inSession)
}

func listUsers(r *web.Request) *web.Response {
	list, err := model.Query[models.User]().OrderBy("username").Get(r)
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(list)
}

func usersPage(r *web.Request) *web.Response {
	list, err := model.Query[models.User]().OrderBy("username").Get(r)
	if err != nil {
		return web.Fail(err)
	}
	page := kit.Page{Key: "users", Title: "Users", Columns: []kit.Column{{Label: "Username"}}}
	for _, u := range list {
		page.Rows = append(page.Rows, kit.Row{Cells: []kit.Cell{kit.Optional(u.Username, "")}})
	}
	return web.View("lists.index", page)
}

func inSession(r *web.Request) *web.Response {
	s, err := db.SelectOne[session](r, sessionQuery)
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(s)
}

// app is the console with the routes above, on a pool of one connection.
func app(t *testing.T) *laraveltest.Client {
	return spiketest.App(t, routes, map[string]string{"DB_MAX_CONNECTIONS": "1"})
}

func decode[T any](t *testing.T, body string) T {
	t.Helper()
	var v T
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatalf("decoding %q: %v", body, err)
	}
	return v
}

func TestAScopedRequestReadsItsOrganisationsRowsAndNoOthers(t *testing.T) {
	m := spiketest.Maintenance(t)
	a, b := spiketest.PlantOrganisation(t, m), spiketest.PlantOrganisation(t, m)
	want := map[string]bool{spiketest.PlantUser(t, m, a): true, spiketest.PlantUser(t, m, a): true}
	spiketest.PlantUser(t, m, b)
	client := app(t)

	res := client.WithHeader("X-Test-Organisation", a).Get("/users").AssertOK()
	got := decode[[]models.User](t, res.Body)
	if len(got) != len(want) {
		t.Fatalf("scoped to one organisation, read %d people, want its %d", len(got), len(want))
	}
	for _, u := range got {
		if u.OrgID != a || u.Username == nil || !want[*u.Username] {
			t.Errorf("scoped to %s, read %s of organisation %s", a, u.ID, u.OrgID)
		}
	}
}

func TestAnUnscopedRequestReadsNothing(t *testing.T) {
	m := spiketest.Maintenance(t)
	spiketest.PlantUser(t, m, spiketest.PlantOrganisation(t, m))
	client := app(t)

	if got := decode[[]models.User](t, client.Get("/unscoped/users").AssertOK().Body); len(got) != 0 {
		t.Fatalf("with no organisation set, read %d people, want none", len(got))
	}
	// Neither does a request whose resolver offers something that is not a UUID: it gets
	// no context rather than an error that could be mistaken for one.
	if got := decode[[]models.User](t, client.WithHeader("X-Test-Organisation", "' or true --").Get("/users").AssertOK().Body); len(got) != 0 {
		t.Fatalf("with a malformed organisation, read %d people, want none", len(got))
	}
}

func TestAPageRendersInsideTheTransaction(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	username := spiketest.PlantUser(t, m, org)
	client := app(t)

	body := client.WithHeader("X-Test-Organisation", org).Get("/users/page").AssertOK().Body
	if !strings.Contains(body, username) {
		t.Fatalf("the rendered page does not show %s:\n%s", username, body)
	}
}

func TestTheOrganisationDoesNotOutliveItsRequest(t *testing.T) {
	org := spiketest.PlantOrganisation(t, spiketest.Maintenance(t))
	client := app(t)

	inside := decode[session](t, client.WithHeader("X-Test-Organisation", org).Get("/session").AssertOK().Body)
	if inside.Org != org {
		t.Fatalf("inside the request app.org_id is %q, want %s", inside.Org, org)
	}
	after := decode[session](t, client.Get("/unscoped/session").AssertOK().Body)
	if after.PID != inside.PID {
		t.Fatalf("the requests ran on PostgreSQL sessions %d and %d: the pool is not one connection, so this proves nothing", inside.PID, after.PID)
	}
	if after.Org != "" {
		t.Fatalf("the next request on the same connection still has app.org_id %q", after.Org)
	}
}

// The probe first: a request that succeeds commits, and its session-level setting stays.
// Without this, the rollback test below would pass on a probe that sees nothing.
func TestASucceedingRequestCommits(t *testing.T) {
	org := spiketest.PlantOrganisation(t, spiketest.Maintenance(t))
	client := app(t)

	client.WithHeader("X-Test-Organisation", org).Get("/commits").AssertOK()
	if after := decode[session](t, client.Get("/unscoped/session").AssertOK().Body); after.Committed != "kept" {
		t.Fatalf("after a request that succeeded, spike.committed is %q, want kept", after.Committed)
	}
}

func TestAFailingRequestRollsBack(t *testing.T) {
	for _, path := range []string{"/fails", "/panics"} {
		t.Run(strings.TrimPrefix(path, "/"), func(t *testing.T) {
			org := spiketest.PlantOrganisation(t, spiketest.Maintenance(t))
			client := app(t)

			client.WithHeader("X-Test-Organisation", org).Get(path).AssertServerError()
			after := decode[session](t, client.Get("/unscoped/session").AssertOK().Body)
			if after.RolledBack != "" {
				t.Fatalf("after a request that %s, spike.rolled_back is %q: its transaction committed", strings.TrimPrefix(path, "/"), after.RolledBack)
			}
			if after.Org != "" {
				t.Fatalf("after a request that %s, app.org_id is still %q", strings.TrimPrefix(path, "/"), after.Org)
			}
		})
	}
}
