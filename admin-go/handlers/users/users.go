// Package users is the Users screen, ported from
// admin/app/Filament/Resources/EngineUsers: the organisation's people, with their status
// and their sign-in methods.
//
// It reads core_v1.users inside the request's organisation transaction (tenancy.Scope),
// so PostgreSQL's row-level security, not this code, decides whose rows exist. The
// writes the PHP screen offers (new user, deactivate, set password, remove a sign-in
// method, passkey link, export, erase) come with the Admin API client in phase 3.
package users

import (
	"net/url"
	"regexp"
	"strings"

	"go.laravel.com/model"
	"go.laravel.com/web"

	"signari.dev/console/internal/operator"
	"signari.dev/console/models"
)

// Scope is what an operator needs to see this screen.
const Scope = "users:read"

// PageSize is how many people one page lists.
const PageSize = 25

// Statuses are the stored status values, with what an operator reads for each. The keys
// stay English because the filter matches them.
var Statuses = []Status{
	{"active", "Active"},
	{"deactivated", "Deactivated"},
	{"locked", "Locked"},
	{"pending", "Waiting for approval"},
}

// Status is one status value and its label.
type Status struct{ Value, Label string }

// Filters are what the operator narrowed the list to.
type Filters struct {
	Search            string
	Status            string
	NeedsRehash       bool
	PasswordlessReady bool
}

// Active reports whether any filter is set.
func (f Filters) Active() bool {
	return f.Search != "" || f.Status != "" || f.NeedsRehash || f.PasswordlessReady
}

// Page is what the view renders.
type Page struct {
	Users    []models.User
	Filters  Filters
	Statuses []Status
	Next     string
	Previous string
}

// Screen names the screen for the menu.
func (Page) Screen() string { return "users" }

// Index lists the people in the operator's organisation.
func Index(r *web.Request) *web.Response {
	if !operator.May(r.Context(), Scope) {
		return web.Abort(403)
	}
	f := parse(r.URL.Query())
	q := model.Query[models.User]()
	if f.Search != "" {
		like := "%" + escapeLike(f.Search) + "%"
		q = q.WhereGroup(func(b *model.Builder[models.User]) *model.Builder[models.User] {
			return b.WhereLike("email", like, false).OrWhereLike("username", like, false)
		})
	}
	if f.Status != "" {
		q = q.WhereEq("status", f.Status)
	}
	if f.NeedsRehash {
		q = q.WhereEq("has_password", true).WhereEq("password_is_current", false)
	}
	if f.PasswordlessReady {
		q = q.WhereGe("passkey_count", 2)
	}
	q = delegated(r, q)

	users, err := q.OrderByDesc("created_at").OrderByDesc("id").CursorPaginate(r.Context(), r.Page(PageSize))
	if err != nil {
		return web.Fail(err)
	}
	users = users.WithQueryString()
	page := Page{Users: users.Items(), Filters: f, Statuses: Statuses}
	if users.HasMorePages() {
		page.Next = relative(users.NextPageURL())
	}
	if !users.OnFirstPage() {
		page.Previous = relative(users.PreviousPageURL())
	}

	return web.View("users.index", page)
}

// relative keeps a page link on this console. The paginator writes an absolute URL from
// the request's Host header, which the console's own links have no need to trust.
func relative(link string) string {
	u, err := url.Parse(link)
	if err != nil {
		return ""
	}
	return u.RequestURI()
}

var uuid = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// delegated narrows the list for a user manager delegated over groups to those groups'
// members, the groups inside them included, as the Admin API reaches them. So the screen
// lists who the role may act on, and the Admin API holds every write to it whatever a
// screen shows.
func delegated(r *web.Request, q *model.Builder[models.User]) *model.Builder[models.User] {
	groups := operator.Delegated(r.Context(), Scope)
	if len(groups) == 0 {
		return q
	}
	for _, g := range groups {
		if !uuid.MatchString(g) {
			// A group the console cannot name in a query shows nobody, rather than
			// everybody.
			return q.WhereRaw("false")
		}
	}
	return q.WhereRaw(`id IN (SELECT m.user_id FROM core_v1.group_members m WHERE m.group_id IN (
		WITH RECURSIVE below(id) AS (
			SELECT unnest(?::uuid[])
			UNION
			SELECT p.group_id FROM below JOIN core_v1.group_parents p ON p.parent_id = below.id
		) SELECT id FROM below))`, "{"+strings.Join(groups, ",")+"}")
}

func parse(v url.Values) Filters {
	f := Filters{
		Search:            strings.TrimSpace(v.Get("q")),
		NeedsRehash:       v.Get("needs_rehash") == "1",
		PasswordlessReady: v.Get("passwordless_ready") == "1",
	}
	for _, s := range Statuses {
		if v.Get("status") == s.Value {
			f.Status = s.Value
		}
	}
	return f
}

// escapeLike makes what the operator typed match itself: % and _ are not wildcards.
func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}
