// Package users holds what the screens about people share: the role that reads them, and
// how a user manager delegated over groups is narrowed to those groups' members. The Users
// screen itself is declared in handlers/lists, with its actions.
package users

import (
	"regexp"
	"strings"

	"go.laravel.com/model"
	"go.laravel.com/web"

	"signari.dev/console/internal/operator"
)

// Scope is what an operator needs to see the people, and their sessions.
const Scope = "users:read"

var uuid = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// Within narrows q, for a user manager delegated over groups, to the rows whose column
// (a constant naming a person's id, never what a request sent) holds one of those groups'
// members, the groups inside them included, as the Admin API reaches them. So a screen
// lists who the role may act on, and the Admin API holds every write to it whatever a
// screen shows. Anybody the role reaches the whole organisation for is left alone.
func Within[T any](r *web.Request, q *model.Builder[T], column string) *model.Builder[T] {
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
	return q.WhereRaw(column+` IN (SELECT m.user_id FROM core_v1.group_members m WHERE m.group_id IN (
		WITH RECURSIVE below(id) AS (
			SELECT unnest(?::uuid[])
			UNION
			SELECT p.group_id FROM below JOIN core_v1.group_parents p ON p.parent_id = below.id
		) SELECT id FROM below))`, "{"+strings.Join(groups, ",")+"}")
}
