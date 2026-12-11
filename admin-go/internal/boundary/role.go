// Package boundary checks that the console is connected as the role it must run as.
//
// Every boundary the console keeps (tenant scoping, no reach into schema core, no
// secrets in the read model) holds only for signari_admin. A superuser bypasses
// row-level security and every GRANT, so under one each of those checks passes
// vacuously. The PHP console's suite once ran that way for long enough that eighteen of
// its tests had come to depend on it (admin/tests/Feature/DatabaseRoleTest.php).
package boundary

import (
	"context"
	"fmt"
	"strings"

	"go.laravel.com/db"
)

type role struct {
	Name      string `db:"name"`
	Super     bool   `db:"super"`
	BypassRLS bool   `db:"bypass_rls"`
	CoreUsage bool   `db:"core_usage"`
}

// CheckRole returns an error naming each way the connection ctx's queries run on is not
// a role the console may run as: a superuser, a role that bypasses row-level security,
// or one with any privilege on schema core.
func CheckRole(ctx context.Context) error {
	r, err := db.SelectOne[role](ctx, `
		select current_user::text as name, r.rolsuper as super, r.rolbypassrls as bypass_rls,
		       has_schema_privilege(current_user, 'core', 'USAGE') as core_usage
		from pg_roles r where r.rolname = current_user`)
	if err != nil {
		return fmt.Errorf("boundary: reading the console's role: %w", err)
	}

	var wrong []string
	if r.Super {
		wrong = append(wrong, "is a superuser")
	}
	if r.BypassRLS {
		wrong = append(wrong, "bypasses row-level security")
	}
	if r.CoreUsage {
		wrong = append(wrong, "can reach schema core directly")
	}
	if len(wrong) > 0 {
		return fmt.Errorf("boundary: the console is connected as %s, which %s; connect as signari_admin", r.Name, strings.Join(wrong, ", "))
	}

	return nil
}
