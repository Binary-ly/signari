// Package tenancy scopes a console request to one organisation, so that the
// row-level security the engine's core_v1 views run under applies to it.
//
// This is ADR-006 made operational, as admin/app/Http/Middleware/ScopeToOrganisation.php
// made it for the PHP console. core_v1.* views run with their owner's privileges, and
// that owner (signari_engine) is subject to FORCE ROW LEVEL SECURITY, so without this
// middleware every console query returns zero rows. That is the design: the console is
// under the same database-enforced tenant isolation as the engine, rather than being
// trusted to remember a WHERE clause.
//
// Four things here are load-bearing.
//
//  1. set_config(), NOT "SET LOCAL app.org_id = ...". PostgreSQL accepts no bind
//     parameters in SET. Interpolating the value instead would make the organisation
//     id an SQL injection vector on the one call whose whole purpose is tenant
//     isolation. set_config(name, value, is_local) is the form that takes a parameter.
//
//  2. is_local = true, and therefore a TRANSACTION. A local setting reverts at commit.
//     Without the surrounding transaction there is nothing for it to be local to, so it
//     would behave like a session-level SET and leak to whichever request next picks up
//     that pooled connection. That is the most common row-level-security bug in pooled
//     applications.
//
//  3. Fail closed. An operator with no organisation gets NO context, which means zero
//     rows, not all rows. A missing scope must never widen access.
//
//  4. Laravel Go's own: next always returns a FINISHED response. A handler that fails, or
//     panics, has already been turned into an error response by the time next returns,
//     so the transaction would see success and commit. The status decides instead: any
//     response of 400 or above rolls the transaction back. Views render inside next, so
//     a template reads the rows the transaction allows; a streamed response writes after
//     next returns, outside the transaction, where its queries fail with
//     db.ErrTransactionEnded rather than run unscoped.
package tenancy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"

	"go.laravel.com/db"
	"go.laravel.com/web"
)

// Resolver names the organisation a request acts for, and false when there is none. It
// must take the organisation from the signed-in operator's own record, never from a
// query string or a header: a tenant selector an attacker can set is not a tenant
// boundary.
type Resolver func(r *web.Request) (orgID string, ok bool)

// Scope is the middleware that wraps a request in its organisation's transaction.
type Scope struct {
	Organisation Resolver
}

// An organisation id is a UUID or nothing. Anything else is a bug or an attack, and
// either way must not reach set_config.
var uuid = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// errAnswered rolls a request's transaction back when its response is an error. It never
// reaches the client: the response it stands for does.
var errAnswered = errors.New("tenancy: the request answered with an error")

// Handle runs the rest of the request inside its organisation's transaction.
func (s Scope) Handle(r *web.Request, next web.Next) *web.Response {
	org, ok := "", false
	if s.Organisation != nil {
		org, ok = s.Organisation(r)
	}
	if !ok || !uuid.MatchString(org) {
		// No context is set. The policies then match nothing, so the operator sees an
		// empty console rather than another tenant's rows.
		return next(r)
	}

	var res *web.Response
	err := Within(r, org, func(ctx context.Context) error {
		res = next(r.WithContext(ctx))
		if res.Status >= http.StatusBadRequest {
			return errAnswered
		}
		return nil
	})
	if err != nil && !errors.Is(err, errAnswered) {
		return web.Fail(err)
	}

	return res
}

// Within runs fn in a transaction whose app.org_id is orgID, so every query fn makes with
// the context it is given reads that organisation's rows and no other's.
func Within(ctx context.Context, orgID string, fn func(ctx context.Context) error) error {
	if !uuid.MatchString(orgID) {
		return fmt.Errorf("tenancy: %q is not an organisation id", orgID)
	}

	return db.Transaction(ctx, func(ctx context.Context) error {
		if _, err := db.Exec(ctx, "select set_config('app.org_id', ?, true)", orgID); err != nil {
			return err
		}
		return fn(ctx)
	})
}
