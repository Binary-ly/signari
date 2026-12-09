package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/audit"
	"signari.dev/engine/internal/store"
)

// Administrative roles from the command line: how the first owner of an
// organisation is made, by an operator with the database, before anybody can
// grant one through the Admin API. The binding is the same row the API writes,
// through the same store function, and the same audit event goes with it, in the
// same transaction: admin.role_granted or admin.role_revoked, naming the role and
// whom it reaches. The record every other command leaves names its flags and
// never their values, so the organisation's trail could not have said who was
// made its owner.

func roleGrant(ctx context.Context, conn *pgx.Conn, orgID, email, clientID, role, group string) error {
	switch {
	case orgID == "" || role == "":
		return fmt.Errorf("role grant needs -org, -role (%s) and one of -email and -client-id", joinRoles())
	case (email == "") == (clientID == ""):
		return fmt.Errorf("role grant names exactly one holder: -email for a person, -client-id for an application")
	}
	b := store.RoleBinding{OrgID: orgID, Role: role, ClientID: clientID}
	if email != "" {
		if err := conn.QueryRow(ctx, `SELECT id::text FROM core.users
			WHERE org_id = $1::uuid AND email_fold = lower($2)`, orgID, email).Scan(&b.UserID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("nobody in that organisation has the address %s", email)
			}
			return err
		}
	}
	if group != "" {
		if err := conn.QueryRow(ctx, `SELECT id::text FROM core.groups
			WHERE org_id = $1::uuid AND name = $2`, orgID, group).Scan(&b.GroupID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("no group named %s in that organisation", group)
			}
			return err
		}
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	id, err := store.GrantRole(ctx, tx, b)
	if err != nil {
		return err
	}
	if err := audit.Write(ctx, tx, audit.Event{
		Type: "admin.role_granted", OrgID: orgID, SubjectID: b.UserID, ClientID: b.ClientID,
		Detail: map[string]any{"binding_id": id, "role": role, "group_id": b.GroupID,
			"via": "cli", "operator": cliOperator()},
	}); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	reach := "everyone in the organisation"
	if group != "" {
		reach = "the members of " + group
	}
	fmt.Printf("granted %s (binding %s), reaching %s. It applies from the holder's next request.\n", role, id, reach)
	return nil
}

func roleList(ctx context.Context, conn *pgx.Conn, orgID, format string) error {
	out, err := newOutput(format)
	if err != nil {
		return err
	}
	if orgID == "" {
		return fmt.Errorf("role list needs -org")
	}
	bindings, err := store.RoleBindings(ctx, conn, orgID)
	if err != nil {
		return err
	}
	if len(bindings) == 0 && out.text() {
		fmt.Println("no role bindings: the organisation is administered by admin tokens alone")
		return nil
	}
	for _, b := range bindings {
		out.add(map[string]any{"id": b.ID, "role": b.Role, "user_id": b.UserID, "client_id": b.ClientID,
			"group_id": b.GroupID})
		if !out.text() {
			continue
		}
		holder := "user " + b.UserID
		if b.ClientID != "" {
			holder = "client " + b.ClientID
		}
		over := ""
		if b.GroupID != "" {
			over = "  over group " + b.GroupID
		}
		fmt.Printf("%s  %-12s  %s%s\n", b.ID, b.Role, holder, over)
	}
	return out.flush()
}

func roleRevoke(ctx context.Context, conn *pgx.Conn, orgID, bindingID string) error {
	if orgID == "" || bindingID == "" {
		return fmt.Errorf("role revoke needs -org and -binding (see `signari role list`)")
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	b, err := store.RevokeRole(ctx, tx, orgID, bindingID)
	if err != nil {
		return err
	}
	if err := audit.Write(ctx, tx, audit.Event{
		Type: "admin.role_revoked", OrgID: orgID, SubjectID: b.UserID, ClientID: b.ClientID,
		Detail: map[string]any{"binding_id": b.ID, "role": b.Role, "group_id": b.GroupID,
			"via": "cli", "operator": cliOperator()},
	}); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	fmt.Printf("revoked %s from %s%s. The holder's next request is refused what it gave.\n",
		b.Role, b.UserID, b.ClientID)
	return nil
}

// clientSetAdminAPI designates a client for the Admin API, or withdraws it:
// its tokens audienced there act with their holder's roles. Withdrawn, they
// are refused from the next request.
func clientSetAdminAPI(ctx context.Context, conn *pgx.Conn, clientID string, on bool) error {
	if clientID == "" {
		return fmt.Errorf("give -client-id")
	}
	tag, err := conn.Exec(ctx, `UPDATE core.clients SET admin_api = $2, updated_at = now()
		WHERE client_id = $1`, clientID, on)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("no client %q", clientID)
	}
	if on {
		fmt.Printf("%s may obtain tokens for the Admin API; they act with the roles of whoever holds them, "+
			"and changing the client now needs privileged-users:write\n", clientID)
	} else {
		fmt.Printf("%s's tokens for the Admin API are refused from the next request\n", clientID)
	}
	return nil
}

func joinRoles() string {
	out := ""
	for i, r := range store.AdminRoles {
		if i > 0 {
			out += ", "
		}
		out += r
	}
	return out
}
