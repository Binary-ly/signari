package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/audit"
)

// RecordCLICommand writes one `admin.cli_command` audit record for an operator
// CLI command that changed something and recorded nothing itself, and reports
// whether it did.
//
// Migration 0140's triggers mark the session: `signari.cli_wrote` when a CLI
// session's statement changed a core table, `signari.cli_audited` when it
// wrote an audit record. A command that wrote and audited gets no second
// record; one that wrote nothing gets none.
//
// The record names the command and the flags it was given, never their
// values: `-client-secret`, `-password` and an admin token's value all arrive
// as flags. The operator is the operating-system account and host.
//
// A command that names an application by clientID changed it, or something of
// it. The record names that application, as the Admin API's records do, since
// an application's id is no secret. With no orgID it belongs to the
// application's organisation: `client set-admin-api` takes no -org, and its
// record would otherwise be in no organisation's trail. An application the
// command removed is named by neither.
//
// Written after the command, in a transaction of its own, because a command may
// commit several. The version moved inside each of those (0139), so a
// conditional write already sees the change; this is the record of who.
func RecordCLICommand(ctx context.Context, conn interface {
	QueryRow(context.Context, string, ...any) pgx.Row
	Begin(context.Context) (pgx.Tx, error)
}, command string, flags []string, orgID, clientID, operator string) (bool, error) {
	var wrote, audited string
	if err := conn.QueryRow(ctx, `
		SELECT COALESCE(current_setting('signari.cli_wrote', true), ''),
		       COALESCE(current_setting('signari.cli_audited', true), '')`).
		Scan(&wrote, &audited); err != nil {
		return false, err
	}
	if wrote != "yes" || audited == "yes" {
		return false, nil
	}
	org, ok := CanonicalUUID(orgID)
	if !ok {
		org = ""
	}
	client := ""
	if clientID != "" {
		var owner string
		switch err := conn.QueryRow(ctx, `SELECT org_id::text FROM core.clients WHERE client_id = $1`,
			clientID).Scan(&owner); {
		case err == nil:
			client = clientID
			if org == "" {
				org = owner
			}
		case !errors.Is(err, pgx.ErrNoRows):
			return false, err
		}
	}
	if flags == nil {
		flags = []string{}
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := audit.Write(ctx, tx, audit.Event{
		Type: "admin.cli_command", OrgID: org, ClientID: client,
		Detail: map[string]any{"command": command, "flags": flags, "operator": operator},
	}); err != nil {
		return false, fmt.Errorf("auditing the command: %w", err)
	}
	return true, tx.Commit(ctx)
}
