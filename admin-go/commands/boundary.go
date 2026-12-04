// Package commands are the console's Artisan commands, the Go twins of the PHP console's
// admin/app/Console/Commands: each takes the same name, arguments and options, and says
// what it found in the same words, so either console's can be run against the same
// database and give the same answer.
package commands

import (
	"context"
	"flag"
	"fmt"
	"strings"

	"go.laravel.com/console"
	"go.laravel.com/db"
)

// check writes one PASS or FAIL line as the PHP commands write it, and counts a failure.
type check struct {
	c        *console.Console
	failures int
}

func (k *check) line(label string, ok bool, detail string) {
	mark := "<fg=green>PASS</>"
	if !ok {
		mark = "<fg=red>FAIL</>"
		k.failures++
	}
	if detail != "" {
		detail = " <fg=gray>-- " + console.Escape(detail) + "</>"
	}
	k.c.Markup("  " + mark + "  " + console.Escape(label) + detail)
}

// cut is the first n bytes of an error's message, as PHP's substr() takes them.
func cut(err error, n int) string {
	s := err.Error()
	if len(s) > n {
		s = s[:n]
	}
	return s
}

// VerifyBoundary is signari:verify-boundary: the engine/admin boundary proved from the
// console's side, the side that would gain from crossing it.
//
//   - ADR-004: the console has no privilege on schema core. The boundary is a grant, not
//     a rule of code review, so "just this one direct read" cannot be written.
//   - ADR-006: the core_v1 views run with their owner's privileges, and that owner is
//     under forced row-level security, so the console sees no rows until it names an
//     organisation inside its transaction: the same isolation the engine is under.
//   - set_config(..., true), never SET: on a pooled connection SET outlives the request
//     and hands the next one the previous tenant. The leak is checked on the very
//     connection the transaction ran on, which PHP's single connection gives for nothing
//     and a Go pool does not.
type VerifyBoundary struct {
	org string
}

func (*VerifyBoundary) Name() string        { return "signari:verify-boundary" }
func (*VerifyBoundary) Description() string { return "Assert the engine/admin database boundary holds" }

func (v *VerifyBoundary) Flags(flags *flag.FlagSet) {
	flags.StringVar(&v.org, "org", "", "organisation `UUID` to scope to")
}

func (v *VerifyBoundary) Run(ctx context.Context, c *console.Console) error {
	k := &check{c: c}
	c.NewLine()
	c.Markup(" <options=bold>Engine/admin boundary</>")

	// Which role the console connected as. A configuration that connects as a superuser
	// would pass every check below without proving anything.
	who, err := db.SelectOne[struct {
		R string `db:"r"`
	}](ctx, "SELECT current_user AS r")
	if err != nil {
		return err
	}
	k.line("connected as signari_admin, not a superuser", who.R == "signari_admin", "current_user="+who.R)

	// ADR-004: no reach into core at all, to read...
	denied, why := false, ""
	if _, err := db.Exec(ctx, "SELECT count(*) FROM core.users"); err != nil {
		denied = strings.Contains(err.Error(), "permission denied")
		why = cut(err, 60)
		if denied {
			why = "permission denied for schema core"
		}
	}
	k.line("ADR-004: direct read of core.users is DENIED", denied, why)

	// ...or to write, to a table the console might well believe it owns.
	writeDenied := false
	if _, err := db.Exec(ctx, "UPDATE core.clients SET enabled = false WHERE client_id = '__nonexistent__'"); err != nil {
		writeDenied = strings.Contains(err.Error(), "permission denied")
	}
	k.line("ADR-004: direct WRITE to core.clients is DENIED", writeDenied, "")

	// ADR-006: the views answer, and with nothing until an organisation is named.
	type count struct {
		C int64 `db:"c"`
	}
	none, err := db.SelectOne[count](ctx, "SELECT count(*) AS c FROM core_v1.users")
	if err != nil {
		c.Markup("  <fg=red>FAIL</>  core_v1.users is not readable at all: " + console.Escape(cut(err, 80)))
		k.failures++
	} else {
		k.line("ADR-006: core_v1.users returns 0 rows with no org context (fails closed)", none.C == 0, fmt.Sprintf("rows=%d", none.C))
	}

	if v.org == "" {
		c.NewLine()
		c.Markup("  <fg=yellow>skipped</>  org-scoped read (pass --org=\\<uuid> to check it)")
	} else {
		scoped, after, err := scopedThenAfter(ctx, v.org)
		if err != nil {
			return err
		}
		k.line("ADR-006: core_v1.users returns rows WITH org context", scoped > 0, fmt.Sprintf("rows=%d", scoped))
		k.line("SET LOCAL does not leak past the transaction (pooling safety)", after == 0, fmt.Sprintf("rows_after_commit=%d", after))
	}

	c.NewLine()
	if k.failures > 0 {
		c.Markup(fmt.Sprintf("  <fg=red;options=bold>%d boundary check(s) FAILED</>", k.failures))
		return console.Exit(1)
	}
	c.Markup("  <fg=green;options=bold>boundary holds</>")
	return nil
}

// scopedThenAfter counts core_v1.users in a transaction that names org, then, on the same
// connection after the commit, counts them again: the organisation must be gone with the
// transaction. The second count on another connection from the pool would prove nothing.
func scopedThenAfter(ctx context.Context, org string) (scoped, after int64, err error) {
	conn, err := db.From(ctx).Pool().Conn(ctx)
	if err != nil {
		return 0, 0, err
	}
	defer conn.Close()

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	// set_config is the form of SET LOCAL that takes a parameter: the organisation's id is
	// never written into the statement, on the one call whose whole work is isolation.
	if _, err := tx.ExecContext(ctx, "SELECT set_config($1, $2, true)", "app.org_id", org); err != nil {
		tx.Rollback()
		return 0, 0, err
	}
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM core_v1.users").Scan(&scoped); err != nil {
		tx.Rollback()
		return 0, 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	if err := conn.QueryRowContext(ctx, "SELECT count(*) FROM core_v1.users").Scan(&after); err != nil {
		return 0, 0, err
	}
	return scoped, after, nil
}
