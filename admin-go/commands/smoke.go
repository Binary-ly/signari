package commands

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"

	"go.laravel.com/console"
	"go.laravel.com/db"
	"go.laravel.com/model"

	"signari.dev/console/models"
)

// ReadModelSmoke is signari:read-model-smoke: core_v1 read through the ORM, as the screens
// read it, and every write refused at the model.
type ReadModelSmoke struct {
	org string
}

func (*ReadModelSmoke) Name() string { return "signari:read-model-smoke" }
func (*ReadModelSmoke) Description() string {
	return "Read core_v1 through Eloquent and assert writes are refused"
}

func (s *ReadModelSmoke) Flags(flags *flag.FlagSet) {
	flags.StringVar(&s.org, "org", "", "organisation `UUID` to scope to")
}

func (s *ReadModelSmoke) Run(ctx context.Context, c *console.Console) error {
	k := &check{c: c}
	c.NewLine()
	c.Markup(" <options=bold>Read model over core_v1</>")

	// No organisation named: nothing, never everything.
	n, err := model.Query[models.User]().Count(ctx)
	if err != nil {
		return err
	}
	k.line("no org context yields 0 users (fails closed)", n == 0, fmt.Sprintf("count=%d", n))

	if s.org != "" {
		var rows []models.User
		err := db.Transaction(ctx, func(ctx context.Context) error {
			if _, err := db.Exec(ctx, "SELECT set_config('app.org_id', ?, true)", s.org); err != nil {
				return err
			}
			var err error
			rows, err = model.Query[models.User]().Get(ctx)
			return err
		})
		if err != nil {
			return err
		}
		k.line("org context yields users through Eloquent", len(rows) > 0, fmt.Sprintf("count=%d", len(rows)))

		if len(rows) > 0 {
			u := rows[0]
			email := ""
			if u.Email != nil {
				email = *u.Email
			}
			k.line("view columns hydrate onto the model", u.Email != nil && u.Status != "",
				fmt.Sprintf("email=%s status=%s", email, u.Status))
			// PHP asks whether each returns a bool; Go's types answer that before the
			// program runs, so the line says the two were called on a row as read.
			_, _ = u.NeedsRehash(), u.CanGoPasswordless()
			k.line("derived accessors work", true, fmt.Sprintf("passkeys=%d", u.PasskeyCount))
		}
	}

	// The guards: each must refuse, saying why, and not quietly do nothing. The key is a
	// row's, so Save and Delete reach the model's refusal rather than the ORM's own of a
	// model with no key.
	for _, op := range []string{"save", "delete", "create"} {
		var err error
		switch op {
		case "save":
			err = model.Save(ctx, &models.User{ID: "00000000-0000-0000-0000-000000000000"})
		case "delete":
			err = model.Delete(ctx, &models.User{ID: "00000000-0000-0000-0000-000000000000"})
		case "create":
			email := "x@y.z"
			err = model.Create(ctx, &models.User{Email: &email})
		}
		var refused *models.ReadOnlyError
		threw := errors.As(err, &refused) && strings.Contains(err.Error(), "ADR-004")
		k.line(fmt.Sprintf("EngineUser::%s() is refused at the model", op), threw, "")
	}

	c.NewLine()
	if k.failures > 0 {
		c.Markup(fmt.Sprintf("  <fg=red;options=bold>%d check(s) FAILED</>", k.failures))
		return console.Exit(1)
	}
	c.Markup("  <fg=green;options=bold>read model ok</>")
	return nil
}
