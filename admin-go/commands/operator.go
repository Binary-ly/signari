package commands

import (
	"context"
	"flag"
	"net/mail"
	"regexp"
	"strings"

	laravel "go.laravel.com"
	"go.laravel.com/console"
	"go.laravel.com/hash"
	"go.laravel.com/model"
	"go.laravel.com/str"

	"signari.dev/console/models"
)

// What signari:operator-create says when it makes nothing, as the PHP command says it.
const (
	MsgNotBreakGlass = "Operators sign in through Signari, and their console account is made at their first " +
		"sign-in: give them a role with `signari role grant`. Pass --break-glass to make the account " +
		"that works when Signari is down."
	MsgNotAddress = ":email is not an address."
	MsgOrgForm    = "--org is the organisation's uuid, lower case."
	MsgExists     = "An operator with the address :email exists already."
)

// lowerUUID is an organisation's id as the engine writes it.
var lowerUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// OperatorCreate is signari:operator-create: the console's break-glass account, the one
// account signed in with a password when Signari is configured. Every other operator signs
// in through Signari, and the console makes their account at their first sign-in.
//
// Its password is made here and shown once. Its first sign-in enrols an authenticator app,
// and it writes with the deployment's SIGNARI_ADMIN_TOKEN, which the engine records as
// break-glass on every change it makes.
type OperatorCreate struct {
	breakGlass bool
	name       string
	org        *string
}

func (*OperatorCreate) Name() string { return "signari:operator-create" }
func (*OperatorCreate) Description() string {
	return "Create the console's break-glass account; other operators sign in through Signari"
}

func (*OperatorCreate) Arguments() []laravel.Argument {
	return []laravel.Argument{{Name: "email", Description: "the account's address", Required: true}}
}

func (o *OperatorCreate) Flags(flags *flag.FlagSet) {
	flags.BoolVar(&o.breakGlass, "break-glass", false, "make the account that works when Signari is down")
	flags.StringVar(&o.name, "name", "", "the account's `name`, Break-glass when not given")
	// --org given empty is a mistake to name, as PHP names it, not the same as no --org.
	flags.Func("org", "the `UUID` of the organisation it administers", func(v string) error {
		o.org = &v
		return nil
	})
}

func (o *OperatorCreate) Run(ctx context.Context, c *console.Console) error {
	refuse := func(message string) error {
		// Laravel's error() writes to standard output, white on red.
		c.Markup("<fg=white;bg=red>" + console.Escape(message) + "</>")
		return console.Exit(1)
	}
	if !o.breakGlass {
		return refuse(MsgNotBreakGlass)
	}
	email := c.Args[0]
	if !isAddress(email) {
		return refuse(strings.ReplaceAll(MsgNotAddress, ":email", email))
	}
	if o.org != nil && !lowerUUID.MatchString(*o.org) {
		return refuse(MsgOrgForm)
	}
	taken, err := model.Query[models.Operator]().Where("email", "=", email).Exists(ctx)
	if err != nil {
		return err
	}
	if taken {
		return refuse(strings.ReplaceAll(MsgExists, ":email", email))
	}

	// Str::password(24): letters, digits and symbols, one of each at least.
	password := str.Password(24)
	hashed, err := hash.Make(ctx, password)
	if err != nil {
		return err
	}
	name := o.name
	if name == "" {
		name = "Break-glass"
	}
	if err := model.Create(ctx, &models.Operator{
		Name: name, Email: email, Password: hashed, OrgID: o.org, BreakGlass: true,
	}); err != nil {
		return err
	}

	c.Markup("<fg=green>Break-glass account " + console.Escape(email) + " made.</>")
	c.Line("Its password, shown this once:")
	c.Line("  " + password)
	c.Line("Its first sign-in enrols a second factor. It writes with SIGNARI_ADMIN_TOKEN, and every change " +
		"it makes is recorded as break-glass.")
	return nil
}

// isAddress reports an address PHP's FILTER_VALIDATE_EMAIL takes, which the PHP command
// asks of it: one plain address, in ASCII, its local part at most 64 characters and the
// whole under 255, at a domain of two labels or more whose last starts with a letter (so
// not a@localhost). Quoted local parts and bracketed IP domains, which PHP takes too, are
// refused here: nobody's break-glass address needs one.
func isAddress(s string) bool {
	a, err := mail.ParseAddress(s)
	if err != nil || a.Address != s || len(s) > 254 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 || s[i] == '"' {
			return false
		}
	}
	at := strings.LastIndexByte(s, '@')
	if at < 1 || at > 64 {
		return false
	}
	labels := strings.Split(strings.ToLower(s[at+1:]), ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			if !(l[i] >= 'a' && l[i] <= 'z' || l[i] >= '0' && l[i] <= '9' || l[i] == '-') {
				return false
			}
		}
	}
	tld := labels[len(labels)-1]
	return tld[0] >= 'a' && tld[0] <= 'z' || strings.HasPrefix(tld, "xn--")
}
