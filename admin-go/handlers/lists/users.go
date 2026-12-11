package lists

import (
	"context"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"signari.dev/console/handlers/users"
	"signari.dev/console/internal/engine"
	"signari.dev/console/internal/kit"
	"signari.dev/console/internal/locale"
	"signari.dev/console/internal/operator"
	"signari.dev/console/models"
)

// The roles Users' Erase and Export ask for besides users:read, as the engine's erasure and
// export routes do: somebody who may manage people may not thereby erase them, or carry
// their data off.
const (
	SubjectsErase  = "subjects:erase"
	SubjectsExport = "subjects:export"
)

// What the Users screen says from Go, as the PHP console says it.
const (
	// sessionsEnded is how many of a person's sessions a change ended, with a form for each
	// count: "session(s)" is wrong in English at one.
	sessionsEnded = "{0}No sessions were open.|{1}:count session ended.|[2,*]:count sessions ended."
	// noOrganisation follows unassigned when an operator with none creates a user.
	noOrganisation = "An operator with no organisation cannot create users in one."
	// worksUntil follows a passkey link sent, :when the moment it stops working.
	worksUntil = "It works until :when UTC."
	// notTheirs is why an erasure confirmed with another address was not made.
	notTheirs = "That is not their address."
	// switchedOff follows a sign-in method that is there and turned off.
	switchedOff  = "switched off"
	recoveryCode = "Recovery codes"
)

// statuses are what an operator reads for each stored status, and its colour. The keys
// stay English: the filter matches them.
var statuses = []struct{ value, label, tone string }{
	{"active", "Active", kit.ToneOK},
	{"deactivated", "Deactivated", kit.ToneBad},
	{"locked", "Locked", kit.ToneWarn},
	// A self-sign-up under a rule that requires approval.
	{"pending", "Waiting for approval", kit.ToneWarn},
}

// factorNames are what an operator reads for each kind of sign-in method the engine lists.
// A kind not here is not offered for removal.
var factorNames = map[string]string{
	"totp":      "Authenticator app",
	"email_otp": "Email codes",
	"sms_otp":   "Text message codes",
	"duo":       "Duo",
	"webauthn":  "Passkey or security key",
}

// Users are the organisation's people, with their status and their sign-in methods. An
// operator who may manage them can create one, deactivate, approve or reactivate one, set
// a password, remove a sign-in method somebody lost, and email a passkey link; one who may
// export or erase people can do that too. Every change goes through the engine, held to the
// configuration version the page was shown at.
//
// Rows come from core_v1.users under row-level security, narrowed further for a user
// manager delegated over groups to those groups' members (users.Within), as the Admin API
// reaches them.
var Users = kit.List[models.User]{
	Key:     "users",
	Title:   "Users",
	Scope:   users.Scope,
	Columns: []string{"Email", "Status", "Passkeys", "TOTP", "Hash current", "Migration", "Created"},
	Hidden:  2,
	Cells: func(u models.User) []kit.Cell {
		status := kit.Badges(u.Status)
		for _, s := range statuses {
			if s.value == u.Status {
				status = kit.Badges(s.label).Translated().In(s.tone)
			}
		}
		// Two is the threshold for passwordless, not one: with a single passkey, losing the
		// device locks the account out.
		passkeys := kit.Badges(strconv.FormatInt(u.PasskeyCount, 10)).Hinted("Needs 2+ passkeys before passwords can be removed")
		switch {
		case u.PasskeyCount >= 2:
			passkeys = passkeys.In(kit.ToneOK).Hinted("Can go passwordless")
		case u.PasskeyCount == 1:
			passkeys = passkeys.In(kit.ToneWarn)
		}
		// The migration signal: during an import from another provider, what matters is who
		// has not signed in yet, each still carrying a foreign hash.
		current := kit.Bool(u.PasswordIsCurrent)
		if u.NeedsRehash() {
			current = current.Hinted("Imported hash, not yet rehashed. Rehashes silently on next sign-in.")
		}
		migration := kit.Badges(u.MigrationState).Translated()
		if u.MigrationState == "pending" {
			migration = migration.In(kit.ToneWarn)
		}
		// The address with the username under it, as PHP shows them; either may be missing.
		var username string
		if u.Username != nil {
			username = *u.Username
		}
		return []kit.Cell{
			kit.Optional(u.Email, "").With(username), status, passkeys, kit.Bool(u.TOTPEnabled), current, migration,
			kit.Time(u.CreatedAt),
		}
	},
	// Username as well as the address, which PHP searched alone: somebody with no address
	// is found by nothing else.
	Search: []string{"email", "username"},
	Filters: []kit.Filter[models.User]{
		{Key: "status", Label: "Status", Column: "status", Options: statusOptions()},
		{Key: "needs_rehash", Label: "Imported hash not yet upgraded", When: func(q *model.Builder[models.User]) *model.Builder[models.User] {
			return q.Where("has_password", "=", true).Where("password_is_current", "=", false)
		}},
		{Key: "passwordless_ready", Label: "Ready for passwordless (2+ passkeys)", When: func(q *model.Builder[models.User]) *model.Builder[models.User] {
			return q.Where("passkey_count", ">=", 2)
		}},
	},
	Order: []kit.Order{{Column: "created_at", Desc: true}, {Column: "id", Desc: true}},
	// Created, the column the list starts ordered by, is hidden until asked for, so no
	// arrow shows the order until the operator picks one.
	Sortable: -1,
	Sorts: map[int]kit.By{
		0: {Column: "email", Nulls: true}, 1: {Column: "status"}, 2: {Column: "passkey_count"}, 6: {Column: "created_at"},
	},
	Narrow: func(r *web.Request, q *model.Builder[models.User]) *model.Builder[models.User] {
		return users.Within(r, q, "id")
	},
	Words: append([]string{
		"none", "pending", "complete", "Can go passwordless", "Needs 2+ passkeys before passwords can be removed",
		"Imported hash, not yet rehashed. Rehashes silently on next sign-in.",
		sessionsEnded, noOrganisation, worksUntil, notTheirs, switchedOff, recoveryCode,
	}, factorWords()...),
	Empty:       "No users in scope",
	EmptyDetail: "Rows are scoped to your organisation by PostgreSQL row-level security. An empty table means no organisation context, not an empty database.",
	ID:          func(u models.User) string { return u.ID },
	RowKey:      routing.UUID,
	// A person is named by their address, or by their username when they have none.
	Name: func(u models.User) string {
		if u.Email != nil && *u.Email != "" {
			return *u.Email
		}
		if u.Username != nil {
			return *u.Username
		}
		return ""
	},
	Header: []kit.HeaderAction{{
		// The password is optional and empty: somebody invited without one sets their own
		// through recovery, so nobody invents a credential for them and sends it on.
		Key: "create", Label: "New user", Done: "User created", NotDone: "User not created", Scope: UsersWrite,
		Fields: []kit.Field{
			{Name: "email", Label: "Email", Type: kit.FieldEmail, Optional: true, Help: "Email or username is required."},
			{Name: "username", Label: "Username", Type: kit.FieldText, Optional: true},
			{Name: "password", Label: "Password (optional)", Type: kit.FieldPassword, Optional: true, Min: 8,
				Help: "Leave blank to invite them: they set their own via recovery."},
		},
		Do: func(ctx context.Context, api *engine.Client, in kit.Input) (kit.Outcome, error) {
			// The operator's own organisation, never the form's: a tenant the caller can
			// choose is not a tenant boundary.
			org, ok := operator.OrganisationOf(ctx)
			if !ok {
				return kit.Outcome{}, &kit.Refused{Notice: unassigned, Detail: locale.Message(ctx, noOrganisation, nil)}
			}
			_, err := api.CreateUser(ctx, engine.NewUser{
				OrgID: org, Email: in["email"], Username: in["username"], Password: in["password"],
			})
			return kit.Outcome{}, err
		},
	}},
	Actions: []kit.Action[models.User]{
		// Deactivating ends every session, and says how many: "deactivated" alone leaves an
		// operator wondering whether the person is still signed in somewhere. Each is
		// offered on the status it changes, so a form confirmed against an active person
		// cannot reactivate one somebody else deactivated meanwhile.
		activating(false, "deactivate", "Deactivate", "User deactivated", kit.ColorDanger,
			"They will be signed out of every application immediately, not just prevented from signing in again.",
			func(s string) bool { return s == "active" }),
		// A pending account is a self-sign-up waiting for approval: activating it approves
		// it, and the engine emails the person that they can sign in.
		activating(true, "approve", "Approve", "User approved", kit.ColorSuccess,
			"They signed up themselves. Approved, they can sign in, and they are told so by email.",
			func(s string) bool { return s == "pending" }),
		activating(true, "reactivate", "Reactivate", "User reactivated", kit.ColorSuccess,
			"They will be able to sign in again. Existing sessions were already ended and do not come back.",
			func(s string) bool { return s != "active" && s != "pending" }),
		{
			Key: "set-password", Label: "Set password", Done: "Password set", NotDone: "Password not changed",
			Scope: UsersWrite, Confirms: true,
			Description: "Every existing session is ended: they all predate this credential.",
			Fields:      []kit.Field{{Name: "password", Label: "Password", Type: kit.FieldPassword, Min: 8}},
			Do: func(ctx context.Context, api *engine.Client, u models.User, in kit.Input) (kit.Outcome, error) {
				n, err := api.SetUserPassword(ctx, u.ID, in["password"])
				return kit.Outcome{Detail: ended(ctx, n)}, err
			},
		},
		{
			// For somebody whose phone or key is lost. The choices are the engine's own
			// listing: what each method is, never what it holds, a passkey by its id since a
			// person may hold several. The engine ends every session they hold and tells
			// them; their next sign-in enrols a new method where a flow requires one.
			Key: "remove-factor", Label: "Remove a sign-in method", Done: "Sign-in method removed",
			NotDone: "Nothing was removed", Scope: UsersWrite, Color: kit.ColorDanger, Confirms: true,
			Description: "Every session they hold is ended, and they are told by email and a verified number.",
			Fields:      []kit.Field{{Name: "factor", Label: "Sign-in method", Type: kit.FieldSelect}},
			Choices:     factorChoices,
			Do: func(ctx context.Context, api *engine.Client, u models.User, in kit.Input) (kit.Outcome, error) {
				kind, id, _ := strings.Cut(in["factor"], ":")
				n, err := api.RemoveUserFactor(ctx, u.ID, kind, id)
				return kit.Outcome{Detail: ended(ctx, n)}, err
			},
		},
		{
			// A link that registers one passkey with no session: for somebody invited without
			// a password, or whose only way in is lost. Offered where the engine would send
			// it, an active account with an address. Its token never reaches the console.
			Key: "passkey-link", Label: "Email a passkey link", Done: "Passkey link on its way", NotDone: "No link was sent",
			Scope:       UsersWrite,
			Description: "They are emailed a link that adds one passkey to their account. It works once, for a day, and any earlier link stops working.",
			When:        func(u models.User) bool { return u.Status == "active" && u.Email != nil && *u.Email != "" },
			Do: func(ctx context.Context, api *engine.Client, u models.User, _ kit.Input) (kit.Outcome, error) {
				expires, err := api.SendPasskeyLink(ctx, u.ID)
				if err != nil {
					return kit.Outcome{}, err
				}
				return kit.Outcome{Detail: locale.Message(ctx, worksUntil, map[string]string{"when": until(expires)})}, nil
			},
		},
		{
			// Everything kept about the person, for a request to see their data or take it
			// elsewhere: the engine's export document, downloaded as it was sent, and recorded
			// by the engine against the operator. Named by the person's id, not their
			// address, since it lands in a folder of downloads.
			Key: "export", Label: "Export their data", NotDone: "Nothing was exported", Scope: SubjectsExport,
			Downloads:   true,
			Description: "A file of everything kept about them is downloaded to this computer, every password and secret left out. The engine records that you took it.",
			Do: func(ctx context.Context, api *engine.Client, u models.User, _ kit.Input) (kit.Outcome, error) {
				document, err := api.ExportSubject(ctx, u.ID)
				if err != nil {
					return kit.Outcome{}, err
				}
				return kit.Outcome{File: &kit.File{Name: "subject-" + u.ID + ".json", Type: "application/json", Body: document}}, nil
			},
		},
		{
			// It cannot be undone, so it asks for the address as well as a yes. It is
			// offered once the person is no longer active: the engine does not end an active
			// account by omission, so Deactivate is the first of two steps.
			Key: "erase", Label: "Erase", Done: "Person erased", Scope: SubjectsErase, Color: kit.ColorDanger,
			When:        func(u models.User) bool { return u.Status != "active" },
			Description: "Their key is destroyed, their sessions end and their account goes. This cannot be undone. The audit trail stays, naming them only by id.",
			Fields:      []kit.Field{{Name: "confirm", Label: "Type their email to confirm", Type: kit.FieldText}},
			Do: func(ctx context.Context, api *engine.Client, u models.User, in kit.Input) (kit.Outcome, error) {
				// Matched exactly, as PHP matches it: a person with no address is never
				// erased from here.
				if u.Email == nil || in["confirm"] != *u.Email {
					return kit.Outcome{}, &kit.Refused{Notice: engine.MsgNothingChanged, Detail: locale.Message(ctx, notTheirs, nil)}
				}
				_, err := api.EraseSubject(ctx, u.ID)
				return kit.Outcome{}, err
			},
		},
	},
}

// activating lets a person sign in again, or stops them, offered when applies holds of their
// status, and says how many of their sessions were ended.
func activating(active bool, key, label, done, color, description string, applies func(string) bool) kit.Action[models.User] {
	return kit.Action[models.User]{
		Key: key, Label: label, Done: done, Scope: UsersWrite, Color: color, Description: description,
		When: func(u models.User) bool { return applies(u.Status) },
		Do: func(ctx context.Context, api *engine.Client, u models.User, _ kit.Input) (kit.Outcome, error) {
			n, err := api.SetUserActive(ctx, u.ID, active)
			return kit.Outcome{Detail: ended(ctx, n)}, err
		},
	}
}

// factorChoices are the sign-in methods the engine lists for u, as `kind` or, for one of
// several, `kind:id`, each named in the operator's language with its label, and said to be
// switched off when it is. Recovery codes are offered while any is unused, or while they
// are switched off.
func factorChoices(ctx context.Context, api *engine.Client, u models.User) ([]kit.Option, error) {
	listing, err := api.UserFactors(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	var choices []kit.Option
	for _, f := range listing.Factors {
		name, ok := factorNames[f.Type]
		if !ok {
			continue
		}
		label := locale.Message(ctx, name, nil)
		if f.Label != "" {
			label += " — " + f.Label
		}
		if f.Disabled {
			label += " (" + locale.Message(ctx, switchedOff, nil) + ")"
		}
		value := f.Type
		if f.ID != "" {
			value += ":" + f.ID
		}
		choices = append(choices, kit.Option{Value: value, Label: label})
	}
	if listing.RecoveryUnused > 0 || listing.RecoveryDisabled {
		choices = append(choices, kit.Option{Value: "recovery", Label: locale.Message(ctx, recoveryCode, nil)})
	}
	return choices, nil
}

// ended is how many sessions a change ended, in a form that reads correctly at every count,
// in English where the operator's language has no translation of it, as Message reads.
func ended(ctx context.Context, n int64) string {
	text, err := locale.Choice(locale.From(ctx), sessionsEnded, n)
	if err != nil {
		text, _ = locale.Choice(locale.English, sessionsEnded, n)
	}
	return text
}

// until is when a passkey link stops working, as the engine wrote it, in UTC and in digits
// as the console's times are: a month's name would be English in every language.
func until(expires string) string {
	t, err := time.Parse(time.RFC3339, expires)
	if err != nil {
		return expires
	}
	return t.UTC().Format("2006-01-02 15:04")
}

// statusOptions are the status filter's choices.
func statusOptions() []kit.Option {
	options := make([]kit.Option, len(statuses))
	for i, s := range statuses {
		options[i] = kit.Option{Value: s.value, Label: s.label}
	}
	return options
}

// factorWords are the names of the sign-in methods, for the test that each has a
// translation.
func factorWords() []string { return slices.Sorted(maps.Values(factorNames)) }
