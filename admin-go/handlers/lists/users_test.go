package lists_test

import (
	"slices"
	"testing"

	"signari.dev/console/handlers/lists"
	"signari.dev/console/internal/kit"
	"signari.dev/console/models"
)

// Users' actions are EngineUsersTable's: createUserAction(), "New user", a header action
// asking for an address, a username and a password of at least 8 characters, none of them
// required, each with its helper text, refused as "User not created"; toggleActiveAction()
// as three, Deactivate on an active person in red, Approve on a pending one and Reactivate
// on the rest in green, each confirmed with its own description; setPasswordAction(),
// confirmed, asking for a required password of at least 8; removeFactorAction(), red,
// confirmed, picking one of the person's sign-in methods; sendPasskeyLinkAction(),
// confirmed, on an active person with an address; exportAction(), confirmed, for an
// operator who may export; and eraseAction(), red, asking for their address, for one who
// may erase. The writes are for an operator who may write users, as the engine's routes
// ask; the PHP screen offered them to every reader.
func TestUsersActionsAreThePHPOnes(t *testing.T) {
	if len(lists.Users.Header) != 1 {
		t.Fatalf("Users has %d header actions, want New user alone", len(lists.Users.Header))
	}
	h := lists.Users.Header[0]
	if h.Key != "create" || h.Label != "New user" || h.Done != "User created" || h.NotDone != "User not created" || h.Scope != "users:write" {
		t.Errorf("New user is %q %q %q %q %q", h.Key, h.Label, h.Done, h.NotDone, h.Scope)
	}
	want := []kit.Field{
		{Name: "email", Label: "Email", Type: kit.FieldEmail, Optional: true, Help: "Email or username is required."},
		{Name: "username", Label: "Username", Type: kit.FieldText, Optional: true},
		{Name: "password", Label: "Password (optional)", Type: kit.FieldPassword, Optional: true, Min: 8,
			Help: "Leave blank to invite them: they set their own via recovery."},
	}
	if !slices.Equal(h.Fields, want) {
		t.Errorf("New user asks for\n %+v\nwant\n %+v", h.Fields, want)
	}

	type shown struct {
		key, label, done, notDone, scope, color, description string
		confirms, downloads, choices                         bool
	}
	rows := []shown{
		{"deactivate", "Deactivate", "User deactivated", "", "users:write", kit.ColorDanger,
			"They will be signed out of every application immediately, not just prevented from signing in again.", false, false, false},
		{"approve", "Approve", "User approved", "", "users:write", kit.ColorSuccess,
			"They signed up themselves. Approved, they can sign in, and they are told so by email.", false, false, false},
		{"reactivate", "Reactivate", "User reactivated", "", "users:write", kit.ColorSuccess,
			"They will be able to sign in again. Existing sessions were already ended and do not come back.", false, false, false},
		{"set-password", "Set password", "Password set", "Password not changed", "users:write", "",
			"Every existing session is ended: they all predate this credential.", true, false, false},
		{"remove-factor", "Remove a sign-in method", "Sign-in method removed", "Nothing was removed", "users:write", kit.ColorDanger,
			"Every session they hold is ended, and they are told by email and a verified number.", true, false, true},
		{"passkey-link", "Email a passkey link", "Passkey link on its way", "No link was sent", "users:write", "",
			"They are emailed a link that adds one passkey to their account. It works once, for a day, and any earlier link stops working.", false, false, false},
		{"export", "Export their data", "", "Nothing was exported", "subjects:export", "",
			"A file of everything kept about them is downloaded to this computer, every password and secret left out. The engine records that you took it.", false, true, false},
		{"erase", "Erase", "Person erased", "", "subjects:erase", kit.ColorDanger,
			"Their key is destroyed, their sessions end and their account goes. This cannot be undone. The audit trail stays, naming them only by id.", false, false, false},
	}
	if len(lists.Users.Actions) != len(rows) {
		t.Fatalf("Users has %d row actions, want %d", len(lists.Users.Actions), len(rows))
	}
	for i, a := range lists.Users.Actions {
		got := shown{a.Key, a.Label, a.Done, a.NotDone, a.Scope, a.Color, a.Description, a.Confirms, a.Downloads, a.Choices != nil}
		if got != rows[i] || a.Heading != "" {
			t.Errorf("action %d is\n %+v, heading %q\nwant\n %+v under its label", i, got, a.Heading, rows[i])
		}
	}
	fields := map[string][]kit.Field{
		"set-password":  {{Name: "password", Label: "Password", Type: kit.FieldPassword, Min: 8}},
		"remove-factor": {{Name: "factor", Label: "Sign-in method", Type: kit.FieldSelect}},
		"erase":         {{Name: "confirm", Label: "Type their email to confirm", Type: kit.FieldText}},
	}
	for _, a := range lists.Users.Actions {
		if !slices.Equal(a.Fields, fields[a.Key]) {
			t.Errorf("%s asks for %+v, want %+v", a.Key, a.Fields, fields[a.Key])
		}
	}

	// Each status change is offered on the status it changes, the passkey link where the
	// engine would send one, and Erase on anyone not active, whom the engine would erase.
	address, blank := "ann@example.test", ""
	applies := map[string][]string{}
	for _, row := range []models.User{
		{Status: "active", Email: &address}, {Status: "active"}, {Status: "active", Email: &blank},
		{Status: "pending", Email: &address}, {Status: "deactivated", Email: &address}, {Status: "locked", Email: &address},
	} {
		var keys []string
		for _, a := range lists.Users.Actions {
			if a.When == nil || a.When(row) {
				keys = append(keys, a.Key)
			}
		}
		applies[row.Status] = append(applies[row.Status], slices.Concat(keys, []string{"|"})...)
	}
	every := []string{"set-password", "remove-factor"}
	last := []string{"export", "erase", "|"}
	kept := []string{"export", "|"}
	for status, want := range map[string][]string{
		"active": slices.Concat([]string{"deactivate"}, every, []string{"passkey-link"}, kept,
			[]string{"deactivate"}, every, kept, []string{"deactivate"}, every, kept),
		"pending":     slices.Concat([]string{"approve"}, every, last),
		"deactivated": slices.Concat([]string{"reactivate"}, every, last),
		"locked":      slices.Concat([]string{"reactivate"}, every, last),
	} {
		if !slices.Equal(applies[status], want) {
			t.Errorf("on a %s person the actions are %q, want %q", status, applies[status], want)
		}
	}

	if id := lists.Users.ID(models.User{ID: "u-1"}); id != "u-1" {
		t.Errorf("a person is addressed by %q, want their id", id)
	}
	keys := lists.Users.Keys()
	for _, k := range []string{"New user", "User not created", "Leave blank to invite them: they set their own via recovery.",
		"Deactivate", "Approve", "Reactivate", "Sign-in method", "Type their email to confirm", "Nothing was exported",
		"{0}No sessions were open.|{1}:count session ended.|[2,*]:count sessions ended.", "It works until :when UTC.",
		"That is not their address.", "An operator with no organisation cannot create users in one.", "switched off",
		"Recovery codes", "Authenticator app", "Email codes", "Text message codes", "Duo", "Passkey or security key",
		"none", "pending", "complete"} {
		if !slices.Contains(keys, k) {
			t.Errorf("%q is not among the screen's keys, so no test holds its translation", k)
		}
	}
	if slices.Contains(keys, "") {
		t.Error("the screen's keys hold an empty one")
	}
}

// A person's row is EngineUsersTable's columns: the address over the username, the status
// translated in its colour (pending read as waiting for approval), the passkeys counted, green
// from two, when the person can go passwordless, and orange at one, TOTP, whether the hash is
// current, saying so of an imported one not yet upgraded, and the migration translated,
// orange while pending.
func TestAPersonsRowIsThePHPOne(t *testing.T) {
	address, name := "ann@example.test", "ann"
	for _, c := range []struct {
		user                     models.User
		status, statusTone       string
		passkeyTone, passkeyHint string
		hashHint, migrationTone  string
	}{
		{models.User{Email: &address, Username: &name, Status: "active", PasskeyCount: 2, PasswordIsCurrent: true, MigrationState: "none"},
			"Active", kit.ToneOK, kit.ToneOK, "Can go passwordless", "", ""},
		{models.User{Status: "pending", PasskeyCount: 1, HasPassword: true, PasswordIsCurrent: false, MigrationState: "pending"},
			"Waiting for approval", kit.ToneWarn, kit.ToneWarn, "Needs 2+ passkeys before passwords can be removed",
			"Imported hash, not yet rehashed. Rehashes silently on next sign-in.", kit.ToneWarn},
		{models.User{Status: "deactivated", PasswordIsCurrent: true, MigrationState: "complete"},
			"Deactivated", kit.ToneBad, "", "Needs 2+ passkeys before passwords can be removed", "", ""},
		{models.User{Status: "locked", PasswordIsCurrent: true, MigrationState: "none"},
			"Locked", kit.ToneWarn, "", "Needs 2+ passkeys before passwords can be removed", "", ""},
	} {
		cells := lists.Users.Cells(c.user)
		if len(cells) != len(lists.Users.Columns) {
			t.Fatalf("%d cells for %d columns", len(cells), len(lists.Users.Columns))
		}
		u := c.user
		if u.Email != nil && (cells[0].Text != *u.Email || cells[0].Sub != *u.Username) {
			t.Errorf("%s: the address cell is %+v", u.Status, cells[0])
		}
		if !slices.Equal(cells[1].Badges, []string{c.status}) || cells[1].Tone != c.statusTone || !cells[1].Translate {
			t.Errorf("%s: the status is %+v, want %q in %q, translated", u.Status, cells[1], c.status, c.statusTone)
		}
		if cells[2].Tone != c.passkeyTone || cells[2].Hint != c.passkeyHint || len(cells[2].Badges) != 1 {
			t.Errorf("%s: the passkeys are %+v, want %q with %q", u.Status, cells[2], c.passkeyTone, c.passkeyHint)
		}
		if cells[4].Kind != kit.KindBool || cells[4].On != u.PasswordIsCurrent || cells[4].Hint != c.hashHint {
			t.Errorf("%s: the hash is %+v, want %v with %q", u.Status, cells[4], u.PasswordIsCurrent, c.hashHint)
		}
		if !slices.Equal(cells[5].Badges, []string{u.MigrationState}) || cells[5].Tone != c.migrationTone || !cells[5].Translate {
			t.Errorf("%s: the migration is %+v", u.Status, cells[5])
		}
	}
	// Nobody's passkeys counted as none: a badge of 0, not a dash.
	if cells := lists.Users.Cells(models.User{Status: "active"}); !slices.Equal(cells[2].Badges, []string{"0"}) {
		t.Errorf("no passkeys show %+v, want a badge of 0", cells[2])
	}
	// A person needs an address or a username, not both: one known only by their address has
	// no line under it, and one known only by a username has a dash over theirs.
	if cells := lists.Users.Cells(models.User{Email: &address, Status: "active"}); cells[0].Text != address || cells[0].Sub != "" {
		t.Errorf("a person with no username shows %+v", cells[0])
	}
	if cells := lists.Users.Cells(models.User{Username: &name, Status: "active"}); cells[0].Text != "" || cells[0].Sub != name {
		t.Errorf("a person with no address shows %+v", cells[0])
	}
}
