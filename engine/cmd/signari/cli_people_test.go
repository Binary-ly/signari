package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/store"
	"signari.dev/engine/internal/store/storetest"
)

// The operator's commands over people: their accounts, their data, the
// groups they are in, and how they come to have an account at all. Each test
// in an instance and organisation of its own (instDB, instRun and the other
// inst helpers are in cli_instance_test.go).

// peopleOrg is an instance and an organisation in it, both gone when the test
// ends.
func peopleOrg(t *testing.T, db *pgx.Conn) (org, slug string) {
	t.Helper()
	slug = fmt.Sprintf("ppl-%d", time.Now().UnixNano())
	if err := db.QueryRow(context.Background(), `
		WITH i AS (INSERT INTO core.instances (issuer, display_name) VALUES ($1, 'People test') RETURNING id)
		INSERT INTO core.organizations (instance_id, slug, display_name)
		SELECT id, $2, 'People test' FROM i RETURNING id::text`,
		"https://"+slug+".example.test", slug).Scan(&org); err != nil {
		t.Fatal(err)
	}
	storetest.Forget(t, db, org)
	return org, slug
}

// peopleUser makes a person with a password through `user create`.
func peopleUser(t *testing.T, dsn, org, email string) (id string) {
	t.Helper()
	out := instSays(t, []string{"user", "create", "-dsn", dsn, "-org", org, "-email", email, "-password", instPassword()},
		"email "+email)
	fields := strings.Fields(out)
	if len(fields) < 2 || fields[0] != "user" {
		t.Fatalf("user create printed %q", out)
	}
	return fields[1]
}

// peopleForgetMail takes away, before the organisation goes, the notices queued
// for its people, invitations and passkey links, and for ids, so no outbox
// worker on the shared database tries to mail them.
func peopleForgetMail(t *testing.T, db *pgx.Conn, org string, ids ...string) {
	t.Helper()
	t.Cleanup(func() {
		_, _ = db.Exec(context.Background(), `DELETE FROM core.outbox WHERE topic = $2 AND (
			payload->>'user_id' IN (SELECT id::text FROM core.users WHERE org_id = $1::uuid)
			OR payload->>'link_id' IN (SELECT id::text FROM core.invitations WHERE org_id = $1::uuid)
			OR payload->>'link_id' IN (SELECT id::text FROM core.passkey_links WHERE org_id = $1::uuid)
			OR payload->>'user_id' = ANY($3::text[]))`, org, store.AccountNoticeTopic, ids)
	})
}

// peopleNotices counts the notices of one kind queued for a person or a link.
func peopleNotices(t *testing.T, db *pgx.Conn, field, id, notice string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(context.Background(), `SELECT count(*) FROM core.outbox
		WHERE topic = $1 AND payload->>`+field+` = $2 AND payload->>'notice' = $3`,
		store.AccountNoticeTopic, id, notice).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A person is made with a password, told their notices in their language, let
// back in after wrong guesses, approved when they signed themselves up, and sent
// a link to register a passkey once they can sign in. An address held in two
// organisations names nobody until -org says which.
func TestAPersonIsMadeApprovedUnlockedAndSentAPasskeyLink(t *testing.T) {
	dsn, db := instDB(t)
	ctx := context.Background()
	org, slug := peopleOrg(t, db)
	other, _ := peopleOrg(t, db)
	peopleForgetMail(t, db, org)
	peopleForgetMail(t, db, other)
	email := slug + "@example.test"
	id := peopleUser(t, dsn, org, email)
	peopleUser(t, dsn, other, email)
	nobody := "nobody-" + slug + "@example.test"

	locale := []string{"user", "locale", "-dsn", dsn, "-org", org, "-email", email}
	instSays(t, instArgs(locale, "-locale", "pt-BR"), email+" will receive security notices in pt-BR")
	stored := func() string {
		t.Helper()
		var l string
		if err := db.QueryRow(ctx, `SELECT COALESCE(locale, '') FROM core.users WHERE id = $1::uuid`, id).Scan(&l); err != nil {
			t.Fatal(err)
		}
		return l
	}
	if got := stored(); got != "pt-BR" {
		t.Errorf("the locale stored is %q", got)
	}
	instRefused(t, "is not a BCP 47 language tag", instArgs(locale, "-locale", "not a tag!")...)
	instSays(t, instArgs(locale, "-locale", ""), "cleared the locale for "+email)
	if got := stored(); got != "" {
		t.Errorf("a cleared locale is %q, want none", got)
	}
	instRefused(t, "give -email", "user", "locale", "-dsn", dsn, "-org", org, "-locale", "de")
	instRefused(t, "names a user in more than one organisation; give -org", "user", "locale", "-dsn", dsn,
		"-email", email, "-locale", "de")
	instRefused(t, `no user "`+nobody+`"`, "user", "unlock", "-dsn", dsn, "-email", nobody)
	instRefused(t, `no user "`+nobody+`" in that organisation`, "user", "unlock", "-dsn", dsn, "-org", org, "-email", nobody)

	unlock := []string{"user", "unlock", "-dsn", dsn, "-org", org, "-email", email}
	instSays(t, unlock, email+": nothing to clear")
	if _, err := db.Exec(ctx, `UPDATE core.password_credentials SET failed_attempts = 4,
		throttled_until = now() + interval '1 hour' WHERE user_id = $1::uuid`, id); err != nil {
		t.Fatal(err)
	}
	instSays(t, unlock, email+": unlocked (")
	var failed int
	var throttled *time.Time
	if err := db.QueryRow(ctx, `SELECT failed_attempts, throttled_until FROM core.password_credentials
		WHERE user_id = $1::uuid`, id).Scan(&failed, &throttled); err != nil || failed != 0 || throttled != nil {
		t.Errorf("after unlock: %d failures, throttled until %v (%v)", failed, throttled, err)
	}
	var unlocks int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM core.audit_events WHERE event_type = 'admin.user_unlocked'
		AND subject_id = $1::uuid`, id).Scan(&unlocks); err != nil || unlocks != 2 {
		t.Errorf("%d unlocks recorded (%v), want 2", unlocks, err)
	}
	instRefused(t, "give -email", "user", "unlock", "-dsn", dsn, "-org", org)

	approve := []string{"user", "approve", "-dsn", dsn, "-org", org, "-email", email}
	link := []string{"user", "passkey-link", "-dsn", dsn, "-org", org, "-email", email}
	instRefused(t, "is not waiting for approval", approve...)
	if _, err := db.Exec(ctx, `UPDATE core.users SET status = 'pending' WHERE id = $1::uuid`, id); err != nil {
		t.Fatal(err)
	}
	instRefused(t, "is pending, and a link for an account that cannot sign in would do nothing", link...)
	instSays(t, approve, email+": approved")
	var status string
	if err := db.QueryRow(ctx, `SELECT status FROM core.users WHERE id = $1::uuid`, id).Scan(&status); err != nil || status != "active" {
		t.Errorf("an approved person is %q (%v)", status, err)
	}
	if n := peopleNotices(t, db, "'user_id'", id, store.NoticeAccountApproved); n != 1 {
		t.Errorf("%d approval notices queued, want 1", n)
	}
	instRefused(t, "give -email", "user", "approve", "-dsn", dsn, "-org", org)

	instRefused(t, "a passkey link lives from a minute to", instArgs(link, "-link-expires", "30s")...)
	instSays(t, instArgs(link, "-link-expires", "2h"), email+": a link to register one passkey will be emailed to "+email)
	instSays(t, link, "will be emailed to "+email, "any earlier link they had no longer works")
	var live int
	var expires time.Time
	if err := db.QueryRow(ctx, `SELECT count(*), max(expires_at) FROM core.passkey_links
		WHERE user_id = $1::uuid AND used_at IS NULL`, id).Scan(&live, &expires); err != nil || live != 1 ||
		expires.Before(time.Now().Add(23*time.Hour)) {
		t.Errorf("%d live passkey links, the newest until %s (%v); want the second alone, for a day", live, expires, err)
	}
	if n := peopleNotices(t, db, "'user_id'", id, store.NoticePasskeyLink); n != 2 {
		t.Errorf("%d passkey link notices queued, want 2", n)
	}
	instRefused(t, "give -email", "user", "passkey-link", "-dsn", dsn, "-org", org)
}

// What is held about a person is exported to them, as JSON with their
// credentials' values withheld and the export itself recorded; then erased,
// only when the operator repeats whom, and only an account already ended or
// ended by saying so. A second erasure says the first stands.
func TestAPersonsDataIsExportedAndThenErasedWhenConfirmed(t *testing.T) {
	dsn, db := instDB(t)
	ctx := context.Background()
	org, slug := peopleOrg(t, db)
	email := slug + "@example.test"
	id := peopleUser(t, dsn, org, email)
	// By its id: the account is gone by the time the test ends.
	peopleForgetMail(t, db, org, id)
	nobody := instNobody(t, db)
	// The erasure's evidence names a subject no organisation holds.
	t.Cleanup(func() {
		_, _ = db.Exec(context.Background(), `DELETE FROM core.subject_keys WHERE subject_id = $1::uuid`, id)
	})

	// The guide tells the operator to export first. Include a sealed value
	// so the test exercises both a readable export and destruction of its key.
	root, err := rootKey()
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	const address = "4 Example Lane"
	if _, err := store.DeclareAttribute(ctx, tx, org, store.Attribute{Name: "address", ValueType: "string", Personal: true}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetUserAttribute(ctx, tx, id, org, "address", address, root); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	export := []string{"export", "subject", "-dsn", dsn}
	instRefused(t, "-subject-id is required", export...)
	instRefused(t, "has neither a subject key nor an account", instArgs(export, "-subject-id", nobody)...)
	key := os.Getenv("SIGNARI_ROOT_KEY")
	t.Setenv("SIGNARI_ROOT_KEY", "")
	t.Setenv("SIGNARI_ROOT_KEY_FILE", "")
	instRefused(t, "exporting needs SIGNARI_ROOT_KEY", instArgs(export, "-subject-id", id)...)
	t.Setenv("SIGNARI_ROOT_KEY", key)

	out := instSays(t, instArgs(export, "-subject-id", id), email)
	var exp struct {
		Format    string                      `json:"format"`
		SubjectID string                      `json:"subject_id"`
		Tables    map[string][]map[string]any `json:"tables"`
		Withheld  map[string][]string         `json:"withheld"`
	}
	if err := json.Unmarshal([]byte(out), &exp); err != nil || exp.SubjectID != id || exp.Format == "" ||
		len(exp.Tables["users"]) != 1 {
		t.Fatalf("the export is %+v (%v)", exp, err)
	}
	if strings.Contains(out, "$argon2") || !slices.Contains(exp.Withheld["password_credentials"], "hash") {
		t.Errorf("the password hash is not withheld: %v", exp.Withheld)
	}
	file := filepath.Join(t.TempDir(), "subject.json")
	instSays(t, instArgs(export, "-subject-id", id, "-out", file))
	if st, err := os.Stat(file); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("the export file is %v (%v), want readable by its owner alone", st, err)
	}
	before, err := os.ReadFile(file)
	if err != nil || !bytes.Contains(before, []byte(address)) || bytes.Contains(before, []byte("$argon2")) {
		t.Fatalf("expected the unsealed attribute and no password hash (%v)", err)
	}
	var exports int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM core.audit_events WHERE event_type = 'admin.subject_exported'
		AND subject_id = $1::uuid`, id).Scan(&exports); err != nil || exports != 2 {
		t.Errorf("%d exports recorded (%v), want 2", exports, err)
	}

	erase := []string{"erase", "subject", "-dsn", dsn}
	instRefused(t, "-subject-id is required", erase...)
	instRefused(t, "To proceed, repeat the subject", instArgs(erase, "-subject-id", id)...)
	instRefused(t, "-confirm does not match -subject-id", instArgs(erase, "-subject-id", id, "-confirm", nobody)...)
	instRefused(t, "is still active", instArgs(erase, "-subject-id", id, "-confirm", id)...)
	instRefused(t, "has neither a subject key nor an account", instArgs(erase, "-subject-id", nobody, "-confirm", nobody)...)
	var held int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM core.users WHERE id = $1::uuid`, id).Scan(&held); err != nil || held != 1 {
		t.Fatalf("a refused erasure took the account (%d, %v)", held, err)
	}
	instSays(t, instArgs(erase, "-subject-id", id, "-confirm", id, "-deactivate"), "erased "+id+" ("+email+")",
		"the account and everything keyed by it are removed", "the subject_keys row survives with erased_at set",
		"Earlier backups and downloaded exports may still contain personal data.")
	if err := db.QueryRow(ctx, `SELECT count(*) FROM core.users WHERE id = $1::uuid`, id).Scan(&held); err != nil || held != 0 {
		t.Errorf("the erased account is still there (%d, %v)", held, err)
	}
	after, err := os.ReadFile(file)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("erasure changed the downloaded copy (%v)", err)
	}
	remaining := instSays(t, instArgs(export, "-subject-id", id))
	var retained store.SubjectExport
	if err := json.Unmarshal([]byte(remaining), &retained); err != nil || retained.SubjectID != id ||
		len(retained.Tables["users"]) != 0 || len(retained.Attributes) != 0 || len(retained.Tables["subject_keys"]) != 1 ||
		retained.Tables["subject_keys"][0]["erased_at"] == nil || strings.Contains(remaining, address) || strings.Contains(remaining, email) {
		t.Fatalf("expected erasure evidence without the deleted profile (%v)", err)
	}
	instRefused(t, "was already erased", instArgs(erase, "-subject-id", id, "-confirm", id, "-deactivate")...)
}

// A group nested in another gives that one its members, and every group
// above it: the list counts them, a loop is refused, a group put under one
// whose members may impersonate is warned of, and taking it out again is said
// to hold from the next token. A client sees membership only once it is
// released, of every group or only the ones named.
func TestAGroupNestedInAnotherGivesItsMembersToIt(t *testing.T) {
	dsn, db := instDB(t)
	ctx := context.Background()
	org, slug := peopleOrg(t, db)
	alice, bob := "alice-"+slug+"@example.test", "bob-"+slug+"@example.test"
	instPerson(t, db, org, alice)
	instPerson(t, db, org, bob)

	create := []string{"group", "create", "-dsn", dsn, "-org", org}
	instSays(t, instArgs(create, "-group", "engineers", "-name", "Engineers"), "created group engineers", "until you release it")
	instSays(t, instArgs(create, "-group", "staff"), "created group staff")
	instSays(t, instArgs(create, "-group", "admins"), "created group admins")
	instRefused(t, `a group named "staff" already exists in that organisation`, instArgs(create, "-group", "staff")...)
	instRefused(t, "is not a usable group name", instArgs(create, "-group", "has space")...)
	instRefused(t, "give -org and -group", "group", "create", "-dsn", dsn, "-group", "loose")

	member := []string{"group", "member", "-dsn", dsn, "-org", org}
	instSays(t, instArgs(member, "-group", "engineers", "-email-member", alice), "added "+alice+" to engineers")
	instSays(t, instArgs(member, "-group", "engineers", "-email-member", bob), "added "+bob+" to engineers")
	instRefused(t, "in that organisation", instArgs(member, "-group", "engineers", "-email-member", "nobody-"+slug+"@example.test")...)
	instRefused(t, `no group named "absent"`, instArgs(member, "-group", "absent", "-email-member", alice)...)
	instRefused(t, "give -org, -group and -email-member", instArgs(member, "-group", "engineers")...)

	nest := []string{"group", "nest", "-dsn", dsn, "-org", org}
	instSays(t, instArgs(nest, "-group", "engineers", "-in", "staff"),
		"put engineers inside staff: its 2 member(s) are now in staff")
	instSays(t, instArgs(nest, "-group", "engineers", "-in", "staff"), "engineers is already inside staff")
	instRefused(t, "staff cannot go inside engineers", instArgs(nest, "-group", "staff", "-in", "engineers")...)
	instRefused(t, `no group named "absent"`, instArgs(nest, "-group", "absent", "-in", "staff")...)
	instRefused(t, "give -org, -group and -in", instArgs(nest, "-group", "engineers")...)

	out := instSays(t, []string{"group", "list", "-dsn", dsn, "-o", "json"})
	var listed []struct {
		Name    string   `json:"name"`
		Display string   `json:"display_name"`
		Org     string   `json:"org_id"`
		Members int      `json:"members"`
		Direct  int      `json:"direct_members"`
		In      []string `json:"in"`
	}
	if err := json.Unmarshal([]byte(out), &listed); err != nil {
		t.Fatalf("group list -o json: %v", err)
	}
	ours := map[string]string{}
	for _, g := range listed {
		if g.Org == org {
			ours[g.Name] = fmt.Sprintf("%s %d/%d in %v", g.Display, g.Members, g.Direct, g.In)
		}
	}
	for name, want := range map[string]string{"engineers": "Engineers 2/2 in [staff]", "staff": "staff 2/0 in []",
		"admins": "admins 0/0 in []"} {
		if ours[name] != want {
			t.Errorf("group list says %s is %q, want %q", name, ours[name], want)
		}
	}
	instSays(t, []string{"group", "list", "-dsn", dsn}, "NAME", "MEMBERS", "engineers")

	impersonation := []string{"group", "impersonation", "-dsn", dsn, "-org", org}
	instSays(t, instArgs(impersonation, "-group", "staff", "-grant"),
		`"staff" may now impersonate. 2 member(s) hold that power.`, "1 group(s) are inside it")
	instSays(t, instArgs(nest, "-group", "admins", "-in", "staff"), "put admins inside staff: its 0 member(s)",
		"may impersonate, so every one of them")
	instSays(t, instArgs(nest, "-group", "admins", "-in", "staff", "-remove"), "took admins out of staff",
		"ALREADY ISSUED")
	instSays(t, instArgs(nest, "-group", "admins", "-in", "staff", "-remove"), "admins was not inside staff")
	instSays(t, instArgs(impersonation, "-group", "staff"), `"staff" may no longer impersonate`)
	var may bool
	if err := db.QueryRow(ctx, `SELECT may_impersonate FROM core.groups WHERE org_id = $1::uuid AND name = 'staff'`,
		org).Scan(&may); err != nil || may {
		t.Errorf("staff may impersonate: %v (%v)", may, err)
	}
	instRefused(t, `no group named "absent" in that organisation`, instArgs(impersonation, "-group", "absent", "-grant")...)
	instRefused(t, "give -org and -group", "group", "impersonation", "-dsn", dsn, "-group", "staff")

	instSays(t, instArgs(member, "-group", "engineers", "-email-member", bob, "-remove"),
		"removed "+bob+" from engineers", "Tokens ALREADY ISSUED")
	instSays(t, instArgs(member, "-group", "engineers", "-email-member", bob, "-remove"), bob+" was not in engineers")

	app := slug + "-wiki"
	if _, err := db.Exec(ctx, `INSERT INTO core.clients (client_id, org_id, display_name, client_type, enabled)
		VALUES ($1, $2::uuid, 'Wiki', 'public', true)`, app, org); err != nil {
		t.Fatal(err)
	}
	release := []string{"group", "release", "-dsn", dsn, "-org", org, "-client-id", app}
	instSays(t, release, app+" may now see ALL group membership", "`groups` scope")
	instSays(t, instArgs(release, "-only", "staff, engineers"), app+" may now see only: staff, engineers")
	var only []string
	if err := db.QueryRow(ctx, `SELECT only_groups FROM core.client_group_release WHERE client_id = $1`, app).
		Scan(&only); err != nil || strings.Join(only, ",") != "staff,engineers" {
		t.Errorf("the release stored is %v (%v)", only, err)
	}
	instRefused(t, "no group of that name", instArgs(release, "-only", "absent")...)
	instRefused(t, "no client of that id", "group", "release", "-dsn", dsn, "-org", org, "-client-id", slug+"-absent")
	instRefused(t, "give -org and -client-id", "group", "release", "-dsn", dsn, "-org", org)
}

// An invitation is a link shown once, for anyone holding it or bound to one
// address, into groups that exist, for no longer than ninety days; mailed
// instead when asked, and then never printed. The list says which are open,
// used, revoked or expired, and only an open one can be revoked.
func TestAnInvitationIsBoundExpiresAndIsRevokedByItsId(t *testing.T) {
	dsn, db := instDB(t)
	ctx := context.Background()
	org, slug := peopleOrg(t, db)
	empty, _ := peopleOrg(t, db)
	peopleForgetMail(t, db, org)
	if _, err := db.Exec(ctx, `INSERT INTO core.groups (org_id, name, display_name) VALUES ($1::uuid, 'staff', 'Staff')`, org); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SIGNARI_ISSUER", "")
	invite := []string{"invite", "create", "-dsn", dsn, "-org", org}
	idOf := func(out string) string {
		t.Helper()
		f := strings.Fields(out)
		if len(f) < 2 || f[0] != "invitation" {
			t.Fatalf("invite create printed %q", out)
		}
		return f[1]
	}

	instRefused(t, "give -org", "invite", "create", "-dsn", dsn)
	instRefused(t, "-send needs -email", instArgs(invite, "-send")...)
	instRefused(t, "-expires must be between a moment and 90 days", instArgs(invite, "-expires", "2400h")...)
	instRefused(t, `no group named "absent"`, instArgs(invite, "-groups", "absent")...)

	open := idOf(instSays(t, invite, "https://<your issuer>/signup?invite=",
		"anyone holding the link may accept it", "expires in 168h0m0s", "shown once"))
	boundTo := "bound-" + slug + "@example.test"
	bound := idOf(instSays(t, instArgs(invite, "-email", boundTo, "-groups", "staff", "-expires", "48h",
		"-issuer", "https://"+slug+".example.test/"),
		"https://"+slug+".example.test/signup?invite=", "only "+boundTo+" may accept it", "joins: staff",
		"expires in 48h0m0s"))
	t.Setenv("SIGNARI_ISSUER", "https://env-"+slug+".example.test")
	used := idOf(instSays(t, invite, "https://env-"+slug+".example.test/signup?invite="))
	mailedTo := "mailed-" + slug + "@example.test"
	out := instSays(t, instArgs(invite, "-email", mailedTo, "-groups", "staff", "-send"),
		"mailed to "+mailedTo, "joins: staff")
	mailed := idOf(out)
	if strings.Contains(out, "signup?invite=") {
		t.Errorf("a mailed invitation's link was printed:\n%s", out)
	}
	if n := peopleNotices(t, db, "'link_id'", mailed, store.NoticeInvitation); n != 1 {
		t.Errorf("%d invitation notices queued, want 1", n)
	}
	expired := idOf(instSays(t, invite))
	if _, err := db.Exec(ctx, `UPDATE core.invitations SET created_at = now() - interval '2 days',
		expires_at = now() - interval '1 day' WHERE id = $1::uuid`, expired); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `UPDATE core.invitations SET used_at = now() WHERE id = $1::uuid`, used); err != nil {
		t.Fatal(err)
	}

	revoke := []string{"invite", "revoke", "-dsn", dsn, "-org", org}
	instSays(t, instArgs(revoke, "-invitation", open), "invitation "+open+" is revoked")
	instRefused(t, "`signari invite list -org "+org+"` shows which are open", instArgs(revoke, "-invitation", open)...)
	instRefused(t, "no open invitation with that id", instArgs(revoke, "-invitation", used)...)
	instRefused(t, "no open invitation with that id", instArgs(revoke, "-invitation", "not-a-uuid")...)
	instRefused(t, "give -org and -invitation", revoke...)

	out = instSays(t, []string{"invite", "list", "-dsn", dsn, "-org", org, "-o", "json"})
	var listed []struct {
		ID     string   `json:"id"`
		State  string   `json:"state"`
		Email  string   `json:"email"`
		Groups []string `json:"groups"`
	}
	if err := json.Unmarshal([]byte(out), &listed); err != nil {
		t.Fatalf("invite list -o json: %v\n%s", err, out)
	}
	states := map[string]string{}
	for _, i := range listed {
		states[i.ID] = fmt.Sprintf("%s %s %v", i.State, i.Email, i.Groups)
	}
	for id, want := range map[string]string{open: "revoked  []", bound: "open " + boundTo + " [staff]",
		used: "used  []", mailed: "open " + mailedTo + " [staff]", expired: "expired  []"} {
		if states[id] != want {
			t.Errorf("invitation %s is listed as %q, want %q", id, states[id], want)
		}
	}
	instSays(t, []string{"invite", "list", "-dsn", dsn, "-org", org}, "(anyone with the link)", bound, "revoked",
		"expired", "used", "open")
	instSays(t, []string{"invite", "list", "-dsn", dsn, "-org", empty}, "no invitations")
	instRefused(t, "give -org", "invite", "list", "-dsn", dsn)
}

// Self-signup is off until it is opened, and opened only for the domains
// named, or for any address when the operator says '*' outright. What a new
// account must prove and whether it waits for approval are said back, and
// shown again, until signup is closed.
func TestSelfSignupIsOpenedOnlyForTheDomainsNamed(t *testing.T) {
	dsn, db := instDB(t)
	ctx := context.Background()
	org, _ := peopleOrg(t, db)
	if _, err := db.Exec(ctx, `INSERT INTO core.groups (org_id, name, display_name) VALUES ($1::uuid, 'staff', 'Staff')`, org); err != nil {
		t.Fatal(err)
	}
	enable := []string{"signup", "enable", "-dsn", dsn, "-org", org}
	show := []string{"signup", "show", "-dsn", dsn, "-org", org}
	disable := []string{"signup", "disable", "-dsn", dsn, "-org", org}

	instSays(t, show, "self-signup is off")
	instRefused(t, "give -domains", enable...)
	instRefused(t, "give -org", "signup", "enable", "-dsn", dsn, "-domains", "example.test")
	instSays(t, instArgs(enable, "-domains", "example.test, example.org", "-groups", "staff", "-require-approval"),
		"self-signup enabled for: example.test, example.org", "new accounts join: staff",
		"proves its address with a code", "waits, pending")
	instSays(t, show, "self-signup: example.test, example.org", "new accounts join: staff",
		"proves its address with a code", "waits, pending")
	var domains []string
	var verify, approval bool
	if err := db.QueryRow(ctx, `SELECT allowed_domains, require_verified_email, require_approval
		FROM core.signup_rules WHERE org_id = $1::uuid`, org).Scan(&domains, &verify, &approval); err != nil ||
		strings.Join(domains, ",") != "example.test,example.org" || !verify || !approval {
		t.Errorf("the rule stored is %v, verify %v, approval %v (%v)", domains, verify, approval, err)
	}
	instSays(t, instArgs(enable, "-domains", "*", "-verify-email=false"), "self-signup enabled for ANY email address",
		"an address nobody has proved")
	if out := instSays(t, show, "self-signup: ANY email address", "email_verified: false"); strings.Contains(out, "waits, pending") {
		t.Errorf("a rule set again without approval still asks for it:\n%s", out)
	}
	instSays(t, disable, "self-signup disabled; only invitations create accounts now")
	instSays(t, disable, "self-signup was already off")
	instSays(t, show, "self-signup is off")
	instRefused(t, "give -org", "signup", "show", "-dsn", dsn)
	instRefused(t, "give -org", "signup", "disable", "-dsn", dsn)
}
