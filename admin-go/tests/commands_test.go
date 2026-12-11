package tests

// The console's three commands, as the PHP console's (admin/app/Console/Commands): their
// output, line for line, is what PHP prints to a pipe, Symfony's styles stripped, so a
// script that reads either reads both. signari:operator-create is SignariSignInTest's
// test_operator_create_makes_only_the_break_glass_account, and the account it makes signs
// in here; the two checks pass against the suite database as signari_admin.

import (
	"database/sql"
	"strings"
	"testing"

	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"

	"signari.dev/console/commands"
	"signari.dev/console/internal/spiketest"
)

// madeAccount is what admin.users holds for the account made for email.
type madeAccount struct {
	name, password   string
	org, signariUser sql.NullString
	breakGlass       bool
	secret           sql.NullString
}

func madeFor(t *testing.T, m *sql.DB, email string) (madeAccount, bool) {
	t.Helper()
	var a madeAccount
	err := m.QueryRow(`select name, password, org_id::text, signari_user_id::text, break_glass, app_authentication_secret
		from admin.users where email = $1`, email).Scan(&a.name, &a.password, &a.org, &a.signariUser, &a.breakGlass, &a.secret)
	if err == sql.ErrNoRows {
		return a, false
	}
	if err != nil {
		t.Fatal(err)
	}
	return a, true
}

// shownPassword is the password the command's output shows, on the line after it says so.
func shownPassword(t *testing.T, r *laraveltest.CommandResult) string {
	t.Helper()
	lines := strings.Split(r.Stdout, "\n")
	for i, line := range lines {
		if line == "Its password, shown this once:" && i+1 < len(lines) {
			return strings.TrimPrefix(lines[i+1], "  ")
		}
	}
	t.Fatalf("the output shows no password:\n%s", r.Stdout)
	return ""
}

func TestOperatorCreateMakesOnlyTheBreakGlassAccount(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	client := spiketest.App(t, nil, nil)
	client.Command("migrate").AssertSuccessful()
	email := "console-go-test-" + spiketest.NewID()[:8] + "@example.test"
	plain := "console-go-test-" + spiketest.NewID()[:8] + "@example.test"
	t.Cleanup(func() { _, _ = m.Exec(`delete from admin.users where email in ($1, $2)`, email, plain) })

	r := client.Command("signari:operator-create " + email).AssertFailed()
	if r.Stdout != commands.MsgNotBreakGlass+"\n" {
		t.Errorf("without --break-glass it says %q, want PHP's error", r.Stdout)
	}
	if _, made := madeFor(t, m, email); made {
		t.Fatal("an account was made without --break-glass")
	}

	for line, says := range map[string]string{
		"signari:operator-create --break-glass not-an-address":                              "not-an-address is not an address.",
		"signari:operator-create --break-glass root@localhost":                              "root@localhost is not an address.",
		"signari:operator-create --break-glass --org=" + strings.ToUpper(org) + " " + email: commands.MsgOrgForm,
		"signari:operator-create --break-glass --org= " + email:                             commands.MsgOrgForm,
	} {
		if r := client.Command(line).AssertFailed(); r.Stdout != says+"\n" {
			t.Errorf("%s says %q, want %q", line, r.Stdout, says)
		}
	}
	if _, made := madeFor(t, m, email); made {
		t.Fatal("a refused command made an account")
	}

	// The address first and the options after it, as a person types it to PHP's artisan.
	r = client.Command("signari:operator-create " + email + " --break-glass --name=Glass --org=" + org).AssertSuccessful()
	password := shownPassword(t, r)
	want := "Break-glass account " + email + " made.\n" +
		"Its password, shown this once:\n" +
		"  " + password + "\n" +
		"Its first sign-in enrols a second factor. It writes with SIGNARI_ADMIN_TOKEN, and every change it makes is recorded as break-glass.\n"
	if r.Stdout != want {
		t.Errorf("it says\n%s\nwant\n%s", r.Stdout, want)
	}
	if len(password) != 24 || strings.ContainsAny(password, " \t") {
		t.Errorf("the password shown is %q, want Str::password(24)'s 24 characters", password)
	}
	made, ok := madeFor(t, m, email)
	switch {
	case !ok:
		t.Fatal("no account was made")
	case made.name != "Glass" || made.org.String != org || !made.breakGlass || made.signariUser.Valid || made.secret.Valid:
		t.Errorf("the account made is %+v", made)
	case !strings.HasPrefix(made.password, "$2y$") || !hash.Check(password, made.password):
		t.Errorf("the password is stored as %q, not a $2y$ hash of the one shown", made.password)
	}

	// A second account of that address is refused; one with no name or organisation is
	// Break-glass, of none.
	if r := client.Command("signari:operator-create --break-glass " + email).AssertFailed(); r.Stdout != "An operator with the address "+email+" exists already.\n" {
		t.Errorf("a second account of the address says %q", r.Stdout)
	}
	client.Command("signari:operator-create --break-glass " + plain).AssertSuccessful()
	if made, _ := madeFor(t, m, plain); made.name != "Break-glass" || made.org.Valid || !made.breakGlass {
		t.Errorf("the account made with no options is %+v", made)
	}

	// The account it made signs in with the password shown, and sets up its app first.
	client.Post("/sign-in", credentials(account{Email: email, Password: password})).AssertRedirect("/sign-in/enrol").AssertOK()
}

func TestVerifyBoundaryHolds(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	spiketest.PlantUser(t, m, org)
	spiketest.PlantUser(t, m, org)
	client := spiketest.App(t, nil, nil)
	head := "\n Engine/admin boundary\n" +
		"  PASS  connected as signari_admin, not a superuser -- current_user=signari_admin\n" +
		"  PASS  ADR-004: direct read of core.users is DENIED -- permission denied for schema core\n" +
		"  PASS  ADR-004: direct WRITE to core.clients is DENIED\n" +
		"  PASS  ADR-006: core_v1.users returns 0 rows with no org context (fails closed) -- rows=0\n"

	r := client.Command("signari:verify-boundary").AssertSuccessful()
	if want := head + "\n  skipped  org-scoped read (pass --org=<uuid> to check it)\n\n  boundary holds\n"; r.Stdout != want {
		t.Errorf("without --org it says\n%q\nwant\n%q", r.Stdout, want)
	}
	r = client.Command("signari:verify-boundary --org=" + org).AssertSuccessful()
	if want := head +
		"  PASS  ADR-006: core_v1.users returns rows WITH org context -- rows=2\n" +
		"  PASS  SET LOCAL does not leak past the transaction (pooling safety) -- rows_after_commit=0\n" +
		"\n  boundary holds\n"; r.Stdout != want {
		t.Errorf("with --org it says\n%q\nwant\n%q", r.Stdout, want)
	}

	// An organisation with nobody in it fails the check that rows come back, and says so.
	empty := spiketest.PlantOrganisation(t, m)
	r = client.Command("signari:verify-boundary --org=" + empty).AssertFailed()
	if !strings.Contains(r.Stdout, "  FAIL  ADR-006: core_v1.users returns rows WITH org context -- rows=0\n") ||
		!strings.HasSuffix(r.Stdout, "\n  1 boundary check(s) FAILED\n") {
		t.Errorf("an empty organisation says\n%s", r.Stdout)
	}
}

func TestReadModelSmokePasses(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	username := spiketest.PlantUser(t, m, org)
	client := spiketest.App(t, nil, nil)
	guards := "  PASS  EngineUser::save() is refused at the model\n" +
		"  PASS  EngineUser::delete() is refused at the model\n" +
		"  PASS  EngineUser::create() is refused at the model\n" +
		"\n  read model ok\n"
	head := "\n Read model over core_v1\n" +
		"  PASS  no org context yields 0 users (fails closed) -- count=0\n"

	r := client.Command("signari:read-model-smoke").AssertSuccessful()
	if want := head + guards; r.Stdout != want {
		t.Errorf("without --org it says\n%q\nwant\n%q", r.Stdout, want)
	}
	r = client.Command("signari:read-model-smoke --org=" + org).AssertSuccessful()
	if want := head +
		"  PASS  org context yields users through Eloquent -- count=1\n" +
		"  PASS  view columns hydrate onto the model -- email=" + username + "@example.test status=active\n" +
		"  PASS  derived accessors work -- passkeys=0\n" + guards; r.Stdout != want {
		t.Errorf("with --org it says\n%q\nwant\n%q", r.Stdout, want)
	}
}
