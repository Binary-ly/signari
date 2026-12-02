package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"signari.dev/engine/internal/config"
	"signari.dev/engine/internal/outbox"
	"signari.dev/engine/internal/store"
	"signari.dev/engine/internal/store/storetest"
)

// The operator's commands over an instance and its organisations, run as the
// operator runs them, through run(). Each test works in an instance and an
// organisation of its own. The ones that write the audit chain or migrate a
// schema are in cli_instance_scratch_test.go, in a database of their own, since
// the chain is one for the whole deployment.

// instDB is the shared test database, or a skip, with a root key to seal under.
func instDB(t *testing.T) (dsn string, db *pgx.Conn) {
	t.Helper()
	dsn = os.Getenv("SIGNARI_TEST_DSN")
	if dsn == "" {
		t.Skip("SIGNARI_TEST_DSN not set")
	}
	if os.Getenv("SIGNARI_ROOT_KEY") == "" {
		t.Setenv("SIGNARI_ROOT_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	}
	db, err := pgx.Connect(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close(context.Background()) })
	return dsn, db
}

// instRun runs a command and returns what it printed.
func instRun(t *testing.T, args ...string) (string, error) {
	t.Helper()
	return captureStdout(t, func() error { return run(args) })
}

// instCommand names a command for a failure message, without its DSN.
func instCommand(args []string) string {
	var words []string
	for i := 0; i < len(args); i++ {
		if args[i] == "-dsn" {
			i++
			continue
		}
		words = append(words, args[i])
	}
	return strings.Join(words, " ")
}

// instArgs is base with more flags, in a slice of its own.
func instArgs(base []string, more ...string) []string {
	return append(append([]string{}, base...), more...)
}

// instSays runs a command that must succeed and print every one of want.
func instSays(t *testing.T, args []string, want ...string) string {
	t.Helper()
	out, err := instRun(t, args...)
	if err != nil {
		t.Fatalf("signari %s: %v\n%s", instCommand(args), err, out)
	}
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Fatalf("signari %s said:\n%s\nwithout %q", instCommand(args), out, w)
		}
	}
	return out
}

// instRefused runs a command that must be refused with want in the refusal.
func instRefused(t *testing.T, want string, args ...string) error {
	t.Helper()
	_, err := instRun(t, args...)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("signari %s answered %v, want a refusal saying %q", instCommand(args), err, want)
	}
	return err
}

// instOwn makes an instance with its signing keys through `instance create`,
// and an organisation in it, both gone when the test ends.
func instOwn(t *testing.T, dsn string, db *pgx.Conn) (issuer, org, slug string) {
	t.Helper()
	ctx := context.Background()
	n := time.Now().UnixNano()
	issuer = fmt.Sprintf("https://inst-%d.example.test", n)
	slug = fmt.Sprintf("inst-%d", n)
	// Last, after Forget: an instance whose organisation was never made.
	t.Cleanup(func() {
		_, _ = db.Exec(context.Background(), `DELETE FROM core.instances i WHERE i.issuer = $1
			AND NOT EXISTS (SELECT 1 FROM core.organizations o WHERE o.instance_id = i.id)`, issuer)
	})
	instSays(t, []string{"instance", "create", "-dsn", dsn, "-issuer", issuer, "-name", "Instance test"},
		"issuer "+issuer, "generated ES256 key", "generated RS256 key")
	if err := db.QueryRow(ctx, `INSERT INTO core.organizations (instance_id, slug, display_name)
		SELECT id, $2, 'Instance test' FROM core.instances WHERE issuer = $1 RETURNING id::text`,
		issuer, slug).Scan(&org); err != nil {
		t.Fatal(err)
	}
	storetest.Forget(t, db, org)
	return issuer, org, slug
}

// instPerson is a person in org, made directly.
func instPerson(t *testing.T, db *pgx.Conn, org, email string) (id string) {
	t.Helper()
	if err := db.QueryRow(context.Background(), `INSERT INTO core.users (org_id, email, user_handle)
		VALUES ($1::uuid, $2, sha256($3::bytea) || sha256($4::bytea)) RETURNING id::text`,
		org, email, email, org).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// instNobody is an organisation id that names none.
func instNobody(t *testing.T, db *pgx.Conn) string {
	t.Helper()
	var id string
	if err := db.QueryRow(context.Background(), `SELECT gen_random_uuid()::text`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// instSetting reads one of an organisation's columns as text, "" for null.
func instSetting(t *testing.T, db *pgx.Conn, org, column string) string {
	t.Helper()
	var v string
	if err := db.QueryRow(context.Background(), `SELECT COALESCE(`+column+`::text, '')
		FROM core.organizations WHERE id = $1::uuid`, org).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// instPassword is one the password policy accepts.
func instPassword() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// An operator bounds how long an organisation's sessions last, how many one
// person may hold, how recently they must have signed in to change their
// account, how long a device is remembered and whether a new one is reported.
// Each command stores what it says, says what it replaced, and refuses a value
// out of bounds or an organisation that does not exist. A shorter lifetime
// ends a live session that has outlived it.
func TestAnOrganisationsSessionsAreBoundedAsTheOperatorSays(t *testing.T) {
	dsn, db := instDB(t)
	ctx := context.Background()
	_, org, _ := instOwn(t, dsn, db)
	nobody := instNobody(t, db)
	person := instPerson(t, db, org, fmt.Sprintf("sessions-%d@example.test", time.Now().UnixNano()))
	if _, err := db.Exec(ctx, `INSERT INTO core.sessions (sid, org_id, user_id, auth_time, not_after)
		VALUES ($1, $2::uuid, $3::uuid, now() - interval '2 hours', now() + interval '1 hour')`,
		"inst-sid-"+person, org, person); err != nil {
		t.Fatal(err)
	}

	lifetime := []string{"instance", "session-lifetime", "-dsn", dsn, "-org", org}
	instSays(t, instArgs(lifetime, "-lifetime", "1h"),
		"sessions: 1h0m0s from sign-in", "live session(s) now end sooner")
	var notAfter time.Time
	if err := db.QueryRow(ctx, `SELECT not_after FROM core.sessions WHERE sid = $1`, "inst-sid-"+person).
		Scan(&notAfter); err != nil || notAfter.After(time.Now()) {
		t.Errorf("a session signed in two hours ago still ends at %s under a one-hour lifetime (%v)", notAfter, err)
	}
	instSays(t, instArgs(lifetime, "-lifetime", "12h", "-idle", "30m", "-offline", "0", "-persistent", "on"),
		"sessions: 12h0m0s from sign-in, 30m0s unused (was 1h0m0s",
		"offline access: ends with the session it was given in",
		"stay signed in on this device: offered")
	for column, want := range map[string]string{"session_lifetime_s": "43200", "session_idle_s": "1800",
		"offline_lifetime_s": "0", "persistent_sessions": "true"} {
		if got := instSetting(t, db, org, column); got != want {
			t.Errorf("%s is %q, want %q", column, got, want)
		}
	}
	instSays(t, instArgs(lifetime, "-offline", "720h", "-persistent", "off"),
		"offline access: 720h0m0s from when it is given", "(was ends with the session",
		"stay signed in on this device: not offered (was offered)")
	if got := instSetting(t, db, org, "session_lifetime_s"); got != "43200" {
		t.Errorf("a lifetime left out was changed to %s", got)
	}
	if err := instRefused(t, "give -org and any of", lifetime...); exitCode(err) != 2 {
		t.Errorf("session-lifetime with nothing to set exits %d, want 2", exitCode(err))
	}
	instRefused(t, "-persistent is on or off", instArgs(lifetime, "-persistent", "maybe")...)
	instRefused(t, "session lifetime must be", instArgs(lifetime, "-lifetime", "1m")...)
	instRefused(t, "offline lifetime must be", instArgs(lifetime, "-offline", "30m")...)
	instRefused(t, "no organisation", "instance", "session-lifetime", "-dsn", dsn, "-org", nobody, "-lifetime", "12h")

	limit := []string{"instance", "session-limit", "-dsn", dsn, "-org", org}
	instSays(t, instArgs(limit, "-max-sessions", "3", "-when-exceeded", "evict_oldest"),
		"concurrent sessions: 3 per person, then evict_oldest", "oldest session ends silently")
	if got := instSetting(t, db, org, "max_concurrent_sessions") + "/" +
		instSetting(t, db, org, "session_limit_behaviour"); got != "3/evict_oldest" {
		t.Errorf("the limit stored is %s, want 3/evict_oldest", got)
	}
	instSays(t, instArgs(limit, "-max-sessions", "2"), "concurrent sessions: 2 per person, then deny", "support call")
	instSays(t, instArgs(limit, "-max-sessions", "0"), "concurrent sessions: unlimited")
	instRefused(t, "-when-exceeded must be deny or evict_oldest", instArgs(limit, "-when-exceeded", "sometimes")...)
	instRefused(t, "cannot be negative", instArgs(limit, "-max-sessions", "-1")...)
	instRefused(t, "give -org", "instance", "session-limit", "-dsn", dsn, "-max-sessions", "2")
	instRefused(t, "no organisation", "instance", "session-limit", "-dsn", dsn, "-org", nobody, "-max-sessions", "2")

	reauth := []string{"instance", "reauth-window", "-dsn", dsn, "-org", org}
	instSays(t, instArgs(reauth, "-window", "15m"), "re-authentication window: 15m0s (was ")
	if got := instSetting(t, db, org, "reauth_window_s"); got != "900" {
		t.Errorf("reauth_window_s is %s, want 900", got)
	}
	instRefused(t, "re-authentication window must be", instArgs(reauth, "-window", "30s")...)
	instRefused(t, "give -org and -window", reauth...)
	instRefused(t, "no organisation", "instance", "reauth-window", "-dsn", dsn, "-org", nobody, "-window", "15m")

	remember := []string{"instance", "remember-device", "-dsn", dsn, "-org", org}
	instSays(t, instArgs(remember, "-days", "30"), "remembered devices: 30 days (was ")
	if got := instSetting(t, db, org, "remember_device_days"); got != "30" {
		t.Errorf("remember_device_days is %s, want 30", got)
	}
	instSays(t, instArgs(remember, "-days", "0"), "remembered devices: off")
	instRefused(t, "0 (never) to 90 days", instArgs(remember, "-days", "91")...)
	instRefused(t, "give -org and -days", remember...)
	instRefused(t, "no organisation", "instance", "remember-device", "-dsn", dsn, "-org", nobody, "-days", "7")

	notice := []string{"instance", "new-device-notice", "-dsn", dsn, "-org", org}
	instSays(t, instArgs(notice, "-notice", "on"), "new-device notices: on")
	if got := instSetting(t, db, org, "new_device_notice"); got != "true" {
		t.Errorf("new_device_notice is %s after -notice on", got)
	}
	instSays(t, instArgs(notice, "-notice", "off"), "new-device notices: off")
	if got := instSetting(t, db, org, "new_device_notice"); got != "false" {
		t.Errorf("new_device_notice is %s after -notice off", got)
	}
	instRefused(t, "give -org and -notice on or off", instArgs(notice, "-notice", "maybe")...)
	instRefused(t, "no organisation", "instance", "new-device-notice", "-dsn", dsn, "-org", nobody, "-notice", "on")
}

// An operator decides whether a password alone may bind over LDAP and RADIUS,
// how sign-in failures are slowed, where the organisation's mail comes from,
// how SMS numbers are kept, what new authenticator apps are enrolled with and
// how many tokens and sign-ins a minute it may spend. Each is stored for this
// organisation alone and refused when it is not one of the values it can be.
func TestAnOrganisationsSignInProtectionsAndSenderAreItsOwn(t *testing.T) {
	dsn, db := instDB(t)
	_, org, slug := instOwn(t, dsn, db)
	nobody := instNobody(t, db)

	binds := []string{"instance", "password-binds", "-dsn", dsn, "-org", org}
	instSays(t, instArgs(binds, "-binds", "refuse_when_mfa"), "password-only binds: refused when")
	if got := instSetting(t, db, org, "password_only_binds"); got != "refuse_when_mfa" {
		t.Errorf("password_only_binds is %s", got)
	}
	instSays(t, instArgs(binds, "-binds", "allow"), "password-only binds: allowed", "A stolen")
	instRefused(t, "-binds must be allow or refuse_when_mfa", instArgs(binds, "-binds", "sometimes")...)
	instRefused(t, "give -org", "instance", "password-binds", "-dsn", dsn, "-binds", "allow")
	instRefused(t, "no organisation", "instance", "password-binds", "-dsn", dsn, "-org", nobody, "-binds", "allow")

	throttle := []string{"instance", "login-throttle", "-dsn", dsn, "-org", org}
	instSays(t, instArgs(throttle, "-free-attempts", "5", "-max-delay", "10m"),
		"sign-in delay: 5 wrong password(s) free, then 1s doubling to at most 10m0s")
	instSays(t, instArgs(throttle, "-free-attempts", "7"), "7 wrong password(s) free", "at most 10m0s")
	if got := instSetting(t, db, org, "login_free_attempts") + "/" + instSetting(t, db, org, "login_max_delay_s"); got != "7/600" {
		t.Errorf("the throttle stored is %s, want 7/600", got)
	}
	instRefused(t, "free attempts must be 1 to 20", instArgs(throttle, "-free-attempts", "21")...)
	instRefused(t, "give -org and -free-attempts", throttle...)
	instRefused(t, "no organisation", "instance", "login-throttle", "-dsn", dsn, "-org", nobody, "-free-attempts", "3")

	// A domain under .invalid, so the advice the command reads from DNS is
	// about a domain nobody holds.
	from := "signin@" + slug + ".invalid"
	sender := []string{"instance", "mail-sender", "-dsn", dsn, "-org", org}
	instSays(t, instArgs(sender, "-mail-from", from, "-mail-from-name", "Sign-in desk", "-dkim-selector", "s1"),
		"this organisation's mail comes from "+from, "What the DNS of")
	if got := instSetting(t, db, org, "mail_from") + "/" + instSetting(t, db, org, "mail_from_name"); got != from+"/Sign-in desk" {
		t.Errorf("the sender stored is %q", got)
	}
	instRefused(t, "a sender is one plain address", instArgs(sender, "-mail-from", "Desk <"+from+">")...)
	instRefused(t, "-clear takes the sender away", instArgs(sender, "-clear", "-mail-from-name", "Desk")...)
	instRefused(t, "give -org, and -mail-from or -clear", sender...)
	instRefused(t, "give -org, and -mail-from or -clear", instArgs(sender, "-clear", "-mail-from", from)...)
	instRefused(t, "no organisation", "instance", "mail-sender", "-dsn", dsn, "-org", nobody, "-mail-from", from)
	instSays(t, instArgs(sender, "-clear"), "the deployment's sender again")
	if got := instSetting(t, db, org, "mail_from"); got != "" {
		t.Errorf("-clear left the sender %q", got)
	}

	sms := []string{"instance", "sms-numbers", "-dsn", dsn, "-org", org}
	instSays(t, instArgs(sms, "-sms-numbers", "hashed"), "SMS numbers: hashed")
	instSays(t, instArgs(sms, "-sms-numbers", "stored"), "SMS numbers: stored")
	if got := instSetting(t, db, org, "sms_numbers"); got != "stored" {
		t.Errorf("sms_numbers is %s", got)
	}
	instRefused(t, "give -org and -sms-numbers stored or hashed", instArgs(sms, "-sms-numbers", "both")...)
	instRefused(t, "no organisation", "instance", "sms-numbers", "-dsn", dsn, "-org", nobody, "-sms-numbers", "stored")

	totp := []string{"instance", "totp-policy", "-dsn", dsn, "-org", org}
	instSays(t, instArgs(totp, "-totp-algorithm", "SHA256", "-totp-digits", "8", "-totp-period", "60s"),
		"new authenticator apps: SHA256, 8 digits, 60s")
	if got := instSetting(t, db, org, "totp_algorithm") + "/" + instSetting(t, db, org, "totp_digits") + "/" +
		instSetting(t, db, org, "totp_period_s"); got != "SHA256/8/60" {
		t.Errorf("the TOTP policy stored is %s", got)
	}
	instRefused(t, "6 or 8 digits", instArgs(totp, "-totp-digits", "7")...)
	instRefused(t, "give -org", "instance", "totp-policy", "-dsn", dsn)
	instRefused(t, "no organisation", "instance", "totp-policy", "-dsn", dsn, "-org", nobody)

	budgets := []string{"instance", "org-budgets", "-dsn", dsn, "-org", org}
	instSays(t, instArgs(budgets, "-tokens-per-minute", "120"),
		"tokens a minute:   120", "sign-ins a minute: ", "(the deployment's default)")
	if got := instSetting(t, db, org, "token_budget_per_minute"); got != "120" {
		t.Errorf("token_budget_per_minute is %s", got)
	}
	out := instSays(t, instArgs(budgets, "-sign-ins-per-minute", "30", "-tokens-per-minute", "0"),
		"sign-ins a minute: 30")
	if !strings.Contains(out, "tokens a minute:   ") || strings.Contains(out, "tokens a minute:   120") {
		t.Errorf("-tokens-per-minute 0 did not give the default back:\n%s", out)
	}
	if got := instSetting(t, db, org, "token_budget_per_minute"); got != "" {
		t.Errorf("token_budget_per_minute is %s after 0, want the default (null)", got)
	}
	instSays(t, budgets, "sign-ins a minute: 30")
	if _, err := instRun(t, instArgs(budgets, "-tokens-per-minute", "2000000")...); err == nil {
		t.Error("a budget over the ceiling was stored")
	}
	if err := instRefused(t, "instance org-budgets needs -org", "instance", "org-budgets", "-dsn", dsn); exitCode(err) != 2 {
		t.Errorf("org-budgets without -org exits %d, want 2", exitCode(err))
	}
	instRefused(t, "no organisation", "instance", "org-budgets", "-dsn", dsn, "-org", nobody)
}

// An organisation is suspended and reactivated by its id, each change
// audited and a repeat said to change nothing; deletion and export name it
// exactly or refuse; and its export is a file `apply` reads. The audit
// commands refuse a missing reason, signer or date before they read the chain,
// which here is the whole deployment's.
func TestAnOrganisationIsSuspendedReactivatedAndExportedByItsIdAlone(t *testing.T) {
	dsn, db := instDB(t)
	ctx := context.Background()
	_, org, _ := instOwn(t, dsn, db)
	nobody := instNobody(t, db)
	if _, err := db.Exec(ctx, `INSERT INTO core.groups (org_id, name, display_name)
		VALUES ($1::uuid, 'staff', 'Staff')`, org); err != nil {
		t.Fatal(err)
	}

	status := []string{"instance", "org-status", "-dsn", dsn, "-org", org}
	instSays(t, instArgs(status, "-status", "suspended"), "organisation status: suspended", "Refused from the next request")
	if got := instSetting(t, db, org, "status"); got != "suspended" {
		t.Errorf("status is %s", got)
	}
	instSays(t, instArgs(status, "-status", "suspended"), "organisation status: suspended (unchanged)")
	instSays(t, instArgs(status, "-status", "active"), "organisation status: active")
	var changes int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM core.audit_events WHERE org_id = $1::uuid
		AND event_type IN ('admin.organization_suspended', 'admin.organization_reactivated')`, org).
		Scan(&changes); err != nil || changes != 2 {
		t.Errorf("%d status changes recorded (%v), want 2: the repeat changed nothing", changes, err)
	}
	instRefused(t, "give -org and -status active or suspended", instArgs(status, "-status", "paused")...)
	instRefused(t, "no organisation", "instance", "org-status", "-dsn", dsn, "-org", nobody, "-status", "active")

	instRefused(t, "instance org-delete needs -org", "instance", "org-delete", "-dsn", dsn)
	instRefused(t, "no organisation not-a-uuid", "instance", "org-delete", "-dsn", dsn, "-org", "not-a-uuid")
	instRefused(t, "no organisation", "instance", "org-delete", "-dsn", dsn, "-org", nobody)
	instSays(t, []string{"instance", "org-delete", "-dsn", dsn, "-org", org}, "1 group(s)", "Suspend it first")
	if instSetting(t, db, org, "status") != "active" {
		t.Error("the first phase of a deletion changed the organisation")
	}

	instRefused(t, "export org needs -org", "export", "org", "-dsn", dsn)
	instRefused(t, "no organisation", "export", "org", "-dsn", dsn, "-org", nobody)
	instRefused(t, "no organisation", "export", "org", "-dsn", dsn, "-org", "not-a-uuid")
	out := instSays(t, []string{"export", "org", "-dsn", dsn, "-org", org}, "staff")
	f, err := config.Parse([]byte(out))
	if err != nil {
		t.Fatalf("the export does not parse as a configuration file: %v\n%s", err, out)
	}
	found := false
	for _, g := range f.Groups {
		found = found || g.Name == "staff"
	}
	if !found {
		t.Errorf("the export lists groups %v, without staff", f.Groups)
	}
	file := filepath.Join(t.TempDir(), "org.yaml")
	instSays(t, []string{"export", "org", "-dsn", dsn, "-org", org, "-out", file})
	if st, err := os.Stat(file); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("the export file is %v (%v), want readable by its owner alone", st, err)
	}
	if b, err := os.ReadFile(file); err != nil || string(b) != out {
		t.Errorf("the file differs from what stdout was given (%v)", err)
	}

	// Refused before the chain is read: these never touch it.
	instRefused(t, "-from must be YYYY-MM-DD", "export", "audit", "-dsn", dsn, "-from", "2026-13-01")
	instRefused(t, "-until must be YYYY-MM-DD", "export", "audit", "-dsn", dsn, "-until", "yesterday")
	instRefused(t, "must be after -from", "export", "audit", "-dsn", dsn, "-from", "2026-02-02", "-until", "2026-02-01")
	instRefused(t, "needs to name who declared it", "audit", "checkpoint", "-dsn", dsn, "-org", org, "-reason", "restored")
	instRefused(t, "needs a reason", "audit", "checkpoint", "-dsn", dsn, "-org", org, "-by", "operator")
	instRefused(t, "is not an organisation id", "audit", "checkpoint", "-dsn", dsn, "-org", "not-a-uuid",
		"-by", "operator", "-reason", "restored")
}

// A configuration file is planned before it is applied: the plan names what
// would change and exits 3, apply makes it so and shows a minted token once,
// the same file then plans nothing, and a group left out of a later file is
// removed only when -prune says so.
func TestAPlanAppliedFromAFileMintsOnceAndPrunesOnlyWhenAsked(t *testing.T) {
	dsn, db := instDB(t)
	ctx := context.Background()
	_, org, slug := instOwn(t, dsn, db)
	dir := t.TempDir()
	write := func(name, body string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	source := slug + "-hr"
	both := write("both.yaml", fmt.Sprintf(`version: 1
org: %s
groups:
  - name: staff
    display_name: Staff
  - name: temps
    display_name: Temporary staff
scim_sources:
  - slug: %s
    name: HR feed
attributes:
  - name: department
    display_name: Department
`, org, source))
	staffOnly := write("staff.yaml", fmt.Sprintf(`version: 1
org: %s
groups:
  - name: staff
    display_name: Staff
scim_sources:
  - slug: %s
    name: HR feed
attributes:
  - name: department
    display_name: Department
`, org, source))
	noOrg := write("noorg.yaml", "version: 1\ngroups:\n  - name: staff\n    display_name: Staff\n")
	broken := write("broken.yaml", "version: 1\ngroups: [\n")
	groups := func() string {
		t.Helper()
		var names []string
		if err := db.QueryRow(ctx, `SELECT COALESCE(array_agg(name ORDER BY name), '{}') FROM core.groups
			WHERE org_id = $1::uuid`, org).Scan(&names); err != nil {
			t.Fatal(err)
		}
		return strings.Join(names, ",")
	}

	if err := instRefused(t, "give -f", "plan", "-dsn", dsn); exitCode(err) != 2 {
		t.Errorf("plan without -f exits %d, want 2", exitCode(err))
	}
	if _, err := instRun(t, "plan", "-dsn", dsn, "-f", filepath.Join(dir, "absent.yaml")); err == nil {
		t.Error("a file that is not there was planned")
	}
	if _, err := instRun(t, "plan", "-dsn", dsn, "-f", broken); err == nil {
		t.Error("a file that does not parse was planned")
	}
	var orgs int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM core.organizations`).Scan(&orgs); err != nil {
		t.Fatal(err)
	}
	if orgs > 1 {
		instRefused(t, "give -org, or set `org:` in the file", "plan", "-dsn", dsn, "-f", noOrg)
	}

	out, err := instRun(t, "plan", "-dsn", dsn, "-f", both)
	if !errors.Is(err, errDrift) || exitCode(err) != 3 || !strings.Contains(out, "to create") ||
		!strings.Contains(out, "Nothing was changed") {
		t.Fatalf("plan of a file with what the organisation lacks answered %v (exit %d):\n%s", err, exitCode(err), out)
	}
	if got := groups(); got != "" {
		t.Fatalf("plan made groups %s", got)
	}
	instSays(t, []string{"apply", "-dsn", dsn, "-f", both},
		"applied", "Secrets and tokens minted", "scim_source "+source+": ")
	if got := groups(); got != "staff,temps" {
		t.Errorf("after apply the groups are %q", got)
	}
	instSays(t, []string{"plan", "-dsn", dsn, "-f", both}, "no changes")
	if out, err := instRun(t, "apply", "-dsn", dsn, "-f", both); err != nil || strings.Contains(out, "minted") {
		t.Errorf("applying it again answered %v and minted again:\n%s", err, out)
	}

	// Left out without -prune, temps is left alone.
	instSays(t, []string{"plan", "-dsn", dsn, "-f", staffOnly}, "no changes")
	out, err = instRun(t, "plan", "-dsn", dsn, "-f", staffOnly, "-prune")
	if exitCode(err) != 3 || !strings.Contains(out, "These REMOVE things:") || !strings.Contains(out, "group temps") {
		t.Fatalf("plan -prune answered %v:\n%s", err, out)
	}
	if got := groups(); got != "staff,temps" {
		t.Errorf("plan -prune removed something: %q", got)
	}
	instSays(t, []string{"apply", "-dsn", dsn, "-f", staffOnly, "-prune"}, "applied")
	if got := groups(); got != "staff" {
		t.Errorf("after apply -prune the groups are %q, want staff alone", got)
	}
}

// An instance claims a legacy issuer while relying parties move across: an
// alias is registered with or without a planned retirement, a client is pinned
// to it, the list says how many are, and retiring it says who is affected.
// An alias that cannot be one, and an instance SIGNARI_ISSUER does not name,
// are refused.
func TestALegacyIssuerIsClaimedUntilItsRetirement(t *testing.T) {
	dsn, db := instDB(t)
	ctx := context.Background()
	issuer, org, slug := instOwn(t, dsn, db)
	t.Setenv("SIGNARI_ISSUER", issuer)
	alias := "https://legacy-" + slug + ".example.test"

	instSays(t, []string{"instance", "aliases", "-dsn", dsn}, issuer+" claims no other issuer")
	add := []string{"instance", "add-alias", "-dsn", dsn}
	if err := instRefused(t, "give -alias", add...); exitCode(err) != 2 {
		t.Errorf("add-alias without -alias exits %d, want 2", exitCode(err))
	}
	instRefused(t, "want YYYY-MM-DD or RFC 3339", instArgs(add, "-alias", alias, "-retire-after", "soon")...)
	instRefused(t, "a retirement in the past", instArgs(add, "-alias", alias, "-retire-after", "2001-01-01")...)
	instRefused(t, "must be an https URL", instArgs(add, "-alias", "http://legacy-"+slug+".example.test")...)
	instRefused(t, "is an instance's own issuer", instArgs(add, "-alias", issuer)...)

	instSays(t, instArgs(add, "-alias", alias), issuer+" now also claims "+alias, "no retirement planned")
	until := time.Now().Add(365 * 24 * time.Hour).UTC().Truncate(time.Second)
	instSays(t, instArgs(add, "-alias", alias, "-retire-after", until.Format(time.RFC3339)),
		"accepted until "+until.Format(time.RFC3339))
	if _, err := db.Exec(ctx, `INSERT INTO core.clients (client_id, org_id, display_name, client_type, enabled, issuer_alias)
		VALUES ($1, $2::uuid, 'Pinned', 'public', true, $3)`, slug+"-pinned", org, alias); err != nil {
		t.Fatal(err)
	}
	instSays(t, []string{"instance", "aliases", "-dsn", dsn}, alias+"  accepted until", "1 client(s) pinned")
	out := instSays(t, []string{"instance", "aliases", "-dsn", dsn, "-o", "json"})
	var listed []struct {
		Issuer      string     `json:"issuer"`
		RetireAfter *time.Time `json:"retire_after"`
		Pinned      int        `json:"pinned"`
	}
	if err := json.Unmarshal([]byte(out), &listed); err != nil || len(listed) != 1 || listed[0].Issuer != alias ||
		listed[0].Pinned != 1 || listed[0].RetireAfter == nil || !listed[0].RetireAfter.Equal(until) {
		t.Errorf("aliases -o json answered %+v (%v)", listed, err)
	}

	retire := []string{"instance", "retire-alias", "-dsn", dsn}
	instRefused(t, "give -alias", retire...)
	instRefused(t, "want YYYY-MM-DD or RFC 3339", instArgs(retire, "-alias", alias, "-retire-after", "later")...)
	instRefused(t, "is not an alias of this instance", instArgs(retire, "-alias", "https://never-"+slug+".example.test")...)
	instSays(t, instArgs(retire, "-alias", alias), alias+" is retired from", "1 client(s) pinned to it get "+issuer)
	instSays(t, []string{"instance", "aliases", "-dsn", dsn}, alias+"  retired ")

	t.Setenv("SIGNARI_ISSUER", "https://no-such-"+slug+".example.test")
	instRefused(t, "no instance with issuer", "instance", "aliases", "-dsn", dsn)
	t.Setenv("SIGNARI_ISSUER", "")
	var instances int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM core.instances`).Scan(&instances); err != nil {
		t.Fatal(err)
	}
	if instances > 1 {
		instRefused(t, "set SIGNARI_ISSUER", "instance", "aliases", "-dsn", dsn)
	}
}

// An instance's passkeys are bound to the RP ID the operator gives it: a value
// that is not a bare domain is refused, the first one makes passkeys
// available, a change is called out because it strands every passkey made
// under the old one, and further origins are allowed only once there is an RP
// ID and only when each is an origin as a browser writes it.
func TestPasskeysAreBoundToTheRelyingPartyAnInstanceIsGiven(t *testing.T) {
	dsn, db := instDB(t)
	ctx := context.Background()
	issuer, _, slug := instOwn(t, dsn, db)
	host := slug + ".example.test"
	rp := []string{"instance", "webauthn", "-dsn", dsn, "-issuer", issuer}
	origins := []string{"instance", "related-origins", "-dsn", dsn, "-issuer", issuer}

	instRefused(t, "give -issuer and -rp-id", rp...)
	instRefused(t, "has a scheme, port or path", instArgs(rp, "-rp-id", "https://"+host)...)
	instRefused(t, "is an IP address", instArgs(rp, "-rp-id", "192.168.1.1")...)
	instRefused(t, "is not a domain", instArgs(rp, "-rp-id", "intranet")...)
	instRefused(t, "no instance with issuer", "instance", "webauthn", "-dsn", dsn,
		"-issuer", "https://no-such-"+host, "-rp-id", host)
	instRefused(t, "no RP ID yet", instArgs(origins, "-related-origins", "https://shop.example.test")...)
	instRefused(t, "give -issuer", "instance", "related-origins", "-dsn", dsn)

	instSays(t, instArgs(rp, "-rp-id", host), "rp_id        : "+host, "display name : "+host,
		"Passkeys are now available")
	instSays(t, instArgs(rp, "-rp-id", "example.test", "-name", "Example sign-in"),
		"display name : Example sign-in", `CHANGED from "`+host+`"`)
	instSays(t, instArgs(rp, "-rp-id", "example.test"), "display name : Example sign-in", "Passkeys are now available")

	instSays(t, instArgs(origins, "-related-origins", "https://shop.example.test,https://app.example.test"),
		"related origins for RP ID example.test:", `"https://shop.example.test"`, "does not serve that document")
	var stored []string
	if err := db.QueryRow(ctx, `SELECT webauthn_related_origins FROM core.instances WHERE issuer = $1`,
		issuer).Scan(&stored); err != nil || strings.Join(stored, ",") != "https://shop.example.test,https://app.example.test" {
		t.Errorf("related origins stored are %v (%v)", stored, err)
	}
	instRefused(t, "is not written as one", instArgs(origins, "-related-origins", "https://Shop.example.test")...)
	instRefused(t, "is not https", instArgs(origins, "-related-origins", "http://shop.example.test")...)
	instRefused(t, "has a path, query or credentials", instArgs(origins, "-related-origins", "https://shop.example.test/app")...)
	instSays(t, instArgs(rp, "-rp-id", host), `CHANGED from "example.test"`)
	if out := instSays(t, instArgs(origins, "-related-origins", "https://shop.example.test"),
		"related origins for RP ID "+host); strings.Contains(out, "does not serve") {
		t.Errorf("the issuer's own host was said not to serve the document:\n%s", out)
	}
	instSays(t, instArgs(origins, "-related-origins", ""), "related origins: none")
	if err := db.QueryRow(ctx, `SELECT webauthn_related_origins FROM core.instances WHERE issuer = $1`,
		issuer).Scan(&stored); err != nil || len(stored) != 0 {
		t.Errorf("after clearing, related origins are %v (%v)", stored, err)
	}
}

// An organisation's authenticator policy is checked whole before it is
// stored: an allow-list without attestation, an algorithm a policy may not
// offer, a timeout out of bounds or in part seconds, and an unknown hint or
// setting are refused. What is stored is said back, warnings included, and
// `webauthn show` lists it beside every other organisation's.
func TestAnOrganisationsAuthenticatorPolicyIsCheckedBeforeItIsStored(t *testing.T) {
	dsn, db := instDB(t)
	ctx := context.Background()
	_, org, slug := instOwn(t, dsn, db)
	const model = "ee882879-721c-4913-9775-3dfcce97072a"
	policy := []string{"webauthn", "policy", "-dsn", dsn, "-org", org}

	instRefused(t, "give -org", "webauthn", "policy", "-dsn", dsn)
	instRefused(t, "an allow-list needs attestation", instArgs(policy, "-aaguids", model)...)
	instRefused(t, "attestation must be none, indirect, direct or enterprise", instArgs(policy, "-attestation", "sometimes")...)
	instRefused(t, "an AAGUID must be a uuid", instArgs(policy, "-attestation", "direct", "-aaguids", "yubikey")...)
	instRefused(t, "-algorithms:", instArgs(policy, "-algorithms", "HS256")...)
	instRefused(t, "held in whole seconds", instArgs(policy, "-ceremony-timeout", "90500ms")...)
	instRefused(t, "the timeout must be 30 to 300 seconds", instArgs(policy, "-ceremony-timeout", "10s")...)
	instRefused(t, `hint "telepathy"`, instArgs(policy, "-hints", "telepathy")...)
	instRefused(t, "attachment must be platform, cross-platform or empty", instArgs(policy, "-attachment", "wristwatch")...)
	instRefused(t, "user verification must be required or preferred", instArgs(policy, "-user-verification", "sometimes")...)
	instRefused(t, "resident key must be required, preferred or discouraged", instArgs(policy, "-resident-key", "maybe")...)
	var rows int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM core.webauthn_policy WHERE org_id = $1::uuid`, org).
		Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("a refused policy was stored (%d rows, %v)", rows, err)
	}

	instSays(t, instArgs(policy, "-attestation", "direct", "-aaguids", model, "-refuse-cloned=false",
		"-user-verification", "preferred", "-resident-key", "preferred", "-attachment", "cross-platform",
		"-algorithms", "ES256,RS256", "-ceremony-timeout", "2m", "-hints", "security-key,hybrid"),
		"attestation conveyance: direct", "RECORDED AND ADMITTED", "user verification     : preferred",
		"resident key          : preferred", "attachment            : cross-platform",
		"algorithms            : ES256,RS256", "ceremony timeout      : 120s",
		"hints                 : security-key, hybrid", "allow-list            : "+model,
		"Registrations from any other model are now refused")
	var conveyance string
	var timeout int
	if err := db.QueryRow(ctx, `SELECT attestation_conveyance, timeout_s FROM core.webauthn_policy
		WHERE org_id = $1::uuid`, org).Scan(&conveyance, &timeout); err != nil || conveyance != "direct" || timeout != 120 {
		t.Errorf("the policy stored is %s, %ds (%v)", conveyance, timeout, err)
	}
	instSays(t, instArgs(policy, "-attestation", "indirect"),
		"cloned authenticators : refused", "user verification     : required", "attachment            : any",
		"allow-list            : empty", "Attestation is requested but nothing is enforced")

	out := instSays(t, []string{"webauthn", "show", "-dsn", dsn}, "ORGANISATION", "ALLOWED MODELS")
	mine := ""
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, slug+" ") {
			mine = line
		}
	}
	if !strings.Contains(mine, "indirect") || !strings.Contains(mine, "refused") || !strings.Contains(mine, "any") {
		t.Errorf("webauthn show lists this organisation as %q", mine)
	}
}

// Keys rotate one safe step at a time, on the instance SIGNARI_ISSUER names
// and no other: the next key is published first, is not promoted before its
// wait unless -now says so, and the key it replaces stays published as
// passive until it may be retired. A rotation of what cannot be rotated is
// refused.
func TestKeysRotateOneStepAtATimeOnTheInstanceNamed(t *testing.T) {
	dsn, db := instDB(t)
	issuer, _, slug := instOwn(t, dsn, db)
	t.Setenv("SIGNARI_ISSUER", issuer)
	type listed struct {
		KID   string `json:"kid"`
		Alg   string `json:"alg"`
		State string `json:"state"`
		Note  string `json:"note"`
	}
	list := func() map[string][]listed {
		t.Helper()
		out := instSays(t, []string{"keys", "list", "-dsn", dsn, "-o", "json"})
		var all []listed
		if err := json.Unmarshal([]byte(out), &all); err != nil {
			t.Fatalf("keys list -o json: %v\n%s", err, out)
		}
		byState := map[string][]listed{}
		for _, k := range all {
			if k.Alg == "ES256" {
				byState[k.State] = append(byState[k.State], k)
			}
		}
		return byState
	}
	if es := list(); len(es["active"]) != 1 || len(es["next"]) != 0 || len(es["passive"]) != 0 {
		t.Fatalf("a new instance holds ES256 keys %+v, want one active", es)
	}
	was := list()["active"][0].KID

	rotate := []string{"keys", "rotate", "-dsn", dsn}
	instRefused(t, "is not one of", instArgs(rotate, "-alg", "HS256")...)
	instRefused(t, "a key size is for one RSA algorithm", instArgs(rotate, "-alg", "ES256", "-rsa-bits", "2048")...)
	instSays(t, instArgs(rotate, "-alg", "ES256"), "ES256: published ", "as `next`")
	es := list()
	if len(es["next"]) != 1 || !strings.HasPrefix(es["next"][0].Note, "promotable in") || es["active"][0].KID != was {
		t.Fatalf("after publishing, ES256 keys are %+v", es)
	}
	next := es["next"][0].KID
	instSays(t, instArgs(rotate, "-alg", "ES256"), "not promotable for another", "Nothing changed")
	instSays(t, instArgs(rotate, "-alg", "ES256", "-now"), "demoted "+was+" to passive", "promoted "+next+" to active")
	es = list()
	if len(es["active"]) != 1 || es["active"][0].KID != next || len(es["passive"]) != 1 ||
		es["passive"][0].KID != was || !strings.HasPrefix(es["passive"][0].Note, "retirable in") {
		t.Fatalf("after promotion, ES256 keys are %+v", es)
	}

	instSays(t, []string{"keys", "retire", "-dsn", dsn, "-dry-run"}, "Passive keys must stay published for",
		was+" (ES256): retirable in")
	instSays(t, []string{"keys", "retire", "-dsn", dsn}, was+" (ES256): retirable in")
	if es := list(); len(es["passive"]) != 1 {
		t.Errorf("a passive key inside its dwell was retired: %+v", es)
	}
	instSays(t, []string{"keys", "list", "-dsn", dsn}, "KID", "HELD IN", was, next)
	if err := instRefused(t, "-o is text or json", "keys", "list", "-dsn", dsn, "-o", "yaml"); exitCode(err) != 2 {
		t.Errorf("keys list -o yaml exits %d, want 2", exitCode(err))
	}
	t.Setenv("SIGNARI_ISSUER", "https://no-such-"+slug+".example.test")
	instRefused(t, "no instance with issuer", "keys", "list", "-dsn", dsn)
}

// A notice is delivered by the server that serves the account's instance:
// one for an account that no longer exists is dropped as such, and one for an
// instance this process does not serve is refused rather than sent from the
// wrong issuer.
func TestAnAccountNoticeGoesOnlyThroughTheInstanceThatServesIt(t *testing.T) {
	dsn, db := instDB(t)
	ctx := context.Background()
	_, org, slug := instOwn(t, dsn, db)
	person := instPerson(t, db, org, slug+"@example.test")
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	notify := accountNotifier(pool, nil)
	for _, gone := range []string{instNobody(t, db), "not-a-uuid"} {
		if err := notify(ctx, store.AccountNotice{UserID: gone, Notice: store.NoticeAccountApproved}); !errors.Is(err, outbox.ErrNoSuchAccount) {
			t.Errorf("a notice for %s answered %v, want ErrNoSuchAccount", gone, err)
		}
	}
	err = notify(ctx, store.AccountNotice{UserID: person, Notice: store.NoticeAccountApproved})
	if err == nil || !strings.Contains(err.Error(), "does not serve") {
		t.Errorf("a notice for an instance not served answered %v", err)
	}
}
