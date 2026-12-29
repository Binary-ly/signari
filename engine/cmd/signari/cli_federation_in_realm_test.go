package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/keytab"

	"signari.dev/engine/internal/delegated/ldaptest"
	"signari.dev/engine/internal/safedial"
)

// Kerberos realms, and the source a migration checks a pending person's password
// against.

// fedinKeytab is a keytab holding one key for principal in realm, of that
// encryption type.
func fedinKeytab(t *testing.T, principal, realm string, encType int32) string {
	t.Helper()
	kt := keytab.New()
	if err := kt.AddEntry(principal, realm, "a service password", time.Now(), 1, encType); err != nil {
		t.Fatal(err)
	}
	raw, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return fedinFile(t, "service.keytab", string(raw))
}

// fedinRunBare runs a command that needs no database.
func fedinRunBare(t *testing.T, args ...string) (string, error) {
	t.Helper()
	return captureStdout(t, func() error { return run(args) })
}

// fedinStdin hands the next command text on standard input, as a file, the way a
// script pipes a password in.
func fedinStdin(t *testing.T, text string) {
	t.Helper()
	f, err := os.Open(fedinFile(t, "stdin", text))
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stdin
	os.Stdin = f
	t.Cleanup(func() {
		os.Stdin = saved
		_ = f.Close()
	})
}

// fedinKadmin puts a stand-in for the realm's administration client first on PATH:
// it answers list_principals with these people of realm, and with the service and
// administrative principals every realm holds, which are not people.
func fedinKadmin(t *testing.T, realm string, people ...string) {
	t.Helper()
	var listing strings.Builder
	fmt.Fprintf(&listing, "Authenticating as principal admin/admin@%s with keytab admin.keytab.\n", realm)
	for _, p := range people {
		fmt.Fprintf(&listing, "%s@%s\n", p, realm)
	}
	fmt.Fprintf(&listing, "HTTP/sso.example.test@%s\nkadmin/admin@%s\nkrbtgt/%s@%s\n", realm, realm, realm, realm)
	dir := t.TempDir()
	// printf is the shell's own, so the stand-in needs nothing else on PATH.
	script := "#!/bin/sh\nprintf '%s' '" + listing.String() + "'\n"
	if err := os.WriteFile(filepath.Join(dir, "kadmin"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// A keytab is checked before SPNEGO is turned on, with no database: one with an
// AES key for the service principal is usable; one with only a key current KDCs
// disable, and none for the principal browsers ask for, has three problems (the
// weak entry, the missing principal and no strong key at all); a realm in lower
// case is pointed out; and a file that is not a keytab is refused.
func TestAKeytabIsCheckedBeforeSPNEGOIsTurnedOn(t *testing.T) {
	good := fedinKeytab(t, "HTTP/sso.example.test", "EXAMPLE.TEST", etypeID.AES256_CTS_HMAC_SHA1_96)
	out, err := fedinRunBare(t, "kerberos", "check", "-keytab", good, "-realm", "EXAMPLE.TEST",
		"-spn", "HTTP/sso.example.test")
	if err != nil {
		t.Fatalf("a good keytab: %v\n%s", err, out)
	}
	fedinSays(t, out, "1 principal(s)", "HTTP/sso.example.test", "This keytab looks usable.")
	for _, flags := range [][]string{
		{"-realm", "OTHER.TEST"},
		{"-spn", "HTTP/sso.example"},
		{"-spn", "http/sso.example.test"},
		{"-spn", "HTTP/sso.example.test@EXAMPLE.TEST", "-realm", "OTHER.TEST"},
	} {
		out, err = fedinRunBare(t, append([]string{"kerberos", "check", "-keytab", good}, flags...)...)
		if err == nil || !strings.Contains(out, "PROBLEM: no entry") {
			t.Errorf("keytab check accepted the wrong service or realm %v: %v", flags, err)
		}
	}

	out, err = fedinRunBare(t, "kerberos", "check", "-keytab", good, "-realm", "example.test")
	if err != nil {
		t.Fatalf("a lower-case realm: %v\n%s", err, out)
	}
	fedinSays(t, out, "realms are upper case by convention")

	weak := fedinKeytab(t, "HTTP/old.example.test", "EXAMPLE.TEST", etypeID.RC4_HMAC)
	out, err = fedinRunBare(t, "kerberos", "check", "-keytab", weak, "-spn", "HTTP/sso.example.test")
	if err == nil || !strings.Contains(err.Error(), "3 problem(s) would stop SPNEGO working") {
		t.Errorf("a weak keytab for another principal: %v", err)
	}
	fedinSays(t, out, "PROBLEM: no entry for HTTP/sso.example.test", "PROBLEM: every entry uses an encryption type")

	if _, err := fedinRunBare(t, "kerberos", "check"); err == nil || !strings.Contains(err.Error(), "give -keytab") {
		t.Errorf("no keytab: %v", err)
	}
	if _, err := fedinRunBare(t, "kerberos", "check", "-keytab", fedinFile(t, "krb5.conf", "[libdefaults]\n")); err == nil ||
		!strings.Contains(err.Error(), "is not a keytab") {
		t.Errorf("a file that is not a keytab: %v", err)
	}
	if _, err := fedinRunBare(t, "kerberos", "check", "-keytab", filepath.Join(t.TempDir(), "missing.keytab")); err == nil ||
		!strings.Contains(err.Error(), "reading the keytab") {
		t.Errorf("a missing keytab: %v", err)
	}
}

// The realm's people are listed through its own administration client, which the
// commands refuse to run without a realm, a principal and a keytab, or when it is
// not installed. A stand-in client is used: no realm is reached.
func TestARealmsPeopleAreListedThroughItsAdministrationClient(t *testing.T) {
	refused := func(want string, args ...string) {
		t.Helper()
		if _, err := fedinRunBare(t, args...); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("signari %s: want a refusal saying %q, got %v", strings.Join(args, " "), want, err)
		}
	}
	refused("no realm given", "kerberos", "principals", "-admin-principal", "admin/admin", "-keytab", "admin.keytab")
	refused("give the administrative principal", "kerberos", "principals", "-realm", "EXAMPLE.TEST",
		"-keytab", "admin.keytab")
	refused("give the keytab", "kerberos", "principals", "-realm", "EXAMPLE.TEST", "-admin-principal", "admin/admin")

	path := os.Getenv("PATH")
	t.Setenv("PATH", t.TempDir())
	refused("kadmin is not on PATH", "kerberos", "principals", "-realm", "EXAMPLE.TEST", "-admin-principal",
		"admin/admin", "-keytab", "admin.keytab")
	t.Setenv("PATH", path)

	fedinKadmin(t, "EXAMPLE.TEST", "bob", "alice")
	out, err := fedinRunBare(t, "kerberos", "principals", "-realm", "example.test", "-admin-principal", "admin/admin",
		"-keytab", "admin.keytab")
	if err != nil {
		t.Fatalf("listing the realm: %v\n%s", err, out)
	}
	fedinSays(t, out, "alice@EXAMPLE.TEST", "bob@EXAMPLE.TEST", "2 principal(s)")
	if strings.Contains(out, "HTTP/") || strings.Contains(out, "kadmin") || strings.Contains(out, "krbtgt") {
		t.Errorf("service or administrative principals were listed as people:\n%s", out)
	}
}

// A realm's people are brought in: a preview creates nobody; applied with
// -adopt-existing it creates each person without a password, pending a migration,
// and marks the one already here pending too; run again it finds everybody here.
func TestARealmsPeopleAreSyncedAndAnExistingOneAdopted(t *testing.T) {
	dsn, db := fedinDB(t)
	ctx := context.Background()
	org := fedinOrg(t, db)
	realm := fmt.Sprintf("FEDIN%d.TEST", time.Now().UnixNano())
	domain := strings.ToLower(realm)
	fedinUser(t, db, org, "carol@"+domain)
	fedinKadmin(t, realm, "alice", "bob", "carol")
	sync := []string{"kerberos", "sync", "-org", org, "-realm", realm, "-admin-principal", "admin/admin",
		"-keytab", "admin.keytab"}
	state := func() map[string]string {
		t.Helper()
		rows, err := db.Query(ctx, `SELECT email, migration_state FROM core.users
			WHERE org_id = $1::uuid AND email_fold LIKE '%@' || $2`, org, domain)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]string{}
		for rows.Next() {
			var email, st string
			if err := rows.Scan(&email, &st); err != nil {
				t.Fatal(err)
			}
			out[email] = st
		}
		return out
	}

	out := fedinMust(t, dsn, sync...)
	fedinSays(t, out, "would create alice@"+domain, "would create bob@"+domain, "1 already here, 2 to create",
		"Nothing was changed. Re-run with -apply.")
	if got := state(); len(got) != 1 {
		t.Errorf("a preview left %v", got)
	}

	out = fedinMust(t, dsn, append(sync, "-adopt-existing")...)
	fedinSays(t, out, "would mark carol@"+domain+" pending", "1 of those already here would be marked pending", "Nothing was changed.")
	if strings.Contains(out, "already here marked pending") || state()["carol@"+domain] != "none" {
		t.Error("a preview must not report or perform a completed adoption")
	}
	out = fedinMust(t, dsn, append(sync, "-apply", "-adopt-existing")...)
	fedinSays(t, out, "created alice@"+domain, "created bob@"+domain, "marked carol@"+domain+" pending",
		"1 of those already here marked pending")
	got := state()
	for _, who := range []string{"alice", "bob", "carol"} {
		if got[who+"@"+domain] != "pending" {
			t.Errorf("%s is %q after the sync, want pending", who, got[who+"@"+domain])
		}
	}
	var passwords int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM core.password_credentials pc JOIN core.users u ON u.id = pc.user_id
		WHERE u.org_id = $1::uuid`, org).Scan(&passwords); err != nil {
		t.Fatal(err)
	}
	if passwords != 0 {
		t.Errorf("%d local passwords were made for realm accounts", passwords)
	}

	out = fedinMust(t, dsn, append(sync, "-adopt-existing")...)
	fedinSays(t, out, "3 already here, 0 to create", "0 of those already here would be marked pending")
	if strings.Contains(out, "Nothing was changed") {
		t.Errorf("a run with nothing to do asked to be re-run with -apply:\n%s", out)
	}
	fedinRefused(t, dsn, "give -org", "kerberos", "sync", "-realm", realm)
}

// An organisation is given a realm of its own: the keytab is sealed at rest; the
// realm is listed with the realms it trusts and whether it creates accounts; a
// host another organisation already answers for is refused; and the realm is
// removed with its keytab. A keytab that opens nothing is refused.
func TestAKerberosRealmIsAddedListedAndRemoved(t *testing.T) {
	dsn, db := fedinDB(t)
	ctx := context.Background()
	org := fedinOrg(t, db)
	host := fedinSlug("sso") + ".example.test"
	spn := "HTTP/" + host
	kt := fedinKeytab(t, spn, "FEDIN.TEST", etypeID.AES256_CTS_HMAC_SHA1_96)
	add := []string{"kerberos", "add-realm", "-org", org, "-realm", "fedin.test", "-host", host, "-spn", spn}
	hosts := func() int {
		t.Helper()
		var n int
		if err := db.QueryRow(ctx, `SELECT count(*) FROM core.kerberos_realms WHERE host = $1`, host).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	fedinRefused(t, dsn, "give -org, -realm, -host, -spn and -keytab", add...)
	fedinRefused(t, dsn, "reading the keytab", append(add, "-keytab", filepath.Join(t.TempDir(), "missing.keytab"))...)
	fedinRefused(t, dsn, "has no key for", "kerberos", "add-realm", "-org", org, "-realm", "fedin.test", "-host", host,
		"-spn", "HTTP/elsewhere.example.test", "-keytab", kt)
	fedinRefused(t, dsn, "is not another realm to trust", append(add, "-keytab", kt, "-trust-realms", "fedin.test")...)
	fedinRefused(t, dsn, "the host is a name alone", "kerberos", "add-realm", "-org", org, "-realm", "fedin.test",
		"-host", "https://"+host, "-spn", spn, "-keytab", kt)

	out := fedinMust(t, dsn, append(add, "-keytab", kt, "-trust-realms", "partner.test", "-create-accounts",
		"-strip-realm")...)
	fedinSays(t, out, "FEDIN.TEST: signs in at "+host+", as "+spn, "trusting PARTNER.TEST",
		"making an account for anybody with a good ticket")
	var sealed []byte
	if err := db.QueryRow(ctx, `SELECT keytab_sealed FROM core.kerberos_realms WHERE host = $1`, host).
		Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(sealed), "HTTP") {
		t.Error("the keytab is stored in the clear")
	}

	row := fedinRow(fedinRows(t, fedinMust(t, dsn, "kerberos", "list-realms", "-org", org, "-o", "json")), "realm",
		"FEDIN.TEST")
	trusted, _ := row["trusted_realms"].([]any)
	if row == nil || row["host"] != host || row["service_principal"] != spn || row["strip_realm"] != true ||
		row["create_accounts"] != true || len(trusted) != 1 || trusted[0] != "PARTNER.TEST" {
		t.Errorf("the realm is listed as %v", row)
	}
	fedinSays(t, fedinMust(t, dsn, "kerberos", "list-realms", "-org", org), "FEDIN.TEST", host, "trusting PARTNER.TEST")

	// A host answers for one realm, whichever organisation asks.
	other := fedinOrg(t, db)
	fedinRefused(t, dsn, "", "kerberos", "add-realm", "-org", other, "-realm", "fedin.test", "-host", host,
		"-spn", spn, "-keytab", kt)
	if n := hosts(); n != 1 {
		t.Errorf("%d realms answer for the host, want 1", n)
	}

	fedinSays(t, fedinMust(t, dsn, "kerberos", "remove-realm", "-org", org, "-realm", "FEDIN.TEST"),
		"FEDIN.TEST: removed, and its keytab with it")
	if n := hosts(); n != 0 {
		t.Errorf("%d realms answer for the host after removing it", n)
	}
	fedinRefused(t, dsn, "no such Kerberos realm", "kerberos", "remove-realm", "-org", org, "-realm", "FEDIN.TEST")
	fedinSays(t, fedinMust(t, dsn, "kerberos", "list-realms", "-org", org), "(none -- add one")
	fedinRefused(t, dsn, "has no key for", "kerberos", "add-realm", "-org", org, "-realm", "FEDIN.TEST", "-host", host,
		"-spn", spn+"@OTHER.TEST", "-keytab", kt)
	if hosts() != 0 {
		t.Error("registered a service principal qualified with another realm")
	}
	fedinRefused(t, dsn, "give -org", "kerberos", "list-realms")
	fedinRefused(t, dsn, "give -org and -realm", "kerberos", "remove-realm", "-org", org)
}

// An organisation migrating off another provider configures where a pending
// person's password is checked: an OAuth token endpoint, then the old LDAP
// directory, which is asked about one account with the password on standard
// input, then a realm. Each is shown as it is stored, switched on and off, and the
// source is removed at the end. A secret given for one endpoint is not sent to
// another, and every source of the wrong shape is refused.
func TestAMigrationSourceIsConfiguredTestedAndRemoved(t *testing.T) {
	dsn, db := fedinDB(t)
	ctx := context.Background()
	org := fedinOrg(t, db)
	add := []string{"migration-source", "add", "-org", org}

	fedinRefused(t, dsn, "this organisation has no migration source", "migration-source", "show", "-org", org)
	fedinRefused(t, dsn, "give the client id", append(add, "-kind", "oidc_password", "-name", "Old IdP",
		"-token-endpoint", "https://old.example.test/token")...)
	fedinRefused(t, dsn, "must be https", append(add, "-kind", "oidc_password", "-name", "Old IdP",
		"-token-endpoint", "http://old.example.test/token", "-client-id-ext", "legacy")...)

	out := fedinMust(t, dsn, append(add, "-kind", "oidc", "-name", "Old IdP", "-token-endpoint",
		"https://old.example.test/token", "-client-id-ext", "legacy", "-client-secret", "legacy-secret")...)
	fedinSays(t, out, `migration source "Old IdP" (oidc_password), disabled`,
		"client   : legacy (secret true)", "scope    : openid", "0 pending, 0 migrated", "starts verifying against it")
	var sealed []byte
	if err := db.QueryRow(ctx, `SELECT client_secret_enc FROM core.migration_sources WHERE org_id = $1::uuid`, org).
		Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if len(sealed) == 0 || strings.Contains(string(sealed), "legacy-secret") {
		t.Error("the client secret is not sealed at rest")
	}
	fedinRefused(t, dsn, "give the client secret again", append(add, "-kind", "oidc_password", "-name", "Old IdP",
		"-token-endpoint", "https://elsewhere.example.test/token", "-client-id-ext", "legacy")...)

	fedinSays(t, fedinMust(t, dsn, "migration-source", "enable", "-org", org), "ENABLED",
		"sent to this source to be")
	fedinSays(t, fedinMust(t, dsn, "migration-source", "disable", "-org", org), "disabled",
		"`signari migration-source enable`")

	// The old directory, asked about one account.
	dirURL, caPEM, binds, _ := ldaptest.Directory(t, "uid=alice,ou=people,dc=example", "correct horse")
	t.Setenv("SIGNARI_OUTBOUND_ALLOW_PRIVATE", "127.0.0.1")
	t.Cleanup(func() { _ = safedial.AllowPrivate("") })
	ca := fedinFile(t, "directory-ca.pem", caPEM)
	out = fedinMust(t, dsn, append(add, "-kind", "ldap", "-name", "Old directory", "-ldap-url", dirURL,
		"-bind-dn-template", "uid={username},ou=people,dc=example", "-ldap-ca", ca)...)
	fedinSays(t, out, `migration source "Old directory" (ldap), disabled`, "url      : "+dirURL,
		"bind dn  : uid={username},ou=people,dc=example", "starttls : false", "own CA   : true")

	fedinStdin(t, "correct horse\n")
	fedinSays(t, fedinMust(t, dsn, "migration-source", "test", "-org", org, "-username", "alice"),
		"Old directory (ldap) accepted alice's credential")
	fedinStdin(t, "wrong horse\n")
	out, err := fedinRun(t, dsn, "migration-source", "test", "-org", org, "-username", "alice")
	if err == nil || !strings.Contains(err.Error(), "the source did not verify the credential") {
		t.Errorf("a wrong password: %v\n%s", err, out)
	}
	fedinSays(t, out, "Old directory (ldap) stopped at the")
	if got := binds(); len(got) < 2 || got[0] != "uid=alice,ou=people,dc=example" {
		t.Errorf("the directory was asked to bind %v", got)
	}
	var tested int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM core.audit_events WHERE org_id = $1::uuid
		AND event_type = 'admin.migration_source_tested'`, org).Scan(&tested); err != nil {
		t.Fatal(err)
	}
	if tested != 2 {
		t.Errorf("%d audit records of a test, want 2", tested)
	}
	fedinStdin(t, "")
	fedinRefused(t, dsn, "no password was given", "migration-source", "test", "-org", org, "-username", "alice")
	fedinRefused(t, dsn, "give -org and -username", "migration-source", "test", "-org", org)

	// A realm, which is checked at the realm and keeps nothing here.
	fedinSays(t, fedinMust(t, dsn, append(add, "-kind", "kerberos", "-name", "Realm", "-realm", "fedin.test")...),
		`migration source "Realm" (kerberos)`, "realm    : FEDIN.TEST")
	fedinSays(t, fedinMust(t, dsn, "migration-source", "enable", "-org", org), "checked at the realm")
	fedinSays(t, fedinMust(t, dsn, "migration-source", "show", "-org", org), "ENABLED")
	fedinMust(t, dsn, "migration-source", "disable", "-org", org)

	fedinSays(t, fedinMust(t, dsn, "migration-source", "remove", "-org", org), "migration source removed")
	var left int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM core.migration_sources WHERE org_id = $1::uuid`, org).
		Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != 0 {
		t.Errorf("%d migration sources are left after removing it", left)
	}
	fedinRefused(t, dsn, "this organisation has no migration source", "migration-source", "remove", "-org", org)
	fedinRefused(t, dsn, "this organisation has no migration source", "migration-source", "enable", "-org", org)

	for _, c := range []struct {
		want string
		args []string
	}{
		{"give -org", []string{"migration-source", "add", "-kind", "hook"}},
		{"give -org", []string{"migration-source", "show"}},
		{"give -org", []string{"migration-source", "enable"}},
		{"give -org", []string{"migration-source", "remove"}},
		{"-token-endpoint is for -kind oidc_password", append(add, "-kind", "ldap", "-ldap-url", dirURL,
			"-token-endpoint", "https://old.example.test/token")},
		{"are for -kind ldap", append(add, "-kind", "oidc_password", "-token-endpoint", "https://old.example.test/token",
			"-ldap-url", dirURL)},
		{"has no endpoint of its own", append(add, "-kind", "hook", "-token-endpoint", "https://old.example.test/token")},
		{"register a provider for the password_verify hook first", append(add, "-kind", "hook", "-name", "Hook")},
		{"is a -realm", append(add, "-kind", "kerberos", "-realm", "fedin.test", "-ldap-url", dirURL)},
		{"give the realm", append(add, "-kind", "kerberos", "-name", "Realm")},
		{"-kind is oidc_password, ldap, hook or kerberos", append(add, "-kind", "radius")},
		{"must be ldaps://", append(add, "-kind", "ldap", "-name", "Plain", "-ldap-url", "ldap://127.0.0.1:389",
			"-ldap-start-tls=false", "-bind-dn-template", "uid={username},dc=example")},
		{"{username} once", append(add, "-kind", "ldap", "-name", "No template", "-ldap-url", dirURL)},
		{"the CA is not a PEM certificate", append(add, "-kind", "ldap", "-name", "Bad CA", "-ldap-url", dirURL,
			"-bind-dn-template", "uid={username},dc=example", "-ldap-ca", fedinFile(t, "bad-ca.pem", "not a certificate"))},
		{"missing-ca.pem", append(add, "-kind", "ldap", "-name", "No CA", "-ldap-url", dirURL,
			"-bind-dn-template", "uid={username},dc=example", "-ldap-ca", filepath.Join(t.TempDir(), "missing-ca.pem"))},
	} {
		fedinRefused(t, dsn, c.want, c.args...)
	}
}
