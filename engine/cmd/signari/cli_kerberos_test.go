package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The administration client has two command modes with different exit
// statuses on an ACL refusal. Exercise the actual client and both servers.
// Nothing in this fixture uses the host's Kerberos database or credentials.
func TestKerberosDirectorySyncWithMIT(t *testing.T) {
	dsn, db := fedinDB(t)
	org := fedinOrg(t, db)
	realm := fmt.Sprintf("SYNC%d.TEST", time.Now().UnixNano())
	domain := strings.ToLower(realm)
	dir := t.TempDir()
	if _, err := os.Stat("/opt/homebrew/opt/krb5/sbin/krb5kdc"); err == nil {
		t.Setenv("PATH", "/opt/homebrew/opt/krb5/bin:/opt/homebrew/opt/krb5/sbin:"+os.Getenv("PATH"))
	}
	for _, name := range []string{"kadmin", "kadmin.local", "kdb5_util", "krb5kdc", "kadmind"} {
		if _, err := exec.LookPath(name); err != nil {
			if os.Getenv("SIGNARI_REQUIRE_INTEROP") != "" {
				t.Fatal(err)
			}
			t.Skipf("MIT Kerberos tool %s is unavailable", name)
		}
	}
	t.Chdir(dir)
	t.Setenv("KRB5_CONFIG", filepath.Join(dir, "krb5.conf"))
	t.Setenv("KRB5_KDC_PROFILE", filepath.Join(dir, "kdc.conf"))
	t.Setenv("KRB5CCNAME", "FILE:"+filepath.Join(dir, "cache"))
	t.Setenv("KRB5RCACHEDIR", dir)
	t.Setenv("KRB5_TRACE", "")
	t.Setenv("LC_ALL", "C")
	listen := func() net.Listener {
		t.Helper()
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		return ln
	}
	// MIT 1.20 treats an empty kpasswd_listen as the wildcard listener
	// on privileged port 464. Keep password changes on loopback too.
	kdc, admin, passwd := listen(), listen(), listen()
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("krb5.conf", fmt.Sprintf(`[libdefaults]
 default_realm = %s
 dns_lookup_realm = false
 dns_lookup_kdc = false
 rdns = false
 dns_canonicalize_hostname = false
 udp_preference_limit = 1
[realms]
 %s = {
  kdc = %s
  admin_server = %s
 }
`, realm, realm, kdc.Addr(), admin.Addr()))
	write("kdc.conf", fmt.Sprintf(`[realms]
 %s = {
  kdc_listen = ""
  kdc_tcp_listen = %s
  kadmind_listen = %s
  kpasswd_listen = %s
  database_name = %s/principal
  key_stash_file = %s/stash
  acl_file = %s/kadm5.acl
 }
`, realm, kdc.Addr(), admin.Addr(), passwd.Addr(), dir, dir, dir))
	write("kadm5.acl", "reader/admin@"+realm+" l\ndenied/admin@"+realm+" i\n")
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	t.Cleanup(cancel)
	runTool := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.CommandContext(ctx, name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
	}
	runTool("kdb5_util", "-r", realm, "create", "-s", "-P", "disposable-fixture-only")
	add := func(name string) {
		t.Helper()
		runTool("kadmin.local", "addprinc", "-randkey", name)
	}
	for _, name := range []string{"reader", "denied"} {
		add(name + "/admin")
		runTool("kadmin.local", "ktadd", "-k", name+".keytab", name+"/admin")
	}
	add("HTTP/auth.example.test")
	runTool("kadmin.local", "ktadd", "-k", "http.keytab", "HTTP/auth.example.test")
	keytab := []string{"kerberos", "check", "-keytab", "http.keytab"}
	check := func(service, domain string, want bool) {
		t.Helper()
		out, err := fedinRunBare(t, append(keytab, "-spn", service, "-realm", domain)...)
		if (err == nil) != want || strings.Contains(out, "This keytab looks usable.") != want {
			t.Errorf("checked %s in %s, want usable=%t, got %v\n%s", service, domain, want, err, out)
		}
	}
	check("HTTP/auth.example.test", realm, true)
	check("HTTP/auth.example.test@"+realm, realm, true)
	check("HTTP/auth.example", realm, false)
	check("http/auth.example.test", realm, false)
	check("HTTP/auth.example.test", "OTHER.TEST", false)
	check("HTTP/auth.example.test@OTHER.TEST", realm, false)
	start := func(ln net.Listener, name, flag string) {
		t.Helper()
		addr := ln.Addr().String()
		_ = ln.Close()
		cmd := exec.CommandContext(ctx, name, flag, "-P", name+".pid")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		})
		for range 100 {
			conn, err := net.DialTimeout("tcp4", addr, time.Second)
			if err == nil {
				_ = conn.Close()
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("%s did not start", name)
	}
	start(kdc, "krb5kdc", "-n")
	_ = passwd.Close()
	start(admin, "kadmind", "-nofork")

	flags := func(name string) []string {
		return []string{"-realm", realm, "-admin-principal", name + "/admin@" + realm, "-keytab", name + ".keytab"}
	}
	list := func() string {
		t.Helper()
		out, err := fedinRunBare(t, append([]string{"kerberos", "principals"}, flags("reader")...)...)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	fedinSays(t, list(), "0 principal(s)")
	add("alice")
	add("bob")
	add("alice/admin")
	// The second reader can authenticate and look up Alice, but cannot
	// list the realm. A broken keytab must not make the denial test pass.
	runTool("kadmin", "-r", realm, "-p", "denied/admin@"+realm, "-k", "-t", "denied.keytab", "get_principal", "alice")
	fedinSays(t, list(), "alice@"+realm, "bob@"+realm, "2 principal(s)")
	syncArgs := func(name string) []string {
		return append([]string{"kerberos", "sync", "-org", org}, flags(name)...)
	}
	fedinRefused(t, dsn, "kadmin failed", append([]string{"kerberos", "principals"}, flags("denied")...)...)
	fedinRefused(t, dsn, "kadmin failed", append(syncArgs("denied"), "-apply")...)
	fedinSays(t, fedinMust(t, dsn, syncArgs("reader")...), "would create alice@"+domain, "would create bob@"+domain)
	count := func(want int) {
		t.Helper()
		got := clientsValue[int](t, db, "SELECT count(*) FROM core.users WHERE org_id=$1", org)
		if got != want {
			t.Fatalf("got %d accounts, want %d", got, want)
		}
	}
	count(0)
	apply := append(syncArgs("reader"), "-apply")
	fedinSays(t, fedinMust(t, dsn, apply...), "created alice@"+domain, "created bob@"+domain)
	fedinSays(t, fedinMust(t, dsn, apply...), "2 already here, 0 to create")
	count(2)
	got := clientsValue[int](t, db, `SELECT count(*) FROM core.users u
		WHERE u.org_id = $1 AND u.migration_state = 'pending'
		AND NOT EXISTS (SELECT 1 FROM core.password_credentials p WHERE p.user_id = u.id)`, org)
	if got != 2 {
		t.Errorf("got %d pending accounts with no local password, want 2", got)
	}
	runTool("kadmin.local", "delprinc", "-force", "bob")
	fedinSays(t, list(), "alice@"+realm, "1 principal(s)")
	fedinSays(t, fedinMust(t, dsn, apply...), "1 already here, 0 to create")
	count(2)
}
