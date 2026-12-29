package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"signari.dev/engine/internal/ldapd"
	"signari.dev/engine/internal/passwords"
)

// The OpenLDAP clients speak LDAPS to the listener used by signari serve.
// Only the accounts and the loopback TLS certificate are fixtures.
func TestOpenLDAPReadsSignariOverTLS(t *testing.T) {
	for _, name := range []string{"ldapsearch", "ldapwhoami", "ldapmodify"} {
		if _, err := exec.LookPath(name); err != nil {
			if os.Getenv("SIGNARI_REQUIRE_INTEROP") != "" {
				t.Fatal(err)
			}
			t.Skip("install the OpenLDAP client tools to check the directory listener")
		}
	}
	ctx := t.Context()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	certs, err := filepath.Abs("../../../deploy/tls")
	check(err)
	cert, err := tls.LoadX509KeyPair(filepath.Join(certs, "engine.crt"), filepath.Join(certs, "engine.key"))
	check(err)
	ca := filepath.Join(certs, "ca.crt")
	const count = 2000
	const base = "dc=example,dc=com"
	const reader = "uid=p1," + base
	const group = "cn=directory-readers,ou=groups," + base
	f := newDirectoryFixture(t, count)
	pw := rand.Text()
	file := filepath.Join(dir, "password")
	check(os.WriteFile(file, []byte(pw), 0600))
	hash, err := passwords.Shared().Hash(ctx, pw)
	check(err)
	_, err = f.pool.Exec(ctx, `INSERT INTO core.password_credentials(user_id,org_id,hash,algorithm)
		SELECT id,org_id,$2,'argon2id' FROM core.users WHERE org_id=$1 AND username='p1'`, f.orgID, hash)
	check(err)
	var number int
	check(f.pool.QueryRow(ctx, `SELECT posix_uid FROM core.users WHERE org_id=$1 AND username='p2000'`, f.orgID).Scan(&number))
	_, err = f.pool.Exec(ctx, `WITH added AS (
		INSERT INTO core.groups (org_id,name,display_name) VALUES ($1,'directory-readers','Readers') RETURNING id)
		INSERT INTO core.group_members (group_id,user_id,org_id)
		SELECT added.id,u.id,u.org_id FROM added,core.users u WHERE u.org_id=$1 AND username IN ('p1','p2000')`, f.orgID)
	check(err)

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	engine := &Server{db: f.pool, log: log, flows: newFlowCache()}
	auth := f.auth.WithMFAGate(engine.BindDemandsMFA).WithCodes(engine.BindCodeOK)
	server := ldapd.New(ldapd.Config{BaseDN: base, UserAttr: "uid", SearchGroup: "directory-readers", POSIX: true,
		HomeTemplate: "/home/{username}", LoginShell: "/bin/bash"}, auth, log)
	listener, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	check(err)
	serveCtx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- server.Serve(serveCtx, listener) }()
	t.Cleanup(func() {
		stop()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	uri := "ldaps://" + listener.Addr().String()
	run := func(name, input string, want int, args ...string) string {
		t.Helper()
		deadline, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(deadline, name, args...)
		cmd.Dir = dir
		cmd.Env = []string{"HOME=" + dir, "LC_ALL=C", "LDAPTLS_CACERT=" + ca, "LDAPTLS_REQCERT=demand", "LDAPTLS_REQSAN=demand"}
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != want || deadline.Err() != nil {
			t.Fatalf("%s expected exit %d, got %v: %.230s", name, want, err, out)
		}
		return string(out)
	}
	version := run("ldapsearch", "", 0, "-VV")
	t.Log(strings.SplitN(version, "\n", 2)[0])
	// Probe the same endpoint without credentials before and after swapping
	// the trust file. Nothing about the running listener changes.
	rootDSE := []string{"-x", "-LLL", "-H", uri, "-b", "", "-s", "base", "supportedControl"}
	if out := run("ldapsearch", "", 0, rootDSE...); !strings.Contains(out, "1.2.840.113556.1.4.319") {
		t.Fatal("the listener did not advertise paged results")
	}
	proxyTestCertificate(t, dir, "unrelated.example.test")
	trusted := ca
	ca = filepath.Join(dir, "tls.crt")
	if out := run("ldapsearch", "", 255, rootDSE...); !strings.Contains(out, "Can't contact LDAP server") {
		t.Fatal("expected an untrusted TLS connection to fail")
	}
	ca = trusted
	run("ldapsearch", "", 0, rootDSE...)
	t.Log("trusted and untrusted connections checked")
	bind := []string{"-x", "-H", uri, "-D", reader, "-y", file}
	search := func(want int, args ...string) string {
		t.Helper()
		return run("ldapsearch", "", want, append(append([]string{"-LLL"}, bind...), args...)...)
	}
	if who := run("ldapwhoami", "", 0, bind...); strings.TrimSpace(who) != "dn:"+reader {
		t.Fatal("unexpected bind identity")
	}
	empty := run("ldapwhoami", "", 53, "-x", "-H", uri, "-D", reader, "-w", "")
	if !strings.Contains(empty, "(53)") {
		t.Fatal("empty bind did not report unwillingToPerform")
	}
	run("ldapsearch", "", 50, "-x", "-H", uri, "-b", base, "(uid=*)", "uid")
	t.Log("bind, empty password and anonymous refusal checked")
	for _, filter := range []string{"(uid=p2000)", fmt.Sprintf("(uidNumber=%d)", number)} {
		out := search(0, "-b", base, filter, "uid", "memberOf", "homeDirectory", "loginShell", "userPassword")
		for _, want := range []string{"dn: uid=p2000," + base, "memberOf: " + group, "homeDirectory: /home/p2000", "loginShell: /bin/bash"} {
			if !strings.Contains(out, want+"\n") {
				t.Fatalf("%s missing %s", filter, want)
			}
		}
		if strings.Count(out, "dn: ") != 1 || strings.Contains(strings.ToLower(out), "userpassword:") {
			t.Fatal("unexpected account or credential")
		}
	}
	members := search(0, "-b", group, "-s", "base", "(objectClass=posixGroup)", "member", "memberUid")
	for _, member := range []string{"p1", "p2000"} {
		if !strings.Contains(members, "memberUid: "+member+"\n") || !strings.Contains(members, "member: uid="+member+","+base+"\n") {
			t.Fatal("missing group member", member)
		}
	}
	t.Log("POSIX lookups and membership checked")
	const filter = "(objectClass=person)"
	all := search(0, "-b", base, "-E", "pr=500/noprompt", filter, "uid")
	seen := map[string]bool{}
	for line := range strings.SplitSeq(all, "\n") {
		if uid, ok := strings.CutPrefix(line, "uid: "); ok {
			if seen[uid] {
				t.Fatal("duplicate account", uid)
			}
			seen[uid] = true
		}
	}
	if len(seen) != count {
		t.Fatalf("found %d of %d accounts", len(seen), count)
	}
	for i := 1; i <= count; i++ {
		if !seen[fmt.Sprintf("p%d", i)] {
			t.Fatalf("missing p%d", i)
		}
	}
	if got := strings.Count(search(11, "-b", base, filter, "uid"), "dn: "); got != 500 {
		t.Fatalf("got %d unpaged entries", got)
	}
	if got := strings.Count(search(4, "-b", base, "-z", "7", "-E", "pr=3/noprompt", filter, "uid"), "dn: "); got != 7 {
		t.Fatalf("expected 7 entries across pages, got %d", got)
	}
	t.Log("all 2000 accounts exactly once, unpaged cap and client limit checked")
	run("ldapmodify", "dn: uid=p2000,"+base+"\nchangetype: modify\nreplace: cn\ncn: Changed\n\n", 53, bind...)
	if got := search(0, "-b", base, "(uid=p2000)", "cn"); !strings.Contains(got, "cn: Person 2000\n") {
		t.Fatal("read-only directory changed")
	}
	_, err = f.pool.Exec(ctx, `DELETE FROM core.group_members WHERE org_id=$1 AND user_id=(SELECT id FROM core.users WHERE org_id=$1 AND username='p1')`, f.orgID)
	check(err)
	if got := search(0, "-b", base, filter, "uid"); strings.Count(got, "dn: ") != 1 || !strings.Contains(got, "dn: "+reader+"\n") {
		t.Fatal("former reader saw more than their own account")
	}
	t.Log("read-only refusal and removal of group access checked")
}
