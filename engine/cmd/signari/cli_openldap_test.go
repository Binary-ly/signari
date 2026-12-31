package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
)

const (
	syncSuffix = "dc=signari,dc=test"
	syncBase   = "ou=people," + syncSuffix
)

// Run a real, private directory. No system configuration, existing database
// or remote user is involved. Only the fixture writer is the root DN. The
// reader used by Signari is subject to ordinary ACLs and search limits.
func openLDAPFixture(t *testing.T) (*ldap.Conn, string, string, string) {
	t.Helper()
	slapd, err := exec.LookPath("slapd")
	if err != nil {
		if os.Getenv("SIGNARI_REQUIRE_INTEROP") != "" {
			t.Fatal("slapd is required for directory sync checks")
		}
		t.Skip("install OpenLDAP and put slapd on PATH for the server check")
	}
	version, err := exec.Command(slapd, "-VVV").CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	t.Log(strings.SplitN(string(version), "\n", 2)[0])
	var schema string
	for _, dir := range []string{"/etc/ldap/schema", "/etc/openldap/schema", "/opt/homebrew/etc/openldap/schema", "/usr/local/etc/openldap/schema"} {
		if _, err := os.Stat(filepath.Join(dir, "inetorgperson.schema")); err == nil {
			schema = dir
			break
		}
	}
	if schema == "" {
		t.Fatal("OpenLDAP schema files missing")
	}
	// Ubuntu's slapd profile requires both the database and the files slapd
	// reads to be under allowed paths. Keep the whole fixture together.
	work, err := os.MkdirTemp(os.Getenv("SIGNARI_TEST_SLAPD_DIR"), "signari-ldap-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(work); err != nil {
			t.Error(err)
		}
	})
	for _, name := range []string{"ca.crt", "engine.crt", "engine.key"} {
		data, err := os.ReadFile(filepath.Join("../../../deploy/tls", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(work, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	ca := filepath.Join(work, "ca.crt")
	pem, err := os.ReadFile(ca)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("missing test CA")
	}
	module := ""
	if !strings.Contains(string(version), "    mdb") {
		module = "modulepath /usr/lib/ldap\nmoduleload back_mdb"
	}
	cfg := fmt.Sprintf(`include "%[1]s/core.schema"
include "%[1]s/cosine.schema"
include "%[1]s/inetorgperson.schema"
pidfile "%[2]s/pid"
argsfile "%[2]s/args"
TLSCACertificateFile "%[2]s/ca.crt"
TLSCertificateFile "%[2]s/engine.crt"
TLSCertificateKeyFile "%[2]s/engine.key"
%[3]s
database mdb
maxsize 16777216
directory "%[2]s"
suffix "%[4]s"
rootdn "cn=writer,%[4]s"
rootpw fixture-writer
limits dn.exact="cn=limited,%[4]s" size.soft=2 size.hard=2 size.prtotal=2
limits dn.exact="cn=reader,%[4]s" size.soft=500 size.hard=1000 size.prtotal=1000
access to attrs=userPassword by anonymous auth by * none
access to * by dn.exact="cn=reader,%[4]s" read by dn.exact="cn=limited,%[4]s" read by * none
`, schema, work, module, syncSuffix)
	path := filepath.Join(work, "slapd.conf")
	if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	reserve := func() net.Listener {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		return l
	}
	a, b := reserve(), reserve()
	start, secure := "ldap://"+a.Addr().String(), "ldaps://"+b.Addr().String()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, slapd, "-d", "0", "-f", path, "-h", start+" "+secure)
	cmd.Env = []string{"LC_ALL=C"}
	_ = a.Close()
	_ = b.Close()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait(); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	for until := time.Now().Add(10 * time.Second); ; {
		c, err := ldap.DialURL(secure, ldap.DialWithDialer(&net.Dialer{Timeout: time.Second}), ldap.DialWithTLSConfig(&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}))
		if err == nil {
			t.Cleanup(func() { _ = c.Close() })
			c.SetTimeout(5 * time.Second)
			if err := c.Bind("cn=writer,"+syncSuffix, "fixture-writer"); err != nil {
				t.Fatal(err)
			}
			return c, secure, start, ca
		}
		if time.Now().After(until) {
			t.Fatalf("starting slapd: %v", err)
		}
		select {
		case failure := <-done:
			out, _ := exec.Command(slapd, "-Tt", "-f", path).CombinedOutput()
			t.Fatalf("slapd stopped: %v, configuration check: %s", failure, out)
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func TestOpenLDAPDirectorySync(t *testing.T) {
	dsn, db := fedinDB(t)
	org := fedinOrg(t, db)
	c, secure, start, ca := openLDAPFixture(t)
	add := func(dn string, attrs map[string][]string) {
		t.Helper()
		req := ldap.NewAddRequest(dn, nil)
		for k, v := range attrs {
			req.Attribute(k, v)
		}
		if err := c.Add(req); err != nil {
			t.Fatal(err)
		}
	}
	add(syncSuffix, map[string][]string{"objectClass": {"domain"}, "dc": {"signari"}})
	add(syncBase, map[string][]string{"objectClass": {"organizationalUnit"}, "ou": {"people"}})
	for _, cn := range []string{"reader", "limited"} {
		add("cn="+cn+","+syncSuffix, map[string][]string{"objectClass": {"organizationalRole", "simpleSecurityObject"}, "cn": {cn}, "userPassword": {"fixture-reader"}})
	}
	addPerson := func(uid string) {
		add("uid="+uid+","+syncBase, map[string][]string{"objectClass": {"inetOrgPerson"}, "cn": {uid}, "sn": {"Example"}, "uid": {uid}, "mail": {uid + "@example.test"}})
	}
	for _, uid := range []string{"ada", "grace", "lin"} {
		addPerson(uid)
	}
	register := func(slug, url, reader, ca string) {
		t.Helper()
		out, err := fedinRun(t, dsn, "dir", "add", "-org", org, "-kind", "ldap", "-slug", slug, "-ldap-url", url,
			"-ldap-bind-dn", "cn="+reader+","+syncSuffix, "-ldap-password", "fixture-reader", "-ldap-base-dn", syncBase, "-ldap-flavour", "openldap", "-ldap-ca", ca)
		if err != nil {
			t.Fatal(err)
		}
		fedinSays(t, out, "DRY RUN")
	}
	register("staff", secure, "reader", ca)
	register("upgrade", start, "reader", ca)
	register("limited", secure, "limited", ca)
	untrusted := fedinFile(t, "unrelated.pem", fedinPEM("CERTIFICATE", fedinCert(t, fedinKey(t), true, time.Now().Add(time.Hour))))
	for slug, address := range map[string]string{"wrongroot": secure, "wrongstart": start} {
		register(slug, address, "reader", untrusted)
		fedinRefused(t, dsn, "unknown authority", "dir", "test", "-org", org, "-slug", slug)
	}
	for _, slug := range []string{"staff", "upgrade"} {
		t.Run(slug, func(t *testing.T) {
			fedinSays(t, fedinMust(t, dsn, "dir", "test", "-org", org, "-slug", slug), "read 3 people")
			fedinSays(t, fedinMust(t, dsn, "dir", "sync", "-org", org, "-slug", slug), "create 3", "DRY RUN")
		})
	}
	active := func(want int) {
		t.Helper()
		var n int
		if err := db.QueryRow(t.Context(), "SELECT count(*) FROM core.users WHERE org_id=$1::uuid AND status='active'", org).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != want {
			t.Fatalf("got %d active people, want %d", n, want)
		}
	}
	sync := func() string { return fedinMust(t, dsn, "dir", "sync", "-org", org, "-slug", "staff", "-apply") }
	preview := sync()
	if !strings.Contains(preview, "-dry-run=false") {
		t.Error("protected source must tell the operator how to enable writes")
	}
	active(0)
	fedinMust(t, dsn, "dir", "set", "-org", org, "-slug", "staff", "-dry-run=false")
	fedinSays(t, sync(), "create 3", "Applied.")
	active(3)
	fedinSays(t, sync(), "create 0   update 0   deactivate 0   reactivate 0")
	identity := func(email string) string {
		t.Helper()
		var id, remote string
		if err := db.QueryRow(t.Context(), `SELECT u.id::text,l.remote_id FROM core.users u JOIN core.directory_links l ON l.user_id=u.id
    WHERE u.org_id=$1::uuid AND u.email=$2`, org, email).Scan(&id, &remote); err != nil {
			t.Fatal(err)
		}
		return id + "/" + remote
	}
	before := identity("ada@example.test")
	ou := "ou=engineering," + syncBase
	add(ou, map[string][]string{"objectClass": {"organizationalUnit"}, "ou": {"engineering"}})
	if err := c.ModifyDN(ldap.NewModifyDNRequest("uid=ada,"+syncBase, "uid=ada.new", true, ou)); err != nil {
		t.Fatal(err)
	}
	mod := ldap.NewModifyRequest("uid=ada.new,"+ou, nil)
	mod.Replace("cn", []string{"Ada New"})
	mod.Replace("mail", []string{"ada.new@example.test"})
	if err := c.Modify(mod); err != nil {
		t.Fatal(err)
	}
	fedinSays(t, sync(), "create 0   update 1   deactivate 0   reactivate 0")
	if identity("ada.new@example.test") != before {
		t.Fatal("rename changed the link or local identity")
	}
	fedinMust(t, dsn, "dir", "set", "-org", org, "-slug", "limited", "-dry-run=false")
	out, err := fedinRun(t, dsn, "dir", "sync", "-org", org, "-slug", "limited", "-apply")
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "size limit") || strings.Contains(out, "Applied.") {
		t.Fatalf("expected a server limit error, got %v", err)
	}
	var links int
	if err := db.QueryRow(t.Context(), "SELECT count(*) FROM core.directory_links WHERE org_id=$1::uuid", org).Scan(&links); err != nil || links != 3 {
		t.Fatalf("partial search changed directory links: count %d, error %v", links, err)
	}
	for _, uid := range []string{"lin", "grace"} {
		if err := c.Del(ldap.NewDelRequest("uid="+uid+","+syncBase, nil)); err != nil {
			t.Fatal(err)
		}
	}
	fedinSays(t, sync(), "report-missing", "deactivate 0")
	active(3)
	fedinMust(t, dsn, "dir", "set", "-org", org, "-slug", "staff", "-on-missing", "deactivate")
	out, err = fedinRun(t, dsn, "dir", "sync", "-org", org, "-slug", "staff", "-apply")
	if err == nil || !strings.Contains(out, "deactivate 2 of 3 active users") {
		t.Fatalf("two missing people must refuse the plan: %v", err)
	}
	active(3)
	// Cross the default 500-entry page boundary with a preview only.
	for i := range 500 {
		addPerson(fmt.Sprintf("page%03d", i))
	}
	fedinSays(t, fedinMust(t, dsn, "dir", "sync", "-org", org, "-slug", "upgrade"), "501 users upstream", "DRY RUN")
	active(3)
}
