// Command backupdrill follows Signari's backup and restore runbook against a binary, as
// an operator would, and checks each thing the runbook says a restore does:
//
//   - a person signs in, and the deployment is backed up as the runbook says, the
//     database with pg_dump as a superuser and the root key beside it;
//   - after the dump the person is signed out everywhere, and the database and the
//     original root key are destroyed;
//   - the backup is restored on a second PostgreSQL server with nothing of Signari's on
//     it, the roles first, then the dump, using only the backup's copy of the key;
//   - the three checks pass, and the key check fails with another root key;
//   - served before `restore finalize`, the session ended after the dump is signed in
//     again, as the runbook warns;
//   - `restore finalize` refuses another database's name, and with the right one ends it:
//     the old cookie goes to the sign-in page and the old refresh token is refused;
//   - a new sign-in works, with every signing key published before the backup still
//     published, and the application's secret and the admin token from before still work.
//
// Usage:
//
//	backupdrill -head <binary> -pg postgres://postgres@host:5432 -restore-pg postgres://postgres@other:5433
//
// -pgbin names the directory of pg_dump and pg_restore, which must be at least the
// servers' version.
package main

import (
	"crypto"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"signari.dev/drills/internal/drill"
)

const (
	addr      = "127.0.0.1:18490"
	adminAddr = "127.0.0.1:18491"
)

func main() {
	os.Exit(run())
}

func run() int {
	head := flag.String("head", "", "the binary to drill")
	pg := flag.String("pg", "", "a superuser connection to the PostgreSQL server the deployment starts on, without a database name")
	restorePG := flag.String("restore-pg", "", "a superuser connection to a second PostgreSQL server, the one restored to")
	pgbin := flag.String("pgbin", "", "the directory of pg_dump and pg_restore; empty for those on PATH")
	flag.Parse()
	if *head == "" || *pg == "" || *restorePG == "" {
		fmt.Fprintln(os.Stderr, "usage: backupdrill -head <binary> -pg postgres://user@host:port -restore-pg postgres://user@otherhost:port")
		return 2
	}
	if strings.TrimSuffix(*pg, "/") == strings.TrimSuffix(*restorePG, "/") {
		fmt.Fprintln(os.Stderr, "-restore-pg must be another server: a restore to the same one shows nothing about a new host")
		return 2
	}
	bin, err := filepath.Abs(*head)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	work, err := os.MkdirTemp("", "backupdrill-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	defer os.RemoveAll(work)
	d := &run1{bin: bin, pgbin: *pgbin, work: work}
	if err := d.drill(strings.TrimSuffix(*pg, "/"), strings.TrimSuffix(*restorePG, "/")); err != nil {
		fmt.Printf("FAIL %v\n", err)
		return 1
	}
	fmt.Println("backup drill passed")
	return 0
}

type run1 struct {
	bin, pgbin, work string
}

func (r *run1) tool(name string) string {
	if r.pgbin == "" {
		return name
	}
	return filepath.Join(r.pgbin, name)
}

func step(format string, args ...any) {
	fmt.Printf("  "+format+"\n", args...)
}

func (r *run1) drill(pg, restorePG string) error {
	key := filepath.Join(r.work, "root-key")
	if err := drill.NewRootKey(key); err != nil {
		return err
	}
	src := &drill.Deployment{PG: pg, DB: "drill_source", RootKey: key, Work: r.work, Addr: addr, AdminAddr: adminAddr}
	if err := src.CreateDB(); err != nil {
		return err
	}
	defer src.DropDB()
	if err := src.Seed(r.bin); err != nil {
		return fmt.Errorf("seeding: %w", err)
	}
	fmt.Println("the deployment, on the first server:")
	s, err := src.Serve(r.bin, "source")
	if err != nil {
		return err
	}
	before, err := src.JWKS()
	if err != nil {
		s.Stop()
		return err
	}
	old, err := src.SignIn(before)
	if err != nil {
		s.Stop()
		return fmt.Errorf("signing in: %w\n%s", err, drill.Tail(s.Log))
	}
	if err := wantAccount(src, old, 200, "signed in"); err != nil {
		s.Stop()
		return err
	}

	// The backup, as the runbook takes it.
	backup := filepath.Join(r.work, "backup")
	if err := os.Mkdir(backup, 0o700); err != nil {
		s.Stop()
		return err
	}
	dump := filepath.Join(backup, "signari.dump")
	if out, err := exec.Command(r.tool("pg_dump"), "--format=custom", "--clean", "--if-exists",
		"--dbname="+src.SuperDSN(), "--file="+dump).CombinedOutput(); err != nil {
		s.Stop()
		return fmt.Errorf("pg_dump: %w\n%s", err, out)
	}
	keyCopy := filepath.Join(backup, "signari-rootkey.b64")
	b, err := os.ReadFile(key)
	if err != nil {
		s.Stop()
		return err
	}
	if err := os.WriteFile(keyCopy, b, 0o400); err != nil {
		s.Stop()
		return err
	}
	fi, _ := os.Stat(dump)
	step("backed up: the database with pg_dump (%d bytes) and the root key beside it", fi.Size())

	// After the dump, the person is signed out everywhere.
	if err := src.Admin("DELETE", "/admin/users/"+src.UserID+"/sessions", nil); err != nil {
		s.Stop()
		return err
	}
	if err := wantAccount(src, old, 303, "signed out everywhere, after the dump"); err != nil {
		s.Stop()
		return err
	}
	s.Stop()

	// The deployment is lost: its database and the original root key.
	if err := src.DropDB(); err != nil {
		return err
	}
	if n, err := src.Psql("SELECT count(*) FROM pg_database WHERE datname = '" + src.DB + "'"); err != nil || strings.TrimSpace(n) != "0" {
		return fmt.Errorf("the first server still has %s: %q %v", src.DB, n, err)
	}
	if err := os.Remove(key); err != nil {
		return err
	}
	step("destroyed: the database is dropped and the original root key deleted")

	// The restore, on the second server, with only the backup.
	dst := &drill.Deployment{PG: restorePG, DB: "drill_restore", RootKey: keyCopy, Work: r.work, Addr: addr, AdminAddr: adminAddr,
		OrgID: src.OrgID, UserID: src.UserID, Secret: src.Secret, AdminToken: src.AdminToken}
	fmt.Println("the restore, on the second server:")
	if err := r.restore(dst, dump); err != nil {
		return err
	}
	defer dst.DropDB()
	for _, args := range [][]string{{"verify"}, {"keys", "list"}, {"audit", "verify"}} {
		if _, err := dst.Cmd(r.bin, args...); err != nil {
			return fmt.Errorf("the runbook's check: %w", err)
		}
	}
	step("signari verify, signari keys list and signari audit verify pass")
	if err := r.wrongKey(dst); err != nil {
		return err
	}

	// Served before restore finalize, the ended session is back.
	s, err = dst.Serve(r.bin, "restored")
	if err != nil {
		return err
	}
	err = wantAccount(dst, old, 200, "restored, before restore finalize: the ended session is back")
	s.Stop()
	if err != nil {
		return err
	}

	// restore finalize: the wrong name, then the right one.
	if out, err := dst.Cmd(r.bin, "restore", "finalize", "-confirm", src.DB); err == nil {
		return fmt.Errorf("restore finalize -confirm with another database's name ran:\n%s", out)
	} else if !strings.Contains(out, "repeat the database's name") {
		return fmt.Errorf("restore finalize -confirm with another database's name: %w", err)
	}
	step("restore finalize refuses another database's name")
	out, err := dst.Cmd(r.bin, "restore", "finalize", "-confirm", dst.DB)
	if err != nil {
		return err
	}
	step("restore finalize: %s", strings.Join(strings.Fields(out), " "))
	if _, err := dst.Cmd(r.bin, "audit", "verify"); err != nil {
		return fmt.Errorf("after restore finalize: %w", err)
	}

	s, err = dst.Serve(r.bin, "finalized")
	if err != nil {
		return err
	}
	defer s.Stop()
	return r.afterFinalize(dst, s, before, old)
}

// restore follows the runbook's Restore section: the roles from a scratch database first,
// then the dump into a new one.
func (r *run1) restore(dst *drill.Deployment, dump string) error {
	roles := &drill.Deployment{PG: dst.PG, DB: "signari_roles", RootKey: dst.RootKey}
	if err := roles.CreateDB(); err != nil {
		return err
	}
	boot := exec.Command(r.bin, "migrate", "bootstrap")
	boot.Env = roles.Env("SIGNARI_DSN=" + roles.SuperDSN())
	if out, err := boot.CombinedOutput(); err != nil {
		roles.DropDB()
		return fmt.Errorf("migrate bootstrap in signari_roles: %w\n%s", err, out)
	}
	if err := roles.DropDB(); err != nil {
		return err
	}
	if err := dst.CreateDB(); err != nil {
		return err
	}
	if out, err := exec.Command(r.tool("pg_restore"), "--dbname="+dst.SuperDSN(), "--clean", "--if-exists", dump).CombinedOutput(); err != nil {
		return fmt.Errorf("pg_restore: %w\n%s", err, out)
	}
	step("restored: the roles from a scratch database, then the dump with pg_restore")
	return nil
}

// wrongKey runs the key check with a root key from no backup, which the runbook says is
// the check that catches a mismatched pair.
func (r *run1) wrongKey(dst *drill.Deployment) error {
	other := filepath.Join(r.work, "other-root-key")
	if err := drill.NewRootKey(other); err != nil {
		return err
	}
	cmd := exec.Command(r.bin, "keys", "list")
	cmd.Env = dst.Env("SIGNARI_ROOT_KEY_FILE=" + other)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return fmt.Errorf("signari keys list passed with another root key:\n%s", out)
	}
	// The runbook tells the operator to look for this.
	if !strings.Contains(string(out), "unwrapping signing key") || !strings.Contains(string(out), "(is the root key correct?)") {
		return fmt.Errorf("signari keys list with another root key failed without the message the runbook quotes: %v\n%s", err, out)
	}
	step("signari keys list with another root key fails: %s", oneLine(string(out)))
	return nil
}

// afterFinalize checks the restored deployment as its people and applications meet it:
// the session ended after the dump stays ended, and everything else from the backup works.
func (r *run1) afterFinalize(dst *drill.Deployment, s *drill.Server, before map[string]crypto.PublicKey, old drill.Session) error {
	after, err := dst.JWKS()
	if err != nil {
		return err
	}
	for kid := range before {
		if _, ok := after[kid]; !ok {
			return fmt.Errorf("the signing key %s published before the backup is not published after the restore", kid)
		}
	}
	step("every signing key published before the backup is published (%d)", len(before))

	if err := wantAccount(dst, old, 303, "after restore finalize, the old cookie"); err != nil {
		return err
	}
	disc, err := dst.Discovery()
	if err != nil {
		return err
	}
	if _, err := dst.Token(disc.TokenEndpoint, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {old.RefreshToken}}); err == nil {
		return errors.New("after restore finalize, the refresh token from before the backup still refreshes")
	} else if !strings.Contains(err.Error(), "invalid_grant") {
		return fmt.Errorf("after restore finalize, the old refresh token: %w", err)
	}
	step("after restore finalize, the old refresh token is refused with invalid_grant")

	fresh, err := dst.SignIn(after)
	if err != nil {
		return fmt.Errorf("signing in after the restore: %w\n%s", err, drill.Tail(s.Log))
	}
	if err := wantAccount(dst, fresh, 200, "a new sign-in"); err != nil {
		return err
	}
	if tok, err := dst.Token(disc.TokenEndpoint, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {fresh.RefreshToken}}); err != nil || tok.AccessToken == "" {
		return fmt.Errorf("refreshing the new sign-in's token: %v", err)
	}
	step("the new sign-in's ID token verifies against the restored keys, and its refresh token refreshes")
	// A scope is named because the client's registered ones include openid, which this
	// grant refuses: it has no person to sign in.
	if tok, err := dst.Token(disc.TokenEndpoint, url.Values{"grant_type": {"client_credentials"}, "scope": {"email"}}); err != nil || tok.AccessToken == "" {
		return fmt.Errorf("client credentials with the secret from before the backup: %v", err)
	}
	var person struct {
		Email string `json:"email"`
	}
	if err := dst.Admin("GET", "/admin/users/"+dst.UserID, &person); err != nil {
		return err
	}
	if person.Email != drill.Email {
		return fmt.Errorf("the Admin API's person has email %q", person.Email)
	}
	step("the application's secret and the admin token from before the backup work")
	return nil
}

func wantAccount(d *drill.Deployment, s drill.Session, want int, what string) error {
	code, loc, err := d.Account(s)
	if err != nil {
		return fmt.Errorf("%s: GET /account: %w", what, err)
	}
	if code != want {
		return fmt.Errorf("%s: GET /account with the cookie answered %d %s, not %d", what, code, loc, want)
	}
	if want == 303 {
		u, _ := url.Parse(loc)
		if u == nil || !strings.HasPrefix(u.Path, "/login") {
			return fmt.Errorf("%s: GET /account sent the cookie to %q, not the sign-in page", what, loc)
		}
		step("%s: /account is %d to %s", what, code, u.Path)
		return nil
	}
	step("%s: /account is %d", what, code)
	return nil
}

func oneLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return s
}
