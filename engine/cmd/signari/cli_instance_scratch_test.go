package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/audit"
	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/migrate"
)

// The commands that read or write what is one for the whole deployment -- its
// schema and its audit chain -- run here against a database of the test's
// own, never the shared one (instDB and the other inst helpers are in
// cli_instance_test.go).

// instScratch is an empty database of the test's own, dropped when it ends.
func instScratch(t *testing.T, dsn string) (scratch string, conn *pgx.Conn) {
	t.Helper()
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	name := fmt.Sprintf("signari_cliinst_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Skipf("cannot create a scratch database: %v", err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(),
			`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1`, name)
		_, _ = admin.Exec(context.Background(), "DROP DATABASE IF EXISTS "+name)
	})
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	scratch = u.String()
	conn, err = pgx.Connect(ctx, scratch)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return scratch, conn
}

// A new deployment from its first command: an empty database says what it
// lacks and fails verification, is migrated and then verifies with nothing
// pending; its first instance gets its keys once; its first person makes its
// first organisation. Its audit chain verifies, is held to a head signed with
// the instance's key, exports with the proof of it, and once a row is altered
// says where, before and after a checkpoint declared over the break.
func TestANewDeploymentIsMigratedVerifiedAndItsAuditChainHeldToItsHeads(t *testing.T) {
	dsn, _ := instDB(t)
	ctx := context.Background()
	scratch, conn := instScratch(t, dsn)
	t.Setenv("SIGNARI_ISSUER", "")
	dir := t.TempDir()

	var before struct {
		Version int              `json:"database_version"`
		Expects int              `json:"binary_expects"`
		Pending []map[string]any `json:"pending"`
		Print   *string          `json:"fingerprint"`
	}
	out := instSays(t, []string{"migrate", "status", "-dsn", scratch, "-o", "json"})
	if err := json.Unmarshal([]byte(out), &before); err != nil || before.Version != 0 || before.Expects == 0 ||
		len(before.Pending) == 0 || before.Print != nil {
		t.Fatalf("migrate status of an empty database answered %+v (%v):\n%s", before, err, out)
	}
	instSays(t, []string{"migrate", "status", "-dsn", scratch}, "database version : 0", "pending          :\n", "bootstrap (superuser)")
	instRefused(t, "schema version mismatch", "verify", "-dsn", scratch)
	if err := instRefused(t, "-o is text or json", "migrate", "status", "-dsn", scratch, "-o", "yaml"); exitCode(err) != 2 {
		t.Errorf("migrate status -o yaml exits %d, want 2", exitCode(err))
	}
	for _, tier := range []migrate.Tier{migrate.TierBootstrap, migrate.TierCore} {
		if _, err := migrate.Up(ctx, conn, tier, 0, migrate.Options{}); err != nil {
			t.Fatal(err)
		}
	}
	instSays(t, []string{"migrate", "status", "-dsn", scratch}, "live fingerprint : ", "ledger           : ",
		"oldest binary    : ", "pending          : none")
	var after struct {
		Version int              `json:"database_version"`
		Expects int              `json:"binary_expects"`
		Pending []map[string]any `json:"pending"`
		Print   string           `json:"fingerprint"`
	}
	out = instSays(t, []string{"migrate", "status", "-dsn", scratch, "-o", "json"})
	if err := json.Unmarshal([]byte(out), &after); err != nil || after.Version != after.Expects || len(after.Pending) != 0 {
		t.Fatalf("migrate status of a migrated database answered %+v (%v)", after, err)
	}
	if fp := strings.TrimSpace(instSays(t, []string{"migrate", "fingerprint", "-dsn", scratch})); fp == "" || fp != after.Print {
		t.Errorf("migrate fingerprint printed %q, status %q", fp, after.Print)
	}
	instSays(t, []string{"verify", "-dsn", scratch}, "schema ok")

	const issuer = "https://scratch.example.test"
	first := []string{"user", "create", "-dsn", scratch, "-email", "first@scratch.example.test", "-password", instPassword()}
	instRefused(t, "no instance", first...)
	instRefused(t, "-issuer is required", "instance", "create", "-dsn", scratch)
	// doctor judges the issuer serve would use, which with SIGNARI_ISSUER unset is
	// the only instance's: none before there is one, and that one after.
	doctor := func() string {
		t.Helper()
		out, _ := instRun(t, "doctor", "-dsn", scratch, "-json")
		return out
	}
	if out := doctor(); !strings.Contains(out, "no issuer is configured") {
		t.Errorf("doctor before any instance did not say there is no issuer:\n%s", out)
	}
	instSays(t, []string{"instance", "create", "-dsn", scratch, "-issuer", issuer}, "generated ES256 key")
	if out := doctor(); strings.Contains(out, "no issuer is configured") || !strings.Contains(out, `"issuer URL"`) {
		t.Errorf("doctor with one instance and SIGNARI_ISSUER unset said:\n%s", out)
	}
	instSays(t, []string{"instance", "create", "-dsn", scratch, "-issuer", issuer}, "signing keys already present")
	instSays(t, first, "user ", "email first@scratch.example.test")
	var org, slug string
	if err := conn.QueryRow(ctx, `SELECT id::text, slug FROM core.organizations`).Scan(&org, &slug); err != nil || slug != "default" {
		t.Fatalf("the first person made organisation %q (%v), want default", slug, err)
	}
	instRefused(t, "-email and -password are both required", "user", "create", "-dsn", scratch, "-email", "second@scratch.example.test")
	if _, err := instRun(t, "user", "create", "-dsn", scratch, "-email", "weak@scratch.example.test", "-password", "password"); err == nil {
		t.Error("a password the policy refuses made an account")
	}
	instRefused(t, "is not an organisation id", "user", "create", "-dsn", scratch, "-org", "not-a-uuid",
		"-email", "third@scratch.example.test", "-password", instPassword())
	var nobody string
	if err := conn.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&nobody); err != nil {
		t.Fatal(err)
	}
	instRefused(t, "no organisation", "user", "create", "-dsn", scratch, "-org", nobody,
		"-email", "third@scratch.example.test", "-password", instPassword())
	out = instSays(t, []string{"keys", "list", "-dsn", scratch, "-o", "json"})
	var ks []map[string]any
	if err := json.Unmarshal([]byte(out), &ks); err != nil || len(ks) != 2 {
		t.Errorf("the only instance's keys listed as %v (%v)", ks, err)
	}
	instSays(t, []string{"instance", "aliases", "-dsn", scratch}, issuer+" claims no other issuer")

	// The chain verifies, and a head signed now holds it.
	instSays(t, []string{"audit", "verify", "-dsn", scratch}, "chain verified over all")
	instRefused(t, "verifies over all", "audit", "checkpoint", "-dsn", scratch, "-by", "operator", "-reason", "nothing broken")
	root, err := rootKey()
	if err != nil {
		t.Fatal(err)
	}
	var instanceID string
	if err := conn.QueryRow(ctx, `SELECT id::text FROM core.instances WHERE issuer = $1`, issuer).Scan(&instanceID); err != nil {
		t.Fatal(err)
	}
	set, err := keys.LoadSet(ctx, conn, instanceID, root)
	if err != nil {
		t.Fatal(err)
	}
	sign := auditHeadSigner(set, issuer, time.Hour)
	for i, want := range []bool{true, false} {
		tx, err := conn.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := sign(ctx, tx)
		if err != nil || signed != want {
			t.Fatalf("head signing %d answered %v (%v), want %v: a head is signed once an interval", i, signed, err, want)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	var head string
	if err := conn.QueryRow(ctx, `SELECT detail->>'jws' FROM core.audit_events WHERE event_type = $1
		ORDER BY id DESC LIMIT 1`, audit.HeadEvent).Scan(&head); err != nil || head == "" {
		t.Fatalf("no signed head was recorded (%v)", err)
	}
	instSays(t, []string{"audit", "verify", "-dsn", scratch, "-head", head}, "the signed head matches: entry",
		"chain verified over all", "1 signed head(s)")
	headFile := filepath.Join(dir, "head.jws")
	if err := os.WriteFile(headFile, []byte(head+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	instSays(t, []string{"audit", "verify", "-dsn", scratch, "-head", "@" + headFile}, "the signed head matches: entry")
	instRefused(t, "-head:", "audit", "verify", "-dsn", scratch, "-head", "@"+filepath.Join(dir, "absent.jws"))
	instRefused(t, "the signed head does not match the chain", "audit", "verify", "-dsn", scratch, "-head", "not.a.head")

	exported := filepath.Join(dir, "audit.csv")
	instSays(t, []string{"export", "audit", "-dsn", scratch, "-out", exported})
	if b, err := os.ReadFile(exported); err != nil || !strings.HasPrefix(string(b), "id,occurred_at,event_type,org_id") {
		t.Errorf("the export begins %.80q (%v)", b, err)
	}
	today := time.Now().UTC().Format("2006-01-02")
	tomorrow := time.Now().UTC().Add(24 * time.Hour).Format("2006-01-02")
	instSays(t, []string{"export", "audit", "-dsn", scratch, "-org", org, "-from", today, "-until", tomorrow,
		"-out", filepath.Join(dir, "today.csv")})

	// A row altered: the chain says where, and the export refuses to vouch for it.
	var altered int64
	if err := conn.QueryRow(ctx, `SELECT min(id) FROM core.audit_events WHERE event_type <> $1`, audit.HeadEvent).
		Scan(&altered); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `UPDATE core.audit_events SET detail = '{"altered": true}' WHERE id = $1`, altered); err != nil {
		t.Fatal(err)
	}
	instRefused(t, fmt.Sprintf("broken at entry %d", altered), "audit", "verify", "-dsn", scratch)
	instRefused(t, "the audit chain did not verify", "export", "audit", "-dsn", scratch, "-out", filepath.Join(dir, "broken.csv"))

	// A checkpoint over the break: verification restarts from it, and says so.
	instSays(t, []string{"audit", "checkpoint", "-dsn", scratch, "-by", "operator",
		"-reason", "restored from a copy that predates the alteration"},
		"checkpoint declared at audit entry", "declared by : operator")
	instSays(t, []string{"audit", "verify", "-dsn", scratch}, "since the checkpoint declared on", "by operator",
		"restored from a copy that predates the alteration")
	instSays(t, []string{"export", "audit", "-dsn", scratch, "-out", filepath.Join(dir, "since.csv")})

	// A break after the checkpoint is not covered by it.
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := audit.Write(ctx, tx, audit.Event{Type: "test.after_checkpoint", Detail: map[string]any{"n": 1}}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `UPDATE core.audit_events SET detail = '{"n": 2}' WHERE event_type = 'test.after_checkpoint'`); err != nil {
		t.Fatal(err)
	}
	instRefused(t, "after the checkpoint declared on", "audit", "verify", "-dsn", scratch)
	instRefused(t, "the audit chain did not verify", "export", "audit", "-dsn", scratch, "-out", filepath.Join(dir, "after.csv"))
}
