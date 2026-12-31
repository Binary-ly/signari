//go:build unix

package main

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"signari.dev/engine/internal/audit"
)

// Compare the published commands as text. The CLI only receives fixed
// arguments, a fixture ID and paths inside the test's temporary directory.
func TestAuditExportGuide(t *testing.T) {
	page, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "audit-export.md"))
	if err != nil {
		t.Fatal(err)
	}
	var commands []string
	for _, m := range regexp.MustCompile("(?ms)^```sh\n(.*?)^```").FindAllStringSubmatch(string(page), -1) {
		for line := range strings.Lines(m[1]) {
			if cmd := strings.TrimSpace(line); cmd != "" {
				commands = append(commands, cmd)
			}
		}
	}
	const first, until, file = "2026-01-01", "2026-02-01", "audit-to-2026-01-01.csv"
	if !slices.Equal(commands, []string{
		"signari export audit -out audit.csv",
		"signari export audit -org '<uuid>' -from " + first + " -until " + until,
		"signari audit archive -until " + first + " -out " + file + ` -by "ops on-call"`,
		"signari audit verify -file " + file,
	}) {
		t.Fatal("the audit guide and the tested commands differ")
	}

	// Archive removes entries. Only ever run it on a fresh, dedicated database.
	dsn, db := serveScratch(t)
	org, _ := peopleOrg(t, db)
	other, _ := peopleOrg(t, db)
	t.Chdir(t.TempDir())
	t.Setenv("SIGNARI_DSN", dsn)
	t.Setenv("SIGNARI_ADMIN_URL", "")
	ctx := t.Context()
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	jan := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	feb := jan.AddDate(0, 1, 0)
	for _, event := range []audit.Event{
		{OrgID: org, OccurredAt: jan.Add(-time.Hour)},
		{OrgID: other, OccurredAt: jan.Add(-time.Second)},
		{OrgID: org, OccurredAt: jan},
		{OrgID: other, OccurredAt: jan},
		{OrgID: org, OccurredAt: feb.Add(-time.Microsecond)},
		{OrgID: org, OccurredAt: feb},
	} {
		event.Type = "admin.cli_command"
		if err := audit.Write(ctx, tx, event); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	rows := func(text string, count int) [][]string {
		t.Helper()
		records, err := csv.NewReader(strings.NewReader(text)).ReadAll()
		if err != nil || len(records) != count+1 || records[0][0] != "id" || records[0][len(records[0])-1] != "entry_hash" {
			t.Fatalf("want a CSV header and %d data rows, got %d records (%v)", count, len(records), err)
		}
		return records[1:]
	}
	if out := instSays(t, []string{"export", "audit", "-out", "audit.csv"}); out != "" {
		t.Fatal("file export also wrote to stdout")
	}
	data, err := os.ReadFile("audit.csv")
	if err != nil {
		t.Fatal(err)
	}
	all := rows(string(data), 6)
	summary, stop := serveStderr(t)
	filtered := instSays(t, []string{"export", "audit", "-org", org, "-from", first, "-until", until})
	stop()
	got := rows(filtered, 2)
	if !slices.Equal(got[0], all[2]) || !slices.Equal(got[1], all[4]) {
		t.Fatal("expected only this organisation's January rows")
	}
	for _, want := range []string{"2 rows", "Chain verified over all 6 entries.",
		"first entry hash : " + got[0][len(got[0])-1], "last entry hash  : " + got[1][len(got[1])-1]} {
		if !strings.Contains(summary.String(), want) {
			t.Fatalf("missing %q from stderr: %s", want, summary.String())
		}
	}
	instRefused(t, "not an archive file", "audit", "verify", "-file", "audit.csv")

	archive := []string{"audit", "archive", "-until", first, "-out", file, "-by", "ops on-call"}
	instSays(t, archive, "archived 2 audit entries")
	info, err := os.Stat(file)
	if err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Fatal("expected an owner-only archive")
	}
	instRefused(t, "never written over", archive...)
	var sum string
	if err := db.QueryRow(ctx, `SELECT detail->>'sha256' FROM core.audit_events
		WHERE event_type='audit.archived' AND detail->>'declared_by'='ops on-call'`).Scan(&sum); err != nil || len(sum) != 64 {
		t.Fatalf("missing archive receipt: %v", err)
	}
	instSays(t, []string{"audit", "verify"}, "chain verified over all 5 entries")
	t.Setenv("SIGNARI_DSN", "")
	instSays(t, []string{"audit", "verify", "-file", file}, "archive verified: 2 entries", "sha256 of the file : "+sum)
}
