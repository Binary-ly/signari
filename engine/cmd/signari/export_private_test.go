//go:build unix

package main

import (
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// A pathname in use must be refused before disclosure or any record of it.
// Mode 0600 on OpenFile alone does not change an existing file's permissions.
func TestPersonalExportRequiresANewFile(t *testing.T) {
	dsn, db := instDB(t)
	org, slug := peopleOrg(t, db)
	id := peopleUser(t, dsn, org, slug+"@example.test")
	peopleForgetMail(t, db, org, id)
	dir := t.TempDir()
	path := filepath.Join(dir, "existing.json")
	if err := os.WriteFile(path, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "alias.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "absent.json")
	dangling := filepath.Join(dir, "dangling.json")
	if err := os.Symlink(missing, dangling); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{path, link, dangling} {
		instRefused(t, "choose a new file", "export", "subject", "-dsn", dsn, "-subject-id", id, "-out", target)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "keep me" {
		t.Error("changed the existing file")
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Error("followed the dangling link")
	}

	// Reading still works, but a read-only database cannot commit the audit.
	// An empty or partial export must not survive that failure.
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("default_transaction_read_only", "on")
	u.RawQuery = q.Encode()
	out, err := instRun(t, "export", "subject", "-dsn", u.String(), "-subject-id", id, "-out", missing)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "25006" || out != "" {
		t.Fatalf("expected a read-only transaction refusal with no output, got %v, %d bytes", err, len(out))
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Error("failed export left a file behind")
	}
	var count int
	if err := db.QueryRow(t.Context(), `SELECT count(*) FROM core.audit_events
		WHERE event_type='admin.subject_exported' AND subject_id=$1::uuid`, id).Scan(&count); err != nil || count != 0 {
		t.Fatalf("recorded %d refused exports (%v)", count, err)
	}
}

// A failed write may clean up only the file it created.
func TestFailedPrivateWritePreservesAReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "result.json")
	interrupted := errors.New("interrupted")
	err := writeExclusive(path, func(f *os.File) error {
		if _, err := f.WriteString("partial"); err != nil {
			return err
		}
		if err := os.Remove(path); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte("replacement"), 0o600); err != nil {
			return err
		}
		return interrupted
	})
	if !errors.Is(err, interrupted) {
		t.Fatalf("unexpected write error: %v", err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "replacement" {
		t.Error("cleanup removed someone else's file")
	}
}
