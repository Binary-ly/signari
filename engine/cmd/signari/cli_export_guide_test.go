package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"signari.dev/engine/internal/store"
)

// Check the guide as data. The CLI receives only fixed arguments and a
// synthetic subject ID, never commands or paths taken from Markdown.
func TestPersonalDataExportGuide(t *testing.T) {
	page, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "data-export.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(page, []byte("signari export subject -subject-id '<uuid>' -out person.json")) {
		t.Fatal("missing the tested export command")
	}
	_, block, ok := strings.Cut(string(page), "```json\n")
	sample, _, closed := strings.Cut(block, "\n```")
	if !ok || !closed {
		t.Fatal("missing the JSON example")
	}
	var example store.SubjectExport
	decoder := json.NewDecoder(strings.NewReader(sample))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&example); err != nil {
		t.Fatal(err)
	}
	if example.Format != store.ExportFormat || example.ExportedAt.IsZero() || example.SubjectID == "" {
		t.Fatal("the example needs a subject, timestamp and export format")
	}
	for table, key := range map[string]string{"users": "id", "password_credentials": "user_id"} {
		rows := example.Tables[table]
		if len(rows) != 1 || rows[0][key] != example.SubjectID {
			t.Fatalf("the example must show the same person in %s", table)
		}
	}
	if example.Tables["sessions"] == nil || example.Attributes == nil {
		t.Fatal("the example needs the empty sessions and attributes lists")
	}

	dsn, db := instDB(t)
	org, slug := peopleOrg(t, db)
	other, otherSlug := peopleOrg(t, db)
	email := slug + "@example.test"
	id := peopleUser(t, dsn, org, email)
	peopleForgetMail(t, db, org, id)
	neighbor := "neighbor-" + email
	outsider := otherSlug + "@example.test"
	neighborID := instPerson(t, db, org, neighbor)
	outsiderID := instPerson(t, db, other, outsider)

	t.Chdir(t.TempDir())
	t.Setenv("SIGNARI_DSN", dsn)
	out := instSays(t, []string{"export", "subject", "-subject-id", id, "-out", "person.json"})
	if out != "" {
		t.Fatal("writing a file also sent data to standard output")
	}
	data, err := os.ReadFile("person.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{neighbor, outsider, neighborID, outsiderID, "$argon2"} {
		if bytes.Contains(data, []byte(marker)) {
			t.Fatal("export includes another account or a password hash")
		}
	}
	var got store.SubjectExport
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.Format != example.Format || got.SubjectID != id || got.ExportedAt.IsZero() || got.Attributes == nil {
		t.Fatal("the file does not describe the requested subject")
	}
	for table, sampleRows := range example.Tables {
		rows := got.Tables[table]
		if rows == nil || len(rows) != len(sampleRows) {
			t.Fatalf("unexpected row count or missing table %s", table)
		}
		for i, row := range sampleRows {
			for column := range row {
				if _, ok := rows[i][column]; !ok {
					t.Errorf("%s.%s is missing", table, column)
				}
			}
		}
	}
	if got.Tables["users"][0]["email"] != email || got.Tables["users"][0]["id"] != id ||
		got.Tables["password_credentials"][0]["user_id"] != id {
		t.Error("the account and password metadata should belong to the same person")
	}
	if !slices.Equal(example.Withheld["password_credentials"], []string{"hash"}) ||
		!slices.Contains(got.Withheld["password_credentials"], "hash") {
		t.Fatal("password hash missing from the withheld list")
	}
	for table, cols := range got.Withheld {
		for _, row := range got.Tables[table] {
			for _, column := range cols {
				if _, exists := row[column]; exists {
					t.Errorf("withheld column %s.%s is present", table, column)
				}
			}
		}
	}
	var count int
	if err := db.QueryRow(t.Context(), `SELECT count(*) FROM core.audit_events
  WHERE event_type='admin.subject_exported' AND subject_id=$1::uuid AND org_id=$2::uuid
  AND detail->>'via'='cli' AND (detail->>'rows')::int=$3 AND strpos(detail::text,$4)=0`,
		id, org, got.Rows(), email).Scan(&count); err != nil || count != 1 {
		t.Errorf("expected one disclosure record with a row count and no email, got %d (%v)", count, err)
	}
}
