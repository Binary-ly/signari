package audit

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestTryCanonicalLocalUnit(t *testing.T) {
	validUUID := "12345678-90ab-cdef-1234-567890abcdef"
	rec, ok := tryCanonicalLocal(Event{
		Type:          EventLoginSucceeded,
		OrgID:         validUUID,
		SubjectID:     validUUID,
		CorrelationID: validUUID,
		Retention:     RetentionSecurity,
		Detail:        map[string]any{"amr": []string{"pwd"}, "acr": "1"},
	})
	if !ok {
		t.Fatal("expected simple login event to canonicalise locally")
	}
	if rec.detail != `{"acr": "1", "amr": ["pwd"]}` {
		t.Fatalf("unexpected local jsonb::text: %q", rec.detail)
	}

	// Key ordering: length ascending, then byte order ascending.
	rec2, ok := tryCanonicalLocal(Event{
		Type: EventLoginFailed,
		Detail: map[string]any{
			"reason":   "throttled",
			"failures": 4,
			"z":        true,
			"aa":       false,
		},
	})
	if !ok {
		t.Fatal("expected simple detail to canonicalise locally")
	}
	want := `{"z": true, "aa": false, "reason": "throttled", "failures": 4}`
	if rec2.detail != want {
		t.Fatalf("got %q, want %q", rec2.detail, want)
	}

	// Non-canonical UUIDs (uppercase, missing hyphens) and escaped/non-ASCII strings
	// must decline local fast path and fall back to PostgreSQL.
	for name, ev := range map[string]Event{
		"upper uuid":     {Type: "x", OrgID: "12345678-90AB-CDEF-1234-567890ABCDEF"},
		"compact uuid":   {Type: "x", OrgID: "1234567890abcdef1234567890abcdef"},
		"quoted string":  {Type: "x", Detail: map[string]any{"msg": `a"b`}},
		"unicode string": {Type: "x", Detail: map[string]any{"msg": "café"}},
		"float value":    {Type: "x", Detail: map[string]any{"score": 1.5}},
	} {
		if _, ok := tryCanonicalLocal(ev); ok {
			t.Errorf("%s: expected fallback to SQL, got local fast path", name)
		}
	}
}

func TestTryCanonicalLocalMatchesPostgresAndChainVerifies(t *testing.T) {
	dsn := os.Getenv("SIGNARI_TEST_DSN")
	if dsn == "" {
		t.Skip("SIGNARI_TEST_DSN not set")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()

	details := []map[string]any{
		{},
		{"amr": []string{"pwd"}, "acr": "1"},
		{"amr": []string{"pwd", "otp"}, "acr": "2"},
		{"reason": "throttled", "failures": 5, "a": 1, "bb": true, "c": false},
		{"nested": map[string]any{"z": "ok", "aa": []string{}}, "empty": nil},
	}
	for i, d := range details {
		rec, ok := tryCanonicalLocal(Event{Type: "test.canonical", Detail: d})
		if !ok {
			t.Fatalf("case %d unexpectedly fell back", i)
		}
		raw, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		var pgText string
		if err := conn.QueryRow(ctx, `SELECT $1::jsonb::text`, raw).Scan(&pgText); err != nil {
			t.Fatal(err)
		}
		if rec.detail != pgText {
			t.Fatalf("case %d mismatch:\nlocal: %q\n   pg: %q", i, rec.detail, pgText)
		}
	}

	// Append both a local-canonical and a SQL-canonical row in one rolled-back
	// transaction and verify the entire audit chain remains intact.
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := Write(ctx, tx, Event{
		Type:   EventLoginSucceeded,
		Detail: map[string]any{"amr": []string{"pwd"}, "acr": "1"},
	}); err != nil {
		t.Fatalf("Write local-canonical: %v", err)
	}
	if err := Write(ctx, tx, Event{
		Type:   EventLoginFailed,
		Detail: map[string]any{"reason": `escaped "quote" & café`},
	}); err != nil {
		t.Fatalf("Write sql-canonical: %v", err)
	}
	brokenAt, checked, err := Verify(ctx, tx)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if brokenAt != 0 || checked < 2 {
		t.Fatalf("audit chain broken at %d (checked %d)", brokenAt, checked)
	}
}
