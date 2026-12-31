package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Run the other administrator's write at the transaction boundary rather
// than relying on a sleep to make the two requests overlap.
type configBoundary struct {
	dryRun bool
	once   sync.Once
	write  func()
}

func (b *configBoundary) TraceQueryStart(ctx context.Context, c *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	sql := strings.ToLower(strings.TrimSpace(q.SQL))
	if c.PgConn().TxStatus() == 'T' && ((b.dryRun && strings.HasPrefix(sql, "select version from core.config_version")) || (!b.dryRun && sql == "rollback")) {
		return context.WithValue(ctx, b, true)
	}
	return ctx
}

func (b *configBoundary) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, result pgx.TraceQueryEndData) {
	if ctx.Value(b) == true && result.Err == nil {
		b.once.Do(b.write)
	}
}

func TestConfigurationAnswerDescribesItsOwnSnapshot(t *testing.T) {
	for _, dryRun := range []bool{true, false} {
		name := "after rollback"
		if dryRun {
			name = "after reading the plan version"
		}
		t.Run(name, func(t *testing.T) {
			writer, _ := newTestServer(t)
			org := newDriftMigrationOrg(t, writer, false)
			var other int64
			boundary := &configBoundary{dryRun: dryRun, write: func() {
				rec := call(t, writer, http.MethodPost, "/admin/groups", testToken, map[string]string{"org_id": org, "name": "platform", "display_name": "Platform"})
				var result struct {
					Version int64 `json:"config_version"`
				}
				if rec.Code != http.StatusCreated || json.Unmarshal(rec.Body.Bytes(), &result) != nil {
					t.Errorf("independent group creation: %d", rec.Code)
					return
				}
				other = result.Version
			}}
			reader, original := newTestServer(t)
			cfg := original.Config()
			cfg.ConnConfig.Tracer = boundary
			cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
				_, err := conn.Exec(ctx, "SET ROLE signari_maintenance")
				return err
			}
			pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(pool.Close)
			reader.db = pool

			document := "version: 1\n"
			if dryRun {
				document += "groups:\n  - name: platform\n    display_name: Platform\n"
			}
			rec := call(t, reader, http.MethodPost, "/admin/organizations/"+org+"/config", testToken, map[string]any{"document": document, "dry_run": dryRun})
			var answer struct {
				Version int64 `json:"config_version"`
				Changes []struct{ Action, Kind, Name string }
			}
			if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &answer) != nil {
				t.Fatalf("config returned %d", rec.Code)
			}
			if other == 0 {
				t.Fatal("independent write did not run at the transaction boundary")
			}
			if answer.Version <= 0 || answer.Version >= other || rec.Header().Get("ETag") != etag(answer.Version) {
				t.Errorf("configuration reported %d with tag %q, other write was %d", answer.Version, rec.Header().Get("ETag"), other)
			}
			if dryRun {
				if len(answer.Changes) != 1 || answer.Changes[0].Action != "create" || answer.Changes[0].Kind != "group" || answer.Changes[0].Name != "platform" {
					t.Error("preview mixed the original version with a group that appeared later")
				}
			} else if len(answer.Changes) != 0 {
				t.Error("no-op reported a change")
			}
		})
	}
}

func TestConfigurationBatchReportsOneCommittedVersion(t *testing.T) {
	s, _ := newTestServer(t)
	org := newDriftMigrationOrg(t, s, false)
	op := func(name string) map[string]any {
		return map[string]any{"method": "POST", "path": "/admin/organizations/" + org + "/config",
			"body": map[string]any{"document": "version: 1\ngroups:\n  - name: " + name + "\n"}}
	}
	rec := call(t, s, http.MethodPost, "/admin/batch", testToken, batchBody(t, op("first"), op("second")))
	var batch struct {
		Version int64 `json:"config_version"`
		Results []batchResult
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &batch) != nil || len(batch.Results) != 2 ||
		batch.Version <= 0 || rec.Header().Get("ETag") != etag(batch.Version) {
		t.Fatalf("expected two applied files with one version, status %d", rec.Code)
	}
	for _, result := range batch.Results {
		var apply struct {
			Version int64 `json:"config_version"`
			Create  int
		}
		if json.Unmarshal(result.Body, &apply) != nil || apply.Create != 1 || apply.Version != batch.Version {
			t.Errorf("file created %d at version %d, batch committed %d", apply.Create, apply.Version, batch.Version)
		}
	}
	var changes, files int
	err := s.db.QueryRow(context.Background(), `SELECT count(*) FILTER (WHERE event_type = 'config.applied'),
		count(*) FILTER (WHERE event_type = 'admin.config_applied') FROM core.audit_events WHERE org_id = $1::uuid`,
		org).Scan(&changes, &files)
	if err != nil || changes != 2 || files != 2 {
		t.Fatalf("audit records: %d changes and %d files, error %v", changes, files, err)
	}
}
