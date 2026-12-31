package adminapi

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestIssuerEncryptionPolicyAdministration(t *testing.T) {
	s, _ := newTestServer(t)
	id, other := newDriftKeyedInstance(t, s), newDriftKeyedInstance(t, s)
	base := "/admin/instances/"
	path := base + id + "/credential-encryption-policy"
	operator := mintToken(t, s, fmt.Sprintf("encryption-operator-%d", time.Now().UnixNano()), "",
		[]string{ScopeOrganizationsWrite, ScopeConfigRead}, nil)
	read := func(instance, want string) string {
		t.Helper()
		rec := call(t, s, http.MethodGet, base+instance+"/credential-encryption-policy", testToken, nil)
		out := decoded(t, rec)
		tag := rec.Header().Get("ETag")
		if rec.Code != 200 || out["instance_id"] != instance || out["mode"] != want || out["config_version"] == nil || tag == "" {
			t.Fatalf("reading %s returned HTTP %d, mode %v, tag %q", want, rec.Code, out["mode"], tag)
		}
		return tag
	}
	put := func(raw, version string, want int) {
		t.Helper()
		rec := httptest.NewRecorder()
		req := adminReq(t, http.MethodPut, path, raw, version)
		req.Header.Set("Authorization", "Bearer "+operator)
		s.Routes().ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("policy change gave HTTP %d want %d: %s", rec.Code, want, rec.Body)
		}
	}
	read(id, "optional")
	for _, input := range []string{`{}`, `{"mode":"response"}`, `{"mode":null}`, `{"mode":""}`, `{"mode":"both","mode":"optional"}`,
		`{"mode":"request","ignored":true}`, `{"mode":"optional"} {}`, `{"mode":"optional","Mode":"both"}`} {
		put(input, "", 400)
	}
	put(`{"mode":"both"}`, "", 409)
	read(id, "optional")
	for _, name := range []string{"GET", "PUT"} {
		tenant := mintToken(t, s, fmt.Sprintf("restricted-encryption-%s-%d", name, time.Now().UnixNano()), anyOrgID(t, s),
			[]string{ScopeOrganizationsWrite, ScopeConfigRead}, nil)
		var body any
		if name == "PUT" {
			body = map[string]string{"mode": "optional"}
		}
		if rec := call(t, s, name, path, tenant, body); rec.Code != http.StatusForbidden {
			t.Errorf("restricted %s returned %d", name, rec.Code)
		}
		for _, absent := range []struct {
			id, code string
			status   int
		}{
			{"00000000-0000-0000-0000-000000000001", "instance_not_found", http.StatusNotFound},
			{"missing", "invalid_request", http.StatusBadRequest},
		} {
			rec := call(t, s, name, base+absent.id+"/credential-encryption-policy", testToken, body)
			if rec.Code != absent.status || decoded(t, rec)["error"] != absent.code {
				t.Errorf("issuer %s expected %s, got HTTP %d", name, absent.code, rec.Code)
			}
		}
	}
	first := read(id, "optional")
	if rec := call(t, s, http.MethodPost, base+id+"/credential-encryption-key", testToken, nil); rec.Code != 200 {
		t.Fatalf("rotation returned %d", rec.Code)
	}
	put(`{"mode":"both"}`, first, 412)
	old := read(id, "optional")
	put(`{"mode":"request"}`, "", 200)
	if read(id, "request") == old {
		t.Error("policy update left the ETag unchanged")
	}
	put(`{"mode":"optional"}`, old, 412)
	put(`{"mode":"both"}`, "", 200)
	read(id, "both")
	read(other, "optional")
	if rec := call(t, s, http.MethodPut, base+other+"/credential-encryption-policy", testToken, map[string]string{"mode": "both"}); rec.Code != 409 {
		t.Errorf("another issuer's key enabled encryption, HTTP %d", rec.Code)
	}
	read(other, "optional")
	put(`{"mode":"optional"}`, "", 200)
	read(id, "optional")
	var n int
	if err := s.db.QueryRow(t.Context(), `SELECT count(*) FROM core.audit_events WHERE
		event_type='admin.credential_encryption_policy_set' AND detail->>'instance_id'=$1 AND admin_token_id IS NOT NULL`, id).Scan(&n); err != nil || n != 3 {
		t.Fatalf("expected three attributed policy changes, got %d err=%v", n, err)
	}
}
