package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"signari.dev/engine/internal/store"
)

func (s *sealingWallet) requireMode(t *testing.T, mode string) {
	t.Helper()
	if tag, err := s.f.pool.Exec(t.Context(), "UPDATE core.instances SET credential_encryption=$2 WHERE id=$1", s.f.srv.instanceID, mode); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("changing the issuer's mode: %v", err)
	}
}

func requireEncryptionError(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	var reply map[string]any
	if rec.Code != 400 || rec.Header().Get("Content-Type") != "application/json" || rec.Header().Get("Cache-Control") != "no-store" ||
		json.Unmarshal(rec.Body.Bytes(), &reply) != nil || reply["error"] != "invalid_encryption_parameters" ||
		reply["credentials"] != nil || reply["transaction_id"] != nil {
		t.Fatalf("expected a JSON encryption error, got HTTP %d", rec.Code)
	}
}

func TestIssuerEncryptionPolicyModes(t *testing.T) {
	s := newSealingWallet(t)
	s.rotate(t)
	for _, mode := range []string{"optional", "request", "both", "optional"} {
		t.Run(mode, func(t *testing.T) {
			s.requireMode(t, mode)
			meta := s.metadata(t)
			for field, want := range map[string]bool{"credential_request_encryption": mode != "optional", "credential_response_encryption": mode == "both"} {
				settings, _ := meta[field].(map[string]any)
				if settings["encryption_required"] != want {
					t.Errorf("%s requirement = %v, want %v", field, settings["encryption_required"], want)
				}
			}
			body := s.body(t, "")
			const path = "/oid4vci/credential"
			rec := s.post(t, path, "application/json", body)
			if mode == "optional" {
				if rec.Code != 200 {
					t.Errorf("plaintext at optional issuer gave HTTP %d", rec.Code)
				}
				return
			}
			requireEncryptionError(t, rec)
			key := s.issuerKey(t)
			rec = s.post(t, path, "application/jwt", seal(t, key, body))
			if mode == "request" {
				if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/json" {
					t.Error("request-only mode needs to allow a JSON reply")
				}
				return
			}
			requireEncryptionError(t, rec)
			// The original challenge survives both refused requests.
			withReply := strings.TrimSuffix(body, "}") + `,"credential_response_encryption":` + s.walletEncryption(t, nil) + "}"
			got := s.post(t, path, "application/jwt", seal(t, key, withReply))
			if got.Code != 200 || s.opened(t, got)["credentials"] == nil {
				t.Fatalf("protected retry gave HTTP %d", got.Code)
			}
		})
	}
}

func TestIssuerEncryptionPolicyAlsoCoversPendingAndApproved(t *testing.T) {
	s := newSealingWallet(t)
	s.rotate(t)
	ctx := t.Context()
	if _, err := s.f.pool.Exec(ctx, "UPDATE core.credential_configurations SET deferred=true WHERE org_id=$1", s.f.orgID); err != nil {
		t.Fatal(err)
	}
	first := s.post(t, "/oid4vci/credential", "application/json", s.body(t, ""))
	var reply map[string]any
	if first.Code != 202 || json.Unmarshal(first.Body.Bytes(), &reply) != nil || reply["transaction_id"] == nil {
		t.Fatalf("expected pending request, got HTTP %d", first.Code)
	}
	s.requireMode(t, "both")
	id := mustJSONString(t, reply["transaction_id"].(string))
	const path = "/oid4vci/deferred_credential"
	for _, want := range []int{202, 200} {
		body := `{"transaction_id":` + id + "}"
		key := s.issuerKey(t)
		requireEncryptionError(t, s.post(t, path, "application/json", body))
		requireEncryptionError(t, s.post(t, path, "application/jwt", seal(t, key, body)))
		protected := `{"transaction_id":` + id + `,"credential_response_encryption":` + s.walletEncryption(t, nil) + "}"
		rec := s.post(t, path, "application/jwt", seal(t, key, protected))
		if rec.Code != want {
			t.Fatalf("got HTTP %d want %d", rec.Code, want)
		}
		opened := s.opened(t, rec)
		if want == 200 {
			if opened["credentials"] == nil {
				t.Error("missing approved credential")
			}
			continue
		}
		if opened["transaction_id"] != reply["transaction_id"] {
			t.Fatal("pending request changed")
		}
		rows, err := store.PendingCredentialRequests(ctx, s.f.pool, s.f.orgID)
		if err != nil || len(rows) != 1 {
			t.Fatalf("expected one pending request, got %d", len(rows))
		}
		if err := store.DecideCredentialRequest(ctx, s.f.pool, s.f.orgID, rows[0].ID, true); err != nil {
			t.Fatal(err)
		}
		s.rotate(t)
	}
}

func TestIssuerEncryptionPolicyRecheckedAfterWaiting(t *testing.T) {
	s := newSealingWallet(t)
	s.rotate(t)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	nonce, err := store.NewCredentialNonce(ctx, s.f.pool, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	proof := s.wa.proof(t, s.f.srv.cfg.Issuer, nonce)
	body := `{"credential_configuration_id":"IdentityCredential","proofs":{"jwt":[` + mustJSONString(t, proof) + `]}}`
	lock, err := s.f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Rollback(context.Background()) }()
	var pid int
	if err := lock.QueryRow(ctx, "SELECT pg_backend_pid() FROM core.credential_nonces WHERE nonce_hash=$1 FOR UPDATE", store.HashToken(nonce)).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/oid4vci/credential", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+s.token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.f.srv.Routes().ServeHTTP(rec, req)
		if rec.Code != 400 || !strings.Contains(rec.Body.String(), "invalid_encryption_parameters") {
			done <- fmt.Errorf("after policy change, got HTTP %d", rec.Code)
			return
		}
		done <- nil
	}()
	waitForDeviceLock(t, ctx, lock, pid, done)
	if _, err := lock.Exec(ctx, "UPDATE core.instances SET credential_encryption='both' WHERE id=$1", s.f.srv.instanceID); err != nil {
		t.Fatal(err)
	}
	if err := lock.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	withReply := strings.TrimSuffix(body, "}") + `,"credential_response_encryption":` + s.walletEncryption(t, nil) + "}"
	got := s.post(t, "/oid4vci/credential", "application/jwt", seal(t, s.issuerKey(t), withReply))
	if got.Code != 200 || s.opened(t, got)["credentials"] == nil {
		t.Fatalf("protected retry after the change gave HTTP %d", got.Code)
	}
}

func TestIssuerEncryptionPolicyMissingKeyDoesNotAdvertiseOptional(t *testing.T) {
	s := newSealingWallet(t)
	s.requireMode(t, "both")
	rec := httptest.NewRecorder()
	s.f.srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/openid-credential-issuer", nil))
	if rec.Code != 500 || strings.Contains(rec.Body.String(), "credential_configurations_supported") {
		t.Errorf("unusable encryption policy published metadata, HTTP %d", rec.Code)
	}
	requireEncryptionError(t, s.post(t, "/oid4vci/credential", "application/json", s.body(t, "")))
}
