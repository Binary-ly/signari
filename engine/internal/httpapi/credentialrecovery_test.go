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

	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/store"
)

func TestWalletDeliveryRetryAfterSigningFailure(t *testing.T) {
	s := newSealingWallet(t)
	s.rotate(t)
	set := s.f.srv.cfg.Keys
	original, err := set.Active(keys.ES256)
	if err != nil {
		t.Fatal(err)
	}
	signer := &transientSigner{Signer: original.Signer(), failAt: 1}
	if err := set.Replace(unavailableSigningKey{original, signer}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = set.Replace(original) }()
	body := seal(t, s.issuerKey(t), s.body(t, s.walletEncryption(t, nil)))
	post := func() *httptest.ResponseRecorder {
		return s.post(t, "/oid4vci/credential", "application/jwt", body)
	}
	if first := post(); first.Code != 500 || !strings.Contains(first.Body.String(), "server_error") || signer.calls.Load() != 1 {
		t.Fatalf("unexpected signer failure result, HTTP %d", first.Code)
	}
	count := func(want int) {
		t.Helper()
		var n int
		if err := s.f.pool.QueryRow(t.Context(), "SELECT count(*) FROM core.credential_notifications WHERE user_id=$1", s.f.userID).Scan(&n); err != nil || n != want {
			t.Fatalf("notifications=%d want %d err=%v", n, want, err)
		}
	}
	count(0)
	s.rotate(t)
	retry := post()
	if retry.Code != 200 {
		t.Fatalf("same sealed request after rollback and one rotation gave HTTP %d", retry.Code)
	}
	if s.opened(t, retry)["credentials"] == nil {
		t.Fatal("credential missing")
	}
	if rec := post(); rec.Code != 400 || !strings.Contains(rec.Body.String(), "invalid_nonce") {
		t.Fatalf("repeated successful request gave HTTP %d", rec.Code)
	}
	count(1)
}

func TestWalletDeliveryRechecksExpiryAfterLock(t *testing.T) {
	s := newSealingWallet(t)
	s.rotate(t)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	nonce, err := store.NewCredentialNonce(ctx, s.f.pool, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	proof := s.wa.proof(t, s.f.srv.cfg.Issuer, nonce)
	raw := `{"credential_configuration_id":"IdentityCredential","proofs":{"jwt":[` + mustJSONString(t, proof) + `]}}`
	body := seal(t, s.issuerKey(t), raw)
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
		req.Header.Set("Content-Type", "application/jwt")
		rec := httptest.NewRecorder()
		s.f.srv.Routes().ServeHTTP(rec, req)
		if rec.Code != 400 || !strings.Contains(rec.Body.String(), "invalid_nonce") {
			done <- fmt.Errorf("expired challenge after lock gave HTTP %d", rec.Code)
			return
		}
		done <- nil
	}()
	waitForDeviceLock(t, ctx, lock, pid, done)
	if _, err := lock.Exec(ctx, "UPDATE core.credential_nonces SET expires_at=clock_timestamp() WHERE nonce_hash=$1", store.HashToken(nonce)); err != nil {
		t.Fatal(err)
	}
	if err := lock.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func TestWalletDeliveryConcurrentRotations(t *testing.T) {
	s := newSealingWallet(t)
	s.rotate(t)
	before := s.issuerKey(t)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	first, err := s.f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Rollback(context.Background()) }()
	var pid int
	if err := first.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
		t.Fatal(err)
	}
	srv := s.f.srv
	middle, err := keys.RotateEncryptionKey(ctx, first, srv.instanceID, srv.root, "test")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- pgx.BeginFunc(ctx, s.f.pool, func(tx pgx.Tx) error {
			_, err := keys.RotateEncryptionKey(ctx, tx, srv.instanceID, srv.root, "test")
			return err
		})
	}()
	waitForDeviceLock(t, ctx, first, pid, done)
	if err := first.Commit(ctx); err != nil {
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
	current := s.issuerKey(t)
	if current.KeyID == middle.KID() || current.KeyID == before.KeyID {
		t.Fatal("second rotation did not publish a new key")
	}
	var active, previous int
	if err := s.f.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE state='active'),count(*) FILTER (WHERE state='passive')
		FROM core.signing_keys WHERE instance_id=$1 AND purpose='encryption'`, srv.instanceID).Scan(&active, &previous); err != nil || active != 1 || previous != 1 {
		t.Fatalf("active=%d previous=%d err=%v", active, previous, err)
	}
}

func TestWalletDeliveryRespectsMediaAndExplicitPreferences(t *testing.T) {
	s := newSealingWallet(t)
	s.rotate(t)
	for _, path := range []string{"/oid4vci/credential", "/oid4vci/deferred_credential"} {
		body := s.body(t, "")
		if strings.Contains(path, "deferred") {
			body = `{"transaction_id":"test"}`
		}
		for _, media := range []string{"", "text/plain", "application/json; invalid"} {
			r := s.post(t, path, media, body)
			if r.Code != 400 || !strings.Contains(r.Body.String(), "invalid_credential_request") {
				t.Errorf("%s type %q gave HTTP %d without invalid_credential_request", path, media, r.Code)
			}
		}
		withNull := strings.TrimSuffix(body, "}") + `,"credential_response_encryption":null}`
		r := s.post(t, path, "application/jwt", seal(t, s.issuerKey(t), withNull))
		var reply map[string]any
		if r.Code != 400 || json.Unmarshal(r.Body.Bytes(), &reply) != nil || reply["error"] != "invalid_encryption_parameters" {
			t.Errorf("%s accepted an invalid encryption preference or returned the wrong error, HTTP %d", path, r.Code)
		}
		if path == "/oid4vci/credential" {
			if r := s.post(t, path, "application/json; charset=utf-8", body); r.Code != 200 {
				t.Errorf("valid retry with charset returned HTTP %d", r.Code)
			}
		}
	}
}

func TestWalletDeliveryBatchRollbackAndRetry(t *testing.T) {
	s := newSealingWallet(t)
	s.rotate(t)
	set := s.f.srv.cfg.Keys
	original, err := set.Active(keys.ES256)
	if err != nil {
		t.Fatal(err)
	}
	signer := &transientSigner{Signer: original.Signer(), failAt: 2}
	if err := set.Replace(unavailableSigningKey{original, signer}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = set.Replace(original) }()
	ctx := t.Context()
	if _, err := s.f.pool.Exec(ctx, "UPDATE core.credential_configurations SET revocable=true WHERE org_id=$1", s.f.orgID); err != nil {
		t.Fatal(err)
	}
	var proofs []string
	for range 2 {
		nonce, err := store.NewCredentialNonce(ctx, s.f.pool, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		proofs = append(proofs, newWallet(t).proof(t, s.f.srv.cfg.Issuer, nonce))
	}
	encoded, err := json.Marshal(proofs)
	if err != nil {
		t.Fatal(err)
	}
	body := seal(t, s.issuerKey(t), `{"credential_configuration_id":"IdentityCredential","proofs":{"jwt":`+string(encoded)+
		`},"credential_response_encryption":`+s.walletEncryption(t, nil)+`}`)
	for i, want := range []int{500, 200, 400} {
		rec := s.post(t, "/oid4vci/credential", "application/jwt", body)
		if rec.Code != want {
			t.Fatalf("batch result %d gave HTTP %d want %d", i, rec.Code, want)
		}
		if i == 1 {
			list, _ := s.opened(t, rec)["credentials"].([]any)
			if len(list) != 2 {
				t.Fatalf("got %d credentials, want both", len(list))
			}
		}
		var issued, notices int
		if err := s.f.pool.QueryRow(ctx, `SELECT
		  (SELECT count(*) FROM core.issued_credentials WHERE user_id=$1),
		  (SELECT count(*) FROM core.credential_notifications WHERE user_id=$1)`, s.f.userID).Scan(&issued, &notices); err != nil {
			t.Fatal(err)
		}
		if (i == 0 && (issued != 0 || notices != 0)) || (i > 0 && (issued != 2 || notices != 1)) {
			t.Fatalf("after batch result %d got %d records and %d notifications", i, issued, notices)
		}
	}
}

func TestWalletDeliveryOneWinnerUnderContention(t *testing.T) {
	for _, deferred := range []bool{false, true} {
		t.Run(fmt.Sprintf("deferred=%t", deferred), func(t *testing.T) {
			s := newSealingWallet(t)
			s.rotate(t)
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			if _, err := s.f.pool.Exec(ctx, "UPDATE core.credential_configurations SET deferred=$2 WHERE org_id=$1", s.f.orgID, deferred); err != nil {
				t.Fatal(err)
			}
			body := seal(t, s.issuerKey(t), s.body(t, s.walletEncryption(t, nil)))
			routes := s.f.srv.Routes()
			const workers = 6
			results := make(chan *httptest.ResponseRecorder, workers)
			for range workers {
				go func() {
					req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/oid4vci/credential", strings.NewReader(body))
					req.Header.Set("Authorization", "Bearer "+s.token)
					req.Header.Set("Content-Type", "application/jwt")
					rec := httptest.NewRecorder()
					routes.ServeHTTP(rec, req)
					results <- rec
				}()
			}
			var successes int
			for range workers {
				select {
				case rec := <-results:
					if rec.Code == 400 && strings.Contains(rec.Body.String(), "invalid_nonce") {
						continue
					}
					if (deferred && rec.Code != 202) || (!deferred && rec.Code != 200) {
						t.Fatalf("unexpected HTTP %d", rec.Code)
					}
					out := s.opened(t, rec)
					if (deferred && out["transaction_id"] == nil) || (!deferred && out["credentials"] == nil) {
						t.Fatal("incorrect success payload")
					}
					successes++
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			var count int
			err := s.f.pool.QueryRow(ctx, `SELECT
			    (SELECT count(*) FROM core.credential_requests WHERE user_id=$1)+
			    (SELECT count(*) FROM core.credential_notifications WHERE user_id=$1)`, s.f.userID).Scan(&count)
			if err != nil || count != 1 || successes != 1 {
				t.Fatalf("issued or parked %d times, successes=%d err=%v", count, successes, err)
			}
		})
	}
}
