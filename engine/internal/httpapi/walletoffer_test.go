package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/oid4vci"
	"signari.dev/engine/internal/store"
)

func TestWalletOfferRetriesAfterSigningFailure(t *testing.T) {
	f := newTokenFixture(t)
	f.allowPreAuthGrant(t)
	code := f.preAuth(t, "", time.Minute)
	original := f.srv.cfg.Keys.Keys()[0]
	signer := &transientSigner{Signer: original.Signer(), failAt: 1}
	if err := f.srv.cfg.Keys.Replace(unavailableSigningKey{original, signer}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.srv.cfg.Keys.Replace(original) }()
	status, out := f.post(t, preAuthForm(code, ""))
	if status != 500 || out["error"] != "server_error" || out["access_token"] != nil || signer.calls.Load() != 1 {
		t.Fatalf("signing failure returned HTTP %d", status)
	}
	var ready bool
	if err := f.pool.QueryRow(t.Context(), `SELECT redeemed_at IS NULL AND access_token_jti IS NULL FROM core.preauthorized_codes WHERE code_hash=$1`, store.HashToken(code)).Scan(&ready); err != nil || !ready {
		t.Errorf("failed signing spent the offer: ready=%t, err=%v", ready, err)
	}
	if status, out = f.post(t, preAuthForm(code, "")); status != 200 || out["access_token"] == nil {
		t.Errorf("retry returned HTTP %d", status)
	}
	if status, out = f.post(t, preAuthForm(code, "")); status != 400 || out["error"] != "invalid_grant" {
		t.Errorf("replay returned HTTP %d", status)
	}
}

func TestWalletOfferRechecksAfterLock(t *testing.T) {
	for _, change := range []string{"expiry", "attempt limit", "holder deactivated", "wallet disabled", "grant withdrawn", "unchanged"} {
		t.Run(change, func(t *testing.T) {
			f := newTokenFixture(t)
			f.allowPreAuthGrant(t)
			code := f.preAuth(t, "654321", time.Minute)
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			tx, err := f.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(context.Background()) }()
			var pid int
			if err := tx.QueryRow(ctx, "SELECT pg_backend_pid() FROM core.preauthorized_codes WHERE code_hash=$1 FOR UPDATE", store.HashToken(code)).Scan(&pid); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/oauth2/token", strings.NewReader(preAuthForm(code, "654321").Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				rec := httptest.NewRecorder()
				f.srv.Routes().ServeHTTP(rec, req)
				var body map[string]any
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
					done <- err
					return
				}
				issued := rec.Code == 200 && body["access_token"] != nil
				refused := rec.Code == 400 && body["error"] == "invalid_grant" && body["access_token"] == nil
				if (change == "unchanged" && issued) || (change != "unchanged" && refused) {
					done <- nil
					return
				}
				done <- fmt.Errorf("collection after %s returned HTTP %d", change, rec.Code)
			}()
			waitForDeviceLock(t, ctx, tx, pid, done)
			switch change {
			case "expiry":
				_, err = tx.Exec(ctx, `UPDATE core.preauthorized_codes SET expires_at=clock_timestamp() WHERE code_hash=$1`, store.HashToken(code))
			case "holder deactivated":
				_, err = tx.Exec(ctx, `UPDATE core.users SET status='deactivated' WHERE id=$1`, f.userID)
			case "wallet disabled":
				_, err = tx.Exec(ctx, `UPDATE core.clients SET enabled=false WHERE client_id=$1`, f.clientID)
			case "grant withdrawn":
				_, err = tx.Exec(ctx, `UPDATE core.clients SET grant_types=array_remove(grant_types,$2) WHERE client_id=$1`, f.clientID, oid4vci.GrantType)
			case "attempt limit":
				_, err = tx.Exec(ctx, `UPDATE core.preauthorized_codes SET tx_attempts=$2 WHERE code_hash=$1`, store.HashToken(code), oid4vci.MaxTxCodeAttempts)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(ctx); err != nil {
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
			var minted bool
			if err := f.pool.QueryRow(ctx, `SELECT access_token_jti IS NOT NULL FROM core.preauthorized_codes WHERE code_hash=$1`, store.HashToken(code)).Scan(&minted); err != nil || minted != (change == "unchanged") {
				t.Errorf("token recorded=%t, err=%v", minted, err)
			}
		})
	}
}

func makeSignInOffer(t *testing.T, c *credentialFlow, config string) *oid4vci.Offer {
	t.Helper()
	offer, err := store.MintCredentialOffer(t.Context(), c.f.pool, c.f.orgID, store.OfferSpec{UserID: c.f.userID, ClientID: c.f.clientID, CredentialIssuer: c.f.srv.cfg.Issuer, ConfigIDs: []string{config}, TTL: time.Minute, AuthorizationCode: true})
	if err != nil {
		t.Fatal(err)
	}
	return offer.Offer
}

func TestWalletOfferSignInRejectsALateClaim(t *testing.T) {
	c := newCredentialFlow(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	offer := makeSignInOffer(t, c, "ClosedCredential")
	ask := store.CredentialAsk{OrgID: c.f.orgID, UserID: c.f.userID, ClientID: c.f.clientID, IssuerState: offer.Grants.AuthorizationCode.IssuerState, Configurations: offer.ConfigurationIDs}
	lock, err := c.f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Rollback(context.Background()) }()
	var pid int
	if err := lock.QueryRow(ctx, `SELECT pg_backend_pid() FROM core.preauthorized_codes WHERE org_id=$1 FOR UPDATE`, ask.OrgID).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		tx, err := c.f.pool.Begin(ctx)
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		spent, err := store.SpendCredentialOffer(ctx, tx, ask)
		if err == nil && spent {
			err = fmt.Errorf("a sign-in offer expiring while the issuer waited was spent")
		}
		done <- err
	}()
	waitForDeviceLock(t, ctx, lock, pid, done)
	if _, err := lock.Exec(ctx, `UPDATE core.preauthorized_codes SET expires_at=clock_timestamp() WHERE org_id=$1`, ask.OrgID); err != nil {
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

func TestWalletOfferRechecksWalletPermissionBeforeSpending(t *testing.T) {
	c := newCredentialFlow(t)
	ctx := t.Context()
	offer := makeSignInOffer(t, c, "ClosedCredential")
	ask := store.CredentialAsk{OrgID: c.f.orgID, UserID: c.f.userID, ClientID: c.f.clientID,
		IssuerState: offer.Grants.AuthorizationCode.IssuerState, Configurations: offer.ConfigurationIDs}
	if ok, err := store.CredentialOpenTo(ctx, c.f.pool, ask); err != nil || !ok {
		t.Fatal("initial offer was unavailable")
	}
	tx, err := c.f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := store.SetClientDetailTypes(ctx, tx, ask.ClientID, nil); err != nil {
		t.Fatal(err)
	}
	if ok, err := store.SpendCredentialOffer(ctx, tx, ask); err != nil || ok {
		t.Fatalf("spent with permission withdrawn=%t err=%v", ok, err)
	}
	if err := store.AllowClientDetailType(ctx, tx, ask.ClientID, "openid_credential"); err != nil {
		t.Fatal(err)
	}
	if ok, err := store.SpendCredentialOffer(ctx, tx, ask); err != nil || !ok {
		t.Fatalf("spent with permission restored=%t err=%v", ok, err)
	}
}

func TestWalletOfferReferenceEndsWithTheOffer(t *testing.T) {
	for _, config := range []string{"OpenCredential", "ClosedCredential"} {
		t.Run(config, func(t *testing.T) {
			c := newCredentialFlow(t)
			ctx := t.Context()
			root, err := keys.NewRootKey("test", make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			offer := makeSignInOffer(t, c, config)
			raw, err := json.Marshal(offer)
			if err != nil {
				t.Fatal(err)
			}
			handle, err := store.PublishCredentialOffer(ctx, c.f.pool, root, c.f.orgID, raw, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			read := func(want bool) {
				t.Helper()
				got, err := store.CredentialOfferByHandle(ctx, c.f.pool, root, handle, c.f.srv.instanceID)
				if err != nil || (got != nil) != want {
					t.Errorf("reference available=%t want %t, err=%v", got != nil, want, err)
				}
			}
			state := offer.Grants.AuthorizationCode.IssuerState
			q := c.request(detailsFor(config), state)
			if config == "ClosedCredential" {
				wider := c.authorize(c.request(detailsFor(config, "OpenCredential"), state))
				if !strings.Contains(wider.Header().Get("Location"), "error=access_denied") {
					t.Fatal("an unrelated open credential widened an invitation")
				}
			}
			read(true)
			page := c.authorize(q)
			parked := consentAuthz.FindStringSubmatch(page.Body.String())
			if len(parked) != 2 {
				t.Fatal("missing consent page")
			}
			denied := c.b.post("/consent", page, url.Values{"authz": {html.UnescapeString(parked[1])}, "client_id": {c.f.clientID}, "decision": {"deny"}})
			if !strings.Contains(denied.Header().Get("Location"), "error=access_denied") {
				t.Fatal("denial missing")
			}
			read(true)
			accepted := c.approve(q, c.authorize(q))
			if !strings.Contains(accepted.Header().Get("Location"), "code=") {
				t.Fatal("retry after refusal gave no code")
			}
			read(false)
			if next := c.authorize(q); !strings.Contains(next.Header().Get("Location"), "error=access_denied") {
				t.Errorf("spent sign-in offer accepted again, HTTP %d", next.Code)
			}
			if config == "OpenCredential" && c.authorize(c.request(detailsFor(config), "")).Code != 200 {
				t.Error("normal offer-free sign-in stopped working")
			}
		})
	}
}

func TestWalletOfferLinkExpiresAtTheAttemptLimit(t *testing.T) {
	f := newTokenFixture(t)
	f.allowPreAuthGrant(t)
	ctx := t.Context()
	root, err := keys.NewRootKey("test", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	code := f.preAuth(t, "258963", time.Minute)
	offer, err := oid4vci.BuildOffer(f.srv.cfg.Issuer, []string{"TestCredential"}, code,
		&oid4vci.TxCode{InputMode: oid4vci.InputNumeric, Length: 6})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(offer)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := store.PublishCredentialOffer(ctx, f.pool, root, f.orgID, raw, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= oid4vci.MaxTxCodeAttempts; i++ {
		if status, out := f.post(t, preAuthForm(code, "111111")); status != 400 || out["error"] != "invalid_grant" {
			t.Fatalf("attempt %d returned HTTP %d", i, status)
		}
		got, err := store.CredentialOfferByHandle(ctx, f.pool, root, handle, f.srv.instanceID)
		if err != nil || (got != nil) != (i < oid4vci.MaxTxCodeAttempts) {
			t.Fatalf("reference available after attempt %d: %t, err=%v", i, got != nil, err)
		}
	}
}
