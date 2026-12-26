package store

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/tokens"
)

// TestUserinfoStandingAndPersonEquivalence verifies that the unified
// single-statement UserinfoStandingAndPerson query matches TokenStandingOf +
// UserinfoPersonOf identically across every revocation, expiry, offline-grant,
// status, org-suspension, cross-org, FAPI-profile, and non-person-subject case.
func TestUserinfoStandingAndPersonEquivalence(t *testing.T) {
	dsn := os.Getenv("SIGNARI_TEST_DSN")
	if dsn == "" {
		t.Skip("SIGNARI_TEST_DSN not set")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)

	var instID, org1ID, org2ID, userID, inactiveUserID string
	if err := tx.QueryRow(ctx, `
		INSERT INTO core.instances (issuer, display_name)
		VALUES ('https://ui-standing-probe.invalid', 'probe')
		RETURNING id::text`).Scan(&instID); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, `
		INSERT INTO core.organizations (instance_id, slug, display_name)
		VALUES ($1::uuid, 'ui-probe-1', 'probe 1') RETURNING id::text`, instID).Scan(&org1ID); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, `
		INSERT INTO core.organizations (instance_id, slug, display_name)
		VALUES ($1::uuid, 'ui-probe-2', 'probe 2') RETURNING id::text`, instID).Scan(&org2ID); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, `
		INSERT INTO core.users (org_id, user_handle, email, username, display_name, email_verified_at)
		VALUES ($1::uuid,
		        sha256(convert_to(gen_random_uuid()::text, 'UTF8')) || sha256(convert_to(gen_random_uuid()::text, 'UTF8')),
		        'active@ui-probe.invalid', 'activeuser', 'Active User', now())
		RETURNING id::text`, org1ID).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, `
		INSERT INTO core.users (org_id, user_handle, email, status)
		VALUES ($1::uuid,
		        sha256(convert_to(gen_random_uuid()::text, 'UTF8')) || sha256(convert_to(gen_random_uuid()::text, 'UTF8')),
		        'inactive@ui-probe.invalid', 'deactivated')
		RETURNING id::text`, org1ID).Scan(&inactiveUserID); err != nil {
		t.Fatal(err)
	}

	const (
		client1     = "ui-probe-client-1"
		client2     = "ui-probe-client-org2"
		clientFAPI  = "ui-probe-client-fapi"
		clientOff   = "ui-probe-client-disabled"
		goneGrantID = "6f1c9a52-0d3b-4c8e-9a71-2b5e8d4f0c14"
		goneUserID  = "9f1c9a52-0d3b-4c8e-9a71-2b5e8d4f0c99"
	)
	if _, err := tx.Exec(ctx, `
		INSERT INTO core.clients (client_id, org_id, display_name, client_type, roles_claim, userinfo_signed_response_alg)
		VALUES ($1, $2::uuid, 'c1', 'public', 'app_roles', 'RS256')`, client1, org1ID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO core.clients (client_id, org_id, display_name, client_type)
		VALUES ($1, $2::uuid, 'c2', 'public')`, client2, org2ID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO core.clients (client_id, org_id, display_name, client_type, security_profile)
		VALUES ($1, $2::uuid, 'cfapi', 'public', 'fapi2')`, clientFAPI, org1ID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO core.clients (client_id, org_id, display_name, client_type, enabled)
		VALUES ($1, $2::uuid, 'coff', 'public', false)`, clientOff, org1ID); err != nil {
		t.Fatal(err)
	}

	mkSession := func(sid, uid, until string) string {
		t.Helper()
		if _, err := tx.Exec(ctx, `
			INSERT INTO core.sessions (sid, cookie_hash, org_id, user_id, acr, amr, auth_time, not_after)
			VALUES ($1, decode(md5($1), 'hex'), $2::uuid, $3::uuid, '1', ARRAY['pwd'], now(), now() + $4::interval)`,
			sid, org1ID, uid, until); err != nil {
			t.Fatal(err)
		}
		return sid
	}
	mkFamily := func(sid, revokedAgo, offline string) string {
		t.Helper()
		var id string
		if err := tx.QueryRow(ctx, `
			INSERT INTO core.refresh_token_families (org_id, client_id, user_id, sid, revoked_at, offline_not_after)
			VALUES ($1::uuid, $2, $3::uuid, $4,
			        CASE WHEN $5 = '' THEN NULL ELSE now() - $5::interval END,
			        CASE WHEN $6 = '' THEN NULL ELSE now() + $6::interval END)
			RETURNING id::text`, org1ID, client1, userID, sid, revokedAgo, offline).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}

	liveSID := mkSession("ui-live", userID, "1 hour")
	endedSID := mkSession("ui-ended", userID, "-1 hour")
	offlineSID := mkSession("ui-offline", userID, "-1 hour")
	otherUserSID := mkSession("ui-other-user", inactiveUserID, "1 hour")

	onlineFamily := mkFamily(liveSID, "", "")
	onlineFamilyEndedSess := mkFamily(endedSID, "", "")
	revokedFamily := mkFamily(liveSID, "1 minute", "")
	offlineLiveFamily := mkFamily(offlineSID, "", "1 hour")
	offlineExpiredFamily := mkFamily(offlineSID, "", "-1 hour")

	if _, err := tx.Exec(ctx, `INSERT INTO core.revoked_jtis (jti, client_id, expires_at)
		VALUES ('ui-revoked-jti', $1, now() + interval '1 hour')`, client1); err != nil {
		t.Fatal(err)
	}

	check := func(name string, c *tokens.AccessTokenClaims) {
		t.Helper()
		wantSt, wantStErr := TokenStandingOf(ctx, tx, c)
		// UserinfoPersonOf casts $1::uuid directly, which aborts a Postgres
		// transaction on non-UUID subjects; wrap it in a savepoint so tx stays
		// usable for the unified query check below.
		if _, err := tx.Exec(ctx, "SAVEPOINT sp_uip"); err != nil {
			t.Fatal(err)
		}
		wantP, wantPErr := UserinfoPersonOf(ctx, tx, c.Subject, c.ClientID)
		if wantPErr != nil {
			_, _ = tx.Exec(ctx, "ROLLBACK TO SAVEPOINT sp_uip")
		}
		_, _ = tx.Exec(ctx, "RELEASE SAVEPOINT sp_uip")
		gotSt, gotP, gotFound, gotErr := UserinfoStandingAndPerson(ctx, tx, c)
		if (gotErr != nil) != (wantStErr != nil) {
			t.Fatalf("%s: err mismatch got=%v want=%v", name, gotErr, wantStErr)
		}
		if gotErr != nil {
			return
		}
		if gotSt != wantSt {
			t.Errorf("%s: standing mismatch got=%+v want=%+v", name, gotSt, wantSt)
		}
		wantFound := wantPErr == nil
		if gotFound != wantFound {
			t.Errorf("%s: person found mismatch got=%v want=%v (wantPErr=%v)", name, gotFound, wantFound, wantPErr)
		}
		if wantFound {
			if gotP.Email != wantP.Email || gotP.Username != wantP.Username || gotP.Name != wantP.Name ||
				gotP.EmailVerified != wantP.EmailVerified || !gotP.UpdatedAt.Equal(wantP.UpdatedAt) ||
				gotP.OrgID != wantP.OrgID || gotP.ClientOfOrg != wantP.ClientOfOrg ||
				gotP.RolesClaim != wantP.RolesClaim || gotP.HasMappers != wantP.HasMappers ||
				gotP.HasProvider != wantP.HasProvider || gotP.AsJWT != wantP.AsJWT {
				t.Errorf("%s: person mismatch:\ngot:  %+v\nwant: %+v", name, gotP, wantP)
			}
		}

		// Also verify batch path produces identical answer.
		var b pgx.Batch
		read := QueueUserinfoStandingAndPerson(&b, c)
		if err := tx.SendBatch(ctx, &b).Close(); err != nil {
			t.Fatalf("%s batch close: %v", name, err)
		}
		bSt, bP, bFound, bErr := read()
		if bErr != nil || bSt != gotSt || bFound != gotFound || bP.OrgID != gotP.OrgID || bP.RolesClaim != gotP.RolesClaim {
			t.Errorf("%s batch mismatch: st=%+v found=%v err=%v", name, bSt, bFound, bErr)
		}
	}

	cases := []struct {
		name string
		c    tokens.AccessTokenClaims
	}{
		{"live_no_grant", tokens.AccessTokenClaims{JTI: "j1", SessionID: liveSID, ClientID: client1, Subject: userID}},
		{"live_online_grant", tokens.AccessTokenClaims{JTI: "j1", GrantID: onlineFamily, SessionID: liveSID, ClientID: client1, Subject: userID}},
		{"ended_session_online_grant_null_offline", tokens.AccessTokenClaims{JTI: "j1", GrantID: onlineFamilyEndedSess, SessionID: endedSID, ClientID: client1, Subject: userID}},
		{"revoked_grant", tokens.AccessTokenClaims{JTI: "j1", GrantID: revokedFamily, SessionID: liveSID, ClientID: client1, Subject: userID}},
		{"gone_grant", tokens.AccessTokenClaims{JTI: "j1", GrantID: goneGrantID, SessionID: liveSID, ClientID: client1, Subject: userID}},
		{"revoked_jti", tokens.AccessTokenClaims{JTI: "ui-revoked-jti", SessionID: liveSID, ClientID: client1, Subject: userID}},
		{"ended_session", tokens.AccessTokenClaims{JTI: "j1", SessionID: endedSID, ClientID: client1, Subject: userID}},
		{"gone_session", tokens.AccessTokenClaims{JTI: "j1", SessionID: "no-such-sid", ClientID: client1, Subject: userID}},
		{"offline_grant_keeps_ended_session", tokens.AccessTokenClaims{JTI: "j1", GrantID: offlineLiveFamily, SessionID: offlineSID, ClientID: client1, Subject: userID}},
		{"offline_grant_expired", tokens.AccessTokenClaims{JTI: "j1", GrantID: offlineExpiredFamily, SessionID: offlineSID, ClientID: client1, Subject: userID}},
		{"session_of_disabled_other_user", tokens.AccessTokenClaims{JTI: "j1", SessionID: otherUserSID, ClientID: client1, Subject: userID}},
		{"disabled_user", tokens.AccessTokenClaims{JTI: "j1", SessionID: liveSID, ClientID: client1, Subject: inactiveUserID}},
		{"deleted_user_null_updated_at", tokens.AccessTokenClaims{JTI: "j1", SessionID: liveSID, ClientID: client1, Subject: goneUserID}},
		{"disabled_client", tokens.AccessTokenClaims{JTI: "j1", SessionID: liveSID, ClientID: clientOff, Subject: userID}},
		{"fapi_profile_client", tokens.AccessTokenClaims{JTI: "j1", SessionID: liveSID, ClientID: clientFAPI, Subject: userID}},
		{"cross_org_client", tokens.AccessTokenClaims{JTI: "j1", SessionID: liveSID, ClientID: client2, Subject: userID}},
		{"non_uuid_client_subject", tokens.AccessTokenClaims{JTI: "j1", ClientID: client1, Subject: client1}},
	}
	for _, tc := range cases {
		check(tc.name, &tc.c)
	}

	// Suspend org1 and re-check both same-org and cross-org cases.
	if _, err := tx.Exec(ctx, `UPDATE core.organizations SET status = 'suspended' WHERE id = $1::uuid`, org1ID); err != nil {
		t.Fatal(err)
	}
	check("suspended_same_org", &tokens.AccessTokenClaims{JTI: "j1", SessionID: liveSID, ClientID: client1, Subject: userID})
	check("suspended_user_org_active_client_org", &tokens.AccessTokenClaims{JTI: "j1", SessionID: liveSID, ClientID: client2, Subject: userID})

	// Fail-closed error cases: empty JTI and invalid GrantID UUID.
	if st, _, found, err := UserinfoStandingAndPerson(ctx, tx, &tokens.AccessTokenClaims{ClientID: client1, Subject: userID}); err == nil || st.Live() || found {
		t.Errorf("empty jti: st=%+v found=%v err=%v", st, found, err)
	}
	if _, err := tx.Exec(ctx, "SAVEPOINT sp_bad_grant"); err != nil {
		t.Fatal(err)
	}
	if st, _, found, err := UserinfoStandingAndPerson(ctx, tx, &tokens.AccessTokenClaims{JTI: "j1", GrantID: "not-a-uuid", ClientID: client1, Subject: userID}); err == nil || st.Live() || found {
		t.Errorf("bad grant uuid: st=%+v found=%v err=%v", st, found, err)
	}
	_, _ = tx.Exec(ctx, "ROLLBACK TO SAVEPOINT sp_bad_grant")
	_, _ = tx.Exec(ctx, "RELEASE SAVEPOINT sp_bad_grant")
}
