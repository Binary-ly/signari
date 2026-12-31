package store

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"signari.dev/engine/internal/oid4vci"
)

// OID4VCI credential configurations and c_nonce values.

// ErrNonceUnknown means the c_nonce was never issued, has expired, or was used.
var ErrNonceUnknown = errors.New("this c_nonce is not valid")

const credentialConfigSelect = `SELECT config_id, format, vct, always_claims, selective_claims,
		       COALESCE(EXTRACT(EPOCH FROM lifetime), 0)::bigint,
		       COALESCE(display_name, ''), require_key_attestation, deferred, wallet_initiated, revocable
		FROM core.credential_configurations`

func scanConfiguration(row pgx.Row) (oid4vci.Configuration, error) {
	var c oid4vci.Configuration
	var seconds int64
	if err := row.Scan(&c.ID, &c.Format, &c.VCT, &c.AlwaysClaims,
		&c.SelectiveClaims, &seconds, &c.DisplayName, &c.RequireKeyAttestation, &c.Deferred,
		&c.WalletInitiated, &c.Revocable); err != nil {
		return c, err
	}
	c.Lifetime = time.Duration(seconds) * time.Second
	return c, nil
}

// CredentialForIssuance keeps the checked terms stable until issuance commits.
func CredentialForIssuance(ctx context.Context, tx pgx.Tx, orgID, id string) (oid4vci.Configuration, error) {
	return scanConfiguration(tx.QueryRow(ctx, credentialConfigSelect+
		` WHERE org_id = $1::uuid AND config_id = $2 FOR SHARE`, orgID, id))
}

// CredentialConfigurations loads what an organisation issues.
func CredentialConfigurations(ctx context.Context, db Querier, orgID string) (map[string]oid4vci.Configuration, error) {
	rows, err := db.Query(ctx, credentialConfigSelect+`
		WHERE org_id = $1::uuid
		ORDER BY config_id`, orgID)
	if err != nil {
		return nil, fmt.Errorf("loading credential configurations: %w", err)
	}
	defer rows.Close()

	out := map[string]oid4vci.Configuration{}
	for rows.Next() {
		c, err := scanConfiguration(rows)
		if err != nil {
			return nil, err
		}
		out[c.ID] = c
	}
	return out, rows.Err()
}

// NewCredentialNonce mints a c_nonce (§7.2).
//
// Returns the value to hand the wallet; only its hash is stored, for the same
// reason authorization codes are hashed — a nonce is a single-use credential
// against the credential endpoint, and read access to the table must not be
// issuance capability.
func NewCredentialNonce(ctx context.Context, db Execer, ttl time.Duration) (string, error) {

	b := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	nonce := base64.RawURLEncoding.EncodeToString(b)
	if _, err := db.Exec(ctx, `
		INSERT INTO core.credential_nonces (nonce_hash, expires_at)
		VALUES ($1, now() + $2::interval)`,
		HashToken(nonce), ttl.String()); err != nil {
		return "", fmt.Errorf("recording the c_nonce: %w", err)
	}
	return nonce, nil
}

// CredentialNoncesLive filters out stale requests before verifying the proofs.
// The issuer must still claim the distinct nonces in its write transaction.
func CredentialNoncesLive(ctx context.Context, db rowQuerier, hashes [][]byte) (bool, error) {
	var live int
	err := db.QueryRow(ctx, `
		SELECT count(*) FROM core.credential_nonces
		WHERE nonce_hash = ANY($1::bytea[]) AND used_at IS NULL AND expires_at > clock_timestamp()`, hashes).Scan(&live)
	return live != 0 && live == len(hashes), err
}

// ClaimCredentialNonces locks overlapping batches in the same order. Check
// the deadline after acquiring all locks. A partial match must roll back
// along with any failed signature, response encoding or deferred request.
func ClaimCredentialNonces(ctx context.Context, tx pgx.Tx, hashes [][]byte) error {
	if len(hashes) == 0 {
		return ErrNonceUnknown
	}
	if _, err := tx.Exec(ctx, `
		SELECT nonce_hash FROM core.credential_nonces
		WHERE nonce_hash = ANY($1::bytea[]) ORDER BY nonce_hash FOR UPDATE`, hashes); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `
		UPDATE core.credential_nonces SET used_at = clock_timestamp()
		WHERE nonce_hash = ANY($1::bytea[]) AND used_at IS NULL AND expires_at > clock_timestamp()`, hashes)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != int64(len(hashes)) {
		return ErrNonceUnknown
	}
	return nil
}

// CredentialSubject loads the claim values for one person.
//
// Deliberately a small, fixed set rather than "whatever is in the row": every
// value here ends up inside a credential the holder can present anywhere, so
// what may appear is a decision, not a projection of the schema.
func CredentialSubject(ctx context.Context, db *pgxpool.Pool, userID string) (map[string]any, error) {
	return credentialValues(userID, db.QueryRow(ctx, credentialValuesSQL+" WHERE id = $1::uuid", userID))
}

const credentialValuesSQL = `SELECT COALESCE(email,''), COALESCE(username, email, ''),
		       email_verified_at IS NOT NULL FROM core.users`

// CredentialHolder locks the active holder for the entire batch.
func CredentialHolder(ctx context.Context, tx pgx.Tx, orgID, userID string) (map[string]any, error) {
	return credentialValues(userID, tx.QueryRow(ctx, credentialValuesSQL+
		" WHERE id=$1::uuid AND org_id=$2::uuid AND status='active' FOR SHARE", userID, orgID))
}

func credentialValues(userID string, row pgx.Row) (map[string]any, error) {
	var email, username string
	var emailVerified bool
	err := row.Scan(&email, &username, &emailVerified)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"sub": userID}
	if email != "" {
		out["email"] = email
		out["email_verified"] = emailVerified
	}
	if username != "" {
		out["preferred_username"] = username
	}
	return out, nil
}

// LockWalletPermission holds the authorization-code wallet's registration
// through commit. An offer redeemed with a pre-authorized code is independent.
func LockWalletPermission(ctx context.Context, tx pgx.Tx, orgID, clientID string) (bool, error) {
	var allowed bool
	err := tx.QueryRow(ctx, `
		SELECT true FROM core.client_authorization_detail_types d
		JOIN core.clients c ON c.client_id = d.client_id AND c.org_id = d.org_id
		WHERE d.org_id = $1::uuid AND d.client_id = $2 AND d.type = 'openid_credential'
		  AND c.enabled AND 'authorization_code' = ANY(c.grant_types)
		FOR SHARE OF c, d`, orgID, clientID).Scan(&allowed)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return allowed, err
}

// CredentialScopeIDs lists configurations for which at least one enabled
// wallet in the same organisation can ask using the authorization code flow.
func CredentialScopeIDs(ctx context.Context, db Querier, instanceID string) (map[string]bool, error) {
	rows, err := db.Query(ctx, `
		SELECT DISTINCT cfg.config_id
		FROM core.credential_configurations cfg
		JOIN core.client_authorization_detail_types d ON d.org_id = cfg.org_id
		JOIN core.clients c ON c.client_id = d.client_id AND c.org_id = cfg.org_id
		WHERE d.type = 'openid_credential' AND c.enabled AND 'authorization_code' = ANY(c.grant_types)
		  AND `+InInstance("cfg.org_id", "$1"), instanceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids[id] = true
	}
	return ids, rows.Err()
}

// AllCredentialConfigurations lists every configuration in the deployment.
//
// Not scoped to an organisation, for the same reason the discovery document's
// `authorization_details_types_supported` is not: metadata is published per
// ISSUER. Scoping it would mean the unauthenticated metadata endpoint guessing
// which tenant is asking, and a wallet reading a document that describes only
// some of what the issuer offers. So it is scoped to the issuer's instance,
// instanceID, and no further.
func AllCredentialConfigurations(ctx context.Context, db Querier, instanceID string) (map[string]oid4vci.Configuration, error) {
	rows, err := db.Query(ctx, `
		SELECT DISTINCT ON (config_id)
		       config_id, format, vct, always_claims, selective_claims,
		       COALESCE(EXTRACT(EPOCH FROM lifetime), 0)::bigint,
		       COALESCE(display_name, ''),
		       -- Required if any organisation's configuration of this id
		       -- requires it: a wallet told so sends an attestation every
		       -- tenant accepts, and one told otherwise is refused by the
		       -- tenant that does.
		       EXISTS (SELECT 1 FROM core.credential_configurations r
		               WHERE r.config_id = c.config_id AND r.require_key_attestation
		                 AND `+InInstance("r.org_id", "$1")+`)
		FROM core.credential_configurations c
		WHERE `+InInstance("c.org_id", "$1")+`
		ORDER BY config_id`, instanceID)
	if err != nil {
		return nil, fmt.Errorf("listing credential configurations: %w", err)
	}
	defer rows.Close()

	out := map[string]oid4vci.Configuration{}
	for rows.Next() {
		var c oid4vci.Configuration
		var seconds int64
		if err := rows.Scan(&c.ID, &c.Format, &c.VCT, &c.AlwaysClaims,
			&c.SelectiveClaims, &seconds, &c.DisplayName, &c.RequireKeyAttestation); err != nil {
			return nil, err
		}
		c.Lifetime = time.Duration(seconds) * time.Second
		out[c.ID] = c
	}
	return out, rows.Err()
}
