// Package store is the engine's persistence layer for protocol state.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/oauth"
)

// ErrCodeReused means the authorization code had already been consumed. The
// caller MUST revoke the associated token family: either the code leaked or the
// client is broken, and both warrant killing the tokens.
var ErrCodeReused = errors.New("authorization code has already been used")

// ErrCodeUnknown means no such code.
var ErrCodeUnknown = errors.New("authorization code is unknown")

// NewCode returns a fresh authorization code and its storage hash.
//
// Only the hash is stored. A database read -- a backup, a log of a slow query, a
// compromised replica -- must not yield usable codes. Same reasoning as password
// storage, applied to bearer values.
func NewCode() (code string, hash []byte, err error) {
	b := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", nil, fmt.Errorf("generating authorization code: %w", err)
	}
	code = base64.RawURLEncoding.EncodeToString(b)
	return code, HashToken(code), nil
}

// HashToken is the one-way transform applied to every bearer value before it
// touches the database.
//
// SHA-256 with no salt or work factor is correct here and would be wrong for a
// password: these values are 256 bits of uniform entropy, so there is no
// dictionary to attack and a work factor would only slow the hot path.
func HashToken(v string) []byte {
	sum := sha256.Sum256([]byte(v))
	return sum[:]
}

// IssueCode stores an authorization code.
func IssueCode(ctx context.Context, tx pgx.Tx, orgID, clientID, sid, userID string,
	g oauth.GrantRecord, hash []byte, resources []string, details []byte) error {

	// A nil slice marshals to SQL NULL, which overrides the column's DEFAULT '{}'
	// and trips the NOT NULL constraint. "No resources requested" is an empty
	// array, not an absent value.
	if resources == nil {
		resources = []string{}
	}
	idTokenClaims := g.IDTokenClaims
	if idTokenClaims == nil {
		idTokenClaims = []string{}
	}

	_, err := tx.Exec(ctx, `
		INSERT INTO core.authorization_codes
			(code_hash, org_id, client_id, sid, user_id, redirect_uri, scopes,
			 code_challenge, code_challenge_method, nonce, resources, expires_at,
			 dpop_jkt, authorization_details, acr, grant_action, client_grant, id_token_claims)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`,
		hash, orgID, clientID, sid, userID, g.RedirectURI, g.Scopes,
		// NULL, not "", when the client did not use PKCE. The database enforces
		// that the challenge and its method are both present or both absent.
		nullIfEmpty(g.CodeChallenge), nullIfEmpty(g.CodeChallengeMethod),
		nullIfEmpty(g.Nonce), resources, g.ExpiresAt, nullIfEmpty(g.DPoPJKT), details, nullIfEmpty(g.ACR),
		nullIfEmpty(g.GrantAction), nullIfEmpty(g.GrantID), idTokenClaims)
	if err != nil {
		return fmt.Errorf("issuing authorization code: %w", err)
	}
	return nil
}

// ConsumedCode is what a successful redemption yields.
type ConsumedCode struct {
	oauth.GrantRecord
	OrgID     string
	SessionID string
	UserID    string
	Resources []string
	// Details is the RFC 9396 authorization_details granted with this code,
	// raw JSON so the store layer does not need the rar package.
	Details []byte
}

// ConsumeCode atomically marks a code used and returns it.
//
// The single-use guarantee lives in the WHERE clause, not in application logic:
//
//	UPDATE ... SET consumed_at = now() WHERE code_hash = $1 AND consumed_at IS NULL
//
// Two concurrent redemptions both reach the database; exactly one updates a row.
// A read-then-write in Go would let both pass the check and both mint tokens,
// and the window is exactly as wide as your latency to Postgres.
//
// A zero-row update means the code is either unknown or already spent, and those
// must be distinguished: the second case requires revoking the token family.
func ConsumeCode(ctx context.Context, tx pgx.Tx, hash []byte) (*ConsumedCode, error) {
	var c ConsumedCode
	var challenge, method, nonce, jkt, acr, grantAction, grantID *string
	err := tx.QueryRow(ctx, `
		UPDATE core.authorization_codes
		SET consumed_at = now()
		WHERE code_hash = $1 AND consumed_at IS NULL
		RETURNING org_id::text, client_id, sid, user_id::text, redirect_uri, scopes,
		          code_challenge, code_challenge_method, nonce, resources, expires_at,
		          dpop_jkt, authorization_details, acr, grant_action, client_grant, id_token_claims`, hash).
		Scan(&c.OrgID, &c.ClientID, &c.SessionID, &c.UserID, &c.RedirectURI, &c.Scopes,
			&challenge, &method, &nonce, &c.Resources, &c.ExpiresAt, &jkt, &c.Details, &acr, &grantAction, &grantID,
			&c.IDTokenClaims)

	if errors.Is(err, pgx.ErrNoRows) {
		// Distinguish "never existed" from "already spent". Only the latter is a
		// revocation trigger.
		var exists bool
		if e := tx.QueryRow(ctx,
			`SELECT true FROM core.authorization_codes WHERE code_hash = $1`, hash).
			Scan(&exists); e == nil && exists {
			return nil, ErrCodeReused
		}
		return nil, ErrCodeUnknown
	}
	if err != nil {
		return nil, fmt.Errorf("consuming authorization code: %w", err)
	}
	if acr != nil {
		c.ACR = *acr
	}
	if grantAction != nil {
		c.GrantAction = *grantAction
	}
	if grantID != nil {
		c.GrantID = *grantID
	}
	if challenge != nil {
		c.CodeChallenge = *challenge
	}
	if method != nil {
		c.CodeChallengeMethod = *method
	}
	if nonce != nil {
		c.Nonce = *nonce
	}
	if jkt != nil {
		c.DPoPJKT = *jkt
	}
	return &c, nil
}

// PeekCode reads an unspent code without consuming it, from the pool.
//
// For work that must not happen inside the redemption's transaction: the
// operator's token provider is an HTTP call of up to its timeout, and making it
// with the transaction open held a pool connection and the code's row lock for
// that long on every redemption. A code's columns never change, so what is read
// here is what ConsumeCode will return. If the code is spent in between, the
// consume reports it and the peek's answer is discarded.
func PeekCode(ctx context.Context, db rowQuerier, hash []byte) (*ConsumedCode, error) {
	var c ConsumedCode
	var challenge, method, nonce, jkt *string
	err := db.QueryRow(ctx, `
		SELECT org_id::text, client_id, sid, user_id::text, redirect_uri, scopes,
		       code_challenge, code_challenge_method, nonce, resources, expires_at,
		       dpop_jkt, authorization_details
		  FROM core.authorization_codes
		 WHERE code_hash = $1 AND consumed_at IS NULL`, hash).
		Scan(&c.OrgID, &c.ClientID, &c.SessionID, &c.UserID, &c.RedirectURI, &c.Scopes,
			&challenge, &method, &nonce, &c.Resources, &c.ExpiresAt, &jkt, &c.Details)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrCodeUnknown
	}
	if err != nil {
		return nil, fmt.Errorf("reading authorization code: %w", err)
	}
	if challenge != nil {
		c.CodeChallenge = *challenge
	}
	if method != nil {
		c.CodeChallengeMethod = *method
	}
	if nonce != nil {
		c.Nonce = *nonce
	}
	if jkt != nil {
		c.DPoPJKT = *jkt
	}
	return &c, nil
}

// nullIfEmpty maps "" to SQL NULL. An empty challenge is not a challenge, and
// storing it as "" is what broke the CHECK constraint that 0005 replaced.
func nullIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// RevokeFamilyForCode kills every refresh-token family descended from a code's
// session and client. Called when ConsumeCode reports reuse.
func RevokeFamilyForCode(ctx context.Context, tx pgx.Tx, hash []byte) (int64, error) {
	tag, err := tx.Exec(ctx, `
		UPDATE core.refresh_token_families f
		SET revoked_at = now(), revocation_reason = 'reuse_detected'
		FROM core.authorization_codes c
		WHERE c.code_hash = $1
		  AND f.client_id = c.client_id
		  AND f.sid = c.sid
		  AND f.revoked_at IS NULL`, hash)
	if err != nil {
		return 0, fmt.Errorf("revoking token families after code reuse: %w", err)
	}
	return tag.RowsAffected(), nil
}

// RecordCodeToken records on a redeemed code the access token its exchange minted, in the
// exchange's transaction, so there is no token from a code without the record that lets a
// replay of the code revoke it (RevokeTokenOfCode).
func RecordCodeToken(ctx context.Context, tx pgx.Tx, hash []byte, jti string, expiresAt time.Time) error {
	tag, err := tx.Exec(ctx, `
		UPDATE core.authorization_codes
		SET access_token_jti = $2, access_token_expires_at = $3
		WHERE code_hash = $1 AND consumed_at IS NOT NULL AND access_token_jti IS NULL`,
		hash, jti, expiresAt)
	if err != nil {
		return fmt.Errorf("recording the access token a code minted: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return errors.New("the code was not redeemed, or already recorded a token")
	}
	return nil
}

// RevokeTokenOfCode revokes the access token a code's exchange minted, by its jti, which every
// resource server here reads (TokenStandingOf). Called with RevokeFamilyForCode when ConsumeCode
// reports reuse: a token with a refresh family ends with its family, and one without, a sign-in
// that asked for no offline_access, ends only this way. Reports whether a token was revoked: none
// when the exchange failed, the code was redeemed by an older binary, or the token has expired.
func RevokeTokenOfCode(ctx context.Context, tx pgx.Tx, hash []byte) (bool, error) {
	tag, err := tx.Exec(ctx, `
		INSERT INTO core.revoked_jtis (jti, client_id, expires_at)
		SELECT access_token_jti, client_id, access_token_expires_at
		FROM core.authorization_codes
		WHERE code_hash = $1 AND access_token_jti IS NOT NULL AND access_token_expires_at > now()
		ON CONFLICT (jti) DO NOTHING`, hash)
	if err != nil {
		return false, fmt.Errorf("revoking the access token of a reused code: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// PurgeExpiredCodes removes spent and expired codes. A singleton job, not
// something every node runs -- see ADR on what must not be horizontal.
func PurgeExpiredCodes(ctx context.Context, tx pgx.Tx, olderThan time.Duration, limit int) (int64, error) {
	tag, err := tx.Exec(ctx, `DELETE FROM core.authorization_codes WHERE ctid = ANY(ARRAY(
		SELECT ctid FROM core.authorization_codes WHERE expires_at < now() - $1::interval
		LIMIT $2 FOR UPDATE SKIP LOCKED))`, olderThan.String(), limit)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
