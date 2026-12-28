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
	"github.com/jackc/pgx/v5/pgconn"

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

const issueCodeStatement = `
		INSERT INTO core.authorization_codes
			(code_hash, org_id, client_id, sid, user_id, redirect_uri, scopes,
			 code_challenge, code_challenge_method, nonce, resources, expires_at,
			 dpop_jkt, authorization_details, acr, grant_action, client_grant, id_token_claims)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`

func issueCodeArgs(orgID, clientID, sid, userID string, g oauth.GrantRecord, hash []byte,
	resources []string, details []byte) []any {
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
	return []any{
		hash, orgID, clientID, sid, userID, g.RedirectURI, g.Scopes,
		// NULL, not "", when the client did not use PKCE. The database enforces
		// that the challenge and its method are both present or both absent.
		nullIfEmpty(g.CodeChallenge), nullIfEmpty(g.CodeChallengeMethod),
		nullIfEmpty(g.Nonce), resources, g.ExpiresAt, nullIfEmpty(g.DPoPJKT), details, nullIfEmpty(g.ACR),
		nullIfEmpty(g.GrantAction), nullIfEmpty(g.GrantID), idTokenClaims,
	}
}

// IssueCode stores an authorization code.
func IssueCode(ctx context.Context, tx pgx.Tx, orgID, clientID, sid, userID string,
	g oauth.GrantRecord, hash []byte, resources []string, details []byte) error {
	_, err := tx.Exec(ctx, issueCodeStatement, issueCodeArgs(orgID, clientID, sid, userID, g, hash, resources, details)...)
	if err != nil {
		return fmt.Errorf("issuing authorization code: %w", err)
	}
	return nil
}

// QueueIssueCode queues IssueCode on b.
func QueueIssueCode(b *pgx.Batch, orgID, clientID, sid, userID string,
	g oauth.GrantRecord, hash []byte, resources []string, details []byte) func() error {
	err := errors.New("the batch issuing the authorization code was not sent")
	b.Queue(issueCodeStatement, issueCodeArgs(orgID, clientID, sid, userID, g, hash, resources, details)...).Exec(
		func(_ pgconn.CommandTag) error {
			err = nil
			return nil
		})
	return func() error { return err }
}

// IssueCodeAtomic inserts an authorization code, records the relying party on
// the session (session_clients), and increments the PKCE challenge reuse
// counter (when pkceKey is non-empty) in a single atomic autocommit statement.
// Any constraint or FK error aborts all three writes together. Returns the
// updated PKCE reuse count (0 when pkceKey is empty).
func IssueCodeAtomic(ctx context.Context, q rowQuerier, orgID, clientID, sid, userID string,
	g oauth.GrantRecord, hash []byte, resources []string, details []byte,
	pkceKey string, pkceWindow time.Duration) (int, error) {
	if pkceKey != "" {
		if err := usableRate(pkceKey, 1, pkceWindow); err != nil {
			return 0, err
		}
	}
	args := issueCodeArgs(orgID, clientID, sid, userID, g, hash, resources, details)
	winSec := pkceWindow.Seconds()
	if winSec <= 0 {
		winSec = 60
	}
	args = append(args, pkceKey, winSec)
	var pkceCount int
	err := q.QueryRow(ctx, `
		WITH issued AS (
			INSERT INTO core.authorization_codes
				(code_hash, org_id, client_id, sid, user_id, redirect_uri, scopes,
				 code_challenge, code_challenge_method, nonce, resources, expires_at,
				 dpop_jkt, authorization_details, acr, grant_action, client_grant, id_token_claims)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
			RETURNING sid, client_id
		), touched AS (
			INSERT INTO core.session_clients (sid, client_id)
			SELECT issued.sid, issued.client_id FROM issued
			 WHERE NOT EXISTS (
			   SELECT 1 FROM core.session_clients sc
			    WHERE sc.sid = issued.sid AND sc.client_id = issued.client_id
			 )
			ON CONFLICT (sid, client_id) DO NOTHING
		), pkce AS (
			INSERT INTO core.rate_limits (bucket_key, window_start, count)
			SELECT $19, to_timestamp(floor(extract(epoch FROM now()) / $20) * $20), 1
			  FROM issued
			 WHERE $19 <> ''
			ON CONFLICT (bucket_key, window_start)
			DO UPDATE SET count = core.rate_limits.count + 1
			RETURNING count
		)
		SELECT COALESCE((SELECT count FROM pkce), 0)`, args...).Scan(&pkceCount)
	if err != nil {
		return 0, fmt.Errorf("issuing authorization code: %w", err)
	}
	return pkceCount, nil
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

// ConsumeCodeWithContext atomically consumes an authorization code and reads
// its session token facts and active person claims in the same SQL statement,
// saving two round trips inside the token-exchange transaction while preserving
// exact single-use and deactivated-account semantics.
func ConsumeCodeWithContext(ctx context.Context, tx pgx.Tx, hash []byte) (
	*ConsumedCode, SessionTokenFacts, bool, PersonClaims, bool, error) {

	var (
		c                                                        ConsumedCode
		challenge, method, nonce, jkt, acr, grantAction, grantID *string
		sFound                                                   bool
		sf                                                       SessionTokenFacts
		sAuthTime                                                *time.Time
		sACR                                                     *string
		uFound                                                   bool
		person                                                   PersonClaims
		uUpdatedAt                                               *time.Time
	)
	err := tx.QueryRow(ctx, `
		WITH spent AS (
			UPDATE core.authorization_codes
			SET consumed_at = now()
			WHERE code_hash = $1 AND consumed_at IS NULL
			RETURNING org_id, client_id, sid, user_id, redirect_uri, scopes,
			          code_challenge, code_challenge_method, nonce, resources, expires_at,
			          dpop_jkt, authorization_details, acr, grant_action, client_grant, id_token_claims
		)
		SELECT c.org_id::text, c.client_id, c.sid, c.user_id::text, c.redirect_uri, c.scopes,
		       c.code_challenge, c.code_challenge_method, c.nonce, c.resources, c.expires_at,
		       c.dpop_jkt, c.authorization_details, c.acr, c.grant_action, c.client_grant, c.id_token_claims,
		       s.sid IS NOT NULL, s.impersonator_id::text, s.auth_time, s.acr, s.amr,
		       u.id IS NOT NULL,
		       COALESCE(u.email, ''), COALESCE(u.username, ''), u.email_verified_at IS NOT NULL,
		       COALESCE(u.display_name, ''), COALESCE(u.given_name, ''), COALESCE(u.surname, ''),
		       COALESCE(u.middle_name, ''), COALESCE(u.nickname, ''), COALESCE(u.profile_url, ''),
		       COALESCE(u.picture_url, ''), COALESCE(u.website_url, ''), COALESCE(u.gender, ''),
		       COALESCE(u.birthdate, ''), COALESCE(u.zoneinfo, ''), COALESCE(u.locale, ''), u.updated_at,
		       COALESCE(u.phone_number, ''), u.phone_number_verified_at IS NOT NULL, u.address
		  FROM spent c
		  LEFT JOIN core.sessions s ON s.sid = c.sid
		  LEFT JOIN core.users u ON u.id = c.user_id AND u.status = 'active'`, hash).
		Scan(&c.OrgID, &c.ClientID, &c.SessionID, &c.UserID, &c.RedirectURI, &c.Scopes,
			&challenge, &method, &nonce, &c.Resources, &c.ExpiresAt, &jkt, &c.Details, &acr, &grantAction, &grantID,
			&c.IDTokenClaims,
			&sFound, &sf.Impersonator, &sAuthTime, &sACR, &sf.AMR,
			&uFound,
			&person.Email, &person.Username, &person.EmailVerified, &person.Name, &person.Given, &person.Family,
			&person.Middle, &person.Nickname, &person.Profile, &person.Picture, &person.Website, &person.Gender,
			&person.Birthdate, &person.Zoneinfo, &person.Locale, &uUpdatedAt,
			&person.Phone, &person.PhoneVerified, &person.Address)

	if errors.Is(err, pgx.ErrNoRows) {
		var exists bool
		if e := tx.QueryRow(ctx,
			`SELECT true FROM core.authorization_codes WHERE code_hash = $1`, hash).
			Scan(&exists); e == nil && exists {
			return nil, SessionTokenFacts{}, false, PersonClaims{}, false, ErrCodeReused
		}
		return nil, SessionTokenFacts{}, false, PersonClaims{}, false, ErrCodeUnknown
	}
	if err != nil {
		return nil, SessionTokenFacts{}, false, PersonClaims{}, false, fmt.Errorf("consuming authorization code: %w", err)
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
	if sFound {
		if sAuthTime != nil {
			sf.AuthTime = *sAuthTime
		}
		if sACR != nil {
			sf.ACR = *sACR
		}
	}
	if uFound && uUpdatedAt != nil {
		person.UpdatedAt = *uUpdatedAt
	}
	return &c, sf, sFound, person, uFound, nil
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

// RecordCodeTokenStatement records on a redeemed code the access token its
// exchange minted. Shared between RecordCodeToken and callers that overlap
// the single-row update with ID token signing inside the same pgx.Tx.
const RecordCodeTokenStatement = `
		UPDATE core.authorization_codes
		SET access_token_jti = $2, access_token_expires_at = $3
		WHERE code_hash = $1 AND consumed_at IS NOT NULL AND access_token_jti IS NULL`

// RecordCodeToken records on a redeemed code the access token its exchange minted, in the
// exchange's transaction, so there is no token from a code without the record that lets a
// replay of the code revoke it (RevokeTokenOfCode).
func RecordCodeToken(ctx context.Context, tx pgx.Tx, hash []byte, jti string, expiresAt time.Time) error {
	tag, err := tx.Exec(ctx, RecordCodeTokenStatement, hash, jti, expiresAt)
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
