package store

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/oid4vci"
)

// OID4VCI pre-authorized codes.
//
// The code is a bearer credential -- §6.1 makes client authentication OPTIONAL
// for this grant -- so it is stored hashed and claimed atomically, exactly like
// an authorization code.

// rowQuerier is the single-row read this file needs. Narrower than Querier,
// which returns pgx.Rows, so that both the server's pool and the CLI's single
// connection satisfy it -- offers are minted from the command line and redeemed
// by the token endpoint, and a signature naming *pgxpool.Pool would have meant
// the CLI writing its own copy of the INSERT.
type rowQuerier interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// ErrPreAuthUnknown means no live code matched.
var ErrPreAuthUnknown = errors.New("this pre-authorized code is unknown or has expired")

// NewPreAuthorizedCode records an offer and returns nothing; the caller already
// holds the plaintext it generated.
func NewPreAuthorizedCode(ctx context.Context, db Execer, orgID, userID, clientID string,
	codeHash []byte, configIDs []string, tx *oid4vci.TxCode, txHash []byte,
	ttl time.Duration) error {

	// Required here rather than by a NOT NULL, because the column had to be
	// nullable to be added. §6.1 lets the wallet omit client_id, so this is the
	// only place the client is decided -- an offer without one would redeem into
	// a token with no audience and no scopes.
	if clientID == "" {
		return fmt.Errorf("a pre-authorized code must name the client whose scopes " +
			"the resulting token carries: the wallet is permitted to omit client_id " +
			"at redemption, so nothing later can supply it")
	}

	var mode, desc *string
	var length *int
	if tx != nil {
		if tx.InputMode != "" {
			m := tx.InputMode
			mode = &m
		}
		if tx.Length > 0 {
			l := tx.Length
			length = &l
		}
		if tx.Description != "" {
			d := tx.Description
			desc = &d
		}
	}

	_, err := db.Exec(ctx, `
		INSERT INTO core.preauthorized_codes
			(org_id, user_id, client_id, code_hash, configuration_ids,
			 tx_code_hash, tx_code_input_mode, tx_code_length, tx_code_description,
			 expires_at)
		VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9, now() + $10::interval)`,
		orgID, userID, clientID, codeHash, configIDs, txHash, mode, length, desc, ttl.String())
	if err != nil {
		return fmt.Errorf("recording the pre-authorized code: %w", err)
	}
	return nil
}

// NewPreAuthCode mints the pre-authorized code itself.
//
// 32 bytes, the same width as an authorization code, because it is the same
// kind of thing: §6.1 makes client authentication optional for this grant, so
// whoever holds this string gets a token.
func NewPreAuthCode() (code string, hash []byte, err error) {
	return NewInvitationToken()
}

// NewTxCode mints a Transaction Code of n digits and returns its hash.
//
// Numeric, because §3.5's `input_mode` defaults to "numeric" and a wallet
// renders a numeric keypad for it — a code the holder types on a phone while
// standing at a counter. Short by necessity, which is why MaxTxCodeAttempts
// exists: the entropy here is a rate limit, not a key length.
func NewTxCode(n int) (code string, hash []byte, err error) {
	if n < 4 || n > 12 {
		return "", nil, fmt.Errorf("a transaction code of %d digits is outside "+
			"4..12: shorter is guessable within the attempt limit, and longer is "+
			"something nobody types correctly at a counter", n)
	}
	code, err = newNumericCode(n)
	if err != nil {
		return "", nil, err
	}
	return code, HashToken(code), nil
}

// PreAuthorized is a code read back at redemption.
type PreAuthorized struct {
	oid4vci.StoredCode
	ID     string
	OrgID  string
	UserID string
	// ClientID is the client chosen when the offer was minted. The redemption
	// uses this, not anything the wallet sends.
	ClientID string
	txHash   []byte
}

// LookupPreAuthorizedCode reads a code without consuming it.
//
// Reading before claiming, unlike the authorization code path, and the reason is
// the transaction code: a wrong one must NOT spend the offer, or an attacker who
// guesses once has denied the holder their credential. So the sequence is read,
// check the transaction code, then claim -- and a wrong guess costs an attempt
// rather than the whole offer.
func LookupPreAuthorizedCode(ctx context.Context, db rowQuerier, code string) (*PreAuthorized, error) {
	// Accept only the encoding NewPreAuthCode issues. Issuer states have
	// their own namespace in the same table and always require sign-in.
	if len(code) != base64.RawURLEncoding.EncodedLen(32) {
		return nil, ErrPreAuthUnknown
	}
	if raw, err := base64.RawURLEncoding.Strict().DecodeString(code); err != nil || len(raw) != 32 {
		return nil, ErrPreAuthUnknown
	}
	var p PreAuthorized
	var redeemed *time.Time
	err := db.QueryRow(ctx, `
		SELECT id::text, org_id::text, user_id::text, coalesce(client_id, ''),
		       configuration_ids,
		       tx_code_hash, tx_attempts, expires_at, redeemed_at
		FROM core.preauthorized_codes
		WHERE code_hash = $1`, HashToken(code)).
		Scan(&p.ID, &p.OrgID, &p.UserID, &p.ClientID, &p.ConfigurationIDs,
			&p.txHash, &p.Attempts, &p.ExpiresAt, &redeemed)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrPreAuthUnknown
		}
		return nil, err
	}
	p.Redeemed = redeemed != nil
	// The column being non-NULL is what records that the offer carried a
	// `tx_code` object -- including an empty one, which §6.1 says still requires
	// a value. Deriving this from the hash's length or emptiness would lose that.
	p.RequiresTxCode = len(p.txHash) > 0
	return &p, nil
}

// CheckTxCode compares a presented transaction code in constant time.
func (p *PreAuthorized) CheckTxCode(presentedHash []byte) bool {
	if len(p.txHash) == 0 {
		return true // no transaction code required
	}
	return subtle.ConstantTimeCompare(p.txHash, presentedHash) == 1
}

// RecordTxCodeFailure charges one attempt.
func RecordTxCodeFailure(ctx context.Context, db Execer, id string) error {
	_, err := db.Exec(ctx, `
		UPDATE core.preauthorized_codes SET tx_attempts = tx_attempts + 1
		WHERE id = $1::uuid AND redeemed_at IS NULL AND tx_attempts < $2 AND expires_at > clock_timestamp()`, id, oid4vci.MaxTxCodeAttempts)
	return err
}

// RecordPreAuthorizedToken notes which access token a redeemed offer minted.
// In the minting transaction, so a token exists only with its record.
func RecordPreAuthorizedToken(ctx context.Context, db Execer, id, jti string) error {
	tag, err := db.Exec(ctx, `
		UPDATE core.preauthorized_codes SET access_token_jti = $2
		WHERE id = $1::uuid AND redeemed_at IS NOT NULL AND access_token_jti IS NULL`, id, jti)
	if err != nil {
		return fmt.Errorf("recording the token an offer minted: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("the offer was not redeemed, or already minted a token")
	}
	return nil
}

// IssuableConfigurations is what an access token may be exchanged for at the
// credential endpoint: the configurations of the offer that minted it, for
// the subject it was minted for. A token no offer minted gets nothing.
func IssuableConfigurations(ctx context.Context, db rowQuerier, jti, userID string) ([]string, error) {
	var ids []string
	// user_id as text: a client-credentials token's subject is a client id,
	// and a cast would turn "not an issuance token" into a server error.
	err := db.QueryRow(ctx, `
		SELECT configuration_ids FROM core.preauthorized_codes
		WHERE access_token_jti = $1 AND user_id::text = $2`, jti, userID).Scan(&ids)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return ids, err
}

// ClaimPreAuthorizedCode locks the offer in the token transaction. A failed
// signing or token write must leave the holder free to try again.
func ClaimPreAuthorizedCode(ctx context.Context, tx pgx.Tx, id string) error {
	if _, err := tx.Exec(ctx, `SELECT id FROM core.preauthorized_codes WHERE id = $1::uuid FOR UPDATE`, id); err != nil {
		return err
	}
	return spendLockedOffer(ctx, tx, id, oid4vci.GrantType)
}

// Recheck the deadline, holder and wallet after the lock wait. now() would
// still be the time the transaction began.
func spendLockedOffer(ctx context.Context, tx pgx.Tx, id, grant string) error {
	tag, err := tx.Exec(ctx, `
		UPDATE core.preauthorized_codes p SET redeemed_at = clock_timestamp()
		FROM core.users u, core.clients c, core.organizations o
		WHERE p.id = $1::uuid AND p.redeemed_at IS NULL AND p.expires_at > clock_timestamp()
		  AND p.tx_attempts < $2 AND o.id = p.org_id AND o.status = 'active'
		  AND u.id = p.user_id AND u.org_id = p.org_id AND u.status = 'active'
		  AND c.client_id = p.client_id AND c.org_id = p.org_id AND c.enabled
		  AND $3 = ANY(c.grant_types)
		  AND ($3 <> 'authorization_code' OR EXISTS (
		      SELECT 1 FROM core.client_authorization_detail_types d
		      WHERE d.org_id = p.org_id AND d.client_id = p.client_id AND d.type = 'openid_credential'
		  ))`, id, oid4vci.MaxTxCodeAttempts, grant)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrPreAuthUnknown
	}
	return nil
}

// SweepSpentPreAuthorizedCodes drops offers past their own expiry by more than
// tokenTTL, the longest an access token minted from one can live.
//
// Not at the offer's expiry: a redeemed offer is what the credential endpoint
// reads to learn what its token may be exchanged for (IssuableConfigurations),
// so removing it while that token is still live would refuse a wallet holding
// a valid token. A redemption happens before the offer expires, so an offer
// expired by more than the token's lifetime cannot have a live token.
func SweepSpentPreAuthorizedCodes(ctx context.Context, tx pgx.Tx, tokenTTL time.Duration, limit int) (int64, error) {
	tag, err := tx.Exec(ctx, `DELETE FROM core.preauthorized_codes WHERE ctid = ANY(ARRAY(
		SELECT ctid FROM core.preauthorized_codes WHERE expires_at < now() - $1::interval
		LIMIT $2 FOR UPDATE SKIP LOCKED))`, tokenTTL.String(), limit)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
