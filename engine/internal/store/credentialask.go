package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// CredentialAsk is a request for credentials, by a person through a client.
type CredentialAsk struct {
	OrgID, UserID, ClientID string
	// An issuer_state ties this request to a specific offer. The holder
	// must still sign in as the person it names (OID4VCI §5.1.3).
	IssuerState    string
	Configurations []string
}

// Issuer states share storage with pre-authorized codes but have a distinct
// namespace. LookupPreAuthorizedCode accepts only the issued code format.
func issuerStateHash(state string) []byte { return HashToken("issuer_state:" + state) }

// Without an offer, all configurations must allow wallet-initiated requests.
func (a CredentialAsk) open(ctx context.Context, q rowQuerier) (bool, error) {
	var open bool
	err := q.QueryRow(ctx, `
		SELECT NOT EXISTS (SELECT 1 FROM unnest($2::text[]) AS w(id)
		 WHERE NOT EXISTS (SELECT 1 FROM core.credential_configurations c
		                    WHERE c.org_id = $1::uuid AND c.config_id = w.id AND c.wallet_initiated))`,
		a.OrgID, a.Configurations).Scan(&open)
	return open, err
}

const matchingOffer = `SELECT id::text FROM core.preauthorized_codes
	WHERE code_hash = $1 AND org_id = $2::uuid AND user_id = $3::uuid AND client_id = $4
	  AND redeemed_at IS NULL AND expires_at > clock_timestamp() AND configuration_ids @> $5::text[]`

// CredentialOpenTo checks the whole request before consent without spending
// an offer. A supplied state must match even for an otherwise open credential.
func CredentialOpenTo(ctx context.Context, q rowQuerier, a CredentialAsk) (bool, error) {
	if a.IssuerState == "" {
		return a.open(ctx, q)
	}
	var offered bool
	err := q.QueryRow(ctx, "SELECT EXISTS ("+matchingOffer+")",
		issuerStateHash(a.IssuerState), a.OrgID, a.UserID, a.ClientID, a.Configurations).Scan(&offered)
	return offered, err
}

// SpendCredentialOffer repeats the check in the authorization code transaction.
// A refusal or a rollback leaves the offer available.
func SpendCredentialOffer(ctx context.Context, tx pgx.Tx, a CredentialAsk) (bool, error) {
	if a.IssuerState == "" {
		return a.open(ctx, tx)
	}
	var id string
	err := tx.QueryRow(ctx, matchingOffer+" FOR UPDATE",
		issuerStateHash(a.IssuerState), a.OrgID, a.UserID, a.ClientID, a.Configurations).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	err = spendLockedOffer(ctx, tx, id, "authorization_code")
	if errors.Is(err, ErrPreAuthUnknown) {
		return false, nil
	}
	return err == nil, err
}
