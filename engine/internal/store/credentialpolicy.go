package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/audit"
	"signari.dev/engine/internal/keys"
)

// CredentialEncryption is per issuer, the scope of the wallet metadata.
// OpenID4VCI §§8.2 and 9.1 require an encrypted request for an encrypted
// response. A response-only requirement would therefore be misleading.
type CredentialEncryption string

const (
	EncryptionOptional CredentialEncryption = "optional"
	EncryptionRequest  CredentialEncryption = "request"
	EncryptionBoth     CredentialEncryption = "both"
)

var (
	ErrCredentialEncryptionMode     = errors.New("choose optional, request or both")
	ErrCredentialEncryptionKey      = errors.New("publish an active credential encryption key for this issuer first")
	ErrCredentialEncryptionRequired = errors.New("the issuer requires encryption. Check the credential issuer metadata")
)

func (p CredentialEncryption) permits(request, response bool) bool {
	switch p {
	case EncryptionOptional:
		return true
	case EncryptionRequest:
		return request
	case EncryptionBoth:
		return request && response
	default:
		return false
	}
}

const readCredentialPolicy = "SELECT credential_encryption FROM core.instances WHERE id=$1::uuid"

func scanCredentialPolicy(row pgx.Row) (CredentialEncryption, error) {
	var mode CredentialEncryption
	err := row.Scan(&mode)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrInstanceUnknown
	}
	return mode, err
}

func CredentialPolicy(ctx context.Context, q rowQuerier, instanceID string) (CredentialEncryption, error) {
	return scanCredentialPolicy(q.QueryRow(ctx, readCredentialPolicy, ExactUUIDOrNil(instanceID)))
}

// CheckCredentialPolicy rejects unsuitable envelopes before proof processing.
func CheckCredentialPolicy(ctx context.Context, q rowQuerier, instanceID string, encrypted, sealed bool) error {
	mode, err := CredentialPolicy(ctx, q, instanceID)
	if err != nil {
		return err
	}
	if !mode.permits(encrypted, sealed) {
		return ErrCredentialEncryptionRequired
	}
	return nil
}

// LockCredentialPolicy rechecks after a nonce or approval lock wait. Hold
// the issuer's policy stable through commit. A fully protected exchange
// already satisfies every mode.
func LockCredentialPolicy(ctx context.Context, tx pgx.Tx, instanceID string, encrypted, sealed bool) error {
	if encrypted && sealed {
		return nil
	}
	mode, err := scanCredentialPolicy(tx.QueryRow(ctx, readCredentialPolicy+" FOR SHARE", instanceID))
	if err != nil {
		return err
	}
	if !mode.permits(encrypted, sealed) {
		return ErrCredentialEncryptionRequired
	}
	return nil
}

// SetCredentialPolicy checks the actual key set the serving path will load.
// Turning the requirement off must also work during key recovery.
func SetCredentialPolicy(ctx context.Context, tx pgx.Tx, instanceID string, mode CredentialEncryption, root *keys.RootKey, actor string) error {
	switch mode {
	case EncryptionOptional, EncryptionRequest, EncryptionBoth:
	default:
		return ErrCredentialEncryptionMode
	}
	previous, err := scanCredentialPolicy(tx.QueryRow(ctx, readCredentialPolicy+" FOR UPDATE", ExactUUIDOrNil(instanceID)))
	if err != nil {
		return err
	}
	if mode != EncryptionOptional {
		if root == nil {
			return ErrCredentialEncryptionKey
		}
		set, err := keys.LoadSetFor(ctx, tx, instanceID, keys.PurposeEncryption, root)
		if err != nil {
			return fmt.Errorf("checking the issuer encryption key: %w", err)
		}
		if _, err := set.Active(keys.ES256); err != nil {
			return ErrCredentialEncryptionKey
		}
	}
	if _, err := tx.Exec(ctx, "UPDATE core.instances SET credential_encryption=$2 WHERE id=$1::uuid", instanceID, mode); err != nil {
		return err
	}
	return audit.Write(ctx, tx, audit.Event{Type: "admin.credential_encryption_policy_set", AdminTokenID: actor,
		Detail: map[string]any{"instance_id": instanceID, "previous": previous, "mode": mode}})
}
