package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/store"
)

func credentialPolicy(ctx context.Context, conn *pgx.Conn, value string, change bool) error {
	id, issuer, err := selectInstance(ctx, conn, os.Getenv("SIGNARI_ISSUER"))
	if err != nil {
		return err
	}
	mode := store.CredentialEncryption(value)
	if !change {
		mode, err = store.CredentialPolicy(ctx, conn, id)
	} else {
		var root *keys.RootKey
		if mode == store.EncryptionRequest || mode == store.EncryptionBoth {
			root, err = rootKey()
			if err != nil {
				return err
			}
		}
		err = pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			if err := store.LockConfigVersion(ctx, tx); err != nil {
				return err
			}
			return store.SetCredentialPolicy(ctx, tx, id, mode, root, "")
		})
	}
	if errors.Is(err, store.ErrCredentialEncryptionKey) {
		return fmt.Errorf("%w. Run signari credential encryption-key", err)
	}
	if err != nil {
		return err
	}
	fmt.Printf("%s credential encryption: %s\n", issuer, mode)
	return nil
}
