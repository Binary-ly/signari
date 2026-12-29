package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/audit"
	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/oid4vci"
	"signari.dev/engine/internal/store"
	"signari.dev/engine/internal/tokens"
)

// A deferred collection starts with only the transaction ID. The original
// request supplies the keys and terms after the row has been locked.
type credentialCollection struct {
	transaction   string
	orgID         string
	configuration oid4vci.Configuration
	holderKeys    []*jose.JSONWebKey
	nonceHashes   [][]byte
	encrypted     bool
}

var (
	errCollectionUnknown = errors.New("the transaction was not issued to this token or was already used")
	errCollectionDenied  = errors.New("the request was refused or the credential requirements have changed")
	errCollectionEnded   = errors.New("the issuance token is no longer active")
)

// All effects of issuing one batch commit together, including status entries,
// notification ID and consumption of a deferred approval. Prepare the complete
// response first. A signing or encryption error must leave the approval usable.
func (s *Server) completeCredential(w http.ResponseWriter, r *http.Request, seal *credentialSeal, claims *tokens.AccessTokenClaims, c credentialCollection) {
	ctx := r.Context()
	var body []byte
	pending := false
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if c.transaction == "" {
			if err := store.ClaimCredentialNonces(ctx, tx, c.nonceHashes); err != nil {
				return err
			}
			if err := store.LockCredentialPolicy(ctx, tx, s.instanceID, c.encrypted, seal != nil); err != nil {
				return err
			}
		} else {
			parked, err := store.LockCredentialRequest(ctx, tx, c.transaction, claims.JTI, claims.Subject)
			if err != nil {
				return err
			}
			if parked == nil {
				return errCollectionUnknown
			}
			if err := store.LockCredentialPolicy(ctx, tx, s.instanceID, c.encrypted, seal != nil); err != nil {
				return err
			}
			if parked.Terms == nil || parked.Terms.ID != parked.Configuration || !parked.Terms.Deferred {
				return errCollectionDenied
			}
			switch parked.State {
			case "pending":
				pending = true
				return nil
			case "approved":
			default:
				return errCollectionDenied
			}
			c.orgID, c.configuration = parked.OrgID, *parked.Terms
			if err := json.Unmarshal(parked.HolderKeys, &c.holderKeys); err != nil {
				return err
			}
			if len(c.holderKeys) == 0 || len(c.holderKeys) > oid4vci.MaxProofsPerRequest {
				return errCollectionDenied
			}
			spent, err := store.SpendCredentialRequest(ctx, tx, parked.ID)
			if err != nil {
				return err
			}
			if !spent {
				return errCollectionUnknown
			}
		}
		var err error
		body, err = s.prepareCredential(ctx, tx, seal, claims, c)
		return err
	})
	switch {
	case errors.Is(err, store.ErrCredentialEncryptionRequired):
		writeCredentialError(w, http.StatusBadRequest, "invalid_encryption_parameters", err.Error())
	case errors.Is(err, store.ErrNonceUnknown):
		writeCredentialError(w, http.StatusBadRequest, "invalid_nonce", errCredentialNonce.Error())
	case errors.Is(err, errCollectionUnknown):
		writeCredentialError(w, http.StatusBadRequest, "invalid_transaction_id", err.Error())
	case errors.Is(err, errCollectionDenied):
		writeCredentialError(w, http.StatusBadRequest, "credential_request_denied", err.Error())
	case errors.Is(err, errCollectionEnded):
		w.Header().Set("WWW-Authenticate", `Bearer realm="signari", error="invalid_token"`)
		w.WriteHeader(http.StatusUnauthorized)
	case err != nil:
		s.log.ErrorContext(ctx, "issuing a credential", "err", err, "correlation_id", correlationID(ctx))
		writeCredentialError(w, http.StatusInternalServerError, "server_error", "the credential could not be issued")
	case pending:
		s.writeCredentialAnswer(w, r, seal, http.StatusAccepted, map[string]any{"transaction_id": c.transaction, "interval": deferredInterval})
	default:
		s.auditDetached(ctx, audit.Event{Type: "oid4vci.credential_issued", OrgID: c.orgID, SubjectID: claims.Subject,
			ClientID: claims.ClientID, CorrelationID: correlationID(ctx), Detail: map[string]any{"configuration": c.configuration.ID,
				"vct": c.configuration.VCT, "count": len(c.holderKeys), "format": c.configuration.Format}})
		s.sendCredentialAnswer(w, r, seal, http.StatusOK, body)
	}
}

// A label change is harmless. Never apply an earlier key proof or approval
// to different claims, disclosure rules, validity or key requirements.
func sameCredentialTerms(a, b oid4vci.Configuration) bool {
	return a.ID == b.ID && a.Format == b.Format && a.VCT == b.VCT && a.Lifetime == b.Lifetime &&
		a.RequireKeyAttestation == b.RequireKeyAttestation && a.Deferred == b.Deferred &&
		a.WalletInitiated == b.WalletInitiated && a.Revocable == b.Revocable &&
		slices.Equal(a.AlwaysClaims, b.AlwaysClaims) && slices.Equal(a.SelectiveClaims, b.SelectiveClaims)
}

func (s *Server) prepareCredential(ctx context.Context, tx pgx.Tx, seal *credentialSeal, claims *tokens.AccessTokenClaims, c credentialCollection) ([]byte, error) {
	cfg, err := store.CredentialForIssuance(ctx, tx, c.orgID, c.configuration.ID)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !sameCredentialTerms(cfg, c.configuration) {
		return nil, errCollectionDenied
	}
	if err != nil {
		return nil, err
	}
	subject, err := store.CredentialHolder(ctx, tx, c.orgID, claims.Subject)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errCollectionEnded
	}
	if err != nil {
		return nil, err
	}
	subject["sub"] = claims.Presented()
	granted, err := decodeDetailClaim(claims.AuthorizationDetails)
	if err != nil {
		return nil, err
	}
	if len(granted) > 0 {
		allowed, err := store.LockWalletPermission(ctx, tx, c.orgID, claims.ClientID)
		if err != nil {
			return nil, err
		}
		if !allowed {
			return nil, errCollectionEnded
		}
	}
	cfg, required, err := approvedCredential(cfg, granted)
	if err != nil || absentCredentialClaim(subject, required) != "" {
		return nil, errCollectionDenied
	}

	// One holder read, signing key and issuance instant for the entire batch.
	key, err := s.cfg.Keys.Active(keys.ES256)
	if err != nil {
		return nil, err
	}
	issuer := oid4vci.Issuer{CredentialIssuer: s.credentialIssuerID(), Sign: tokens.NewSigner(key).SignRaw}
	at := time.Now()
	issued := make([]oid4vci.IssuedCredential, 0, len(c.holderKeys))
	for _, holderKey := range c.holderKeys {
		if cfg.Revocable {
			issuer.Status, err = s.credentialStatusPlace(ctx, tx, c.orgID, claims.Subject, cfg, at)
			if err != nil {
				return nil, err
			}
		}
		cred, err := issuer.Issue(cfg, subject, holderKey, at)
		if err != nil {
			return nil, err
		}
		issued = append(issued, oid4vci.IssuedCredential{Credential: cred})
	}
	id, err := store.NewCredentialNotification(ctx, tx, c.orgID, claims.Subject, claims.JTI, cfg.ID)
	if err != nil {
		return nil, err
	}
	body, err := seal.encode(oid4vci.CredentialResponse{Credentials: issued, NotificationID: id})
	if err != nil {
		return nil, err
	}

	// A token can end while waiting for another collector, a status list or the signer.
	standing, err := store.TokenStandingOf(ctx, tx, claims)
	if err != nil {
		return nil, err
	}
	if !standing.Live() || claims.Expiry <= time.Now().Unix() {
		return nil, errCollectionEnded
	}
	return body, nil
}
