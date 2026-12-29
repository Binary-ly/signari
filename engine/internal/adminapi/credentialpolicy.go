package adminapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/jsonstrict"
	"signari.dev/engine/internal/store"
)

type putCredentialPolicyRequest struct {
	Mode store.CredentialEncryption `json:"mode"`
}

func credentialModeSchema() jsonSchema {
	return jsonSchema{"type": "string", "enum": []any{"optional", "request", "both"}}
}

func credentialPolicySchema() jsonSchema {
	return object([]string{"instance_id", "mode", "config_version"}, withVersion(map[string]jsonSchema{
		"instance_id": uuidStr(), "mode": credentialModeSchema()}))
}

func (s *Server) getCredentialPolicy(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if !deploymentWide(w, ctx) {
		return
	}
	id := r.PathValue("instanceID")
	version, err := store.CurrentConfigVersion(ctx, s.db)
	var mode store.CredentialEncryption
	if err == nil {
		mode, err = store.CredentialPolicy(ctx, s.db, id)
	}
	s.writeCredentialPolicy(w, id, mode, version, err)
}

func (s *Server) putCredentialPolicy(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if !deploymentWide(w, ctx) {
		return
	}
	pre, ok := s.readPrecondition(w, r)
	if !ok {
		return
	}
	var body putCredentialPolicyRequest
	var fields map[string]json.RawMessage
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil || jsonstrict.NoDuplicateKeys(raw) != nil || json.Unmarshal(raw, &fields) != nil ||
		len(fields) != 1 || fields["mode"] == nil || json.Unmarshal(raw, &body) != nil || body.Mode == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_credential_encryption", "detail": store.ErrCredentialEncryptionMode.Error()})
		return
	}
	id := r.PathValue("instanceID")
	mode := body.Mode
	version, err := s.mutateIf(ctx, pre, func(tx pgx.Tx) error {
		return store.SetCredentialPolicy(ctx, tx, id, mode, s.root, TokenIDFrom(ctx))
	})
	s.writeCredentialPolicy(w, id, mode, version, err)
}

func (s *Server) writeCredentialPolicy(w http.ResponseWriter, id string, mode store.CredentialEncryption, version int64, err error) {
	switch {
	case err == nil:
		setETag(w, version)
		writeJSON(w, http.StatusOK, map[string]any{"instance_id": id, "mode": mode, "config_version": version})
	case writePreconditionFailure(w, err):
	case errors.Is(err, store.ErrInstanceUnknown):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "instance_not_found"})
	case errors.Is(err, store.ErrCredentialEncryptionMode):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_credential_encryption", "detail": err.Error()})
	case errors.Is(err, store.ErrCredentialEncryptionKey):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "credential_encryption_key_required", "detail": err.Error()})
	default:
		s.log.Error("accessing credential encryption policy", "instance_id", id, "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
	}
}
