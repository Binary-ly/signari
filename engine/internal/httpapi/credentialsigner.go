package httpapi

import (
	"errors"
	"time"

	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/oid4vci"
	"signari.dev/engine/internal/tokens"
)

// SetCredentialSigningChains runs during construction, before serving traffic.
// A key promotion without a matching certificate must never silently downgrade.
func (s *Server) SetCredentialSigningChains(chains *oid4vci.SigningChains) error {
	if chains == nil || s.credentialChains != nil {
		return errors.New("expected one credential signing configuration")
	}
	check := func() error {
		key, err := s.cfg.Keys.Active(keys.ES256)
		if err != nil {
			return err
		}
		_, err = chains.Header(s.credentialIssuerID(), key.Signer().Public(), time.Now())
		return err
	}
	if err := check(); err != nil {
		return err
	}
	s.credentialChains = chains
	s.AddReadinessCheck("credential_signing_chain", check)
	return nil
}

// Hold the same key for the whole batch even if rotation happens mid-request.
func (s *Server) credentialSigner(withChain bool, at time.Time) (func([]byte, string) (string, error), error) {
	key, err := s.cfg.Keys.Active(keys.ES256)
	if err != nil {
		return nil, err
	}
	signer := tokens.NewSigner(key)
	if !withChain || s.credentialChains == nil {
		return signer.SignRaw, nil
	}
	header, err := s.credentialChains.Header(s.credentialIssuerID(), key.Signer().Public(), at)
	if err != nil {
		return nil, err
	}
	return func(payload []byte, typ string) (string, error) { return signer.SignCredential(payload, typ, header) }, nil
}
