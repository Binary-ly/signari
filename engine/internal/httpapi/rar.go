package httpapi

import (
	"context"
	"net/url"
	"slices"
	"strings"

	"signari.dev/engine/internal/clients"
	"signari.dev/engine/internal/oauth"
	"signari.dev/engine/internal/oid4vci"
	"signari.dev/engine/internal/rar"
	"signari.dev/engine/internal/store"
)

// RFC 9396 Rich Authorization Requests, at the HTTP boundary.

const credentialScopePath = "/oid4vci/scope/"

// Ordinary sign-ins need neither a scope URL nor a credential lookup.
func (s *Server) parseAuthorizationRequest(query url.Values) oauth.AuthzRequest {
	req := oauth.ParseAuthz(query)
	if strings.Contains(req.Scope, credentialScopePath) {
		req.CredentialScopePrefix = s.credentialScopePrefix()
	}
	return req
}

func (s *Server) credentialScopePrefix() string {
	return strings.TrimSuffix(s.credentialIssuerID(), "/") + credentialScopePath
}

func (s *Server) credentialScope(id string) string {
	return s.credentialScopePrefix() + url.PathEscape(id)
}

// resolveAuthorizationDetails validates the request against what this client
// may request.
//
// The registry is scoped to the client, so a type the deployment defines but
// this client was not registered for is an UNKNOWN type here — §5's first
// condition — rather than a known type quietly dropped later. The distinction is
// the whole point: a dropped permission produces a token weaker than the consent
// screen described, and nobody finds out until something fails in production.
func (s *Server) resolveAuthorizationDetails(ctx context.Context, c *clients.Client, req *oauth.AuthzRequest) *oauth.AuthzError {
	if req.RawAuthorizationDetails == "" && req.CredentialScopePrefix == "" {
		return nil
	}
	details, objs, err := rar.Parse(req.RawAuthorizationDetails)
	if err != nil {
		return &oauth.AuthzError{Code: rar.ErrorCode, Description: err.Error(), Disposition: oauth.DispositionRedirect}
	}
	ordinary, scopes := oauth.SplitCredentialScopes(strings.Fields(req.Scope), req.CredentialScopePrefix)
	explicit := rar.CredentialConfigurations(details)
	var configured map[string]oid4vci.Configuration
	if len(explicit) > 0 || len(scopes) > 0 {
		configured, err = store.CredentialConfigurations(ctx, s.db, c.OrgID)
		if err != nil {
			s.log.ErrorContext(ctx, "reading credential configurations", "err", err)
			return &oauth.AuthzError{Code: "server_error", Description: "unavailable", Disposition: oauth.DispositionRedirect}
		}
	}
	if len(scopes) > 0 {
		// §5.1.2. Resolve only exact names from this client's organisation.
		// Keep the explicit selection when both forms refer to the same credential.
		byScope := make(map[string]string, len(configured))
		for id := range configured {
			byScope[s.credentialScope(id)] = id
		}
		granted := ordinary
		for _, name := range scopes {
			id, ok := byScope[name]
			if !ok {
				continue
			}
			delete(byScope, name)
			granted = append(granted, name)
			if !slices.Contains(explicit, id) {
				details = append(details, rar.Detail{Type: rar.CredentialType, CredentialConfigurationID: id, CredentialScope: name})
				objs = append(objs, nil) // Synthesized detail has no wallet-supplied fields.
			}
		}
		if len(explicit) == 0 && len(granted) == len(ordinary) {
			// Never turn an unknown credential into a general-purpose access token.
			return &oauth.AuthzError{Code: "invalid_scope", Description: "no requested credential is available", Disposition: oauth.DispositionRedirect}
		}
		req.Scope = strings.Join(granted, " ")
	}
	if len(details) == 0 {
		return nil
	}

	reg, rerr := store.AuthorizationDetailTypes(ctx, s.db, c.OrgID, c.ClientID)
	if rerr != nil {
		s.log.ErrorContext(ctx, "loading authorization detail types", "err", rerr)
		return &oauth.AuthzError{
			Code: "server_error", Description: "unavailable",
			Disposition: oauth.DispositionRedirect,
		}
	}
	if len(reg) == 0 {
		// No types registered for this client at all. Saying so plainly, because
		// "unknown type X" would send an operator looking at the type name when
		// the missing piece is the registration.
		return &oauth.AuthzError{
			Code: rar.ErrorCode,
			Description: "this client is not registered for any authorization " +
				"details type",
			Disposition: oauth.DispositionRedirect,
		}
	}
	if verr := rar.Validate(details, objs, reg); verr != nil {
		return &oauth.AuthzError{
			Code: rar.ErrorCode, Description: verr.Error(),
			Disposition: oauth.DispositionRedirect,
		}
	}
	if cerr := s.credentialDetailsRefused(configured, details); cerr != nil {
		return cerr
	}
	if len(configured) > 0 && len(req.Resources) > 0 {
		// The resource identifies the issuer. mintSet binds the resulting token
		// exclusively to its credential endpoint, even after refresh.
		if !slices.Equal(req.Resources, []string{s.credentialIssuerID()}) {
			return &oauth.AuthzError{Code: "invalid_target", Description: "resource must name this credential issuer", Disposition: oauth.DispositionRedirect}
		}
		req.Resources = nil
	}
	if s.walletMayRefresh(c, details, strings.Fields(req.Scope)) {
		details[0].SessionRefresh = true
	}
	req.AuthorizationDetails = details
	return nil
}
