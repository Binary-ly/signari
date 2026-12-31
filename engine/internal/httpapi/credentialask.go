package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/abca"
	"signari.dev/engine/internal/clients"
	"signari.dev/engine/internal/oauth"
	"signari.dev/engine/internal/oid4vci"
	"signari.dev/engine/internal/rar"
	"signari.dev/engine/internal/store"
)

// The authorization code flow of OID4VCI: a wallet asks for a credential at
// the authorization endpoint with details of type openid_credential, the holder
// signs in and approves it, and the token it gets names what it was granted.

var errEmptyCredentialGrant = errors.New("a refresh must retain an approved credential")
var errWalletGrantEnded = errors.New("this wallet may no longer request credentials")

// SetWalletSessionRefresh is a startup option. It never grants offline access.
func (s *Server) SetWalletSessionRefresh(on bool) {
	s.walletSessionRefresh = on
}

// An attested wallet requesting exactly one credential can renew that same
// grant during the holder's session. Require the same policy at redemption
// and rotation. A change in policy cannot upgrade a previously issued code.
func (s *Server) walletMayRefresh(c *clients.Client, details []rar.Detail, scopes []string) bool {
	return s.walletSessionRefresh && len(details) == 1 && len(scopes) == 1 &&
		details[0].Type == rar.CredentialType && details[0].CredentialScope != "" &&
		details[0].CredentialScope == scopes[0] && scopes[0] == s.credentialScope(details[0].CredentialConfigurationID) &&
		c.Type == "confidential" && c.TokenEndpointAuthMethod == abca.MethodPoP &&
		c.DPoPBoundAccessTokens && c.RequirePKCE && c.RequirePAR &&
		c.AllowsGrantType("authorization_code") && c.AllowsGrantType("refresh_token")
}

func (s *Server) checkWalletGrant(ctx context.Context, tx pgx.Tx, c *clients.Client, granted []rar.Detail, targets []string) error {
	if len(granted) == 0 || granted[0].Type != rar.CredentialType {
		return nil
	}
	if len(targets) != 0 && !slices.Equal(targets, []string{s.credentialIssuerID()}) {
		return errUnregisteredResource
	}
	allowed, err := store.LockWalletPermission(ctx, tx, c.OrgID, c.ClientID)
	if err != nil {
		return err
	}
	if !allowed {
		return errWalletGrantEnded
	}
	return nil
}

// credentialDetailsRefused is what a request for credentials has to be whoever
// signs in, refused as RFC 9396 §5 refuses any other detail.
//
// Alone among the details of a request, because the token it gets is good at the
// credential endpoint and nowhere else (see issuanceOnly): another detail beside
// it would be approved on the consent screen and carried by a token no resource
// server takes, which is a permission weaker than it was shown to be.
func (s *Server) credentialDetailsRefused(configured map[string]oid4vci.Configuration,
	details []rar.Detail) *oauth.AuthzError {

	wanted := rar.CredentialConfigurations(details)
	if len(wanted) == 0 {
		return nil
	}
	refuse := func(why string) *oauth.AuthzError {
		return &oauth.AuthzError{Code: rar.ErrorCode, Description: why, Disposition: oauth.DispositionRedirect}
	}
	if len(wanted) != len(details) {
		return refuse("details of type " + rar.CredentialType + " get a token good only at the credential " +
			"endpoint, so they are asked for alone")
	}
	seen := map[string]bool{}
	for i, d := range details {
		if seen[d.CredentialConfigurationID] {
			return refuse("request each credential configuration once, with its claims in a single list")
		}
		seen[d.CredentialConfigurationID] = true
		cfg, known := configured[d.CredentialConfigurationID]
		if !known {
			return refuse("this issuer offers no credential configuration " + d.CredentialConfigurationID)
		}
		// What the wallet asks to have in it, refused here if no credential of this
		// configuration could be one it takes, before anybody signs in for it.
		selected, required, err := cfg.SelectClaims(d.Claims)
		if err != nil {
			return refuse(err.Error())
		}
		details[i].CredentialVersion = credentialVersion(selected)
		details[i].Disclosure = &rar.Disclosure{Fixed: selected.AlwaysClaims, Selective: selected.SelectiveClaims, Required: required}
		// New wallets send this issuer per specs/oid4vci.txt:1277. Continue
		// accepting older local requests that omit the field.
		if len(d.Locations) > 0 && !slices.Equal(d.Locations, []string{s.credentialIssuerID()}) {
			return refuse("locations does not name this Credential Issuer")
		}
	}
	return nil
}

// This is a consistency marker. The signed access token authenticates the
// grant. A display label change does not change the approved credentials.
func credentialVersion(c oid4vci.Configuration) string {
	c.DisplayName = ""
	data, _ := json.Marshal(c)
	sum := sha256.Sum256(data)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// missingMandatoryClaim names a claim the wallet said it takes no credential
// without and the person's record has no value for, "" when there is none. Only a
// token that names what it was granted carries claims descriptions; an offer's
// token asks nothing of the record.
func (s *Server) missingMandatoryClaim(ctx context.Context, userID string, cfg oid4vci.Configuration,
	granted []rar.Detail) (string, error) {
	_, required, err := approvedCredential(cfg, granted)
	if err != nil {
		return err.Error(), nil
	}
	if len(required) == 0 {
		return "", nil
	}
	subject, err := store.CredentialSubject(ctx, s.db, userID)
	if err != nil {
		return "", err
	}
	return absentCredentialClaim(subject, required), nil
}

func approvedCredential(cfg oid4vci.Configuration, granted []rar.Detail) (oid4vci.Configuration, []string, error) {
	// A pre-authorized offer names the configuration without a claims list.
	if len(granted) == 0 {
		return cfg, nil, nil
	}
	for _, d := range granted {
		if d.Type != rar.CredentialType || d.CredentialConfigurationID != cfg.ID {
			continue
		}
		selected, required, err := cfg.SelectClaims(d.Claims)
		if err == nil && d.CredentialVersion == credentialVersion(selected) {
			return selected, required, nil
		}
		break
	}
	return cfg, nil, errors.New("the requested credential no longer matches the approval; request consent again")
}

func absentCredentialClaim(subject map[string]any, required []string) string {
	for _, name := range required {
		if v, ok := subject[name]; !ok || v == nil || v == "" {
			return "this account has no " + name + ", which the wallet takes no credential without"
		}
	}
	return ""
}

// credentialAskOf reads what an authorization request asks to have issued.
func credentialAskOf(req oauth.AuthzRequest, c *clients.Client, userID string) store.CredentialAsk {
	return store.CredentialAsk{OrgID: c.OrgID, UserID: userID, ClientID: c.ClientID,
		IssuerState: req.IssuerState, Configurations: rar.CredentialConfigurations(req.AuthorizationDetails)}
}

// credentialNotOpen is the refusal of a person who may not have what was asked for.
// It does not say which of the reasons, or that an offer exists for somebody else.
func credentialNotOpen() *oauth.AuthzError {
	return &oauth.AuthzError{Code: "access_denied", Description: "this credential has not been offered to this account",
		Disposition: oauth.DispositionRedirect}
}
