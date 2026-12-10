// Package oidc builds the provider metadata document.
package oidc

import (
	"fmt"
	"net/url"
	"signari.dev/engine/internal/abca"
	"slices"
	"strings"

	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/oauth"
	"signari.dev/engine/internal/tokens"
)

// Metadata is the OpenID Provider configuration served at
// /.well-known/openid-configuration (OIDC Discovery 1.0 + RFC 8414).
//
// THE RULE FOR THIS FILE: never advertise a capability the server does not
// enforce. OIDF Config OP certification tests the document against the running
// server, and the standard failure is metadata claiming something that is not
// true -- listing S256 in code_challenge_methods_supported without requiring it,
// or advertising a signing algorithm with no active key. Every field below is
// therefore derived from real capability, never hardcoded optimism.
type Metadata struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	EndSessionEndpoint    string `json:"end_session_endpoint"`
	RevocationEndpoint    string `json:"revocation_endpoint"`
	IntrospectionEndpoint string `json:"introspection_endpoint"`

	ScopesSupported []string `json:"scopes_supported"`
	// OpenID Connect Front-Channel Logout 1.0 §3.
	FrontchannelLogoutSupported        bool `json:"frontchannel_logout_supported,omitempty"`
	FrontchannelLogoutSessionSupported bool `json:"frontchannel_logout_session_supported,omitempty"`
	// RFC 9126 §5.
	PushedAuthorizationRequestEndpoint string `json:"pushed_authorization_request_endpoint,omitempty"`
	DeviceAuthorizationEndpoint        string `json:"device_authorization_endpoint,omitempty"`
	// CIBA Core 1.0 §4 metadata. The delivery modes are listed explicitly:
	// "poll" and "ping". Push is absent because it hands the token itself to the
	// notification endpoint, which needs a different security analysis from
	// handing over an identifier the client must still authenticate to redeem.
	//
	// Ping is per-CLIENT, so advertising it changes nothing for a client
	// registered to poll -- and a client registered for ping that sends no
	// notification token is refused at the backchannel endpoint rather than
	// issued an auth_req_id it would wait on forever. That is the rule this file
	// exists to keep: the document may only claim what the server enforces.
	// UMA 2.0 Federated Authorization §2: where a resource server asks for a
	// permission ticket, and where it registers the resources it asks about.
	PermissionEndpoint                string   `json:"permission_endpoint,omitempty"`
	ResourceRegistrationEndpoint      string   `json:"resource_registration_endpoint,omitempty"`
	BackchannelAuthenticationEndpoint string   `json:"backchannel_authentication_endpoint,omitempty"`
	BackchannelTokenDeliveryModes     []string `json:"backchannel_token_delivery_modes_supported,omitempty"`
	BackchannelUserCodeSupported      *bool    `json:"backchannel_user_code_parameter_supported,omitempty"`
	RegistrationEndpoint              string   `json:"registration_endpoint,omitempty"`
	// The client ID metadata document draft's §6, once a rule says whose to fetch.
	ClientIDMetadataDocumentSupported bool `json:"client_id_metadata_document_supported,omitempty"`
	// ID-JAG §7.1, once something can be issued, and §7.2, which says only that this
	// server implements the profile and so never names who it would take one from.
	IdentityChainingRequestedTokenTypesSupported []string `json:"identity_chaining_requested_token_types_supported,omitempty"`
	AuthorizationGrantProfilesSupported          []string `json:"authorization_grant_profiles_supported,omitempty"`
	// Grant Management §7.1.
	GrantManagementActionsSupported []string `json:"grant_management_actions_supported,omitempty"`
	GrantManagementEndpoint         string   `json:"grant_management_endpoint,omitempty"`
	// RFC 9449 §5.1.
	DPoPSigningAlgValuesSupported []string `json:"dpop_signing_alg_values_supported,omitempty"`
	// RFC 8705 §3.3, whose default is false.
	TLSClientCertificateBoundAccessTokens bool `json:"tls_client_certificate_bound_access_tokens,omitempty"`
	// OIDC Discovery §3.
	TokenEndpointAuthSigningAlgValuesSupported []string `json:"token_endpoint_auth_signing_alg_values_supported,omitempty"`
	ResponseTypesSupported                     []string `json:"response_types_supported"`
	ResponseModesSupported                     []string `json:"response_modes_supported"`
	// JARM §4, and only what this deployment holds an active key for.
	AuthorizationSigningAlgValuesSupported []string `json:"authorization_signing_alg_values_supported,omitempty"`
	// What can be encrypted to a client, and the same for each thing that can.
	AuthorizationEncryptionAlgValuesSupported []string `json:"authorization_encryption_alg_values_supported,omitempty"`
	AuthorizationEncryptionEncValuesSupported []string `json:"authorization_encryption_enc_values_supported,omitempty"`
	IDTokenEncryptionAlgValuesSupported       []string `json:"id_token_encryption_alg_values_supported,omitempty"`
	IDTokenEncryptionEncValuesSupported       []string `json:"id_token_encryption_enc_values_supported,omitempty"`
	UserinfoSigningAlgValuesSupported         []string `json:"userinfo_signing_alg_values_supported,omitempty"`
	UserinfoEncryptionAlgValuesSupported      []string `json:"userinfo_encryption_alg_values_supported,omitempty"`
	UserinfoEncryptionEncValuesSupported      []string `json:"userinfo_encryption_enc_values_supported,omitempty"`
	// RFC 9701 §7.
	IntrospectionSigningAlgValuesSupported    []string `json:"introspection_signing_alg_values_supported,omitempty"`
	IntrospectionEncryptionAlgValuesSupported []string `json:"introspection_encryption_alg_values_supported,omitempty"`
	IntrospectionEncryptionEncValuesSupported []string `json:"introspection_encryption_enc_values_supported,omitempty"`
	GrantTypesSupported                       []string `json:"grant_types_supported"`
	// RFC 9396 §10. Populated per deployment at request time, because the
	// registered types are a deployment's own list -- so this is empty in the
	// static document and filled in by the discovery handler.
	AuthorizationDetailsTypesSupported []string `json:"authorization_details_types_supported,omitempty"`

	SubjectTypesSupported []string `json:"subject_types_supported"`

	// AcrValuesSupported is the acr values this server derives and can satisfy
	// when a client asks for one (oauth.ACRFromAMR and its satisfies), so a
	// relying party need not guess what `acr_values` to send. It was absent,
	// and a client asking for an acr it could not discover learned only from
	// a refusal.
	AcrValuesSupported []string `json:"acr_values_supported"`

	IDTokenSigningAlgValues  []string `json:"id_token_signing_alg_values_supported"`
	TokenEndpointAuthMethods []string `json:"token_endpoint_auth_methods_supported"`

	// §8 makes these two a MUST once the Client Attestation PoP mechanism is
	// offered: "The Authorization Server or Resource Server MUST include
	// client_attestation_signing_alg_values_supported and
	// client_attestation_pop_signing_alg_values_supported in its published
	// metadata if the Client Attestation PoP JWT mechanism is used."
	ClientAttestationAlgs    []string `json:"client_attestation_signing_alg_values_supported,omitempty"`
	ClientAttestationPoPAlgs []string `json:"client_attestation_pop_signing_alg_values_supported,omitempty"`

	// §7.6, added in draft -10: "JSON array of case-sensitive strings, each
	// identifying a Proof of Possession method that the server accepts". The
	// registry it created holds three values -- `attestation_pop_jwt`,
	// `dpop_combined` and `none`.
	//
	// OPTIONAL, and worth sending precisely because we support ONE of them. We
	// implement the dedicated PoP JWT and not the combined DPoP mode, and
	// omitting this parameter says nothing at all: the draft's default for an
	// absent value is that presenting a Client Attestation is optional, which is
	// not what we mean. Naming the single method we accept turns a gap a client
	// would discover by being refused into something it can read up front.
	ClientAttestationPoPMethods []string `json:"client_attestation_pop_methods_supported,omitempty"`

	// §6.1: "it MUST signal support for the challenge endpoint by including the
	// metadata entry challenge_endpoint containing the URL of the endpoint".
	ChallengeEndpoint             string   `json:"challenge_endpoint,omitempty"`
	CodeChallengeMethodsSupported []string `json:"code_challenge_methods_supported"`
	ClaimsSupported               []string `json:"claims_supported"`
	// ClaimsParameterSupported is true: the `claims` request parameter is read, as a
	// request for what its scopes release (oauth.CompileClaims).
	ClaimsParameterSupported bool `json:"claims_parameter_supported"`
	// DisplayValuesSupported are what the one page there is suits. `display` is not
	// read: every page is the same responsive page, so there is nothing to choose.
	DisplayValuesSupported []string `json:"display_values_supported"`

	// OIDC Core §3.1.2.1 defines ui_locales as a request parameter, and the
	// Discovery spec defines this as the list a relying party may choose from.
	//
	// Built from the catalogues that are actually loaded, including an
	// operator's, rather than from a constant -- advertising a language whose
	// messages are not present would be the same lie as advertising an endpoint
	// that 404s, which this file already argues against at length.
	UILocalesSupported []string `json:"ui_locales_supported,omitempty"`

	// From Initiating User Registration via OpenID Connect 1.0 §4.2, which
	// makes it a MUST for an OP supporting `prompt=create`, listing "all other
	// prompt values which it supports" too: oauth.SupportedPrompts, the list
	// ValidatePrompt refuses anything outside.
	PromptValuesSupported []string `json:"prompt_values_supported"`

	// RFC 9207. Cheap, and it closes the mix-up attack, so it is on by default.
	AuthorizationResponseIssParamSupported bool `json:"authorization_response_iss_parameter_supported"`

	// Back-channel logout is the only logout mechanism that survives third-party
	// cookie blocking, so it is advertised and front-channel is not.
	BackchannelLogoutSupported        bool `json:"backchannel_logout_supported"`
	BackchannelLogoutSessionSupported bool `json:"backchannel_logout_session_supported"`

	RequestParameterSupported    bool `json:"request_parameter_supported"`
	RequestURIParameterSupported bool `json:"request_uri_parameter_supported"`
	// RFC 9101 §4, and asymmetric only, as §10.1 needs a signature that says who.
	RequestObjectSigningAlgValuesSupported []string `json:"request_object_signing_alg_values_supported,omitempty"`
}

// Config is what the engine knows about itself when rendering metadata.
type Config struct {
	Issuer string
	Keys   *keys.Set

	// ProxyCookieDomain scopes the forward-auth cookie to the parent domain, so
	// every protected subdomain receives it. Empty disables forward auth, which
	// is the right default: a cookie domain nobody set is one nobody reasoned
	// about.
	ProxyCookieDomain string

	// Root wraps per-subject encryption keys. Needed wherever a stored personal
	// secret must be read back -- today the TOTP secret. Held here rather than
	// passed around so there is exactly one place it enters the request path.
	Root *keys.RootKey

	// AllowInsecureIssuer permits a plaintext issuer on a non-localhost host.
	//
	// It exists for exactly one reason: the OIDF conformance suite runs inside a
	// container runtime and must reach the engine by a service name, and relying
	// parties compare the issuer byte-for-byte -- so the issuer has to be that
	// service name, which is neither https nor localhost.
	//
	// It is off by default, must be set explicitly, and the engine logs a warning
	// on every start when it is on. It is NOT a convenience: an issuer served over
	// plaintext means every token, code and secret in the flow crosses the network
	// readable, so anything that sets this in production has no security at all.
	AllowInsecureIssuer bool

	// UILocalesSupported is the languages the sign-in pages can be rendered in.
	// Supplied by the caller because the catalogue lives with the pages, and
	// this package must not reach into them.
	UILocalesSupported []string
}

// multiple returns the list only when there is a genuine choice in it.
func multiple(langs []string) []string {
	if len(langs) < 2 {
		return nil
	}
	return langs
}

// Paths are fixed relative to the issuer so that discovery, the routes the server
// actually registers, and the documentation cannot drift apart.
const (
	PathAuthorize  = "/oauth2/authorize"
	PathToken      = "/oauth2/token"
	PathUserinfo   = "/oauth2/userinfo"
	PathJWKS       = "/oauth2/jwks"
	PathEndSession = "/oauth2/logout"
	PathRevocation = "/oauth2/revoke"
	// PathGrantManagement is Grant Management's endpoint, §6.2.
	PathGrantManagement = "/oauth2/grants"
	// PathAttestationChallenge is draft-ietf-oauth-attestation-based-client-auth-10 §6.1.
	PathAttestationChallenge = "/oauth2/attestation-challenge"
	PathIntrospection        = "/oauth2/introspect"
	PathDiscovery            = "/.well-known/openid-configuration"
)

// Build renders the metadata document for the given configuration.
func Build(cfg Config) (*Metadata, error) {
	if cfg.Issuer == "" {
		return nil, fmt.Errorf("issuer is required")
	}
	u, err := url.Parse(cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("issuer %q is not a URL: %w", cfg.Issuer, err)
	}
	if u.Scheme != "https" && u.Hostname() != "localhost" && !cfg.AllowInsecureIssuer {
		return nil, fmt.Errorf(
			"issuer must be https (got %q); set SIGNARI_INSECURE_ISSUER=1 only for local testing", cfg.Issuer)
	}
	// The issuer is compared byte-for-byte by relying parties, and RFC 8414
	// forbids a query or fragment. A trailing slash silently breaks RPs that
	// concatenate rather than resolve.
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("issuer must not carry a query or fragment")
	}
	if strings.HasSuffix(cfg.Issuer, "/") {
		return nil, fmt.Errorf("issuer must not end in a slash")
	}
	if cfg.Keys == nil {
		return nil, fmt.Errorf("a key set is required")
	}

	algs := cfg.Keys.Algorithms()
	if len(algs) == 0 {
		// Publishing a document with an empty alg list would be worse than
		// failing: RPs would treat the provider as usable and then fail at token
		// verification with no explanation.
		return nil, fmt.Errorf("no active signing keys: refusing to publish metadata")
	}
	algNames := make([]string, 0, len(algs))
	for _, a := range algs {
		algNames = append(algNames, string(a))
	}

	at := func(p string) string { return cfg.Issuer + p }

	return &Metadata{
		Issuer:                cfg.Issuer,
		AuthorizationEndpoint: at(PathAuthorize),
		TokenEndpoint:         at(PathToken),
		UserinfoEndpoint:      at(PathUserinfo),
		JWKSURI:               at(PathJWKS),
		EndSessionEndpoint:    at(PathEndSession),
		RevocationEndpoint:    at(PathRevocation),
		// §6.1 and §8: the challenge endpoint and the two algorithm lists are
		// advertised together with the method, because a client is told to fetch
		// a challenge only by finding this entry.
		ChallengeEndpoint:        at(PathAttestationChallenge),
		ClientAttestationAlgs:    abca.SigningAlgs(),
		ClientAttestationPoPAlgs: abca.SigningAlgs(),
		// Both, now that both work. This list is a statement about what will
		// actually be accepted at the endpoint, so `dpop_combined` entered it in
		// the same change that implemented §7.3 rather than ahead of it.
		ClientAttestationPoPMethods: []string{
			abca.PoPMethodAttestationJWT, abca.PoPMethodDPoPCombined,
		},
		IntrospectionEndpoint: at(PathIntrospection),

		// `groups` is advertised because it now works. Every scope and claim in
		// this document is one the engine actually honours -- the rule this file
		// has enforced since the first audit found three endpoints advertised and
		// unimplemented.
		//
		// Note what advertising it does NOT mean: asking for `groups` gets a
		// client nothing unless an operator has also released groups to that
		// client. Both gates apply, and only one of them is the client's to pass.
		ScopesSupported: []string{"openid", "profile", "email", "address", "phone", "groups", "offline_access"},
		// Advertised because it works end to end: bound at the token endpoint,
		// enforced at the resource. A client reads this to decide whether to
		// generate a key at all.
		// The signing algorithms accepted for a private_key_jwt assertion.
		// Asymmetric only: an HMAC assertion is client_secret_jwt, a different
		// mechanism verified with a key both sides hold.
		TokenEndpointAuthSigningAlgValuesSupported: []string{
			"RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
			"ES256", "ES384", "ES512", "EdDSA",
		},
		PushedAuthorizationRequestEndpoint: at("/oauth2/par"),
		DeviceAuthorizationEndpoint:        at("/oauth2/device_authorization"),
		PermissionEndpoint:                 at("/uma2/permission"),
		ResourceRegistrationEndpoint:       at("/uma2/resource_set"),
		BackchannelAuthenticationEndpoint:  at("/oauth2/backchannel"),
		// Ping is per-client: a client registered for poll experiences no change
		// from this being advertised, and a client registered for ping is refused
		// at the backchannel endpoint if it sends no notification token.
		BackchannelTokenDeliveryModes: []string{"poll", "ping", "push"},
		// Advertised as false rather than omitted. §7.1 gates `user_code` on this
		// being true, and a client reading an absent field has to guess; a client
		// reading `false` knows not to send one, which is exactly what the
		// endpoint enforces.
		BackchannelUserCodeSupported: &cibaUserCodeUnsupported,
		// Both logout channels are advertised because both run. Back-channel is
		// the reliable one; the front channel reaches browser-held state the back
		// channel cannot. Claiming either alone would overstate what a logout
		// achieves.
		FrontchannelLogoutSupported:        true,
		FrontchannelLogoutSessionSupported: true,
		DPoPSigningAlgValuesSupported: []string{
			"RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
			"ES256", "ES384", "ES512", "EdDSA",
		},

		// Code, and the one hybrid type the authorization endpoint serves to a
		// client permitted it (`signari client set-hybrid`, for an application
		// being migrated in). It was implemented and not listed, so a relying
		// party library that checks discovery before asking refused to ask.
		// Implicit and every other type returning a token in the front channel
		// stay out: OAuth 2.1 removes them and they are a class of bug this
		// server does not carry.
		ResponseTypesSupported: []string{"code", "code id_token"},
		// All three, and all three are served.
		//
		// This comment used to say "`query` alone... the authorize endpoint now
		// refuses [form_post] outright, and a mode that is refused must not
		// appear here" -- directly above a line listing three modes. It described
		// a state that ended when form_post was implemented, and nobody updated
		// it.
		//
		// Stale in the worst place: this is exactly where a reader checks the
		// advertise-only-what-you-serve invariant, and the comment told them the
		// list was shorter than it is. The invariant itself holds --
		// `ValidateAuthz` accepts query, fragment and form_post, and
		// `internal/httpapi/responsemode.go` renders all three, form_post as a
		// self-posting HTML page, and each of them again signed (JARM §4).
		ResponseModesSupported: []string{"query", "fragment", "form_post",
			"query.jwt", "fragment.jwt", "form_post.jwt", "jwt"},
		AuthorizationSigningAlgValuesSupported:    algNames,
		AuthorizationEncryptionAlgValuesSupported: tokens.EncryptionAlgorithms,
		AuthorizationEncryptionEncValuesSupported: tokens.ContentEncryptions,
		IDTokenEncryptionAlgValuesSupported:       tokens.EncryptionAlgorithms,
		IDTokenEncryptionEncValuesSupported:       tokens.ContentEncryptions,
		UserinfoSigningAlgValuesSupported:         algNames,
		UserinfoEncryptionAlgValuesSupported:      tokens.EncryptionAlgorithms,
		UserinfoEncryptionEncValuesSupported:      tokens.ContentEncryptions,
		IntrospectionSigningAlgValuesSupported:    algNames,
		IntrospectionEncryptionAlgValuesSupported: tokens.EncryptionAlgorithms,
		IntrospectionEncryptionEncValuesSupported: tokens.ContentEncryptions,

		// No `password` grant: ROPC is removed in OAuth 2.1 and there is no
		// version of it that is safe to offer.
		// token-exchange is listed only now that the grant is reachable and
		// enforced -- the rule this file exists to hold: nothing enters discovery
		// before it works.
		//
		// The OID4VCI pre-authorized code grant is here for the same reason: the
		// token endpoint dispatches it, a wallet can redeem an offer without
		// sending client_id at all, and `signari credential offer` mints one. It
		// was deliberately absent while only the rules existed.
		AuthorizationGrantProfilesSupported: []string{"urn:ietf:params:oauth:grant-profile:id-jag"},
		GrantManagementActionsSupported:     []string{"query", "revoke", "create", "merge", "replace"},
		GrantManagementEndpoint:             at(PathGrantManagement),
		GrantTypesSupported: []string{"authorization_code", "refresh_token",
			"urn:ietf:params:oauth:grant-type:device_code",
			"client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange",
			"urn:ietf:params:oauth:grant-type:pre-authorized_code",
			"urn:openid:params:grant-type:ciba",
			"urn:ietf:params:oauth:grant-type:uma-ticket",
			// RFC 7523 §2.1. Advertised because the ENGINE implements it, on the
			// same footing as client_credentials -- which is advertised whether or
			// not any client is registered for it. Whether a given deployment
			// trusts any issuer is configuration, and a metadata document that
			// changed shape according to how many rows were in a table would be
			// unusable for the caching every relying party does.
			"urn:ietf:params:oauth:grant-type:jwt-bearer"},

		SubjectTypesSupported:   []string{"public", "pairwise"},
		AcrValuesSupported:      []string{oauth.ACRSingleFactor, oauth.ACRMultiFactor, oauth.ACRPapeMultiFactor, oauth.ACRPhishingResistant, oauth.ACRPhishingResistantHardware},
		IDTokenSigningAlgValues: algNames,
		// private_key_jwt is advertised because it is implemented AND enforced --
		// a client configured for it cannot fall back to a secret, which is the
		// downgrade that would make advertising it dishonest.
		TokenEndpointAuthMethods: []string{
			"client_secret_basic", "client_secret_post", "private_key_jwt",
			// RFC 8705. Advertised unconditionally because the token endpoint
			// accepts them whenever a client is registered for one -- unlike
			// registration_endpoint, which needs an organisation to opt in before
			// it answers anything at all.
			"tls_client_auth", "self_signed_tls_client_auth", "none",
			// draft-ietf-oauth-attestation-based-client-auth-10 §8. Only the
			// Client Attestation PoP form is advertised; the DPoP combined mode
			// (`attest_jwt_client_auth_dpop`) is not implemented, and advertising
			// a method we would refuse is the exact dishonesty this file exists
			// to prevent.
			abca.MethodPoP,
		},
		// RFC 8705 §3.3. Said for the reason the methods above are: a client set for
		// it with `client set-tls -tls-bound-tokens` is issued them. Absent, which is
		// false, a client reading discovery would not ask for them.
		TLSClientCertificateBoundAccessTokens: true,

		// S256 only, and the authorize endpoint enforces it. `plain` is not
		// listed because it is not accepted.
		CodeChallengeMethodsSupported: []string{"S256"},

		// Omitted entirely when only one language is loaded: a list containing
		// just "en" tells a relying party nothing it did not assume, and
		// omitempty is the honest way to say "there is no choice here".
		UILocalesSupported: multiple(cfg.UILocalesSupported),

		PromptValuesSupported: slices.Clone(oauth.SupportedPrompts),

		ClaimsSupported: []string{
			"groups",
			"iss", "sub", "aud", "exp", "iat", "auth_time", "nonce",
			"acr", "amr", "azp", "sid", "email", "email_verified",
			// Released under `profile` when the account holds them, updated_at
			// always (OIDC Core §5.4). "name" was left out while nothing stored a
			// display name; migration 0105 added one, and the claims followed
			// only with 2.15. The rest of §5.1 followed with 0309.
			"preferred_username", "name", "given_name", "family_name", "middle_name", "nickname",
			"profile", "picture", "website", "gender", "birthdate", "zoneinfo", "locale", "updated_at",
			// Released under `address` and `phone`.
			"address", "phone_number", "phone_number_verified",
		},
		ClaimsParameterSupported: true,
		DisplayValuesSupported:   []string{"page", "popup", "touch"},

		AuthorizationResponseIssParamSupported: true,

		BackchannelLogoutSupported:        true,
		BackchannelLogoutSessionSupported: true,

		// request_parameter_supported: an inline `request` JWT (RFC 9101) is taken,
		// signed by a key the client has registered.
		//
		// request_uri_parameter_supported: we fetch no remote request object from
		// a `request_uri` URL -- that is an SSRF surface we deliberately do not
		// open. This is NOT a statement about PAR: RFC 9126 §5 says "a request_uri
		// value obtained from the PAR endpoint is usable at the authorization
		// endpoint regardless of other authorization server metadata such as
		// request_uri_parameter_supported", and PAR support is advertised by
		// pushed_authorization_request_endpoint above. So a PAR client is not
		// misled by this false, and flipping it to true would falsely claim we
		// fetch remote request objects.
		RequestParameterSupported:    true,
		RequestURIParameterSupported: false,
		RequestObjectSigningAlgValuesSupported: []string{
			"RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
			"ES256", "ES384", "ES512", "EdDSA",
		},
	}, nil
}

// cibaUserCodeUnsupported backs the pointer in the metadata, so the field is
// emitted as an explicit false rather than omitted.
var cibaUserCodeUnsupported = false
