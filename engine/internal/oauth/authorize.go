// Package oauth implements the authorization endpoint's request validation.
package oauth

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"signari.dev/engine/internal/clients"
	"signari.dev/engine/internal/rar"
)

// AuthzRequest is a parsed, not-yet-validated /oauth2/authorize request.
type AuthzRequest struct {
	ClientID            string
	RedirectURI         string
	ResponseType        string
	Scope               string
	State               string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
	ResponseMode        string
	Prompt              string
	ACRValues           string
	MaxAge              *int
	Resources           []string // RFC 8707 `resource`, repeatable
	// RawAuthorizationDetails is RFC 9396 `authorization_details` as sent.
	RawAuthorizationDetails string
	// CredentialScopePrefix is supplied by the issuer, never by ParseAuthz.
	// The HTTP layer resolves these scopes as credential details before consent.
	CredentialScopePrefix string
	// AuthorizationDetails is the same thing parsed and validated against the
	// registered types. Carried on the request rather than re-parsed downstream,
	// so exactly one place decides what was asked for.
	AuthorizationDetails []rar.Detail
	// IssuerState is OID4VCI §5.1.3's `issuer_state`, handed back from an offer, and
	// proves nothing about who sent it: it could have been injected, so it only
	// counts for the person the offer named.
	IssuerState string

	// DPoPJKT is RFC 9449 §10's `dpop_jkt`: the JWK Thumbprint of the key the
	// issued code may be redeemed with.
	//
	// It closes the flow end to end in a way PKCE does not. PKCE binds the code
	// to a secret the client generated; this binds it to the KEY the resulting
	// token will be bound to, so a code intercepted in the front channel cannot
	// be redeemed by an attacker's own DPoP key.
	//
	// OPTIONAL per §10. A code issued without one is redeemable by any
	// correctly-proofed key, which is the behaviour that existed before.
	DPoPJKT string

	// IDTokenHint is an ID token this server issued, naming who the client expects
	// to be signed in.
	IDTokenHint string

	// GrantManagementAction and GrantID are Grant Management's §5.2 parameters.
	GrantManagementAction, GrantID string

	// Claims is OIDC Core §5.5's `claims` as sent. CompileClaims makes it scopes;
	// what it asks of the ID token alone is IDTokenClaimNames.
	Claims string

	// RequestObject is RFC 9101's `request`, which the handler verifies and takes off
	// the query before this is parsed, and RequestURI its `request_uri`, which is taken
	// only as a pushed request's handle, so neither is here for a request that is in
	// order. They are read so that one that is not can be REFUSED.
	//
	// These parameters were once simply not read -- which is not the same thing as
	// saying no. A client that puts state, nonce, scope or redirect_uri inside a
	// request object and has it ignored gets an authorization that proceeded on the
	// unprotected query parameters instead, with no indication that the integrity
	// protection it asked for was never applied. That is a silent downgrade of the
	// one guarantee a request object exists to provide.
	//
	// Found by the conformance suite
	// (oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported),
	// which reported it as a missing `state` and a mismatched nonce -- the
	// symptoms of the object being dropped, several steps from the cause.
	RequestObject string
	RequestURI    string
	// RequestObjectProblem says why the handler could not take RequestObject.
	RequestObjectProblem string
}

// ParseAuthz reads the query parameters. It does no validation: parsing and
// validating are separate so the validator can decide, per failure, whether the
// error may be redirected at all.
func ParseAuthz(q url.Values) AuthzRequest {
	return AuthzRequest{
		ClientID:            q.Get("client_id"),
		RedirectURI:         q.Get("redirect_uri"),
		ResponseType:        q.Get("response_type"),
		Scope:               q.Get("scope"),
		State:               q.Get("state"),
		Nonce:               q.Get("nonce"),
		CodeChallenge:       q.Get("code_challenge"),
		DPoPJKT:             q.Get("dpop_jkt"),
		CodeChallengeMethod: q.Get("code_challenge_method"),
		ResponseMode:        q.Get("response_mode"),
		Prompt:              q.Get("prompt"),
		ACRValues:           q.Get("acr_values"),
		IDTokenHint:         q.Get("id_token_hint"),
		// A POINTER, so "absent" and "max_age=0" stay distinguishable. They mean
		// opposite things: absent is "reuse whatever you have", zero is
		// "authenticate right now".
		MaxAge:    parseMaxAge(q.Get("max_age")),
		Resources: q["resource"],
		// The RAW parameter. Parsing it needs the registered types, which are a
		// database read, so it happens in the handler -- and this field keeps the
		// unparsed text so nothing downstream has to fetch it from the query
		// again and risk reading a different value than the one validated.
		RawAuthorizationDetails: q.Get(rar.Param),
		IssuerState:             q.Get("issuer_state"),
		RequestObject:           q.Get("request"),
		RequestURI:              q.Get("request_uri"),
		GrantManagementAction:   q.Get("grant_management_action"),
		GrantID:                 q.Get("grant_id"),
		Claims:                  q.Get("claims"),
	}
}

// The actions Grant Management's §5.2 defines.
const (
	GrantActionCreate  = "create"
	GrantActionMerge   = "merge"
	GrantActionReplace = "replace"
)

// grantManagementError is §5.1 and §5.4 of Grant Management, as far as a request can be
// judged before anybody is signed in: whose grant it names is asked at the code.
func grantManagementError(req AuthzRequest, c *clients.Client) string {
	if req.GrantManagementAction == "" && req.GrantID == "" {
		return ""
	}
	switch {
	// §5.1: "Grant management is restricted to confidential only clients".
	case c.Type != "confidential":
		return "grant management is for confidential clients"
	case req.GrantManagementAction == "":
		return "grant_id needs a grant_management_action"
	case req.GrantManagementAction == GrantActionCreate && req.GrantID != "":
		return "grant_id cannot be given with the create action"
	case req.GrantManagementAction == GrantActionCreate:
		return ""
	case req.GrantManagementAction != GrantActionMerge && req.GrantManagementAction != GrantActionReplace:
		return "that grant_management_action is not supported"
	case req.GrantID == "":
		return "that action needs a grant_id"
	}
	return ""
}

// Disposition says how an authorization error must reach the user agent.
type Disposition int

const (
	// DispositionDirect renders an error page on the provider. Used when the
	// request cannot be trusted enough to redirect anywhere.
	DispositionDirect Disposition = iota
	// DispositionRedirect sends the error back to the client's registered
	// redirect_uri as OAuth error parameters.
	DispositionRedirect
)

// AuthzError carries the OAuth error code plus how it may be delivered.
type AuthzError struct {
	Code        string
	Description string
	Disposition Disposition
}

func (e *AuthzError) Error() string { return e.Code + ": " + e.Description }

// StandardScopes returns the scopes that need no local declaration.
func StandardScopes() []string {
	return []string{"openid", "profile", "email", "address", "phone", "groups", "offline_access"}
}

// An OAuth client can request API access without requesting an identity
// token. Require an API scope and a target. The caller still checks the
// client's scope list and the organisation's resource registrations.
func apiScopes(scopes, resources []string) bool {
	if len(resources) == 0 {
		return false
	}
	api := false
	for _, scope := range scopes {
		if scope == "offline_access" {
			continue
		}
		if containsStr(StandardScopes(), scope) {
			return false
		}
		api = true
	}
	return api
}

func direct(code, desc string) *AuthzError {
	return &AuthzError{Code: code, Description: desc, Disposition: DispositionDirect}
}

func redirectErr(code, desc string) *AuthzError {
	return &AuthzError{Code: code, Description: desc, Disposition: DispositionRedirect}
}

// SplitCredentialScopes separates OID4VCI §5.1.2 requests from application
// scopes. Only the local issuer's reserved names are handled this way.
func SplitCredentialScopes(scopes []string, prefix string) (ordinary, wallet []string) {
	if prefix == "" {
		return scopes, nil
	}
	for _, name := range scopes {
		if strings.HasPrefix(name, prefix) {
			wallet = append(wallet, name)
		} else {
			ordinary = append(ordinary, name)
		}
	}
	return ordinary, wallet
}

// ValidateAuthz checks an authorization request against the registered client.
//
// THE ORDER OF THESE CHECKS IS THE SECURITY PROPERTY, not a style choice.
//
// Everything that runs before the redirect_uri is confirmed to be registered
// must fail DIRECTLY -- rendering an error on the provider -- because redirecting
// to an unverified URI turns the authorization endpoint into an open redirector,
// which is both an RFC 9700 violation and a phishing primitive. Only once the
// redirect target is known-registered may errors be sent to it.
//
// The sequence is therefore:
//
//  1. client_id present            -> direct
//  2. client exists                -> direct
//  3. client enabled               -> direct   (read live from the DB, never cached)
//  4. redirect_uri present + exact -> direct
//     --- redirect_uri is now trusted; everything below may redirect ---
//  5. response_type
//  6. PKCE
//  7. scope
//  8. response_mode
func ValidateAuthz(req AuthzRequest, c *clients.Client, lookupErr error) *AuthzError {
	// 1-2. Without a known client there is no registered redirect URI, so there
	// is nowhere safe to send anything.
	if strings.TrimSpace(req.ClientID) == "" {
		return direct("invalid_request", "client_id is required")
	}
	if lookupErr != nil || c == nil {
		return direct("invalid_client", "unknown client")
	}

	if !c.Enabled {
		return direct("unauthorized_client", "client is disabled")
	}
	// OpenID Federation §12.1.3: failing to establish trust means the redirect URI is
	// "invalid", so this is shown and not sent. A chain that resolved is looked at before
	// here, so what reaches this one is a client nothing vouches for any more. A client
	// from a metadata document the same: what it last said has run out and it could not
	// be asked again, and §5.1 has that abort the request.
	if c.FederationExpiry != nil && time.Now().After(*c.FederationExpiry) {
		return direct("invalid_client", "this client's registration has expired")
	}
	if c.OrgSuspended {
		return direct("unauthorized_client", "this organisation is suspended")
	}

	// 4. Exact match against the registered set. No default-if-only-one-registered
	// shortcut: that convenience has produced redirect bypasses elsewhere, and it
	// makes the request's meaning depend on registry state.
	if req.RedirectURI == "" {
		return direct("invalid_request", "redirect_uri is required")
	}
	if !c.HasRedirectURI(req.RedirectURI) {
		return direct("invalid_request", "redirect_uri is not registered for this client")
	}

	// --- From here the redirect target is trusted. ---

	// 4a. Request objects, refused rather than ignored. A client whose request object is
	// silently dropped proceeds on the query parameters believing the signed copy was
	// authoritative, so every value it protected -- state, nonce, redirect_uri, scope --
	// is quietly taken from the unprotected side instead.
	//
	// Before the parameters are read, as a client signing sends them nowhere else, so
	// `response_type is required` would be all it ever heard. And after the client and
	// redirect_uri are known, so the error can go back over the redirect rather than
	// being rendered at our own origin. Still here means the handler could not take it.
	// RFC 9101 §6.2 names the code, and the redirect_uri is the query's, so it says
	// nothing of the object, but it is one this client registered.
	if req.RequestObject != "" {
		problem := req.RequestObjectProblem
		if problem == "" {
			problem = "this request object was not read"
		}
		return redirectErr("invalid_request_object", problem)
	}
	if req.RequestURI != "" {
		return redirectErr("request_uri_not_supported",
			"this server does not fetch remote request objects; send the parameters directly")
	}
	if problem := grantManagementError(req, c); problem != "" {
		return redirectErr("invalid_request", problem)
	}

	// 5. Code flow, and hybrid `code id_token` where a client is explicitly
	// permitted it.
	//
	// Never `token` in any combination. Those put an ACCESS token in the
	// browser's address bar, where it lands in history, referrers and every log
	// between here and there -- which is why OAuth 2.1 removes them. `code
	// id_token` is a different proposition: the id_token asserts who signed in
	// and is bound to the code by c_hash, and the access token still only ever
	// crosses the back channel.
	if req.ResponseType == "" {
		return redirectErr("invalid_request", "response_type is required")
	}
	switch NormaliseResponseType(req.ResponseType) {
	case "code":
	case "code id_token":
		if c == nil || !c.AllowHybrid {
			return redirectErr("unsupported_response_type",
				"response_type \"code id_token\" is off for this client. It exists for "+
					"applications being migrated in that cannot be changed first; enable "+
					"it deliberately with `signari client set-hybrid`")
		}
		// The nonce is what ties the id_token to this browser session. Optional
		// for the code flow, where the token arrives over the back channel;
		// mandatory here, because without it a front-channel id_token can be
		// replayed into somebody else's session.
		if req.Nonce == "" {
			return redirectErr("invalid_request",
				"nonce is required with response_type \"code id_token\": it is what "+
					"stops the id_token being replayed into another session")
		}
	default:
		return redirectErr("unsupported_response_type",
			"that response_type is not supported: code always, and code id_token where a client "+
				"is permitted it. Anything containing token is refused, since an access token "+
				"must never cross the front channel")
	}
	if !c.AllowsResponseType(req.ResponseType) {
		return redirectErr("unauthorized_client", "client may not use this response_type")
	}
	if !c.AllowsGrantType("authorization_code") {
		return redirectErr("unauthorized_client", "client may not use the authorization_code grant")
	}

	// 6. PKCE. Required for every client, public and confidential alike, per
	// RFC 9700 and OAuth 2.1.
	if c.RequirePKCE || req.CodeChallenge != "" {
		if req.CodeChallenge == "" {
			return redirectErr("invalid_request", "code_challenge is required")
		}
		method := req.CodeChallengeMethod
		if method == "" {
			// RFC 7636 defaults an absent method to "plain". We do not accept
			// plain, and silently upgrading the request to S256 would verify a
			// challenge the client never computed, so this must be explicit.
			return redirectErr("invalid_request",
				"code_challenge_method is required and must be S256")
		}
		if method != "S256" {
			return redirectErr("invalid_request", "that code_challenge_method is not supported; use S256")
		}
		if !validChallenge(req.CodeChallenge) {
			return redirectErr("invalid_request",
				"code_challenge must be 43-128 characters of base64url without padding")
		}
	}

	// dpop_jkt is a SHA-256 JWK Thumbprint (RFC 7638), so base64url of 32 bytes
	// -- 43 characters, unpadded. Checked here rather than at redemption
	// because a malformed value can never match any real thumbprint, and
	// discovering that at the token endpoint means the person has already
	// signed in and been redirected before anything says the request was wrong.
	if req.DPoPJKT != "" && !validThumbprint(req.DPoPJKT) {
		return redirectErr("invalid_request",
			"dpop_jkt must be the base64url SHA-256 JWK Thumbprint of the "+
				"proof-of-possession key: 43 characters, unpadded")
	}

	// §3.1.2.1's prompt exclusivity. Checked here, with the other request
	// parameters, because it is a property of the request rather than of the
	// session -- a client asking for "none login" has a bug whether or not
	// anybody is signed in, and discovering that only when a session happens to
	// be missing would make the error intermittent.
	if err := ValidatePrompt(req.Prompt); err != nil {
		return redirectErr("invalid_request", err.Error())
	}

	// 7. Scope.
	//
	// Authorization details alone are a request: RFC 9396 asks for permissions
	// without a scope, and OID4VCI §5.1.1's example sends nothing else.
	scopes := strings.Fields(req.Scope)
	ordinary, wallet := SplitCredentialScopes(scopes, req.CredentialScopePrefix)
	if len(scopes) == 0 && req.RawAuthorizationDetails == "" {
		return redirectErr("invalid_scope", "at least the openid scope is required")
	}
	if len(scopes) > 0 && !containsStr(scopes, "openid") {
		if NormaliseResponseType(req.ResponseType) != "code" || (len(wallet) == 0 && !apiScopes(ordinary, req.Resources)) {
			return redirectErr("invalid_scope", "request openid for sign-in, or an API scope with its resource for a code")
		}
	}
	if bad := c.UnknownScopes(ordinary); len(bad) > 0 {
		return redirectErr("invalid_scope",
			"client is not registered for scope(s): "+strings.Join(bad, ", "))
	}

	// 7b. RFC 8707 resource indicators.
	//
	// The requested resources BECOME the access token's audience, so a client
	// that could name any audience could mint a token another service accepts.
	// Only the shape is checked here; whether each is a resource server the
	// client's organisation registered is the caller's question
	// (httpapi.unregisteredResource), since it needs the database. This comment
	// once said the shape check alone prevented the widening, and every client
	// could name any https URI.
	if err := ValidateResources(req.Resources); err != nil {
		return redirectErr("invalid_target", err.Error())
	}

	// 8. response_mode: query, fragment or form_post.
	//
	// This comment used to say "query only" and "form_post is REFUSED" -- true
	// before the hybrid flow landed (commit 4bd9436) and false ever since, which
	// is the stale-comment-contradicting-the-code hazard this codebase treats as
	// worse than no comment. The current rules:
	//
	//   - The DEFAULT differs by response type, as OIDC specifies: `query` for a
	//     bare code, `fragment` for anything carrying a token to the browser.
	//   - `query` is REFUSED for a hybrid response: an id_token in a query string
	//     is written to the far end's access log, to every proxy in between, and
	//     to browser history. OIDC forbids it and so do we.
	//   - `fragment` and `form_post` are accepted. form_post exists because the
	//     hybrid flow puts a signed, non-single-use assertion in the front
	//     channel, and form_post is what keeps it out of URLs -- see
	//     responsemode.go for the nonce-guarded auto-submitting form.
	//   - The `.jwt` modes and `jwt` are those again with the response signed
	//     (JARM), and a client with a signing algorithm set takes nothing else.
	//   - Anything else is refused rather than accepted-and-ignored, because a
	//     client that asked for form_post and silently got query loses exactly
	//     the protection it asked for.
	hybrid := NormaliseResponseType(req.ResponseType) == "code id_token"
	switch req.ResponseMode {
	case "":
		// The default differs by response type, as OIDC specifies: `query` for
		// code, `fragment` for anything carrying a token to the browser.
	case "query":
		if hybrid {
			// An id_token in a query string is written to the server's access log
			// at the far end, to any proxy in between, and to browser history. The
			// specification forbids it and so does this.
			return redirectErr("invalid_request",
				"response_mode \"query\" cannot carry an id_token; use \"fragment\" "+
					"or \"form_post\"")
		}
	case "fragment", "form_post", "fragment.jwt", "form_post.jwt", "jwt":
	case "query.jwt":
		if hybrid {
			// JARM §2.3.1: "MUST NOT be used in conjunction with response types that
			// contain "token" or "id_token" unless the response JWT is encrypted".
			return redirectErr("invalid_request",
				"response_mode \"query.jwt\" cannot carry an id_token; use \"jwt\", "+
					"\"fragment.jwt\" or \"form_post.jwt\"")
		}
	default:
		return redirectErr("invalid_request",
			"that response_mode is not supported; use query, fragment, form_post, "+
				"query.jwt, fragment.jwt, form_post.jwt or jwt")
	}
	if _, signed := req.ResponseEncoding(); c.HeldToSignedResponses() && !signed {
		// Otherwise a request the browser has changed gets the client an unsigned
		// response, which is the one thing it set this to avoid.
		return redirectErr("invalid_request",
			"this client's authorization responses are signed; ask for one with "+
				"response_mode \"jwt\", \"query.jwt\", \"fragment.jwt\" or \"form_post.jwt\"")
	}

	return nil
}

// ResponseEncoding is how the response to this request travels, query, fragment or
// form_post, and whether as a JWT. The default differs by response type, as OIDC says,
// and JARM §2.3.4's `jwt` is that default, signed. A mode nobody knows is the default
// too, since that is how its refusal has to reach the client.
func (req AuthzRequest) ResponseEncoding() (encoding string, signed bool) {
	switch req.ResponseMode {
	case "query", "fragment", "form_post":
		return req.ResponseMode, false
	case "query.jwt", "fragment.jwt", "form_post.jwt":
		return strings.TrimSuffix(req.ResponseMode, ".jwt"), true
	}
	encoding = "query"
	// Not only what this server issues. OIDC Core §3.3.2.6 puts every error of the
	// Hybrid Flow in the fragment, so `code token`, which is refused here, has to be
	// refused there: that is where a client that asked for it is listening.
	for _, part := range strings.Fields(req.ResponseType) {
		if part == "id_token" || part == "token" {
			encoding = "fragment"
		}
	}
	return encoding, req.ResponseMode == "jwt"
}

// validChallenge checks the RFC 7636 shape: 43-128 characters drawn from the
// unreserved set. A challenge outside that range is malformed, and accepting a
// short one would weaken the binding it exists to provide.
func validChallenge(s string) bool {
	if len(s) < 43 || len(s) > 128 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		case r == '-', r == '.', r == '_', r == '~':
		default:
			return false
		}
	}
	return true
}

func containsStr(hay []string, needle string) bool {
	for _, h := range hay {
		if h == needle {
			return true
		}
	}
	return false
}

// parseMaxAge reads the max_age parameter, ignoring anything malformed.
//
// A negative or unparsable value is treated as absent rather than as an error:
// OIDC does not define a failure for it, and refusing the whole authorization
// request over a malformed optional hint is worse for the user than ignoring it.
func parseMaxAge(s string) *int {
	if s == "" {
		return nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return nil
	}
	return &n
}

// ValidateResources checks RFC 8707 §2 resource indicators.
//
// Each must be an absolute URI with no fragment. The spec says so, and the
// reason matters here: the value ends up as an `aud` claim that a resource
// server compares against its own identifier, and a relative or fragment-bearing
// value cannot be compared reliably by anyone.
func ValidateResources(resources []string) error {
	if len(resources) == 0 {
		return nil
	}
	// Bounded: an audience list is compared by resource servers on every request,
	// and an unbounded one is a cheap way to inflate every token we issue.
	if len(resources) > 8 {
		return fmt.Errorf("at most 8 resource indicators may be requested")
	}
	for _, r := range resources {
		if err := CheckResource(r); err != nil {
			return err
		}
	}
	return nil
}

// CheckResource is the shape one resource indicator must have, requested or
// registered.
func CheckResource(r string) error {
	u, err := url.Parse(r)
	if err != nil || !u.IsAbs() {
		return fmt.Errorf("resource %q must be an absolute URI", r)
	}
	if u.Fragment != "" || strings.Contains(r, "#") {
		return fmt.Errorf("resource %q must not contain a fragment", r)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		// Not a spec requirement, but an audience nobody can reach is one
		// nobody can verify, and it is nearly always a typo.
		return fmt.Errorf("resource %q must be an http or https URI", r)
	}
	return nil
}

// NormaliseResponseType sorts the space-separated values.
//
// response_type is a SET, not a string: "id_token code" and "code id_token" are
// the same request, and a server that compares the raw string accepts one and
// refuses the other for no reason a client can discover.
func NormaliseResponseType(rt string) string {
	parts := strings.Fields(rt)
	if len(parts) == 0 {
		return ""
	}
	sort.Strings(parts)
	// Sorted order puts "code" before "id_token", which is also the canonical
	// spelling, so the comparison reads naturally at the call site.
	return strings.Join(parts, " ")
}

// validThumbprint reports whether s could be a SHA-256 JWK Thumbprint.
//
// RFC 7638 thumbprints with SHA-256 are 32 bytes, which is 43 base64url
// characters without padding -- the same shape as a PKCE S256 challenge, and
// checked the same way.
func validThumbprint(s string) bool {
	if len(s) != 43 {
		return false
	}
	_, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil
}
