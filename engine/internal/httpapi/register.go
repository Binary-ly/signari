package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"signari.dev/engine/internal/clients"
	"signari.dev/engine/internal/safedial"
	"signari.dev/engine/internal/store"
)

// registrationsPerAddress registration attempts are accepted from one address
// per registrationAddressWindow, before any other work.
const (
	registrationsPerAddress   = 20
	registrationAddressWindow = time.Hour
)

// Dynamic client registration, RFC 7591, with RFC 7592 management.
//
//	POST   /oauth2/register                 register
//	GET    /oauth2/register/{client_id}     read it back
//	PUT    /oauth2/register/{client_id}     replace it
//	DELETE /oauth2/register/{client_id}     remove it
//
// Off unless an organisation turns it on. See migration 0041 for why: an open
// registration endpoint is unbounded row creation by strangers, and a consent
// screen reading "Microsoft 365 wants access" is convincing whoever supplied
// that name.

// OIDC Registration §2 requires HTTPS even on loopback. Only omission clears
// the field. Preserve query encoding and reserve the parameters the initiator
// supplies in Core §4 so the RP never receives two conflicting issuers.
func (r registrationRequest) loginURI() (string, error) {
	if r.InitiateLoginURI == nil {
		return "", nil
	}
	invalid := errors.New("initiate_login_uri must be an HTTPS URL without credentials, a fragment or login parameters")
	var raw string
	if json.Unmarshal(r.InitiateLoginURI, &raw) != nil || strings.ContainsAny(raw, " #\\\t\r\n") {
		return "", invalid
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return "", invalid
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || q.Has("iss") || q.Has("login_hint") || q.Has("target_link_uri") {
		return "", invalid
	}
	return raw, nil
}

// registrationRequest is the subset of RFC 7591 metadata acted on.
//
// Only fields we honour are modelled. An unmodelled field cannot be silently
// accepted and then ignored, which is how a client ends up believing it
// registered something it did not.
type registrationRequest struct {
	InitiateLoginURI        json.RawMessage `json:"initiate_login_uri"`
	RedirectURIs            []string        `json:"redirect_uris"`
	ClientName              string          `json:"client_name"`
	GrantTypes              []string        `json:"grant_types"`
	ResponseTypes           []string        `json:"response_types"`
	Scope                   string          `json:"scope"`
	TokenEndpointAuthMethod string          `json:"token_endpoint_auth_method"`
	LogoutURI               string          `json:"backchannel_logout_uri"`

	// Sign-out registration: where RP-initiated logout may return the browser,
	// and the front-channel logout URI. Once dropped, as unmodelled metadata is,
	// so a client registering them was refused at sign-out with no way to know
	// why. They only ever concern the client registering them.
	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris"`
	FrontchannelLogoutURI  string   `json:"frontchannel_logout_uri"`
	// A pointer, so a client that does not send it keeps the stored default.
	FrontchannelSessionRequired *bool `json:"frontchannel_logout_session_required"`

	// CIBA §4 makes this REQUIRED client metadata for a client registering to
	// use CIBA. This server implements all three modes, but DYNAMIC registration
	// is narrowed to poll -- see the check in the handler for why.
	//
	// Read so that a mismatch is refused rather than dropped. RFC 7591 §2 permits
	// ignoring unrecognised metadata, and ignoring THIS one has a specific
	// consequence: a client registering for `push` would be recorded as an
	// ordinary CIBA client, receive an `auth_req_id`, and wait for a delivery
	// that never comes. The same reasoning the backchannel endpoint already
	// applies to `client_notification_token` — "a client that receives an
	// auth_req_id concludes the mode it asked for was accepted, and would wait
	// forever" — belongs at registration too, where the client is still able to
	// act on being told.
	BackchannelTokenDeliveryMode string `json:"backchannel_token_delivery_mode"`

	// RFC 9449 §5.2 calls this client registration metadata, so this is where it
	// belongs: "A boolean value specifying whether the client always uses DPoP
	// for token requests ... If the value is true, the authorization server MUST
	// reject token requests from the client that do not contain the DPoP
	// header."
	//
	// Honoured from open registration because a client can only set it on itself,
	// and the only effect is that its own unproofed requests are refused. It
	// fails closed for the party that asked for it and touches nobody else.
	DPoPBoundAccessTokens bool `json:"dpop_bound_access_tokens"`

	// OpenID Connect Dynamic Client Registration §2: the JWS algorithm for the
	// ID token signed to this client, which here signs its access tokens too.
	// Only ever about the registrant's own tokens. Dropped before, so a client
	// asking for RS256 was answered in ES256 and could not verify it.
	IDTokenSignedResponseAlg string `json:"id_token_signed_response_alg"`

	// RFC 9126 §6: "Indicates whether the client is required to use PAR to
	// initiate authorization requests." A client constraining itself, so safe
	// from open registration like dpop_bound_access_tokens.
	RequirePushedAuthorizationRequests bool `json:"require_pushed_authorization_requests"`
	// RFC 9101 §10.5, a client constraining itself in the same way.
	RequireSignedRequestObject bool `json:"require_signed_request_object"`
	// JARM §3, and another: with one, the client takes only signed responses.
	AuthorizationSignedResponseAlg string `json:"authorization_signed_response_alg"`

	// How its responses are signed and encrypted, and the keys to encrypt them to.
	// Dropped silently, a client that asked for encryption would get plaintext.
	UserinfoSignedResponseAlg         string          `json:"userinfo_signed_response_alg"`
	IDTokenEncryptedResponseAlg       string          `json:"id_token_encrypted_response_alg"`
	IDTokenEncryptedResponseEnc       string          `json:"id_token_encrypted_response_enc"`
	UserinfoEncryptedResponseAlg      string          `json:"userinfo_encrypted_response_alg"`
	UserinfoEncryptedResponseEnc      string          `json:"userinfo_encrypted_response_enc"`
	AuthorizationEncryptedResponseAlg string          `json:"authorization_encrypted_response_alg"`
	AuthorizationEncryptedResponseEnc string          `json:"authorization_encrypted_response_enc"`
	IntrospectionSignedResponseAlg    string          `json:"introspection_signed_response_alg"`
	IntrospectionEncryptedResponseAlg string          `json:"introspection_encrypted_response_alg"`
	IntrospectionEncryptedResponseEnc string          `json:"introspection_encrypted_response_enc"`
	JWKS                              json.RawMessage `json:"jwks"`

	// How the client names people, and for pairwise the document saying which
	// redirect URIs one party holds (specs/oidc-registration.txt:109-112). Dropped
	// before, so a client that asked for pairwise subjects was handed the id every
	// other client is.
	SubjectType         string `json:"subject_type"`
	SectorIdentifierURI string `json:"sector_identifier_uri"`
}

const (
	sectorFetchTimeout = 10 * time.Second
	maxSectorDocument  = 64 << 10
)

// registeredSubject reads subject_type and sector_identifier_uri: the type asked
// for, "" for none, and the sector a client's subjects belong to, "" for none named.
// A pairwise client names its sector by a document or by having one host.
func (s *Server) registeredSubject(ctx context.Context, kind, sectorURI string, redirects []string) (string, string, error) {
	if kind != "" && kind != "public" && kind != "pairwise" {
		return "", "", fmt.Errorf("subject_type %q is not one this issuer has: public or pairwise", kind)
	}
	if sectorURI != "" {
		sector, err := s.fetchSectorIdentifier(ctx, sectorURI, redirects)
		return kind, sector, err
	}
	if kind == "pairwise" {
		sector, why := store.RedirectSector(redirects)
		if why != "" {
			// "If there are multiple hostnames in the registered redirect_uris, the
			// Client MUST register a sector_identifier_uri" (specs/oidc-core.txt:5246-5248).
			return "", "", fmt.Errorf("%s; a pairwise client names it with a sector_identifier_uri", why)
		}
		return kind, sector, nil
	}
	return kind, "", nil
}

// fetchSectorIdentifier reads a sector_identifier_uri and answers its host, the
// sector, once every redirect URI is in the array it holds: "The values registered
// in redirect_uris MUST be included in the elements of the array, or registration
// MUST fail" (specs/oidc-registration.txt:363), compared code point for code point
// (:384-385). Through safedial, since a stranger chose the address; nothing of what it
// answered is kept, as the same paragraph allows.
func (s *Server) fetchSectorIdentifier(ctx context.Context, raw string, redirects []string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return "", errors.New("sector_identifier_uri must be a URL using the https scheme")
	}
	ctx, cancel := context.WithTimeout(ctx, sectorFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", errors.New("sector_identifier_uri must be a URL using the https scheme")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := safedial.Client(sectorFetchTimeout).Do(req)
	if err != nil {
		// What the dial met stays in the log: a stranger asking is told only that it
		// could not be read, not what lies at an address it cannot reach itself.
		s.log.InfoContext(ctx, "reading a sector_identifier_uri", "uri", raw, "err", err,
			"correlation_id", correlationID(ctx))
		return "", errors.New("sector_identifier_uri could not be read from here")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("sector_identifier_uri answered %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSectorDocument+1))
	if err != nil {
		return "", errors.New("sector_identifier_uri could not be read from here")
	}
	if len(body) > maxSectorDocument {
		return "", fmt.Errorf("sector_identifier_uri holds more than %d bytes", maxSectorDocument)
	}
	var listed []string
	if err := json.Unmarshal(body, &listed); err != nil {
		return "", errors.New("sector_identifier_uri does not hold a JSON array of redirect URIs")
	}
	for _, r := range redirects {
		if !slices.Contains(listed, r) {
			return "", fmt.Errorf("redirect_uri %s is not in the array at sector_identifier_uri", r)
		}
	}
	return strings.ToLower(u.Hostname()), nil
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	w.Header().Set("Cache-Control", "no-store")

	// Rate limited whether or not it is open: this endpoint writes rows.
	//
	// Per address first, in the database, so one caller's attempts are bounded
	// on every instance and spend only that caller's allowance.
	res, rerr := store.AllowRate(ctx, s.db, "register:ip:"+budgetIP(clientIP(r)),
		registrationsPerAddress, registrationAddressWindow)
	if rerr != nil {
		s.log.ErrorContext(ctx, "checking the registration rate limit", "err", rerr)
		writeError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "please try again shortly")
		return
	}
	if !res.Allowed {
		writeError(w, http.StatusTooManyRequests, "temporarily_unavailable",
			"too many registrations from this address")
		return
	}

	var req registrationRequest
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err == nil {
		err = json.Unmarshal(raw, &req)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_client_metadata",
			"the request body is not valid JSON")
		return
	}
	// The name in other languages, client_name#<tag> (RFC 7591 section 2.2), which no
	// struct field can name.
	names, err := localizedNamesIn(raw)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_client_metadata", err.Error())
		return
	}

	// Which organisation, and may this caller register at all?
	orgID, initialHash, err := s.authorizeRegistration(ctx, r)
	if err != nil {
		s.log.InfoContext(ctx, "registration refused", "err", err,
			"correlation_id", correlationID(ctx))
		// One answer for "not enabled here", "no token" and "bad token". Telling
		// a caller which would let them map where registration is open.
		writeError(w, http.StatusUnauthorized, "invalid_token",
			"registration is not available with these credentials")
		return
	}

	// The shared bucket, spent only by a caller allowed to register. It was
	// spent before that check, so anybody could exhaust it with garbage and
	// keep every real registration out.
	//
	// Its OWN bucket. This shared the device flow's limiter, which meant the two
	// endpoints could not be tuned apart -- and when the device limit was
	// widened to stop one address locking out every television in the
	// deployment, dynamic registration would have silently been widened with
	// it. Sharing a limiter couples two unrelated decisions and the coupling is
	// invisible at both call sites.
	if !s.register.Allow() {
		writeError(w, http.StatusTooManyRequests, "temporarily_unavailable",
			"too many registrations just now")
		return
	}

	// CIBA §4: this server implements all three delivery modes, and discovery
	// advertises all three -- but DYNAMIC registration may only take `poll`.
	//
	// Ping and push make the authorization server POST to a URL the client chose.
	// For a client an operator registered, that URL was vetted by a human. A
	// dynamic registrant vetted nothing: it arrived, asked, and would be handing
	// us an outbound request target. The outbox refuses private, loopback and
	// link-local addresses, so this is not an open redirector -- but "the IdP will
	// POST to any public URL you name" is still a capability to grant
	// deliberately rather than by self-service.
	//
	// So the refusal is a narrowing of THIS registration path, not a missing
	// feature, and the message says so: a client told "unsupported" would
	// reasonably conclude the mode does not exist and stop asking.
	//
	// After authorisation deliberately: metadata feedback to a caller who may not
	// register here would let them probe what this issuer validates.
	loginURI, err := req.loginURI()
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_client_metadata", err.Error())
		return
	}
	if m := req.BackchannelTokenDeliveryMode; m != "" && m != "poll" {
		writeError(w, http.StatusBadRequest, "invalid_client_metadata",
			"backchannel_token_delivery_mode "+m+" is supported by this issuer but "+
				"not through dynamic registration, which may only take poll; ping and "+
				"push have us deliver to a URL you supply, so an operator registers "+
				"those clients. Ask your administrator to register this client for "+m)
		return
	}

	pol, err := store.LoadRegistrationPolicy(ctx, s.db, orgID)
	if err != nil {
		s.log.ErrorContext(ctx, "loading the registration policy", "err", err)
		writeError(w, http.StatusInternalServerError, "server_error", "")
		return
	}

	// Reject a full organisation before any network lookup. The transaction
	// that creates the client checks the ceiling again under the policy lock.
	count, err := store.CountDynamicClients(ctx, s.db, orgID)
	if err != nil {
		s.log.ErrorContext(ctx, "counting dynamic clients", "err", err)
		writeError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	if count >= pol.MaxClients {
		// Refuse, never evict. Deleting somebody's working client to make room
		// for a stranger's is worse than refusing the stranger.
		writeError(w, http.StatusForbidden, "invalid_client_metadata",
			fmt.Sprintf("this organisation has reached its limit of %d dynamically "+
				"registered clients", pol.MaxClients))
		return
	}

	if len(req.RedirectURIs) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_redirect_uri",
			"redirect_uris is required: a client with none can never complete a flow")
		return
	}
	for _, u := range req.RedirectURIs {
		if err := validateRegisteredRedirect(u); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_redirect_uri", err.Error())
			return
		}
	}

	confidential := req.TokenEndpointAuthMethod != "none"
	if confidential && !pol.AllowConfidential {
		// A secret handed to a caller who appeared thirty seconds ago and cannot
		// be identified is a formality, not a credential.
		confidential = false
	}

	var settings store.ClientSettings
	if a := strings.TrimSpace(req.IDTokenSignedResponseAlg); a != "" {
		settings.IDTokenAlg = &a
	}
	if a := strings.TrimSpace(req.AuthorizationSignedResponseAlg); a != "" {
		settings.AuthorizationResponseAlg = &a
	}
	if a := strings.TrimSpace(req.UserinfoSignedResponseAlg); a != "" {
		settings.UserinfoSignedAlg = &a
	}
	if a := strings.TrimSpace(req.IntrospectionSignedResponseAlg); a != "" {
		settings.IntrospectionSignedAlg = &a
	}
	for _, e := range []struct {
		from [2]string
		alg  **string
		enc  **string
	}{
		{[2]string{req.IDTokenEncryptedResponseAlg, req.IDTokenEncryptedResponseEnc}, &settings.IDTokenEncryptedAlg, &settings.IDTokenEncryptedEnc},
		{[2]string{req.UserinfoEncryptedResponseAlg, req.UserinfoEncryptedResponseEnc}, &settings.UserinfoEncryptedAlg, &settings.UserinfoEncryptedEnc},
		{[2]string{req.AuthorizationEncryptedResponseAlg, req.AuthorizationEncryptedResponseEnc}, &settings.AuthorizationEncryptedAlg, &settings.AuthorizationEncryptedEnc},
		{[2]string{req.IntrospectionEncryptedResponseAlg, req.IntrospectionEncryptedResponseEnc}, &settings.IntrospectionEncryptedAlg, &settings.IntrospectionEncryptedEnc},
	} {
		if alg := strings.TrimSpace(e.from[0]); alg != "" {
			*e.alg = &alg
		}
		if enc := strings.TrimSpace(e.from[1]); enc != "" {
			*e.enc = &enc
		}
	}
	if req.RequirePushedAuthorizationRequests {
		settings.RequirePAR = &req.RequirePushedAuthorizationRequests
	}
	if req.RequireSignedRequestObject {
		settings.RequireSignedRequest = &req.RequireSignedRequestObject
	}
	kind, sector, err := s.registeredSubject(ctx, req.SubjectType, req.SectorIdentifierURI, req.RedirectURIs)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_client_metadata", err.Error())
		return
	}
	if kind != "" {
		settings.SubjectType = &kind
	}
	if sector != "" {
		settings.Sector = &sector
	}
	reg, err := store.RegisterClient(ctx, s.db, store.NewClientRegistration{
		InitiateLoginURI: loginURI,
		Settings:         settings,
		JWKS:             req.JWKS,
		OrgID:            orgID,
		DisplayName:      displayNameFor(req.ClientName),
		RedirectURIs:     req.RedirectURIs,
		Scopes:           strings.Fields(req.Scope),
		Confidential:     confidential,
		LogoutURI:        strings.TrimSpace(req.LogoutURI),
		InstanceID:       s.instanceID,
		InitialTokenHash: initialHash,
		DPoPBound:        req.DPoPBoundAccessTokens,
		LocalizedNames:   names,
		Logout: store.ClientLogout{
			PostLogoutRedirectURIs:      &req.PostLogoutRedirectURIs,
			FrontchannelURI:             &req.FrontchannelLogoutURI,
			FrontchannelSessionRequired: req.FrontchannelSessionRequired,
			// Through the writer's check as well as the insert: a registrant's
			// back-channel URI was stored unchecked, so plaintext or a
			// fragment was accepted for the endpoint logout tokens are posted
			// to.
			BackchannelURI: &req.LogoutURI,
		},
	})
	if errors.Is(err, store.ErrRegistrationClosed) {
		writeError(w, http.StatusUnauthorized, "invalid_token", "registration is not available with these credentials")
		return
	}
	if errors.Is(err, store.ErrRegistrationFull) {
		writeError(w, http.StatusForbidden, "invalid_client_metadata", err.Error())
		return
	}
	if errors.Is(err, store.ErrInvalidLogoutRegistration) || errors.Is(err, store.ErrInvalidClientSetting) ||
		errors.Is(err, store.ErrInvalidClientName) {
		writeError(w, http.StatusBadRequest, "invalid_client_metadata", err.Error())
		return
	}
	if err != nil {
		s.log.ErrorContext(ctx, "registering a client", "err", err, "org_id", orgID)
		writeError(w, http.StatusInternalServerError, "server_error", "")
		return
	}

	s.log.InfoContext(ctx, "client registered dynamically", "client_id", reg.ClientID,
		"org_id", orgID, "confidential", reg.ClientSecret != "",
		"correlation_id", correlationID(ctx))

	writeJSON(w, http.StatusCreated, s.registrationMetadata(reg, req.SectorIdentifierURI))
}

// Creation, read and replacement report the same stored settings (RFC 7591
// §3.2.1 and RFC 7592 §3). Only creation has either plaintext credential.
func (s *Server) registrationMetadata(c *store.RegisteredClient, sectorURI string) map[string]any {
	st := c.Settings
	body := map[string]any{
		"client_id":                             c.ClientID,
		"client_name":                           c.DisplayName,
		"redirect_uris":                         c.RedirectURIs,
		"scope":                                 strings.Join(c.Scopes, " "),
		"grant_types":                           c.GrantTypes,
		"response_types":                        c.ResponseTypes,
		"token_endpoint_auth_method":            c.AuthMethod,
		"registration_client_uri":               s.cfg.Issuer + "/oauth2/register/" + c.ClientID,
		"dpop_bound_access_tokens":              c.DPoPBound,
		"subject_type":                          st.SubjectType,
		"id_token_signed_response_alg":          st.IDTokenAlg,
		"require_pushed_authorization_requests": st.RequirePAR,
		"require_signed_request_object":         st.RequireSignedRequest,
	}
	if c.InitiateLoginURI != "" {
		body["initiate_login_uri"] = c.InitiateLoginURI
	}
	if c.RegisteredAt != nil {
		body["client_id_issued_at"] = c.RegisteredAt.Unix()
	}
	withLocalizedNames(body, c.LocalizedNames)
	if sectorURI != "" {
		body["sector_identifier_uri"] = sectorURI
	}
	if len(c.PublicKeys) > 0 {
		body["jwks"] = json.RawMessage(c.PublicKeys)
	}
	if len(c.PostLogout) > 0 {
		body["post_logout_redirect_uris"] = c.PostLogout
	}
	if c.Frontchannel != "" {
		body["frontchannel_logout_uri"] = c.Frontchannel
		body["frontchannel_logout_session_required"] = c.FrontchannelSession
	}
	if c.Backchannel != "" {
		body["backchannel_logout_uri"] = c.Backchannel
		body["backchannel_logout_session_required"] = c.BackchannelSession
	}
	for name, value := range map[string]string{
		"authorization_signed_response_alg":    st.AuthorizationResponseAlg,
		"userinfo_signed_response_alg":         st.UserinfoSignedAlg,
		"id_token_encrypted_response_alg":      st.IDTokenEncryption.Alg,
		"id_token_encrypted_response_enc":      st.IDTokenEncryption.Enc,
		"userinfo_encrypted_response_alg":      st.UserinfoEncryption.Alg,
		"userinfo_encrypted_response_enc":      st.UserinfoEncryption.Enc,
		"authorization_encrypted_response_alg": st.AuthorizationEncryption.Alg,
		"authorization_encrypted_response_enc": st.AuthorizationEncryption.Enc,
		"introspection_signed_response_alg":    st.IntrospectionSignedAlg,
		"introspection_encrypted_response_alg": st.IntrospectionEncryption.Alg,
		"introspection_encrypted_response_enc": st.IntrospectionEncryption.Enc,
	} {
		if value != "" {
			body[name] = value
		}
	}
	if c.RegistrationToken != "" {
		body["registration_access_token"] = c.RegistrationToken
	}
	if c.ClientSecret != "" {
		body["client_secret"] = c.ClientSecret
		body["client_secret_expires_at"] = 0
	}
	return body
}

// handleRegisteredClient serves RFC 7592 read, replace and delete.
func (s *Server) handleRegisteredClient(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	w.Header().Set("Cache-Control", "no-store")

	clientID := r.PathValue("clientID")
	token := registrationBearer(r)
	if token == "" {
		writeError(w, http.StatusUnauthorized, "invalid_token",
			"a registration access token is required")
		return
	}

	c, err := store.LoadRegisteredClient(ctx, s.db, clientID, sha256Sum(token), s.instanceID)
	if err != nil && !errors.Is(err, store.ErrRegistrationClosed) {
		s.log.ErrorContext(ctx, "reading a registered client", "err", err)
		writeError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	if err != nil {
		// Wrong token, wrong client, or a client that was never dynamically
		// registered: one answer, so this cannot be used to discover which
		// client ids exist.
		writeError(w, http.StatusUnauthorized, "invalid_token",
			"that token does not manage this client")
		return
	}

	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.registrationMetadata(c, ""))
	case http.MethodPut:
		s.replaceRegisteredClient(w, r, c)
	case http.MethodDelete:
		if err := store.DeleteRegisteredClient(ctx, s.db, c); errors.Is(err, store.ErrRegistrationClosed) {
			writeError(w, http.StatusUnauthorized, "invalid_token", "that token does not manage this client")
			return
		} else if err != nil {
			s.log.ErrorContext(ctx, "deleting a registered client", "err", err)
			writeError(w, http.StatusInternalServerError, "server_error", "")
			return
		}
		s.log.InfoContext(ctx, "registered client deleted", "client_id", clientID,
			"correlation_id", correlationID(ctx))
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, PUT, DELETE")
		writeError(w, http.StatusMethodNotAllowed, "invalid_request", "")
	}
}

// replaceRegisteredClient is RFC 7592's update, held to what registering was: the same
// redirect rules and the same ceiling on scopes, read from the policy as it stands now.
// A registrant holding the token is not thereby trusted with more than a stranger
// registering afresh, so a policy tightened since narrows the client here. A secret
// cannot be chosen, and the token stays as it is.
func (s *Server) replaceRegisteredClient(w http.ResponseWriter, r *http.Request, c *store.RegisteredClient) {
	ctx := r.Context()
	var req struct {
		registrationRequest
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err == nil {
		err = json.Unmarshal(raw, &req)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_client_metadata", "the request body is not valid JSON")
		return
	}
	names, err := localizedNamesIn(raw)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_client_metadata", err.Error())
		return
	}
	loginURI, err := req.loginURI()
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_client_metadata", err.Error())
		return
	}
	if req.ClientID != c.ClientID {
		writeError(w, http.StatusBadRequest, "invalid_client_metadata", "client_id must be the client being updated")
		return
	}
	if req.ClientSecret != "" {
		writeError(w, http.StatusBadRequest, "invalid_client_metadata", "a client secret cannot be chosen")
		return
	}
	if len(req.RedirectURIs) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_redirect_uri",
			"redirect_uris is required: a client with none can never complete a flow")
		return
	}
	for _, u := range req.RedirectURIs {
		if err := validateRegisteredRedirect(u); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_redirect_uri", err.Error())
			return
		}
	}
	// The sector held to the one the client has, in the store, since new redirect URIs
	// are where that sector's subjects would go.
	kind, sector, err := s.registeredSubject(ctx, req.SubjectType, req.SectorIdentifierURI, req.RedirectURIs)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_client_metadata", err.Error())
		return
	}
	name := displayNameFor(req.ClientName)
	updated, err := store.UpdateRegisteredClient(ctx, s.db, c, name, names, req.RedirectURIs, strings.Fields(req.Scope),
		store.RegisteredSubject{Type: kind, Sector: sector}, loginURI)
	if errors.Is(err, store.ErrRegistrationClosed) {
		writeError(w, http.StatusUnauthorized, "invalid_token", "that token does not manage this client")
		return
	}
	if errors.Is(err, store.ErrInvalidClientSetting) || errors.Is(err, store.ErrInvalidClientName) {
		writeError(w, http.StatusBadRequest, "invalid_client_metadata", err.Error())
		return
	}
	if err != nil {
		s.log.ErrorContext(ctx, "updating a registered client", "err", err)
		writeError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	s.log.InfoContext(ctx, "registered client updated", "client_id", c.ClientID, "correlation_id", correlationID(ctx))
	writeJSON(w, http.StatusOK, s.registrationMetadata(updated, req.SectorIdentifierURI))
}

// These are Bearer credentials on JSON requests. A malformed or ambiguous
// Authorization header must not turn into anonymous open registration.
func registrationBearer(r *http.Request) string {
	if len(r.Header.Values("Authorization")) != 1 {
		return ""
	}
	token, scheme := bearerTokenAndScheme(r)
	if scheme != "Bearer" {
		return ""
	}
	return token
}

// Check eligibility without spending a use on a malformed request, a failed
// external lookup or a full organisation. RegisterClient repeats the check.
func (s *Server) authorizeRegistration(ctx context.Context, r *http.Request) (string, []byte, error) {
	if token := registrationBearer(r); token != "" {
		hash := sha256Sum(token)
		org, err := store.RegistrationTokenOrg(ctx, s.db, hash, s.instanceID)
		return org, hash, err
	}
	if len(r.Header.Values("Authorization")) != 0 {
		return "", nil, store.ErrRegistrationClosed
	}
	org, err := store.SingleOpenRegistrationOrg(ctx, s.db, s.instanceID)
	return org, nil, err
}

// validateRegisteredRedirect applies the same rules an operator-registered
// client gets. A self-registered client is not held to a lower standard.
//
// That claim used to be false. This function had its own copy of the rules and
// was STRICTER than clients.ValidateRedirectURI, which the CLI and admin API use
// -- so `javascript:`, `data:` and `file:` were refused here and accepted there.
// The scheme allow-list now lives in clients.ValidateRedirectURI and both paths
// go through it; what remains below is the two rules dynamic registration adds.
func validateRegisteredRedirect(u string) error {
	if err := clients.ValidateRedirectURI(u); err != nil {
		return err
	}
	if strings.Contains(u, "*") {
		return fmt.Errorf("redirect_uri %q contains a wildcard; they are matched "+
			"exactly, because anything looser lets a request steer where the "+
			"authorization code is delivered", u)
	}
	if strings.Contains(u, "#") {
		return fmt.Errorf("redirect_uri %q contains a fragment, which is not allowed", u)
	}
	if strings.HasPrefix(u, "https://") {
		return nil
	}
	// Loopback for native apps, per RFC 8252. Anything else plaintext would
	// carry an authorization code across the network in the clear.
	if strings.HasPrefix(u, "http://127.0.0.1") || strings.HasPrefix(u, "http://[::1]") ||
		strings.HasPrefix(u, "http://localhost") {
		return nil
	}
	// A private-use scheme, also RFC 8252: com.example.app:/callback
	if i := strings.Index(u, ":"); i > 0 && strings.Contains(u[:i], ".") {
		return nil
	}
	return fmt.Errorf("redirect_uri %q must be https, a loopback address, or a "+
		"private-use scheme", u)
}

// displayNameFor keeps a registered name usable and unsurprising.
//
// The name reaches a consent screen, so it is bounded and stripped of control
// characters. It is NOT sanitised into something trustworthy -- it cannot be,
// since a stranger chose it -- which is why the consent screen shows the
// client_id beside it.
//
// The cleaning is store.CleanClientName's, which the names in other languages get too,
// so a mark that reverses the text around it is taken out of either.
func displayNameFor(name string) string {
	if name = store.CleanClientName(name); name == "" {
		return "Unnamed application"
	}
	return name
}

func sha256Sum(v string) []byte {
	s := sha256.Sum256([]byte(v))
	return s[:]
}
