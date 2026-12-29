package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/audit"
	"signari.dev/engine/internal/clients"
	"signari.dev/engine/internal/i18n"
	"signari.dev/engine/internal/oauth"
	"signari.dev/engine/internal/store"
)

// cibaPerUserLimit approval prompts may be put in front of one person per
// cibaPerUserWindow, whatever client asks.
const (
	cibaPerUserLimit  = 5
	cibaPerUserWindow = 10 * time.Minute
)

// Client-Initiated Backchannel Authentication, CIBA Core 1.0 (Final, 2021-09-01).
//
//	POST /oauth2/backchannel      client authenticates -> auth_req_id
//	POST /oauth2/token            grant_type=urn:openid:params:grant-type:ciba
//	GET  /account/requests        the person approves or refuses
//
// # All three delivery modes, chosen per client
//
// §5 defines three. `backchannel_token_delivery_modes_supported` lists all
// three, and the mode is a property of the registered client rather than of the
// request.
//
// Ping and push have us call an endpoint the client hosts: outbound HTTP to a
// client-supplied URL from inside the authorization server, which is a request
// forgery surface and a delivery that has to be retried and parked when it
// fails. Both ride the existing internal/outbox machinery rather than opening a
// second delivery path, so they inherit its private-address refusal, its retry
// schedule and its parked-failure queue.
//
// `client_notification_token` is refused in BOTH directions. A poll client that
// sends one concluded a mode it did not get and would wait forever for a
// callback; a ping or push client that omits one leaves the callback with
// nothing to authenticate it, so it could be delivered but not proven to be ours.

// handleBackchannelAuth is the backchannel authentication endpoint, §7.
func (s *Server) handleBackchannelAuth(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	w.Header().Set("Cache-Control", "no-store")

	if err := r.ParseForm(); err != nil {
		writeCIBAError(w, &oauth.CIBAError{Status: http.StatusBadRequest,
			Code: "invalid_request", Description: "malformed form body"})
		return
	}

	// Duplicates refused BEFORE the client authenticates. CIBA §13 lists
	// "includes a parameter more than once" under invalid_request
	// (specs/ciba.html), and ParseCIBARequest below refused it, but only after
	// authentication had read the first copy of each credential. A wrong secret
	// followed by the right one was judged on the wrong one and charged to the
	// client's failure budget.
	if err := refuseDuplicateParams(r.PostForm); err != nil {
		writeCIBAError(w, &oauth.CIBAError{Status: http.StatusBadRequest,
			Code: "invalid_request", Description: err.Error()})
		return
	}

	// §7.1: "The Client MUST authenticate to the Backchannel Authentication
	// Endpoint using the authentication method registered for its client_id".
	//
	// There is no unauthenticated variant of this endpoint, and that is the
	// point: it causes a prompt to appear on a stranger's phone. Left open, it
	// would be a way to make somebody's device buzz on demand, which is both a
	// nuisance and a phishing primitive -- the victim is trained to approve
	// prompts, and eventually approves one that was not theirs.
	creds, cerr := oauth.ParseClientCredentials(r.Header, r.PostForm)
	if cerr != nil {
		writeCIBAError(w, &oauth.CIBAError{Status: http.StatusUnauthorized,
			Code: "invalid_client", Description: cerr.Description})
		return
	}
	c, err := s.lookupClient(ctx, creds.ClientID)
	if err != nil || c == nil {
		writeCIBAError(w, &oauth.CIBAError{Status: http.StatusUnauthorized,
			Code: "invalid_client", Description: "unknown client"})
		return
	}
	if c.Type != "confidential" {
		// §7.1 requires the registered authentication method, and a public
		// client has none. Refused explicitly rather than falling through to a
		// credential check that would pass on an empty secret.
		writeCIBAError(w, &oauth.CIBAError{Status: http.StatusUnauthorized,
			Code: "invalid_client",
			Description: "backchannel authentication requires a confidential client: " +
				"this endpoint makes a prompt appear on somebody's device, so the " +
				"caller has to be one we can identify"})
		return
	}
	if err := s.authenticateConfidentialClient(ctx, r, c, creds.ClientSecret); err != nil {
		s.log.InfoContext(ctx, "backchannel client authentication failed", "client_id", creds.ClientID,
			"err", err, "correlation_id", correlationID(ctx))
		writeCIBAError(w, &oauth.CIBAError{Status: http.StatusUnauthorized,
			Code: "invalid_client", Description: "client authentication failed"})
		return
	}

	// §13: unauthorized_client, "the Client is not authorized to use this
	// authentication flow". Registration decides, as it does for every grant.
	if !c.AllowsGrantType(oauth.GrantTypeCIBA) {
		writeCIBAError(w, &oauth.CIBAError{Status: http.StatusBadRequest,
			Code: "unauthorized_client",
			Description: "this client is not registered for the CIBA grant; add " +
				oauth.GrantTypeCIBA + " to its grant types"})
		return
	}

	req, perr := oauth.ParseCIBARequest(r.PostForm, c.ClientID, c.BackchannelTokenDeliveryMode)
	if perr != nil {
		writeCIBAError(w, perr)
		return
	}

	// Scopes must be ones the client is registered for, exactly as at the
	// authorization endpoint. A grant that skipped this would be a way to obtain
	// scopes the client could not ask for through a browser.
	if unknown := c.UnknownScopes(splitScopes(req.Scope)); len(unknown) > 0 {
		writeCIBAError(w, &oauth.CIBAError{Status: http.StatusBadRequest,
			Code:        "invalid_scope",
			Description: "this client is not registered for scope " + unknown[0]})
		return
	}

	// Only login_hint is resolvable here. login_hint_token and id_token_hint are
	// parsed and refused rather than quietly treated as a login_hint, which
	// would resolve an opaque token as though it were an email address and
	// almost always find nobody -- reporting unknown_user_id for a request that
	// was in fact unsupported.
	if req.HintKind != oauth.HintLogin {
		writeCIBAError(w, &oauth.CIBAError{Status: http.StatusBadRequest,
			Code:        "invalid_request",
			Description: req.HintKind + " is not supported by this server; use login_hint"})
		return
	}

	userID, err := store.ResolveCIBASubject(ctx, s.db, c.OrgID, req.Hint)
	if errors.Is(err, store.ErrCIBASubjectUnknown) {
		// §13 gives this its own code. It does disclose whether an identifier
		// exists -- but only to a client that has already authenticated with its
		// own credentials, and the specification requires the distinction so a
		// client can tell "wrong person" from "try again".
		s.auditDetached(ctx, audit.Event{
			Type: "ciba.unknown_subject", OrgID: c.OrgID,
			CorrelationID: correlationID(ctx),
			Detail:        map[string]any{"client_id": c.ClientID},
		})
		writeCIBAError(w, &oauth.CIBAError{Status: http.StatusBadRequest,
			Code: "unknown_user_id", Description: "no account matches that hint"})
		return
	}
	if err != nil {
		s.log.ErrorContext(ctx, "resolving a CIBA subject", "err", err)
		writeCIBAError(w, &oauth.CIBAError{Status: http.StatusInternalServerError,
			Code: "server_error", Description: "unavailable"})
		return
	}

	// Paced per client and person. Each request puts an approval prompt in
	// front of them, and there was no limit, so any client allowed CIBA could
	// fill one person's queue until an approval was given to make it stop. CIBA
	// §13 (specs/ciba.html, "Authentication Error Response") gives
	// access_denied with 403 for a request the OP has decided to deny, which
	// this is.
	//
	// Per client as well as per person. Keyed on the person alone, one client
	// spending the allowance -- by design or by a bug -- denied that person CIBA
	// from every other client in the organisation.
	res, rerr := store.AllowRate(ctx, s.db, "ciba:user:"+c.ClientID+":"+userID,
		cibaPerUserLimit, cibaPerUserWindow)
	if rerr != nil {
		s.log.ErrorContext(ctx, "checking the CIBA per-user limit", "err", rerr)
		writeCIBAError(w, &oauth.CIBAError{Status: http.StatusInternalServerError,
			Code: "server_error", Description: "unavailable"})
		return
	}
	if !res.Allowed {
		writeCIBAError(w, &oauth.CIBAError{Status: http.StatusForbidden,
			Code: "access_denied", Description: "too many requests for this user; try again later"})
		return
	}

	authReqID, err := oauth.NewAuthReqID()
	if err != nil {
		s.log.ErrorContext(ctx, "minting an auth_req_id", "err", err)
		writeCIBAError(w, &oauth.CIBAError{Status: http.StatusInternalServerError,
			Code: "server_error", Description: "unavailable"})
		return
	}

	lifetime := req.Expiry()
	create := func(q dbReader) (string, error) {
		return store.CreateBackchannelAuthentication(ctx, q, c.OrgID, c.ClientID,
			userID, req.Scope, req.BindingMessage, req.ACRValues,
			store.HashToken(authReqID), oauth.CIBAMinPollInterval, lifetime)
	}
	// A visible prompt must never precede the delivery that its decision
	// will release. A failed seal or INSERT rolls the prompt back too.
	if c.BackchannelTokenDeliveryMode == oauth.DeliveryPoll {
		_, err = create(s.db)
	} else {
		err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
			requestID, err := create(tx)
			if err != nil {
				return err
			}
			switch c.BackchannelTokenDeliveryMode {
			case oauth.DeliveryPush:
				return store.QueueCIBAPush(ctx, tx, s.cfg.Root, requestID, c.ClientID,
					c.BackchannelClientNotificationEndpoint, req.ClientNotificationToken, authReqID)
			case oauth.DeliveryPing:
				return store.QueueCIBAPing(ctx, tx, s.cfg.Root, requestID, c.ClientID,
					c.BackchannelClientNotificationEndpoint, req.ClientNotificationToken, authReqID)
			default:
				return errors.New("unknown backchannel delivery mode")
			}
		})
	}
	if err != nil {
		s.log.ErrorContext(ctx, "recording a backchannel request and its delivery", "err", err)
		writeCIBAError(w, &oauth.CIBAError{Status: http.StatusInternalServerError,
			Code: "server_error", Description: "unavailable"})
		return
	}

	s.auditDetached(ctx, audit.Event{
		Type: "ciba.requested", OrgID: c.OrgID, SubjectID: userID,
		CorrelationID: correlationID(ctx),
		Detail: map[string]any{
			"client_id": c.ClientID, "scope": req.Scope,
			"binding_message": req.BindingMessage != "",
		},
	})

	// §7.3's response. 200, not 201: the specification says "HTTP 200 OK".
	response := map[string]any{"auth_req_id": authReqID, "expires_in": int(lifetime.Seconds())}
	if c.BackchannelTokenDeliveryMode != oauth.DeliveryPush {
		response["interval"] = oauth.CIBAMinPollInterval
	}
	writeJSON(w, http.StatusOK, response)
}

// handleCIBAGrant is the token endpoint half, §10.1.
//
// Deliberately the same shape as handleDeviceCodeGrant, calling the same
// PollDeviceCode, because §11 and RFC 8628 §3.5 are the same four errors with
// the same meanings. Two implementations would be two chances to get the
// ordering wrong, and the ordering is what decides whether a client that polls
// too fast learns anything about the state.
func (s *Server) handleCIBAGrant(w http.ResponseWriter, r *http.Request, clientID string) {
	ctx := r.Context()

	authReqID := r.PostForm.Get("auth_req_id")
	if authReqID == "" {
		writeTokenError(w, &oauth.TokenError{Code: "invalid_request",
			Description: "auth_req_id is required", Status: http.StatusBadRequest})
		return
	}

	// §11: "If the Client is registered to use the Push Mode then it MUST NOT
	// call the Token Endpoint with the CIBA Grant Type."
	//
	// Refused rather than served. Serving it would deliver the tokens twice --
	// once here and once to the notification endpoint -- from one authentication,
	// which is two live credential sets for a request the person approved once.
	// The client is also told plainly, because a client doing this has a
	// configuration mistake and a generic invalid_grant would send it looking in
	// the wrong place.
	c, err := s.lookupClient(ctx, clientID)
	if err != nil || c == nil || !c.AllowsGrantType(oauth.GrantTypeCIBA) {
		writeTokenError(w, &oauth.TokenError{Code: "unauthorized_client",
			Description: "this application cannot collect a backchannel result", Status: http.StatusBadRequest})
		return
	}
	if c.BackchannelTokenDeliveryMode == oauth.DeliveryPush {
		writeTokenError(w, &oauth.TokenError{Code: "unauthorized_client",
			Description: "this client is registered for push delivery, so section 11 " +
				"forbids it from calling the token endpoint with the CIBA grant; the " +
				"tokens are delivered to its notification endpoint",
			Status: http.StatusBadRequest})
		return
	}

	d, err := store.PollDeviceCode(ctx, s.db, store.HashToken(authReqID), clientID, "ciba")
	switch {
	case errors.Is(err, store.ErrDeviceCodePending):
		writeTokenError(w, &oauth.TokenError{Code: "authorization_pending",
			Description: "the authorization request is still pending as the end-user " +
				"hasn't yet been authenticated",
			Status: http.StatusBadRequest})
		return
	case errors.Is(err, store.ErrDeviceCodeSlowDown):
		writeTokenError(w, &oauth.TokenError{Code: "slow_down",
			Description: "polling faster than the interval; wait five seconds longer",
			Status:      http.StatusBadRequest})
		return
	case errors.Is(err, store.ErrDeviceCodeDenied):
		writeTokenError(w, &oauth.TokenError{Code: "access_denied",
			Description: "the end-user denied the authorization request",
			Status:      http.StatusBadRequest})
		return
	case errors.Is(err, store.ErrDeviceCodeWrongClient):
		s.log.InfoContext(ctx, "auth_req_id presented by the wrong client", "presented_by", clientID,
			"correlation_id", correlationID(ctx))
		writeTokenError(w, &oauth.TokenError{Code: "invalid_grant",
			Description: "this auth_req_id was not issued to this client",
			Status:      http.StatusBadRequest})
		return
	case errors.Is(err, store.ErrDeviceCodeSessionGone):
		// The person did approve; the session they approved from has since ended.
		// `access_denied` rather than `expired_token`, because the authorization
		// was withdrawn rather than timed out — RFC 8628 §3.5 gives the code for
		// "the end user denied", and a revoked session is the closest true
		// statement: the authority behind the approval is gone.
		s.log.InfoContext(ctx, "approval refused: the session behind it has ended",
			"correlation_id", correlationID(ctx))
		writeTokenError(w, &oauth.TokenError{Code: "access_denied",
			Description: "the session this request was approved from has ended",
			Status:      http.StatusBadRequest})
		return
	case errors.Is(err, store.ErrDeviceCodeUnknown):
		writeTokenError(w, &oauth.TokenError{Code: "expired_token",
			Description: "the auth_req_id has expired; make a new authentication request",
			Status:      http.StatusBadRequest})
		return
	case err != nil:
		s.log.ErrorContext(ctx, "polling an auth_req_id", "err", err)
		writeTokenError(w, &oauth.TokenError{Code: "server_error",
			Status: http.StatusInternalServerError})
		return
	}

	s.issueDeviceTokens(w, r, d)
}

// handleBackchannelRequests shows the person what is waiting for them.
func (s *Server) handleBackchannelRequests(w http.ResponseWriter, r *http.Request) {
	sid, userID, orgID, ok := s.currentSession(r)
	if !ok {
		http.Redirect(w, r, parkLogin("/account/requests"), http.StatusSeeOther)
		return
	}

	if r.Method == http.MethodPost {
		s.decideBackchannel(w, r, sid, userID, orgID)
		return
	}
	s.renderBackchannel(w, r, userID, "")
}

// renderBackchannel lists the requests waiting on one person, with a refusal
// to explain when there is one.
func (s *Server) renderBackchannel(w http.ResponseWriter, r *http.Request, userID, refusal string) {
	ctx := r.Context()
	pending, err := store.PendingBackchannelFor(ctx, s.db, userID)
	if err != nil {
		s.log.ErrorContext(ctx, "listing backchannel requests", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	csrf, err := s.csrfToken(w, r)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	type row struct {
		ID, ClientName, Scope, BindingMessage string
		Expires                               any
	}
	printer := s.tr(r)
	rows := make([]row, 0, len(pending))
	ids := make([]string, 0, len(pending))
	for _, p := range pending {
		ids = append(ids, p.ClientID)
	}
	// Each in the reader's language when it has a name in it, read at once.
	names, err := store.ClientNamesOf(r.Context(), s.db, ids)
	if err != nil {
		s.log.WarnContext(r.Context(), "reading clients' names", "err", err)
	}
	prefs := s.languagePreferences(r)
	for _, p := range pending {
		rows = append(rows, row{
			ID: p.ID, ClientName: pickClientName(names[p.ClientID], prefs, p.ClientName), Scope: p.Scope,
			BindingMessage: p.BindingMessage,
			Expires:        expiresIn(printer, time.Until(p.ExpiresAt)),
		})
	}
	// The refusal is rendered with the page's ordinary status: renderPage sets
	// the frame and content-security headers, and a status written before it
	// would send the page without them.
	s.renderPage(w, r, "backchannel", map[string]any{
		"Requests": rows, "CSRF": csrf, "CSRFField": csrfFormField, "Error": refusal,
	})
}

// expiresIn says how long is left, in the reader's language.
//
// This rendered `time.Duration.String()` -- "4m0s" -- which is a Go value, not
// a sentence, and is the same nine characters in every language. Minutes and
// seconds go through N so the count picks the plural form the language actually
// uses, which for Arabic is one of six.
//
// Rounded up, and never below one second: "expires in 0 seconds" on a request
// that is still live reads as broken.
func expiresIn(p *i18n.Printer, d time.Duration) any {
	if d < time.Second {
		d = time.Second
	}
	if d < time.Minute {
		return p.N("common.seconds", int(d.Round(time.Second).Seconds()))
	}
	return p.N("common.minutes", int(d.Round(time.Minute).Minutes()))
}

// decideBackchannel records an approval or a refusal.
func (s *Server) decideBackchannel(w http.ResponseWriter, r *http.Request,
	sid, userID, orgID string) {
	ctx := r.Context()
	if err := r.ParseForm(); err != nil {
		http.Error(w, "malformed form", http.StatusBadRequest)
		return
	}
	if !checkCSRF(r) {
		http.Error(w, "your session expired; reload and try again", http.StatusForbidden)
		return
	}
	id := r.PostForm.Get("id")
	approve := r.PostForm.Get("decision") == "approve"

	// The access policy, as at the authorization endpoint. CIBA signs a person
	// in to a relying party like any other grant, and it was one of the ways in
	// that never asked. A refusal is recorded as a denial, so the client hears
	// access_denied rather than waiting for the request to expire.
	refusal := ""
	// Loaded whichever way the answer goes: the delivery after the decision
	// needs the client, the scope and the person. nil when the request is not
	// theirs, decided or expired -- DecideBackchannel then refuses it with the
	// one answer, and nothing is delivered.
	pending := store.PendingBackchannelRequest
	if s.pendingBackchannel != nil {
		pending = s.pendingBackchannel
	}
	d, derr := pending(ctx, s.db, id, userID)
	switch {
	case errors.Is(derr, store.ErrDeviceCodeUnknown):
		d = nil
	case derr != nil:
		// Nothing decided. Any other failure used to leave d nil and carry on:
		// the policy check below is skipped for a nil request, and the approval
		// went through having asked nobody.
		s.log.ErrorContext(ctx, "reading a backchannel request before deciding it", "err", derr,
			"correlation_id", correlationID(ctx))
		http.Error(w, "that request could not be checked; try again", http.StatusServiceUnavailable)
		return
	}
	if approve {
		if d != nil {
			mfa, amr := sessionFactors(ctx, s.db, sid)
			if pd := s.checkAccessPolicy(ctx, r, orgID, d.ClientID, userID, d.Scope, mfa, amr); pd != nil {
				s.auditDetached(ctx, audit.Event{
					Type: audit.EventLoginFailed, OrgID: orgID, SubjectID: userID,
					ClientID: d.ClientID, CorrelationID: correlationID(ctx),
					Detail: map[string]any{"reason": "access_policy", "rule": pd.Rule, "via": "ciba"},
				})
				approve, refusal = false, pd.Message
			} else if s.clientAccessRefused(ctx, orgID, d.ClientID, userID) {
				approve, refusal = false, clientAccessRefusal
			}
		}
		// The request's acr_values, which the approving session must meet, as
		// /authorize holds a session to a client's. CIBA §8 (specs/ciba.html:997):
		// the OP authenticates the user "in line with the Client's requests
		// regarding acr_values". They were stored "so the approval can be held
		// to them" (migration 0088) and read by nothing, so a request asking for
		// multi-factor was approved from a password-only session.
		//
		// Not a denial: the request stays pending, so the person can sign in
		// again with a stronger factor and approve it.
		if approve && d != nil && len(d.RequestedACR) > 0 {
			var authTime time.Time
			var amr []string
			if err := s.db.QueryRow(ctx, `SELECT auth_time, amr FROM core.sessions WHERE sid = $1`,
				sid).Scan(&authTime, &amr); err != nil {
				s.log.ErrorContext(ctx, "loading the session to check a backchannel request's acr", "err", err)
				http.Error(w, "that request could not be checked; try again", http.StatusServiceUnavailable)
				return
			}
			wanted := strings.Join(d.RequestedACR, " ")
			if reason, _ := oauth.SessionSufficient(amr, authTime, time.Now(), wanted, nil, ""); reason != oauth.StepUpNone {
				s.auditDetached(ctx, audit.Event{
					Type: "ciba.step_up_required", OrgID: orgID, SubjectID: userID,
					ClientID: d.ClientID, CorrelationID: correlationID(ctx),
					Detail: map[string]any{"request_id": id, "requested_acr": d.RequestedACR},
				})
				msg := "This application asked for a stronger sign-in than this session has. " +
					"Sign out, sign in again"
				switch oauth.RequiredFactor(wanted) {
				case "mfa":
					msg += " with your second factor"
				case "passkey":
					msg += " with your passkey or security key"
				}
				s.renderBackchannel(w, r, userID, msg+", then approve it.")
				return
			}
		}
		// The client's floor (clientacr.go), whatever the request asked for.
		// Not a denial either, for the same reason.
		if approve && d != nil {
			floor, err := clientFloor(ctx, s.db, d.ClientID)
			if err != nil {
				s.log.ErrorContext(ctx, "reading a client's acr floor at a backchannel approval", "err", err)
				http.Error(w, "that request could not be checked; try again", http.StatusServiceUnavailable)
				return
			}
			if _, amr := sessionFactors(ctx, s.db, sid); !oauth.Meets(amr, floor) {
				s.auditDetached(ctx, audit.Event{
					Type: "ciba.step_up_required", OrgID: orgID, SubjectID: userID,
					ClientID: d.ClientID, CorrelationID: correlationID(ctx),
					Detail: map[string]any{"request_id": id, "client_minimum_acr": floor},
				})
				s.renderBackchannel(w, r, userID, floorRefusal(floor)+
					" Sign out, sign in again with it, then approve it.")
				return
			}
		}
		// Not theirs, decided or expired: DecideBackchannel below refuses it with
		// the one answer, so nothing here says whether it exists.
	}

	if d == nil {
		http.Redirect(w, r, "/account/requests", http.StatusSeeOther)
		return
	}
	approved, err := s.commitBackchannelDecision(ctx, d, sid, userID, approve)
	if errors.Is(err, store.ErrDeviceCodeUnknown) {
		// Another tab decided the request, or it expired while we waited.
		http.Redirect(w, r, "/account/requests", http.StatusSeeOther)
		return
	}
	if err != nil {
		s.log.ErrorContext(ctx, "recording a backchannel decision", "err", err, "correlation_id", correlationID(ctx))
		http.Error(w, "that decision could not be confirmed; reload and try again", http.StatusServiceUnavailable)
		return
	}
	verb := "denied"
	if approved {
		verb = "approved"
	} else if approve {
		refusal = "This application could not be authorized."
	}
	s.auditDetached(ctx, audit.Event{
		Type: "ciba." + verb, OrgID: orgID, SubjectID: userID,
		CorrelationID: correlationID(ctx),
		Detail:        map[string]any{"request_id": id},
	})
	if refusal != "" {
		s.renderBackchannel(w, r, userID, refusal)
		return
	}
	http.Redirect(w, r, "/account/requests", http.StatusSeeOther)
}

// cibaPushIDKey carries only the verified request identifier, and only for
// the initial push. It must never reach later refresh or poll responses.
type cibaPushIDKey struct{}

// commitBackchannelDecision records the decision, issues any tokens and
// releases the callback in one transaction. HTTP delivery runs later.
func (s *Server) commitBackchannelDecision(ctx context.Context, d *store.DeviceAuthorization, sid, userID string, approve bool) (bool, error) {
	c, err := s.lookupClient(ctx, d.ClientID)
	if err != nil || c == nil || c.OrgID != d.OrgID {
		return false, errors.New("backchannel application unavailable")
	}
	mode := c.BackchannelTokenDeliveryMode
	if approve && mode == oauth.DeliveryPush {
		// Consult external policy before taking a row lock. A veto denies the
		// request without sharing the provider's reason with the application.
		scopes := splitScopes(d.Scope)
		if c.Type != "confidential" || !c.AllowsGrantType(oauth.GrantTypeCIBA) ||
			!containsScope(scopes, "openid") || len(c.UnknownScopes(scopes)) != 0 {
			return false, errors.New("backchannel grant or scopes no longer available")
		}
		req := store.TokenHookRequest{Subject: userID, ClientID: c.ClientID, Scopes: scopes,
			Grant: oauth.GrantTypeCIBA, OrgID: d.OrgID}
		hook, err := store.ConsultTokenProvider(ctx, s.db, s.root, s.outboundClient, s.log, d.OrgID, req)
		if err != nil {
			return false, err
		}
		if hook.Vetoed {
			s.recordVeto(ctx, req, hook.Reason)
			approve = false
		}
		ctx = withHookClaims(ctx, hook.Claims)
	}
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := store.DecideBackchannel(ctx, tx, d.ID, userID, sid, approve); err != nil {
			return err
		}
		requestID, err := store.LockCIBADelivery(ctx, tx, s.cfg.Root, d, mode, c.BackchannelClientNotificationEndpoint)
		if err != nil {
			return err
		}
		var released bool
		switch mode {
		case oauth.DeliveryPoll:
			return nil
		case oauth.DeliveryPing:
			released, err = store.ReleaseCIBAPing(ctx, tx, d.ID)
		case oauth.DeliveryPush:
			released, err = s.sealCIBAResult(ctx, tx, c, d, sid, requestID, approve)
		}
		if err != nil {
			return err
		}
		if !released {
			return errors.New("no matching parked callback to release")
		}
		return nil
	})
	return approve, err
}

func (s *Server) sealCIBAResult(ctx context.Context, tx pgx.Tx, c *clients.Client,
	d *store.DeviceAuthorization, sid, requestID string, approve bool) (bool, error) {
	if !approve {
		return store.ReleaseCIBAPush(ctx, tx, s.cfg.Root, d.ID, map[string]string{"error": "access_denied"})
	}
	ctx = context.WithValue(ctx, cibaPushIDKey{}, requestID)
	resp, _, err := s.mintSet(ctx, tx, c, d.OrgID, d.UserID, sid, "", splitScopes(d.Scope), d.Resource, nil, "")
	if err != nil {
		return false, err
	}
	if err := store.ConsumeCIBAPush(ctx, tx, d.ID, c.BackchannelClientNotificationEndpoint); err != nil {
		return false, err
	}
	ttl, ok := s.remainingTokenLifetime(resp)
	if !ok {
		return false, errTokenExpiredDuringIssuance
	}
	resp.ExpiresIn = ttl
	return store.ReleaseCIBAPush(ctx, tx, s.cfg.Root, d.ID, resp)
}

// writeCIBAError renders §13's error response with its own status code.
func writeCIBAError(w http.ResponseWriter, e *oauth.CIBAError) {
	status := e.Status
	if status == 0 {
		status = http.StatusBadRequest
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]string{
		"error": e.Code, "error_description": oauth.ErrorText(e.Description),
	})
}
