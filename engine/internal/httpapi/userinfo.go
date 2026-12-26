package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/clients"
	"signari.dev/engine/internal/dpop"
	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/provider"
	"signari.dev/engine/internal/store"
	"signari.dev/engine/internal/tokens"
)

var userinfoBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 512)
		return &b
	},
}

func (s *Server) handleUserinfo(w http.ResponseWriter, r *http.Request) {
	w.Header()["Cache-Control"] = hdrNoStore
	// Ask the token's live standing and the person's claims together in a single
	// SQL statement inside a one-statement batch so every ADR-007 revocation and
	// status check runs atomically in one MVCC snapshot and one DB round trip.
	raw, scheme, claims, ok := s.verifyAcceptedBearer(w, r, "openid", "userinfo")
	if !ok {
		return
	}
	ctx := r.Context()
	var b pgx.Batch
	read := store.QueueUserinfoStandingAndPerson(&b, claims)
	if err := s.db.SendBatch(ctx, &b).Close(); err != nil {
		s.log.ErrorContext(ctx, "reading what has become of a token", "where", "userinfo", "err", err,
			"correlation_id", correlationID(ctx))
	}
	standing, person, found, err := read()
	if err != nil {
		s.log.ErrorContext(ctx, "reading what has become of a token", "where", "userinfo", "err", err,
			"correlation_id", correlationID(ctx))
	}
	if !s.checkAcceptedStandingAndBinding(w, r, raw, scheme, claims, standing, "userinfo") {
		return
	}
	s.answerUserinfoResolved(w, r, claims, person, found)
}

// acceptedToken takes the access token on a request to an endpoint this server is
// the resource server for, and answers for itself when it will not: every question a
// token is asked here, in one place, so a second endpoint cannot ask fewer. scope is what
// the endpoint needs. where names it in the log.
func (s *Server) acceptedToken(w http.ResponseWriter, r *http.Request, scope, where string) (
	claims *tokens.AccessTokenClaims, ok bool) {
	return s.acceptedTokenAsking(w, r, scope, where, nil)
}

// acceptedTokenAsking is acceptedToken, asking the token's standing in one batch with
// whatever also queues once the token is known to be this server's and to carry the
// scope; with also nil the standing is asked alone. Every refusal is the same either way.
func (s *Server) acceptedTokenAsking(w http.ResponseWriter, r *http.Request, scope, where string,
	also func(*pgx.Batch, *tokens.AccessTokenClaims)) (claims *tokens.AccessTokenClaims, ok bool) {
	raw, scheme, claims, ok := s.verifyAcceptedBearer(w, r, scope, where)
	if !ok {
		return nil, false
	}
	ctx := r.Context()

	// An explicitly revoked token must stop working here immediately. This is the
	// endpoint where /revoke earns its 200: we are the resource server, so there
	// is no excuse for honouring a token the client told us to drop. The session
	// must still be live, and the client the token was issued to still enabled.
	var standing store.TokenStanding
	if also == nil {
		standing = s.standing(ctx, claims, where)
	} else {
		standing = s.standingWith(ctx, claims, where, also)
	}
	if !s.checkAcceptedStandingAndBinding(w, r, raw, scheme, claims, standing, where) {
		return nil, false
	}
	return claims, true
}

func (s *Server) verifyAcceptedBearer(w http.ResponseWriter, r *http.Request, scope, where string) (
	raw, scheme string, claims *tokens.AccessTokenClaims, ok bool) {
	ctx := r.Context()
	raw, scheme = bearerTokenAndScheme(r)
	if raw == "" {
		// RFC 9449 §7.2: a resource supporting both schemes should advertise
		// both, and a challenge with no authentication attempted carries no
		// error code (RFC 6750 §3.1). `algs` tells a client which signature
		// algorithms a proof may use before it constructs one.
		// RFC 9728 §5.1: the 401 names where to find this resource's metadata,
		// which is how a client that was never configured for us discovers
		// which authorization server to use. It is the first step of MCP's
		// discovery flow.
		w.Header().Set("WWW-Authenticate",
			`Bearer realm="signari", `+s.resourceMetadataChallenge()+
				`, DPoP realm="signari", algs="`+dpop.SupportedAlgs()+`"`)
		w.WriteHeader(http.StatusUnauthorized)
		return "", "", nil, false
	}

	var err error
	claims, err = s.verifyAccepted(ctx, raw)
	if err != nil {
		// Logged with the reason, returned without it.
		s.log.InfoContext(ctx, "a token was rejected", "where", where, "err", err)
		w.Header().Set("WWW-Authenticate",
			`Bearer realm="signari", `+s.resourceMetadataChallenge()+
				`, error="invalid_token", error_description="The access token is invalid"`)
		w.WriteHeader(http.StatusUnauthorized)
		return "", "", nil, false
	}

	// RFC 9700 §2.3: a resource server "MUST refuse to serve the respective
	// request" when the access token was not meant for it. We are the resource
	// server here, and the mint path honours RFC 8707 `resource`, so a token
	// audience-restricted to a downstream API must not also open this endpoint.
	if !tokens.AudienceAccepted(claims, s.cfg.Issuer) {
		s.log.InfoContext(ctx, "refused a token audienced elsewhere", "where", where,
			"aud", claims.Audience, "correlation_id", correlationID(ctx))
		w.Header().Set("WWW-Authenticate",
			`Bearer realm="signari", error="invalid_token", error_description="`+
				`The access token was issued for a different resource"`)
		w.WriteHeader(http.StatusUnauthorized)
		return "", "", nil, false
	}

	if !tokens.HasScope(claims.Scope, scope) {
		w.Header().Set("WWW-Authenticate",
			`Bearer realm="signari", error="insufficient_scope", scope="`+scope+`"`)
		w.WriteHeader(http.StatusForbidden)
		return "", "", nil, false
	}
	return raw, scheme, claims, true
}

func (s *Server) checkAcceptedStandingAndBinding(w http.ResponseWriter, r *http.Request,
	raw, scheme string, claims *tokens.AccessTokenClaims, standing store.TokenStanding, where string) bool {
	ctx := r.Context()
	if ended := endedDescription(standing); ended != "" {
		w.Header().Set("WWW-Authenticate",
			`Bearer realm="signari", error="invalid_token", error_description="`+ended+`"`)
		w.WriteHeader(http.StatusUnauthorized)
		return false
	}

	// # Enforcement
	//
	// A token carrying `cnf.jkt` is sender-constrained, and holding it is not
	// enough. Without this check the claim would be a decoration: relying parties
	// reading `cnf` would believe the token was bound while a thief used it
	// freely -- which is worse than an honest bearer token.
	bound := claims.Cnf != nil && claims.Cnf.JKT != ""

	// How the token was PRESENTED, before any proof is examined. Both rules key
	// on the scheme rather than on the token, which is why checking `cnf` alone
	// missed them. See dpop.CheckPresentation.
	if perr := dpop.CheckPresentation(bound, scheme); perr != nil {
		s.log.InfoContext(ctx, "a token was presented under the wrong scheme", "err", perr,
			"correlation_id", correlationID(ctx))
		w.Header().Set("WWW-Authenticate", dpopChallenge("invalid_token", perr.Error()))
		w.WriteHeader(http.StatusUnauthorized)
		return false
	}

	// The proof for a DPoP-bound token, the certificate for one bound to it.
	if s.boundTokenRefused(w, r, raw, claims.Cnf, where, standing.HeldToProfile) {
		return false
	}
	return true
}

// answerUserinfo says what a token that was accepted may hear.
func (s *Server) answerUserinfo(w http.ResponseWriter, r *http.Request, claims *tokens.AccessTokenClaims,
	asked func() (store.UserinfoPerson, error)) {
	ctx := r.Context()
	// The person as the standing's batch read it. A batch that could not be sent never
	// gets here: the standing it carried reads as ended, and the token was refused.
	var person store.UserinfoPerson
	var err error
	if asked != nil {
		person, err = asked()
	} else {
		person, err = store.UserinfoPersonOf(ctx, s.db, claims.Subject, claims.ClientID)
	}
	s.answerUserinfoResolved(w, r, claims, person, err == nil)
}

func (s *Server) answerUserinfoResolved(w http.ResponseWriter, r *http.Request,
	claims *tokens.AccessTokenClaims, person store.UserinfoPerson, found bool) {
	ctx := r.Context()
	if !found {
		// A token for a user who no longer exists or is deactivated.
		w.Header().Set("WWW-Authenticate",
			`Bearer realm="signari", error="invalid_token", error_description="The subject is not active"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	hasGroups := tokens.HasScope(claims.Scope, "groups")
	hasRoles := person.ClientOfOrg && person.RolesClaim != ""
	hasMappers := s.root != nil && person.HasMappers
	hasProvider := person.ClientOfOrg && person.HasProvider
	if !person.AsJWT && !hasGroups && !hasRoles && !hasMappers && !hasProvider {
		bp := userinfoBufPool.Get().(*[]byte)
		buf, err := tokens.AppendUserinfoJSON((*bp)[:0], claims.Presented(), person.ReleasedScope(claims.Scope))
		if err != nil {
			if cap(*bp) <= 16384 {
				*bp = (*bp)[:0]
				userinfoBufPool.Put(bp)
			}
			s.log.ErrorContext(ctx, "releasing the standard claims", "err", err, "correlation_id", correlationID(ctx))
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		h := w.Header()
		h["Content-Type"] = hdrJSONContentType
		h["Content-Length"] = []string{strconv.Itoa(len(buf))}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(buf)
		if cap(buf) <= 16384 {
			*bp = buf[:0]
			userinfoBufPool.Put(bp)
		}
		return
	}

	out := map[string]any{"sub": claims.Presented()}

	// Claims are released strictly by granted scope. `profile` and `email` are
	// separate grants and must not leak into each other.
	// The standard claims, by the scopes the token carries (OIDC Core §5.4), through
	// the one function the ID token releases them by.
	if err := person.Released(strings.Fields(claims.Scope)).Into(out); err != nil {
		s.log.ErrorContext(ctx, "releasing the standard claims", "err", err, "correlation_id", correlationID(ctx))
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	// Same two gates as the ID token, and read fresh for the same reason: a
	// long-lived access token must not keep asserting a group after the
	// membership is gone.
	if hasGroups {
		groups, err := store.GroupsForUser(ctx, s.db, claims.Subject, claims.ClientID)
		if err != nil {
			s.log.ErrorContext(ctx, "loading group membership for userinfo", "err", err)
		} else if len(groups) > 0 {
			out["groups"] = groups
		}
	}

	// Roles in the application, read fresh for the same reason, under the claim the
	// client named. A failure to read them is logged and leaves them out, as above.
	if hasRoles {
		roles, rerr := store.ApplicationRoles(ctx, s.db, person.OrgID, claims.Subject, claims.ClientID)
		if rerr != nil {
			s.log.ErrorContext(ctx, "loading roles for userinfo", "err", rerr)
		} else if _, taken := out[person.RolesClaim]; !taken && len(roles) > 0 {
			out[person.RolesClaim] = roles
		}
	}

	// Operator-defined claims, resolved LAST and merged without overwriting.
	//
	// The order is the safety property. A mapper cannot replace `sub`, `email`
	// or `email_verified` with an attribute value: the database refuses the
	// protocol claims outright (claim_mappers_not_a_protocol_claim), and this
	// loop refuses to overwrite anything already released above. Between them a
	// mapper can only ADD, which means no configuration change can alter the
	// meaning of a claim a relying party already trusts.
	if hasMappers {
		mapped, merr := store.MappedClaims(ctx, s.db, claims.Subject, person.OrgID,
			claims.ClientID, store.ClaimInUserInfo, claims.Scope, s.root)
		if merr != nil {
			s.log.ErrorContext(ctx, "resolving mapped claims", "err", merr)
		}
		for name, value := range mapped {
			if _, taken := out[name]; !taken {
				out[name] = value
			}
		}
	}

	// The operator's provider, last, so what it adds cannot take a name already
	// released, and a refusal is a refusal of the whole answer.
	if hasProvider {
		hook := s.askHook(ctx, s.db, person.OrgID, provider.HookUserinfo, store.UserinfoHookRequest{
			Subject: claims.Subject, ClientID: claims.ClientID, Scopes: strings.Fields(claims.Scope), OrgID: person.OrgID})
		if hook.Vetoed {
			s.recordHookRefusal(ctx, provider.HookUserinfo, person.OrgID, claims.Subject, claims.ClientID, hook.Reason)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		for name, value := range hook.Claims {
			if _, taken := out[name]; !taken {
				out[name] = value
			}
		}
	}

	if person.AsJWT {
		s.writeUserinfoJWT(w, r, claims.ClientID, out)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// writeUserinfoJWT answers a client that asked for its claims signed, encrypted or both,
// in OIDC Core §5.3.2's terms: "the content-type MUST be application/jwt", "the response
// MUST be signed then encrypted", and "The response MAY be encrypted without also being
// signed". What fails to sign or encrypt is not sent as JSON instead: that is the form
// the client said it would not take these claims in.
func (s *Server) writeUserinfoJWT(w http.ResponseWriter, r *http.Request, clientID string, out map[string]any) {
	ctx := r.Context()
	body, err := s.userinfoJWT(ctx, clientID, out)
	if err != nil {
		s.log.ErrorContext(ctx, "preparing a userinfo response", "err", err, "client", clientID)
		http.Error(w, "the response could not be prepared", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/jwt")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(body); err != nil {
		s.log.InfoContext(ctx, "writing a userinfo response", "err", err)
	}
}

func (s *Server) userinfoJWT(ctx context.Context, clientID string, out map[string]any) ([]byte, error) {
	c, err := s.lookupClient(ctx, clientID)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, clients.ErrNotFound
	}
	body, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	signed := c.UserinfoSignedAlg != ""
	if signed {
		key, kerr := s.cfg.Keys.Active(keys.Algorithm(c.UserinfoSignedAlg))
		if kerr != nil {
			return nil, kerr
		}
		// §5.3.2: "If signed, the UserInfo Response MUST contain the Claims iss
		// (issuer) and aud (audience) as members."
		out["iss"], out["aud"] = s.issuerFor(c), c.ClientID
		jwt, serr := tokens.NewSigner(key).SignJSON(out, "JWT")
		if serr != nil {
			return nil, serr
		}
		body = []byte(jwt)
	}
	if c.UserinfoEncryption.Alg == "" {
		return body, nil
	}
	sealed, err := tokens.EncryptTo(body, signed, c.EncryptionKeys, c.UserinfoEncryption)
	return []byte(sealed), err
}

// bearerToken reads the access token from the Authorization header (RFC 6750
// §2.1) or, on a POST, from the form body (§2.2).
//
// Never from the query string (§2.3), which OIDC also permits: a token there
// lands in access logs, browser history and Referer headers, and RFC 9700
// advises against accepting it. The body form has none of those properties.
//
// OIDC Core §5.3.1 requires the endpoint to accept POST with the token as an
// `access_token` form field, which is what clients that cannot set headers (and
// several SDKs) actually use. Supporting only the header made this endpoint
// unusable for them.
//
// Presenting the token in BOTH places is rejected rather than resolved by
// precedence: two different token values in one request is either a broken
// client or an attempt to have the check read one and the logic use the other.
func bearerToken(r *http.Request) string {
	tok, _ := bearerTokenAndScheme(r)
	return tok
}

// bearerTokenAndScheme also reports WHICH scheme carried the token.
//
// The scheme is not decoration. RFC 9449 §7.1 and §7.2 both attach MUST-level
// requirements to it, and both are downgrade defences:
//
//   - §7.1, of a token sent with the DPoP scheme: "a resource server MUST check
//     that a DPoP proof was also received in the DPoP header field... MUST NOT
//     grant access to the resource unless all checks are successful." That is a
//     property of the scheme, not of the token. A client presenting an unbound
//     token under the DPoP scheme believes it is proving possession; granting
//     the request tells it so while nothing was proven.
//
//   - §7.2, of a bound token sent with Bearer: "such a protected resource MUST
//     reject a DPoP-bound access token received as a bearer token." Accepting
//     it is the "downgraded usage" the section exists to prevent.
//
// A token in the request body is a Bearer presentation (RFC 6750 §2.2), so it
// is reported as such and falls under the second rule.
func bearerTokenAndScheme(r *http.Request) (token, scheme string) {
	var header string
	h := r.Header.Get("Authorization")
	// Both schemes. RFC 9449 §7.1: a sender-constrained token is presented as
	// `Authorization: DPoP <token>`, not Bearer. Accepting only Bearer would
	// make every DPoP-bound token unusable at the very endpoint that enforces
	// the binding -- the feature would appear to work at issuance and fail at
	// use, which is the most confusing possible split.
	//
	// Accepting the DPoP scheme is not itself an authorisation decision: the
	// binding is checked by the caller, against the token's own cnf claim.
	for _, prefix := range []string{"Bearer ", "DPoP "} {
		if len(h) > len(prefix) && strings.EqualFold(h[:len(prefix)], prefix) {
			header = strings.TrimSpace(h[len(prefix):])
			scheme = strings.TrimSpace(prefix)
			break
		}
	}

	if r.Method != http.MethodPost {
		return header, scheme
	}
	// Only application/x-www-form-urlencoded, per the spec. Parsing any body
	// type here would let a token arrive somewhere nothing else expects it.
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
		return header, scheme
	}
	if err := r.ParseForm(); err != nil {
		return "", ""
	}
	body := strings.TrimSpace(r.PostForm.Get("access_token"))
	switch {
	case body == "":
		return header, scheme
	case header == "":
		return body, "Bearer" // RFC 6750 §2.2 is a Bearer presentation.
	default:
		// Both present. Ambiguous by construction.
		return "", ""
	}
}
