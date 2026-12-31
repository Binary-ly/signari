// Package clients is the OAuth client registry.
package clients

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"signari.dev/engine/internal/clientauth"
	"signari.dev/engine/internal/tokens"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrNotFound means no such client_id.
var ErrNotFound = errors.New("client not found")

// ErrDisabled means the client exists and is disabled, which every endpoint a
// client calls refuses on the next request (ADR-007).
var ErrDisabled = errors.New("client is disabled")

// ErrOrgSuspended means the client's organisation is suspended, refused as a
// disabled client is.
var ErrOrgSuspended = errors.New("the client's organisation is suspended")

// Client is the registry view of a relying party.
//
// Note what is NOT here: any notion of a cached snapshot. Per ADR-007, whether a
// client is enabled is a security-negative decision and is read from the database
// on the request path. A disabled client must stop working on the very next
// request, not at the next config refresh.
type Client struct {
	ClientID      string
	OrgID         string
	DisplayName   string
	Type          string // "confidential" | "public"
	SecretHash    string
	Enabled       bool
	GrantTypes    []string
	ResponseTypes []string
	Scopes        []string
	RequirePKCE   bool
	// FirstParty clients skip the consent screen -- see migration 0010. It
	// suppresses only that question; every other check still applies.
	FirstParty bool

	// OrgSuspended: the client's organisation is out of service, which
	// refuses the client wherever a disabled one is refused. Read with the row,
	// on the request path, like Enabled.
	OrgSuspended bool

	// InstanceID is the instance the client's organisation belongs to: a
	// server serving another instance answers as if the client did not exist.
	InstanceID string

	// IssuerAlias, when set, is a REGISTERED legacy issuer this client's tokens
	// are minted under, so an application migrated from another provider keeps
	// working without being reconfigured. Cutover only -- see migration 0015.
	IssuerAlias string

	// MayExchange and ExchangeAudiences gate RFC 8693. Off by default: exchange
	// transfers privilege, so it is granted deliberately or not at all.
	MayExchange       bool
	ExchangeAudiences []string

	// Mutual-TLS, RFC 8705. Exactly one of the first four is set; the database
	// enforces that with a CHECK constraint.
	TLSSubjectDN string
	TLSSANDNS    string
	TLSSANURI    string
	TLSSANIP     string
	TLSSANEmail  string
	// JWTBearerProviders are the identity-provider slugs whose assertions this
	// client may exchange (RFC 7523 §2.1). EMPTY PERMITS NONE -- see
	// MayUseAssertionsFrom.
	JWTBearerProviders []string
	TLSThumbprint      []byte
	TLSBoundTokens     bool

	// AdminAPI lets the client ask for the Admin API's audience (0192, 6.01).
	AdminAPI bool

	// DPoPBoundAccessTokens is RFC 9449 §5.2's client registration metadata:
	// "A boolean value specifying whether the client always uses DPoP for token
	// requests ... If the value is true, the authorization server MUST reject
	// token requests from the client that do not contain the DPoP header."
	//
	// It is the client pinning itself. Sender-constraining is otherwise decided
	// per request by whether a proof happened to be attached, so a client that
	// means to be bound on every request cannot express that -- and a single
	// request without the header quietly yields a bearer token instead. The
	// downgrade requires no attack on DPoP, only the omission of a proof.
	DPoPBoundAccessTokens bool

	ExchangeRequiresAudienceMatch bool

	// BackchannelTokenDeliveryMode is "poll", "ping" or "push" (CIBA Core §10).
	//
	// Poll has the client ask repeatedly whether the person has approved. Ping
	// has us call BackchannelClientNotificationEndpoint the moment the result
	// exists, after which the client collects the token in one request.
	//
	// Push delivers the result directly to the client. The modes are a property
	// of what the client can receive: a mobile app with no reachable endpoint
	// cannot be pinged, and a backend service should not have to poll.
	BackchannelTokenDeliveryMode string

	// BackchannelClientNotificationEndpoint is where a ping or push is delivered.
	//
	// Required for ping and push and refused for poll, both in the schema and at
	// registration. A ping client without one would be accepted and then have
	// nowhere to deliver to -- the same silent success the logout worker refuses
	// to mint a token for.
	BackchannelClientNotificationEndpoint string

	// TokenEndpointAuthMethod is how this client is REGISTERED to authenticate,
	// as distinct from how a given request happened to present credentials.
	//
	// Carried on the client because oauth.RequireClientAuth has to decide whether
	// any method applies before one is attempted, and it cannot reach the
	// database. Without it that gate could only see secrets in the request body,
	// which is why it has now refused three correctly-authenticating clients in
	// turn -- private_key_jwt, mutual TLS, and attestation-based.
	TokenEndpointAuthMethod string

	// TokenBudget is the organisation's budget of tokens a minute, nil for the
	// deployment's default. HasClaimMappers and HasTokenHook say whether a token
	// has any more to ask, and HasAccessPolicy and HasClientAccessHook whether a
	// person reaching this client has: most deployments have none of them, and
	// each was a statement on every token or every authorization. Read with the
	// client, so on the request as anything security-negative is, not cached.
	TokenBudget         *int
	SignInBudget        *int
	HasClaimMappers     bool
	HasTokenHook        bool
	HasAccessPolicy     bool
	HasClientAccessHook bool

	// AllowHybrid permits response_type "code id_token" for this client.
	//
	// Off unless somebody turned it on. It exists for applications being
	// migrated in that cannot be changed as a precondition of the migration; an
	// estate should end up with it off everywhere.
	AllowHybrid bool
	IDTokenAlg  string
	// AccessAlg is what signs the client's access tokens, empty for IDTokenAlg.
	AccessAlg string
	// RolesClaim is the claim its tokens carry a person's roles in the application
	// under, empty for none.
	RolesClaim string
	// LoginUI is the page of its own a sign-in is sent to, and what lets it walk
	// one over JSON; empty for this server's page.
	LoginUI string
	// AccessFormat is what the client is given as an access token: jwt, or opaque
	// for a handle a resource server introspects.
	AccessFormat string
	// SubjectType is how its tokens name a person: public, or pairwise for an
	// identifier that means nothing outside Sector.
	SubjectType string
	Sector      string
	// SecurityProfile is none, or fapi2 for a client held to ProfileProblems.
	SecurityProfile string
	RedirectURIs    []string

	// ClaimsRedirectURIs is UMA 2.0 §3.3.2's separate list.
	//
	// Separate from RedirectURIs because the specification insists on it:
	// "authorization servers MUST NOT redirect requesting parties to
	// pre-registered redirection URIs defined in [RFC6749] unless such URIs are
	// also pre-registered specifically as claims redirection URIs."
	//
	// The two are different trust boundaries even when they are the same host. An
	// RFC 6749 redirect URI carries a resource OWNER back from authorizing their
	// own resources; this one carries a REQUESTING PARTY -- a stranger to the
	// resource owner -- back to a client that may be nobody's.
	ClaimsRedirectURIs []string

	RefreshTTL int
	// RefreshReuseGrace is how long after a rotation, in seconds, a refresh token
	// may be presented once more for the same answer; 0 for never.
	RefreshReuseGrace int
	// AccessTTL is the access-token lifetime in seconds. It is the revocation
	// window too: an issued access token is self-contained and holds until it
	// expires (ADR-007). Bounded to a minute and tokens.MaxAccessTokenTTL by the
	// schema (0144).
	AccessTTL int
	// RequirePAR is RFC 9126 §6's require_pushed_authorization_requests: the
	// client may start an authorization only by pushing it first.
	RequirePAR bool
	// RequireSignedRequest is RFC 9101 §10.5's require_signed_request_object: the
	// client's authorization requests are refused unless they are signed.
	RequireSignedRequest bool
	// AuthorizationResponseAlg is JARM §3's authorization_signed_response_alg. Set, a
	// request must ask for a signed response and this signs it; "" leaves that to the
	// request, and a signed response is then RS256, as §3 says.
	AuthorizationResponseAlg string
	// UserinfoSignedAlg signs the client's userinfo responses; "" answers in JSON.
	UserinfoSignedAlg string
	// IntrospectionSignedAlg signs an introspection answer it asks for as a JWT, RS256
	// when "" as RFC 9701 §6 says.
	IntrospectionSignedAlg string
	// These are what the client asked to have encrypted to it. EncryptionKeys is its key
	// set to do that with, read only for a client that asked, being the one document
	// here of any size.
	IDTokenEncryption, UserinfoEncryption, AuthorizationEncryption tokens.Encryption
	IntrospectionEncryption                                        tokens.Encryption
	EncryptionKeys                                                 string
	// FederationExpiry is when what a Trust Chain said of the client stops holding, and
	// nil for a client an operator made. Past it a request has to be vouched for again.
	// A client admitted from its metadata document is held to the same thing.
	FederationExpiry *time.Time
	// RequireState refuses an authorization request with no `state`.
	RequireState bool
	// MinimumACR is the weakest authentication the client accepts, "1" to
	// "4" (migrations 0166, 0174; oauth.Meets), whatever its request asks for.
	MinimumACR string
	// ScopeClaimsOutOfIDToken keeps the claims a scope releases out of the client's
	// ID tokens, for it to read from userinfo, unless its claims parameter asks for
	// one in the ID token (0309, scope_claims_in_id_token false). The zero value is
	// the default: in the ID token as well.
	ScopeClaimsOutOfIDToken bool
}

// HeldToSignedResponses is whether a plain authorization response would go against what
// the client set. An encrypted one is signed first, so asking for that asks for both.
func (c *Client) HeldToSignedResponses() bool {
	return c.AuthorizationResponseAlg != "" || c.AuthorizationEncryption.Alg != ""
}

// AccessTokenAlg is what signs the client's access tokens.
func (c *Client) AccessTokenAlg() string {
	if c.AccessAlg != "" {
		return c.AccessAlg
	}
	return c.IDTokenAlg
}

// AccessTokenTTL is the client's access-token lifetime, with the built-in
// default for a value outside the bounds the schema enforces.
func (c *Client) AccessTokenTTL() time.Duration {
	d := time.Duration(c.AccessTTL) * time.Second
	if d < time.Minute || d > tokens.MaxAccessTokenTTL {
		return tokens.DefaultAccessTokenTTL
	}
	return d
}

// HasClaimsRedirectURI reports whether a claims redirection URI is registered.
//
// §3.3.2: "If the URI is pre-registered, this URI MUST exactly match one of the
// pre-registered claims redirection URIs, with the matching performed as
// described in Section 6.2.1 of [RFC3986] (Simple String Comparison)."
//
// Simple String Comparison is named in the specification, so there is no
// normalisation here at all -- and unlike HasRedirectURI there is no loopback
// exception, because RFC 8252's ephemeral-port allowance is about native apps
// receiving an authorization code and has nothing to say about this parameter.
// Adding it "for consistency" would widen a redirect target on the strength of a
// rule that does not apply to it.
func (c *Client) HasClaimsRedirectURI(candidate string) bool {
	for _, u := range c.ClaimsRedirectURIs {
		if u == candidate {
			return true
		}
	}
	return false
}

// RefreshTokenTTLSeconds is the client's configured refresh lifetime, with a
// sane floor so a misconfigured zero does not mint tokens that expire instantly.
func (c *Client) RefreshTokenTTLSeconds() int {
	if c.RefreshTTL <= 0 {
		return 30 * 24 * 3600
	}
	return c.RefreshTTL
}

// Querier is the subset of pgx we need, satisfied by both *pgx.Conn and pgx.Tx.
type Querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// Lookup fetches a client and its registered redirect URIs.
//
// The redirect URIs come back as a set for EXACT comparison. They are not
// patterns. There is no prefix matching, no wildcard, no trailing-slash
// tolerance, and no normalisation beyond what the client registered -- every one
// of those "conveniences" has produced a redirect-bypass CVE somewhere.
func Lookup(ctx context.Context, q Querier, clientID string) (*Client, error) {
	return scanLookup(q.QueryRow(ctx, lookupStatement, clientID), clientID)
}

// QueueLookup queues Lookup's statement on b, so it travels with whatever else the
// request asks of the database in one round trip; the client is read with the
// returned function once the batch has been sent and closed.
func QueueLookup(b *pgx.Batch, clientID string) func() (*Client, error) {
	var c *Client
	err := errors.New("the batch holding the client lookup was not sent")
	b.Queue(lookupStatement, clientID).QueryRow(func(row pgx.Row) error {
		c, err = scanLookup(row, clientID)
		return nil
	})
	return func() (*Client, error) { return c, err }
}

// LookupWithTwoRates reads the client row and two core.rate_limits failure
// counters in a single SQL statement, avoiding a two-statement batch and
// unnest/ORDER BY overhead on the high-concurrency client-auth path.
func LookupWithTwoRates(ctx context.Context, q Querier, clientID, key1 string, win1Sec float64,
	key2 string, win2Sec float64) (*Client, int, int, error) {
	var count1, count2 int
	c, err := scanLookupExtra(q.QueryRow(ctx, lookupWithTwoRatesStatement,
		clientID, key1, win1Sec, key2, win2Sec), clientID, &count1, &count2)
	if err != nil {
		return nil, 0, 0, err
	}
	return c, count1, count2, nil
}

// LookupClientCredentialsWithTwoRates is LookupWithTwoRates narrowed to the
// columns and single-table joins needed by the client_credentials grant (omitting
// redirect URIs, access policies, claim mappers, and encryption/browser columns)
// while keeping the read strictly read-only and decoupled from the org token
// budget write lock in core.rate_limits.
func LookupClientCredentialsWithTwoRates(ctx context.Context, q Querier, clientID,
	key1 string, win1Sec float64, key2 string, win2Sec float64) (*Client, int, int, error) {
	c := &Client{ClientID: clientID}
	var (
		secret, alias                          *string
		tlsDN, tlsDNS, tlsURI, tlsIP, tlsEmail *string
		count1, count2                         int
	)
	err := q.QueryRow(ctx, lookupClientCredentialsWithTwoRatesStatement,
		clientID, key1, win1Sec, key2, win2Sec).Scan(
		&c.OrgID, &c.Type, &secret, &c.Enabled,
		&c.GrantTypes, &c.Scopes, &c.IDTokenAlg, &c.AccessAlg,
		&c.AccessFormat, &c.SecurityProfile, &alias,
		&tlsDN, &tlsDNS, &tlsURI, &tlsIP, &tlsEmail,
		&c.TLSThumbprint, &c.TLSBoundTokens,
		&c.TokenEndpointAuthMethod, &c.DPoPBoundAccessTokens,
		&c.AccessTTL, &c.FederationExpiry, &c.AdminAPI,
		&c.OrgSuspended, &c.InstanceID, &c.TokenBudget, &c.HasTokenHook,
		&count1, &count2,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, 0, 0, ErrNotFound
	}
	if err != nil {
		return nil, 0, 0, fmt.Errorf("looking up client %q: %w", clientID, err)
	}
	assignOptionalClientStrings(c, secret, alias, tlsDN, tlsDNS, tlsURI, tlsIP, tlsEmail)
	return c, count1, count2, nil
}

// LookupAuthorizationCodeWithTwoRates is LookupWithTwoRates narrowed to the
// columns and joins needed by the authorization_code grant at /oauth2/token
// (omitting redirect URIs, access policies, client_access hooks, and
// browser/userinfo/introspection metadata). Callers conservatively fall back to
// full LookupWithTwoRates for FAPI 2.0, OpenID Federation, and any non-secret
// extension authentication method.
func LookupAuthorizationCodeWithTwoRates(ctx context.Context, q Querier, clientID,
	key1 string, win1Sec float64, key2 string, win2Sec float64) (*Client, int, int, error) {
	c := &Client{ClientID: clientID}
	var (
		secret, alias                          *string
		tlsDN, tlsDNS, tlsURI, tlsIP, tlsEmail *string
		count1, count2                         int
	)
	err := q.QueryRow(ctx, lookupAuthorizationCodeWithTwoRatesStatement,
		clientID, key1, win1Sec, key2, win2Sec).Scan(
		&c.OrgID, &c.Type, &secret, &c.Enabled,
		&c.GrantTypes, &c.RequirePKCE, &c.RequirePAR,
		&c.IDTokenAlg, &c.AccessAlg, &c.RolesClaim,
		&c.AccessFormat, &c.SubjectType, &c.Sector,
		&c.SecurityProfile, &c.RefreshTTL, &alias,
		&tlsDN, &tlsDNS, &tlsURI, &tlsIP, &tlsEmail,
		&c.TLSThumbprint, &c.TLSBoundTokens,
		&c.TokenEndpointAuthMethod, &c.DPoPBoundAccessTokens,
		&c.AccessTTL,
		&c.IDTokenEncryption.Alg, &c.IDTokenEncryption.Enc, &c.EncryptionKeys,
		&c.FederationExpiry, &c.AdminAPI, &c.ScopeClaimsOutOfIDToken,
		&c.OrgSuspended, &c.InstanceID, &c.TokenBudget,
		&c.HasClaimMappers, &c.HasTokenHook,
		&count1, &count2,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, 0, 0, ErrNotFound
	}
	if err != nil {
		return nil, 0, 0, fmt.Errorf("looking up client %q: %w", clientID, err)
	}
	assignOptionalClientStrings(c, secret, alias, tlsDN, tlsDNS, tlsURI, tlsIP, tlsEmail)
	return c, count1, count2, nil
}

func assignOptionalClientStrings(c *Client, secret, alias, tlsDN, tlsDNS, tlsURI, tlsIP, tlsEmail *string) {
	if secret != nil {
		c.SecretHash = *secret
	}
	if alias != nil {
		c.IssuerAlias = *alias
	}
	if tlsDN != nil {
		c.TLSSubjectDN = *tlsDN
	}
	if tlsDNS != nil {
		c.TLSSANDNS = *tlsDNS
	}
	if tlsURI != nil {
		c.TLSSANURI = *tlsURI
	}
	if tlsIP != nil {
		c.TLSSANIP = *tlsIP
	}
	if tlsEmail != nil {
		c.TLSSANEmail = *tlsEmail
	}
}

const lookupClientCredentialsWithTwoRatesStatement = `
		SELECT c.org_id::text,
		       c.client_type,
		       c.client_secret_hash,
		       c.enabled,
		       c.grant_types,
		       c.scopes,
		       c.id_token_signed_alg,
		       COALESCE(c.access_token_signed_alg, ''),
		       c.access_token_format,
		       c.security_profile,
		       CASE WHEN c.issuer_alias IS NOT NULL THEN
		         (SELECT a.issuer FROM core.instance_issuer_aliases a
		           WHERE a.issuer = c.issuer_alias
		             AND (a.retire_after IS NULL OR a.retire_after > now()))
		       END,
		       c.tls_subject_dn, c.tls_san_dns, c.tls_san_uri, c.tls_san_ip, c.tls_san_email,
		       c.tls_thumbprint, c.tls_bound_tokens,
		       c.token_endpoint_auth_method, c.dpop_bound_access_tokens,
		       c.access_token_ttl_s, c.federation_expires_at, c.admin_api,
		       NOT COALESCE(o.status = 'active', false),
		       COALESCE(o.instance_id::text, ''),
		       o.token_budget_per_minute,
		       EXISTS (SELECT 1 FROM core.providers p WHERE p.org_id = c.org_id AND p.hook = 'token_issue'),
		       COALESCE((SELECT r.count FROM core.rate_limits r
		                  WHERE r.bucket_key = $2
		                    AND r.window_start = to_timestamp(floor(extract(epoch FROM now()) / $3) * $3)), 0),
		       COALESCE((SELECT r.count FROM core.rate_limits r
		                  WHERE r.bucket_key = $4
		                    AND r.window_start = to_timestamp(floor(extract(epoch FROM now()) / $5) * $5)), 0)
		  FROM core.clients c
		  LEFT JOIN core.organizations o ON o.id = c.org_id
		 WHERE c.client_id = $1`

const lookupAuthorizationCodeWithTwoRatesStatement = `
		SELECT c.org_id::text,
		       c.client_type,
		       c.client_secret_hash,
		       c.enabled,
		       c.grant_types,
		       c.require_pkce, c.require_pushed_authorization,
		       c.id_token_signed_alg,
		       COALESCE(c.access_token_signed_alg, ''),
		       COALESCE(c.roles_claim, ''),
		       c.access_token_format,
		       c.subject_type,
		       c.sector,
		       c.security_profile,
		       c.refresh_token_ttl_s,
		       CASE WHEN c.issuer_alias IS NOT NULL THEN
		         (SELECT a.issuer FROM core.instance_issuer_aliases a
		           WHERE a.issuer = c.issuer_alias
		             AND (a.retire_after IS NULL OR a.retire_after > now()))
		       END,
		       c.tls_subject_dn, c.tls_san_dns, c.tls_san_uri, c.tls_san_ip, c.tls_san_email,
		       c.tls_thumbprint, c.tls_bound_tokens,
		       c.token_endpoint_auth_method, c.dpop_bound_access_tokens,
		       c.access_token_ttl_s,
		       COALESCE(c.id_token_encrypted_response_alg, ''),
		       COALESCE(c.id_token_encrypted_response_enc, ''),
		       COALESCE(CASE WHEN c.id_token_encrypted_response_alg IS NOT NULL THEN c.jwks::text END, ''),
		       c.federation_expires_at, c.admin_api, NOT c.scope_claims_in_id_token,
		       NOT COALESCE(o.status = 'active', false),
		       COALESCE(o.instance_id::text, ''),
		       o.token_budget_per_minute,
		       EXISTS (SELECT 1 FROM core.claim_mappers m WHERE m.org_id = c.org_id),
		       EXISTS (SELECT 1 FROM core.providers p WHERE p.org_id = c.org_id AND p.hook = 'token_issue'),
		       COALESCE((SELECT r.count FROM core.rate_limits r
		                  WHERE r.bucket_key = $2
		                    AND r.window_start = to_timestamp(floor(extract(epoch FROM now()) / $3) * $3)), 0),
		       COALESCE((SELECT r.count FROM core.rate_limits r
		                  WHERE r.bucket_key = $4
		                    AND r.window_start = to_timestamp(floor(extract(epoch FROM now()) / $5) * $5)), 0)
		  FROM core.clients c
		  LEFT JOIN core.organizations o ON o.id = c.org_id
		 WHERE c.client_id = $1`

// lookupSelectColumns are the columns Lookup scans, kept with the leading
// SELECT org_id::text, display_name, client_type prefix.
const lookupSelectColumns = `
		SELECT org_id::text, display_name, client_type, client_secret_hash, enabled,
		       grant_types, response_types, scopes, require_pkce,
		       id_token_signed_alg, COALESCE(access_token_signed_alg, ''), COALESCE(roles_claim, ''),
		       access_token_format, subject_type, sector, security_profile, refresh_token_ttl_s, first_party,
		       -- The alias only while it is still claimed: past its retirement a
		       -- token minted under it carries an issuer this deployment no longer
		       -- accepts, so the client gets the instance's own.
		       CASE WHEN issuer_alias IS NOT NULL THEN
		         (SELECT a.issuer FROM core.instance_issuer_aliases a
		           WHERE a.issuer = core.clients.issuer_alias
		             AND (a.retire_after IS NULL OR a.retire_after > now()))
		       END,
		       may_exchange, exchange_audiences, jwt_bearer_providers,
		       tls_subject_dn, tls_san_dns, tls_san_uri, tls_san_ip, tls_san_email,
		       tls_thumbprint, tls_bound_tokens,
		       allow_hybrid, token_endpoint_auth_method, dpop_bound_access_tokens,
		       exchange_requires_audience_match,
		       backchannel_token_delivery_mode,
		       coalesce(backchannel_client_notification_endpoint, ''),
		       coalesce(claims_redirect_uris, ARRAY[]::text[]),
		       access_token_ttl_s, refresh_reuse_grace_s, require_pushed_authorization,
		       require_signed_request_object, COALESCE(authorization_signed_response_alg, ''),
		       COALESCE(userinfo_signed_response_alg, ''),
		       COALESCE(id_token_encrypted_response_alg, ''), COALESCE(id_token_encrypted_response_enc, ''),
		       COALESCE(userinfo_encrypted_response_alg, ''), COALESCE(userinfo_encrypted_response_enc, ''),
		       COALESCE(authorization_encrypted_response_alg, ''), COALESCE(authorization_encrypted_response_enc, ''),
		       COALESCE(introspection_signed_response_alg, ''),
		       COALESCE(introspection_encrypted_response_alg, ''), COALESCE(introspection_encrypted_response_enc, ''),
		       COALESCE(CASE WHEN id_token_encrypted_response_alg IS NOT NULL
		                       OR userinfo_encrypted_response_alg IS NOT NULL
		                       OR authorization_encrypted_response_alg IS NOT NULL
		                       OR introspection_encrypted_response_alg IS NOT NULL THEN jwks::text END, ''),
		       federation_expires_at, require_state, minimum_acr, admin_api,
		       -- store.OrgInService's question, which this package cannot import,
		       -- joined once via LATERAL so core.organizations is probed once.
		       NOT COALESCE(org.active, false),
		       COALESCE(org.instance_id, ''),
		       COALESCE((SELECT array_agg(r.redirect_uri ORDER BY r.redirect_uri) FROM core.client_redirect_uris r
		                  WHERE r.client_id = core.clients.client_id), ARRAY[]::text[]),
		       -- What a token for this client will need to know, so that it asks
		       -- nothing further of a deployment that has none of it.
		       org.token_budget_per_minute,
		       EXISTS (SELECT 1 FROM core.claim_mappers m WHERE m.org_id = core.clients.org_id),
		       COALESCE(prov.has_token_hook, false),
		       EXISTS (SELECT 1 FROM core.access_policies a WHERE a.org_id = core.clients.org_id),
		       COALESCE(prov.has_client_access_hook, false),
		       COALESCE(login_ui_url, ''), NOT scope_claims_in_id_token,
		       org.signin_budget_per_minute`

const lookupFromWhere = `
		FROM core.clients
		LEFT JOIN LATERAL (
			SELECT o.status = 'active' AS active,
			       o.instance_id::text AS instance_id,
			       o.token_budget_per_minute,
			       o.signin_budget_per_minute
			  FROM core.organizations o
			 WHERE o.id = core.clients.org_id
		) org ON true
		LEFT JOIN LATERAL (
			SELECT bool_or(p.hook = 'token_issue') AS has_token_hook,
			       bool_or(p.hook = 'client_access') AS has_client_access_hook
			  FROM core.providers p
			 WHERE p.org_id = core.clients.org_id
			   AND p.hook IN ('token_issue', 'client_access')
		) prov ON true
		WHERE client_id = $1`

// lookupStatement is Lookup's one statement, read per request as every decision that can
// refuse a client is (ADR-007).
const lookupStatement = lookupSelectColumns + lookupFromWhere

const lookupWithTwoRatesStatement = lookupSelectColumns + `,
		       COALESCE((SELECT r.count FROM core.rate_limits r
		                  WHERE r.bucket_key = $2
		                    AND r.window_start = to_timestamp(floor(extract(epoch FROM now()) / $3) * $3)), 0),
		       COALESCE((SELECT r.count FROM core.rate_limits r
		                  WHERE r.bucket_key = $4
		                    AND r.window_start = to_timestamp(floor(extract(epoch FROM now()) / $5) * $5)), 0)` +
	lookupFromWhere

// scanLookup reads lookupStatement's row into a client.
func scanLookup(row pgx.Row, clientID string) (*Client, error) {
	return scanLookupExtra(row, clientID)
}

func scanLookupExtra(row pgx.Row, clientID string, extra ...any) (*Client, error) {
	c := &Client{ClientID: clientID}
	var secret *string
	var alias *string
	var tlsDN, tlsDNS, tlsURI, tlsIP, tlsEmail *string
	dests := []any{&c.OrgID, &c.DisplayName, &c.Type, &secret, &c.Enabled,
		&c.GrantTypes, &c.ResponseTypes, &c.Scopes, &c.RequirePKCE,
		&c.IDTokenAlg, &c.AccessAlg, &c.RolesClaim, &c.AccessFormat, &c.SubjectType, &c.Sector,
		&c.SecurityProfile, &c.RefreshTTL, &c.FirstParty, &alias,
		&c.MayExchange, &c.ExchangeAudiences, &c.JWTBearerProviders,
		&tlsDN, &tlsDNS, &tlsURI, &tlsIP, &tlsEmail,
		&c.TLSThumbprint, &c.TLSBoundTokens,
		&c.AllowHybrid, &c.TokenEndpointAuthMethod, &c.DPoPBoundAccessTokens,
		&c.ExchangeRequiresAudienceMatch,
		&c.BackchannelTokenDeliveryMode,
		&c.BackchannelClientNotificationEndpoint,
		&c.ClaimsRedirectURIs,
		&c.AccessTTL, &c.RefreshReuseGrace, &c.RequirePAR, &c.RequireSignedRequest,
		&c.AuthorizationResponseAlg, &c.UserinfoSignedAlg,
		&c.IDTokenEncryption.Alg, &c.IDTokenEncryption.Enc,
		&c.UserinfoEncryption.Alg, &c.UserinfoEncryption.Enc,
		&c.AuthorizationEncryption.Alg, &c.AuthorizationEncryption.Enc, &c.IntrospectionSignedAlg,
		&c.IntrospectionEncryption.Alg, &c.IntrospectionEncryption.Enc, &c.EncryptionKeys,
		&c.FederationExpiry, &c.RequireState, &c.MinimumACR, &c.AdminAPI,
		&c.OrgSuspended, &c.InstanceID, &c.RedirectURIs, &c.TokenBudget, &c.HasClaimMappers, &c.HasTokenHook,
		&c.HasAccessPolicy, &c.HasClientAccessHook, &c.LoginUI, &c.ScopeClaimsOutOfIDToken, &c.SignInBudget}
	if len(extra) > 0 {
		dests = append(dests, extra...)
	}
	err := row.Scan(dests...)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("looking up client %q: %w", clientID, err)
	}
	if secret != nil {
		c.SecretHash = *secret
	}
	if alias != nil {
		c.IssuerAlias = *alias
	}
	if tlsDN != nil {
		c.TLSSubjectDN = *tlsDN
	}
	if tlsDNS != nil {
		c.TLSSANDNS = *tlsDNS
	}
	if tlsURI != nil {
		c.TLSSANURI = *tlsURI
	}
	if tlsIP != nil {
		c.TLSSANIP = *tlsIP
	}
	if tlsEmail != nil {
		c.TLSSANEmail = *tlsEmail
	}
	if len(c.RedirectURIs) == 0 {
		c.RedirectURIs = nil
	}
	return c, nil
}

// HasRedirectURI reports whether the candidate is registered, by exact string
// equality -- with the one exception both RFC 9700 and RFC 8252 require.
//
// Deliberately not url.Parse-and-compare: two URLs that parse equal can differ
// as strings (percent-encoding case, default ports, an empty query marker), and
// a relying party echoes back the literal string it was configured with. Compare
// what was sent against what was registered, byte for byte.
//
// # The loopback exception
//
// RFC 9700 §4.1.3, having just mandated exact matching: "The only exception is
// native apps using a localhost URI: In this case, the authorization server MUST
// allow variable port numbers as described in Section 7.3 of [RFC8252]."
//
// RFC 8252 §7.3 says why: "The authorization server MUST allow any port to be
// specified at the time of the request for loopback IP redirect URIs, to
// accommodate clients that obtain an available ephemeral port from the operating
// system at the time of the request."
//
// A desktop app cannot know its port before it asks the operating system for
// one. Registering `http://127.0.0.1:1234/cb` and then listening on 51004 is the
// documented, normal behaviour -- and pure string equality refuses it, which
// makes native apps impossible rather than strict.
func (c *Client) HasRedirectURI(candidate string) bool {
	for _, u := range c.RedirectURIs {
		if u == candidate {
			return true
		}
		if loopbackPortMatch(u, candidate) {
			return true
		}
	}
	return false
}

// loopbackPortMatch reports whether two URIs are identical apart from the port,
// and are both http loopback redirects.
//
// Every other component must match exactly.
//
// The load-bearing check is `a.Hostname() != b.Hostname()`: it is what stops a
// client registered for `https://app.example/cb` matching
// `http://127.0.0.1:1/cb`, and a loopback client matching anywhere else. Given
// that equality, testing BOTH sides for loopback is redundant -- if the hosts
// are equal and one is loopback, so is the other. It is kept as a guard for a
// future edit that relaxes the host comparison, and is stated as redundant here
// rather than left to look load-bearing: a mutation test confirmed removing it
// changes no behaviour.
//
// The scheme must be http, because that is the only scheme the exception is
// written for -- RFC 8252 §7.3 constructs these URIs as
// "http://127.0.0.1:{port}/{path}". A https loopback URI is not the native-app
// pattern and gets no latitude.
func loopbackPortMatch(registered, candidate string) bool {
	a, err1 := url.Parse(registered)
	b, err2 := url.Parse(candidate)
	if err1 != nil || err2 != nil {
		return false
	}
	if a.Scheme != "http" || b.Scheme != "http" {
		return false
	}
	if !isLoopbackHost(a.Hostname()) || !isLoopbackHost(b.Hostname()) {
		return false
	}
	// The host must be the SAME loopback host. 127.0.0.1 and ::1 are different
	// addresses, and a client that registered one has not asked for the other.
	if a.Hostname() != b.Hostname() {
		return false
	}
	// Everything except the port, compared exactly. Query and fragment included:
	// the exception is about the port and nothing else.
	return a.Path == b.Path && a.RawQuery == b.RawQuery && a.Fragment == b.Fragment
}

// isLoopbackHost reports whether a hostname is a loopback destination.
//
// RFC 8252 §7.3 scopes its MUST to the loopback IP literals. `localhost` is
// included here for interoperability -- §8.3 calls it "NOT RECOMMENDED" but
// notes it "function[s] similarly", and refusing variable ports there would
// break a large number of real desktop clients while adding no protection: the
// concerns §8.3 raises about localhost (binding to a non-loopback interface,
// host name resolution) are properties of the CLIENT's socket and are unchanged
// by what the authorization server is willing to match.
func isLoopbackHost(h string) bool {
	return h == "127.0.0.1" || h == "::1" || h == "localhost"
}

// AllowsResponseType reports whether the client may use this response type.
//
// Both sides are normalised first. response_type is a SET: "id_token code" and
// "code id_token" are the same request, and comparing raw strings accepts one
// spelling and refuses the other for no reason a client can discover from the
// error it gets back.
func (c *Client) AllowsResponseType(rt string) bool {
	want := normaliseSet(rt)
	for _, have := range c.ResponseTypes {
		if normaliseSet(have) == want {
			return true
		}
	}
	return false
}

func normaliseSet(rt string) string {
	parts := strings.Fields(rt)
	sort.Strings(parts)
	return strings.Join(parts, " ")
}

// AllowsGrantType reports whether the client may use this grant.
func (c *Client) AllowsGrantType(gt string) bool { return contains(c.GrantTypes, gt) }

// UnknownScopes returns any requested scope the client is not registered for.
func (c *Client) UnknownScopes(requested []string) []string {
	var bad []string
	for _, s := range requested {
		if !contains(c.Scopes, s) {
			bad = append(bad, s)
		}
	}
	return bad
}

func contains(hay []string, needle string) bool {
	for _, h := range hay {
		if h == needle {
			return true
		}
	}
	return false
}

// MayUseAssertionsFrom reports whether this client may present an assertion from
// a given provider.
//
// # An empty list permits nothing
//
// This is the rule most likely to be "simplified" later, because a column that
// defaults to empty invites reading empty as "unset, so allow". It is not unset:
// it is every client that has never been configured for this, which is precisely
// the population the pairing exists to constrain.
//
// The same reasoning is already written down for SSF event sources in this
// codebase -- "reading that as 'everything' is how a half-made configuration
// becomes a live grant" -- and it applies more sharply here, because this list
// gates a credential that mints tokens for a user with nobody present.
func (c *Client) MayUseAssertionsFrom(slug string) bool {
	if slug == "" {
		return false
	}
	for _, s := range c.JWTBearerProviders {
		if s == slug {
			return true
		}
	}
	return false
}

// TLSExpectation is what this client's certificate must satisfy, if any.
func (c *Client) TLSExpectation() clientauth.TLSExpectation {
	return clientauth.TLSExpectation{
		SubjectDN:  c.TLSSubjectDN,
		SANDNS:     c.TLSSANDNS,
		SANURI:     c.TLSSANURI,
		SANIP:      c.TLSSANIP,
		SANEmail:   c.TLSSANEmail,
		Thumbprint: c.TLSThumbprint,
	}
}
