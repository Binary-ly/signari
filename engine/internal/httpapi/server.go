// Package httpapi serves the engine's public protocol endpoints.
package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"signari.dev/engine/internal/kerberos"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"signari.dev/engine/internal/audit"
	"signari.dev/engine/internal/captcha"
	"signari.dev/engine/internal/clientip"
	"signari.dev/engine/internal/delegated"
	"signari.dev/engine/internal/federation"
	"signari.dev/engine/internal/fidomds"
	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/mail"
	"signari.dev/engine/internal/metrics"
	"signari.dev/engine/internal/oauth"
	"signari.dev/engine/internal/oid4vci"
	"signari.dev/engine/internal/oidc"
	"signari.dev/engine/internal/oidfed"
	"signari.dev/engine/internal/pages"
	"signari.dev/engine/internal/passwords"
	"signari.dev/engine/internal/posture"
	"signari.dev/engine/internal/ratelimit"
	"signari.dev/engine/internal/risk"
	"signari.dev/engine/internal/sms"
	"signari.dev/engine/internal/ssf"
	"signari.dev/engine/internal/store"
	"signari.dev/engine/internal/tracing"
)

// Server holds the public endpoints. Everything it serves is derived from a live
// key set, so metadata cannot drift from what the server can actually do.
type Server struct {
	// fetchFederation stands in for how a Trust Chain is fetched, in a test.
	fetchFederation func() *oidfed.Fetcher

	cfg                  oidc.Config
	credentialChains     *oid4vci.SigningChains
	walletSessionRefresh bool
	log                  *slog.Logger
	jwks                 *ratelimit.Bucket
	// ssfKeys caches transmitters' signing keys.
	ssfKeys *ssf.KeyFetcher
	// assertionKeys caches trusted issuers' signing keys for the RFC 7523
	// jwt-bearer grant, a provider's logout tokens, and the ID tokens of a sign-in
	// through a provider. On the Server rather than per-request because a cache
	// rebuilt per request is not a cache: it would put an outbound HTTP fetch on
	// the token endpoint for every single grant.
	assertionKeys federation.JWKSCache
	// The marshalled and gzipped key set, keyed by keys.Set.Version() and read
	// lock-free on every JWKS fetch. See jwksDocument.
	jwksMu    sync.Mutex
	jwksCache atomic.Pointer[jwksDoc]

	// samlCertCache is each signing key's certificate, by key id. See
	// samlCertificateFor.
	samlCertCache sync.Map

	// discoveryCache holds the precomputed plain and gzipped discovery document
	// as of the latest configuration version and keys.Set version, read lock-free
	// on every discovery fetch. See discoveryDocument.
	discoveryMu    sync.Mutex
	discoveryCache atomic.Pointer[discoveryDoc]

	// verifySlots bounds concurrent interactive password verifications below
	// GOMAXPROCS so password-hashing bursts keep CPU headroom for HTTP I/O,
	// token/profile requests, and co-located PostgreSQL. The underlying hasher
	// memory semaphore (512 MiB) still enforces the exact memory budget.
	verifySlots chan struct{}

	login *ratelimit.Bucket
	// tokenCharges counts each organisation's tokens against its budget, the
	// tokens waiting on one organisation's statement counted by the next together.
	// It holds nothing once an organisation has nothing in flight.
	tokenCharges *store.RateCombiner
	// clientAuthReads coalesces concurrent client-auth lookups and failure-counter
	// reads into strictly linearizable next-batch reads; zero caching.
	clientAuthReads *clientAuthCombiner
	// authLocations combines concurrent post-commit sign-in location inserts into
	// synchronous durable multi-row inserts.
	authLocations *store.LocationCombiner
	// detachedAudit appends the records written in transactions of their own, those
	// arriving while one group is written appended by the next together. It
	// holds nothing once nothing is in flight.
	detachedAudit *audit.Detached
	// captcha is nil-safe: every method tolerates a nil receiver, so a
	// deployment that has never configured one needs no branches elsewhere.
	captcha *captcha.Verifier
	// posture establishes device trust when a policy asks for it. nil-safe.
	posture *posture.Config
	// clientCAs verifies mutual-TLS client certificates. nil means no authority
	// is configured, which refuses tls_client_auth rather than relaxing it.
	clientCAs *x509.CertPool
	// device is a BACKSTOP on the RFC 8628 verification screen against a
	// distributed attempt. The primary limit is per-address, in
	// handleDeviceVerification -- a shared bucket here was small enough to be
	// the binding constraint, which let one address lock out every device in
	// the deployment.
	device *ratelimit.Bucket
	// instanceID identifies this deployment's instance row.
	instanceID string
	// fedKeys are the OpenID Federation Entity Statement signing keys, kept
	// apart from cfg.Keys because §3.1.1 says federation keys "SHOULD NOT be
	// used in other protocols". nil when this instance is not federated.
	fedKeys *keys.Set
	// originsCache is the set of web origins from registered redirect URIs,
	// used to answer CORS preflights. See cors.go.
	originsMu     sync.Mutex
	originsCache  []string
	originsExpire time.Time
	// register throttles dynamic client registration, which is open to anybody
	// and writes rows. Its own bucket: it shared `device` until widening the
	// device backstop would have silently widened this too.
	register *ratelimit.Bucket
	// pages is every HTML page this server renders, loaded by New from the
	// embedded filesystem and any SIGNARI_THEME_DIR override.
	//
	// Read through pageSet(), never directly. A Server built as a struct literal
	// -- which fifteen tests and any future caller may reasonably do -- has none,
	// and the built-in pages need no configuration to be usable, so the accessor
	// supplies them rather than making every such Server a nil dereference on
	// its first render.
	pages *pages.Set
	// federation throttles the unauthenticated OpenID Federation endpoints.
	//
	// §8.4 and §8.5 answer a stranger with a database query, and §19.2 already
	// observes that an unauthenticated status endpoint is a discovery surface --
	// "requests to validate Trust Marks may not necessarily indicate an actual
	// interaction or relationship between Entities". Its own bucket rather than
	// sharing `register`, because these are read-only and a federation resolving
	// chains legitimately makes far more of them than anybody registers clients.
	federation *ratelimit.Bucket
	db         *pgxpool.Pool
	// draining is set at the start of shutdown so /readyz answers 503 while the
	// listener is still accepting, giving a load balancer a window to stop
	// sending traffic here before the socket closes. See BeginDraining.
	draining atomic.Bool
	hasher   *passwords.Hasher
	policies *policyCache
	// flows holds the sign-in journey per organisation. Same shape and same
	// refusal rule as policies: only a document that parsed, passed its own
	// tests and cleared the static safety analysis is ever cached.
	flows *flowCache
	geo   risk.Resolver
	// asn names an address's network operator for from_asns rules, read once at
	// startup from SIGNARI_GEOIP_ASN_DB like geo.
	asn risk.ASNResolver
	// mailer is never nil: New substitutes a logging driver when no SMTP is
	// configured, so no call site has to nil-check before telling a user
	// something important.
	mailer mail.Sender
	// texter is nil when no SMS gateway is configured, and every caller checks.
	// A nil sender is more honest than a logging one here: a logging mailer
	// still delivers nothing but at least writes the address, whereas a person
	// waiting for a text has no inbox to check.
	texter sms.Sender
	// delegator verifies credentials against a provider being migrated from.
	delegator *delegated.Verifier

	// models resolves an authenticator's AAGUID to a model name for display, or
	// is nil when no FIDO metadata source is configured. Display only: it never
	// gates enrolment, so a nil resolver just means a passkey is named by its
	// nickname rather than "YubiKey 5 NFC".
	models *fidomds.Resolver

	// guacdAddr is where guacd listens. Empty disables remote access entirely
	// rather than failing per connection: an operator who has not configured it
	// has not asked for browser-based remote desktop, and an endpoint that
	// exists but always errors is worse than one that says it is off.
	guacdAddr string
	// guacdTLS, when set, is how guacd is reached. nil is plaintext.
	guacdTLS *tls.Config

	// Kerberos, when configured. A nil keytab means the SPNEGO route is not
	// registered at all rather than registered and always failing.
	// pwPolicy is the single gate every new password passes through. One policy
	// rather than a check at each call site: four checks in four places means
	// one is eventually weaker, and the weak one is the one that gets used.
	pwPolicy passwords.Policy

	krbConfig kerberos.Config
	krbKeytab *keytab.Keytab

	// metrics is nil when no metrics listener is configured, and Routes() then
	// adds no middleware at all rather than incrementing counters nobody can
	// read. Fifteen tests build this struct as a literal and none of them should
	// have to know about instrumentation.
	metrics *metrics.Engine

	// accessLog writes one line per request; see SetAccessLog.
	accessLog bool

	// readiness are the checks /readyz runs after its database ping.
	readiness []readinessCheck

	// root unwraps subject keys, which is what a personal user attribute is
	// sealed under. nil means operator-defined claims are not resolved at all --
	// the fixed claim set still works, so a Server built without a root key
	// serves ordinary OIDC rather than failing.
	root *keys.RootKey

	// release is SetRelease's.
	release string

	// dpopNonces makes every DPoP proof carry a nonce from this server.
	dpopNonces bool

	// decisionLogRate is the share of authorization decisions recorded.
	decisionLogRate float64

	// factorFailureLimit is how many consecutive wrong codes switch a second
	// factor off. Zero -- a Server built as a literal -- means the NIST ceiling;
	// read through failureLimit().
	factorFailureLimit int

	// outboundHTTP replaces the SSRF-safe client for requests to destinations
	// an operator configured: providers, an upstream identity provider's token
	// endpoint and keys. Never set outside this package's tests, which use it
	// to reach a local server: the real client refuses one, by design (see
	// authzprovider_test.go), so without it no test could observe what the
	// engine holds while a provider is being asked.
	outboundHTTP func(time.Duration) *http.Client

	// pendingBackchannel replaces store.PendingBackchannelRequest when set.
	// Never set outside this package's tests, which use it to fail the read
	// before a CIBA decision -- the one way to show that a failed read refuses
	// the decision rather than approving without asking the policy.
	pendingBackchannel func(context.Context, *pgxpool.Pool, string, string) (*store.DeviceAuthorization, error)

	// smsVerifier is a delegated verification service that makes, sends and
	// checks SMS codes itself; nil unless SIGNARI_SMS_GATEWAY=verify-webhook.
	smsVerifier sms.Verifier
	// smsPolicy bounds text messages: countries and daily ceilings (smsgate.go).
	// The zero value allows any country under the default ceilings.
	smsPolicy sms.Policy

	// clientIPs decides which address a request came from (see withEdgeContext).
	// nil reads the socket, which is right when nothing is in front.
	clientIPs *clientip.Resolver
	// unconfiguredProxyWarning fires the warning about forwarding headers
	// arriving with no trusted proxy configured, once per process.
	unconfiguredProxyWarning sync.Once

	// clock supplies the current time for token issuance and expiry checks;
	// nil defaults to time.Now. Set only by tests for deterministic delay checks.
	clock func() time.Time
}

func (s *Server) now() time.Time {
	if s.clock != nil {
		return s.clock()
	}
	return time.Now()
}

// SetFactorFailureLimit supplies how many consecutive wrong codes disable a
// second factor, already checked by store.FactorFailureLimit.
func (s *Server) SetFactorFailureLimit(n int) { s.factorFailureLimit = n }

// SetSMSPolicy supplies the country list and daily ceilings for text messages.
func (s *Server) SetSMSPolicy(p sms.Policy) { s.smsPolicy = p }

// SetSMSVerifier supplies a delegated verification service for SMS codes.
func (s *Server) SetSMSVerifier(v sms.Verifier) { s.smsVerifier = v }

// SetClientIPResolver supplies how the client address is read behind a proxy,
// from SIGNARI_CLIENT_IP_SOURCE and SIGNARI_TRUSTED_PROXIES.
func (s *Server) SetClientIPResolver(r *clientip.Resolver) { s.clientIPs = r }

func (s *Server) failureLimit() int {
	if s.factorFailureLimit <= 0 {
		return store.MaxConsecutiveFactorFailures
	}
	return s.factorFailureLimit
}

// SetRootKey supplies the key that unwraps subject keys.
//
// Needed only for operator-defined claims: without it the fixed claim set is
// unaffected and mapped claims are silently absent, which is the right failure
// for a capability an unconfigured deployment is not using.
func (s *Server) SetRootKey(root *keys.RootKey) { s.root = root }

// SetRelease names the release this binary was built as, which an outpost
// compares with its own.
func (s *Server) SetRelease(release string) { s.release = release }

// SetMetrics supplies the metric handles, or nil for none.
//
// Set after construction like the other optional collaborators: the registry is
// owned by the serve command, which decides whether to expose it at all.
func (s *Server) SetMetrics(e *metrics.Engine) { s.metrics = e }

// SetClientCAs supplies the authorities that may issue client certificates.
//
// Set after construction because it comes from the same place the TLS listener
// is configured, and passing it through New would make every caller that does
// not use mutual-TLS pass nil.
func (s *Server) SetClientCAs(pool *x509.CertPool) { s.clientCAs = pool }

// SetPosture supplies how device trust is established, or nil for none.
func (s *Server) SetPosture(p *posture.Config) { s.posture = p }

// SetInstance supplies the instance row's id.
func (s *Server) SetInstance(id string) { s.instanceID = id }

// SetAuthenticatorModels supplies the FIDO metadata resolver, or nil for none.
//
// Set after construction, like the other optional collaborators: it is built and
// refreshed by the serve command, and a deployment that has not configured a
// metadata source passes nil and shows nicknames only.
func (s *Server) SetAuthenticatorModels(r *fidomds.Resolver) { s.models = r }

// SetFederationKeys supplies the OpenID Federation Entity Statement keys.
//
// Separate from cfg.Keys on purpose (§3.1.1: federation keys "SHOULD NOT be used
// in other protocols"). Passing nil -- the ordinary case -- leaves the
// configuration endpoint unregistered rather than serving something empty.
func (s *Server) SetFederationKeys(set *keys.Set) { s.fedKeys = set }

func New(cfg oidc.Config, db *pgxpool.Pool, log *slog.Logger, mailer mail.Sender,
	texter sms.Sender) (*Server, error) {
	if mailer == nil {
		// A nil mailer would mean recovery silently does nothing, which is worse
		// than not offering it. The logging driver at least puts the link where a
		// developer can see it and warns on every send.
		mailer = mail.NewLogSender(log, "noreply@invalid")
	}
	// Fail at construction if the metadata is not renderable, rather than serving
	// 500s from a discovery endpoint that relying parties poll.
	if _, err := oidc.Build(cfg); err != nil {
		return nil, err
	}
	// The challenge verifier, from the environment. Absent or malformed
	// configuration is refused at construction rather than degraded to "off":
	// an operator who typed the mode wrong believes they have a control they do
	// not, which is the failure mode this project keeps finding.
	cap, err := captchaFromEnv()
	if err != nil {
		return nil, err
	}
	// Counted where every instance can see. The in-memory default is correct
	// for exactly one instance, and silently stops escalating with more than
	// one -- the same shape of bug the sign-in rate limiter had.
	cap = cap.WithCounter(&sharedCaptchaCounter{db: db, log: log})
	guacdTLS, err := guacdTLSFromEnv(os.Getenv("SIGNARI_GUACD_ADDR"))
	if err != nil {
		return nil, err
	}

	// The HTML pages, from the embedded filesystem, with SIGNARI_THEME_DIR
	// layered over them when one is set.
	//
	// A page whose override fails validation is REFUSED and its built-in is used
	// instead -- see internal/pages. Refusing to start would let a mistyped
	// filename lock every user out of every application, which is a worse
	// failure than an unthemed sign-in form. Each refusal is logged at Warn
	// with the file and the reason, `signari doctor` repeats it, and
	// `signari theme check` exits non-zero so a pipeline catches it first.
	pageSet, themeProblems, err := pages.Load(os.Getenv("SIGNARI_THEME_DIR"))
	if err != nil {
		return nil, fmt.Errorf("loading the HTML pages: %w", err)
	}
	for _, p := range themeProblems {
		log.Warn("a themed page was refused and the built-in is being used", "err", p)
	}
	// A directory naming no organisation is a typo, and it themes nobody.
	if slugs := pageSet.OrgThemes(); len(slugs) > 0 && db != nil {
		known, err := store.OrgSlugsKnown(context.Background(), db, slugs)
		if err != nil {
			log.Warn("checking the organisations' themes", "err", err)
		}
		for _, slug := range slugs {
			if err == nil && !known[slug] {
				log.Warn("a theme directory names no organisation, so nobody sees it", "slug", slug)
			}
		}
	}

	// Discovery advertises the languages the pages actually loaded with,
	// including any an operator added. Set after Load rather than by the caller
	// so the advertised list and the renderable list cannot drift.
	cfg.UILocalesSupported = pageSet.Bundle().Languages()

	srv := &Server{
		pages:   pageSet,
		cfg:     cfg,
		captcha: cap,
		log:     log,
		db:      db,
		// An amplification backstop, not a throttle. The body is precomputed
		// and served from memory, so the per-request cost is a write; the limit
		// exists only to stop an attacker with random `kid`s turning this into
		// free bandwidth. Set far above what any real estate of relying parties
		// produces, because throttling them breaks token verification.
		jwks: ratelimit.New(5000, 10000),
		// The login endpoint is the expensive one: every attempt costs an Argon2
		// evaluation. Rate limiting in FRONT of the hash is what keeps a flood
		// from turning into memory exhaustion, independent of the semaphore.
		// An overload guard, not the security limit: see allowSignInAttempt.
		// Nor a tenant's limit: each organisation's sign-ins are counted
		// against its own budget (6.10, store.DefaultSignInBudget, 20 a
		// second), so this is set at five times one, which one tenant spending
		// all of its budget cannot fill. At 50 it was the number two busy
		// tenants shared.
		// Sized from this machine since E.28 (loginguard.go): it was this fixed 100,
		// which four cores' worth of sign-ins already exceeded.
		login:           ratelimit.New(loginGuard(), 2*loginGuard()),
		tokenCharges:    store.NewRateCombiner(),
		clientAuthReads: newClientAuthCombiner(),
		authLocations:   store.NewLocationCombiner(),
		detachedAudit:   audit.NewDetached(),
		verifySlots:     make(chan struct{}, passwordVerifyConcurrency()),
		// A backstop against a distributed attempt, not the primary limit --
		// that is per-address in handleDeviceVerification. At 3/s this bucket
		// was the primary limit by accident, and one address could hold it
		// empty and lock out every legitimate device in the deployment.
		device: ratelimit.New(200, 400),
		// Registration keeps the original tight rate.
		register: ratelimit.New(3, 10),
		// Generous, because a working federation polls: every relying party
		// validating a Trust Mark at sign-in reaches §8.4, and a limit tight
		// enough to matter to an attacker would be tight enough to break the
		// protocol it is protecting. This bounds the pathological case, not the
		// busy one.
		federation: ratelimit.New(200, 400),
		hasher:     passwords.Shared(),
		pwPolicy:   passwords.PolicyFromEnv(),
		policies:   newPolicyCache(),
		flows:      newFlowCache(),
		ssfKeys:    &ssf.KeyFetcher{},
		geo:        risk.NewResolver(),
		asn:        risk.NewASNResolver(),
		mailer:     mailer,
		texter:     texter,
		guacdAddr:  os.Getenv("SIGNARI_GUACD_ADDR"),
		guacdTLS:   guacdTLS,
		krbConfig: kerberos.Config{
			KeytabPath:       os.Getenv("SIGNARI_KERBEROS_KEYTAB"),
			Realm:            os.Getenv("SIGNARI_KERBEROS_REALM"),
			ServicePrincipal: os.Getenv("SIGNARI_KERBEROS_SPN"),
			StripRealm:       os.Getenv("SIGNARI_KERBEROS_STRIP_REALM") == "1",
		},
		delegator: delegated.New(),
	}

	// A resolver that cannot do its job says so once, at startup, at WARN. An
	// operator who has configured a security control and receives silence
	// reasonably assumes it is working.
	if why := risk.Explain(srv.geo); why != "" {
		log.Warn("location lookup unavailable", "detail", why)
	}
	if why := risk.ExplainASN(srv.asn); why != "" {
		log.Warn("network operator lookup unavailable", "detail", why)
	}

	// The keytab is loaded at startup, not on the first SPNEGO request.
	//
	// A keytab that cannot be read is a configuration error, and discovering it
	// when somebody tries to sign in means the person who finds out is a user
	// and the symptom is a browser quietly falling back to a password prompt.
	// Refused loudly here instead, with `signari kerberos check` named as the
	// way to see what is wrong with it.
	if srv.krbConfig.KeytabPath != "" {
		kt, kerr := srv.krbConfig.Keytab()
		if kerr != nil {
			return nil, fmt.Errorf("SIGNARI_KERBEROS_KEYTAB: %w\n"+
				"Run `signari kerberos check -keytab %s` to see what is wrong with it",
				kerr, srv.krbConfig.KeytabPath)
		}
		srv.krbKeytab = kt
		log.Info("kerberos SPNEGO enabled", "keytab", srv.krbConfig.KeytabPath,
			"realm", srv.krbConfig.Realm, "principals", len(kt.Entries))
	}

	return srv, nil
}

// Routes returns the public endpoints, wrapped so every request carries a
// correlation id. Returned as http.Handler rather than *ServeMux because the
// wrapper is not optional -- a route reachable without an id would be the one
// nobody can trace.
func (s *Server) Routes() http.Handler {
	// Correlation is outermost so the recovery handler below it can name the
	// request in its log entry and hand the caller a reference code. Recovery
	// sits outside everything else, so a panic in any middleware -- not only in a
	// route handler -- is still caught, logged in this server's format, and
	// answered.
	inner := tracing.NoteRoute(s.mux())
	if s.accessLog {
		inner = noteRoute(inner)
	}
	if s.metrics != nil {
		// INNERMOST, wrapping the mux directly, and this position is load-bearing
		// rather than a preference.
		//
		// `http.ServeMux` sets `Request.Pattern` on the request object it
		// dispatches. The wrappers below hand the mux a request they built with
		// `WithContext`, which is a different object -- so a metrics middleware
		// placed outside them holds a request whose Pattern is never filled in,
		// and every series comes out labelled `route="other"`.
		//
		// That was not a theory: the first version wrapped Routes() from the
		// serve command and a live scrape showed `route="other"` for /healthz
		// and the discovery document, both of which are ordinary registered
		// routes. The unit test passed throughout, because it wrapped a bare mux.
		//
		// The cost of being innermost is that a panic is counted by the recovery
		// handler's 500 rather than here -- which is why recovery stays outside,
		// and why latency measured here excludes the wrappers' own work. Both are
		// small next to labels that are always "other".
		inner = s.metrics.Middleware(inner)
	}
	// withEdgeContext outermost, so the correlation log line, the recovery log
	// line and everything inside them name the same client. The access log
	// inside correlation, so its line carries the id, and outside recovery, so
	// a panic's 500 is logged as the response it was.
	outer := s.withRecovery(s.withSecurityHeaders(s.withCORS(s.withFormRedirects(inner))))
	if s.accessLog {
		outer = s.withAccessLog(outer)
	}
	// Tracing outside everything, so a request's span covers all of it.
	return tracing.Middleware(s.withEdgeContext(outer))
}

// recordingMux is an http.ServeMux that also declares each pattern to the
// metrics package.
//
// Written as a wrapper with the same method signature so the 123 registrations
// below did not have to change. That matters beyond tidiness: a scheme where
// each call site had to remember a second call is one where the route added
// next week is the one that gets missed, and a missing declaration turns into a
// route label of "other" -- a silent hole in the very dashboard somebody added
// the route to watch.
type recordingMux struct{ *http.ServeMux }

func (m recordingMux) HandleFunc(pattern string, h func(http.ResponseWriter, *http.Request)) {
	metrics.RegisterRoutePattern(routeLabel(pattern))
	m.ServeMux.HandleFunc(pattern, h)
}

func (m recordingMux) Handle(pattern string, h http.Handler) {
	metrics.RegisterRoutePattern(routeLabel(pattern))
	m.ServeMux.Handle(pattern, h)
}

// routeLabel strips the method from "GET /path", which is already its own label.
func routeLabel(pattern string) string {
	if i := strings.IndexByte(pattern, '/'); i >= 0 {
		return pattern[i:]
	}
	return pattern
}

func (s *Server) mux() *http.ServeMux {
	mux := recordingMux{http.NewServeMux()}
	mux.HandleFunc("GET "+oidc.PathDiscovery, s.handleDiscovery)
	// RFC 8414 §3: OAuth 2.0 Authorization Server Metadata, "at a path formed
	// by inserting a well-known URI string into the authorization server's
	// issuer identifier between the host component and the path component", by
	// default /.well-known/oauth-authorization-server. The same document as
	// the OpenID one: §3 lets a server "publish its metadata at multiple
	// well-known locations", and its issuer is the issuer either way (§3.3).
	// MCP clients look here first, and docs/mcp-authorization.md said it was
	// served while it answered 404.
	mux.HandleFunc("GET "+insertWellKnown(s.cfg.Issuer, "/.well-known/oauth-authorization-server"),
		s.handleDiscovery)
	mux.HandleFunc("GET "+oidc.PathJWKS, s.handleJWKS)
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("POST "+cspReportPath, s.handleCSPReport)
	mux.HandleFunc("GET /readyz", s.handleReady)

	mux.HandleFunc("GET "+oidc.PathAuthorize, s.handleAuthorize)
	// OIDC Core 3.1.2.1 makes POST mandatory alongside GET. See authorizeParams
	// for why a POST carrying a query string as well is refused rather than
	// merged. The CORS exclusion at cors.go:39 is unaffected and must stay: this
	// is a top-level navigation endpoint, not one script calls cross-origin.
	mux.HandleFunc("POST "+oidc.PathAuthorize, s.handleAuthorize)
	mux.HandleFunc("POST "+oidc.PathToken, formCapped(s.handleToken))
	mux.HandleFunc("POST /oauth2/par", s.handlePAR)
	mux.HandleFunc("POST /oauth2/device_authorization", formCapped(s.handleDeviceAuthorization))
	mux.HandleFunc("POST /oauth2/register", s.handleRegister)
	mux.HandleFunc("GET /oauth2/register/{clientID}", s.handleRegisteredClient)
	mux.HandleFunc("PUT /oauth2/register/{clientID}", s.handleRegisteredClient)
	mux.HandleFunc("DELETE /oauth2/register/{clientID}", s.handleRegisteredClient)
	// Both methods on one path: GET renders the code entry screen, POST handles
	// entry and the approve/refuse decision.
	mux.HandleFunc("GET /account/mfa/email", s.handleEmailOTPEnrol)
	mux.HandleFunc("POST /account/mfa/email", s.handleEmailOTPEnrol)
	mux.HandleFunc("GET /login/duo/callback", s.handleDuoCallback)
	mux.HandleFunc("GET "+factorCallbackPath, s.handleExternalFactorCallback)
	mux.HandleFunc("GET /account/mfa/sms", s.handleSMSOTPEnrol)
	mux.HandleFunc("POST /account/mfa/sms", s.handleSMSOTPEnrol)
	mux.HandleFunc("GET /device", s.handleDeviceVerification)
	mux.HandleFunc("POST /device", formCapped(s.handleDeviceVerification))
	mux.HandleFunc("GET "+oidc.PathUserinfo, s.handleUserinfo)
	mux.HandleFunc("POST "+oidc.PathUserinfo, s.handleUserinfo)
	// Both methods. GET is what a relying party redirects to; POST is what the
	// confirmation form submits when no valid id_token_hint was supplied.
	mux.HandleFunc("GET "+oidc.PathEndSession, s.handleEndSession)
	mux.HandleFunc("POST "+oidc.PathEndSession, s.handleEndSession)
	mux.HandleFunc("GET "+pathLogoutComplete, s.handleLogoutComplete)
	mux.HandleFunc("POST "+oidc.PathRevocation, formCapped(s.handleRevoke))
	// draft-ietf-oauth-attestation-based-client-auth-10 §6.1. Unauthenticated by
	// necessity: a client fetches a challenge in order to authenticate.
	mux.HandleFunc("POST "+oidc.PathAttestationChallenge, s.handleAttestationChallenge)
	mux.HandleFunc("POST "+oidc.PathIntrospection, formCapped(s.handleIntrospect))
	mux.HandleFunc("GET /login/with/{slug}", s.handleFederatedStart)
	mux.HandleFunc("GET /login/callback/{slug}", s.handleFederatedCallback)
	mux.HandleFunc("POST /login/callback/{slug}/backchannel-logout", s.handleFederatedBackchannelLogout)
	// WebAuthn Level 3 signal methods. See internal/httpapi/passkeysignal.go.
	mux.HandleFunc("GET /account/passkeys/signal", s.handlePasskeySignal)
	mux.HandleFunc("GET /static/passkey-signal.js", s.handlePasskeySignalJS)
	mux.HandleFunc("GET /static/passkey-unknown.js", s.handleUnknownCredentialJS)
	mux.HandleFunc("GET /account", s.handleAccount)
	mux.HandleFunc("GET /account/broker/{slug}/token", s.handleBrokerToken)
	mux.HandleFunc("GET /account/connected", s.handleConnectedApps)
	mux.HandleFunc("GET "+umaResourcePage, s.handleResourcesPage)
	// SPNEGO answers only for a host with a keytab behind it. A route that answers
	// 401 Negotiate with none makes every domain browser show a credential dialog
	// for a service that cannot check the answer, so handleKerberos says 404.
	mux.HandleFunc("GET /login/kerberos", s.handleKerberos)
	mux.HandleFunc("GET /wsfed", s.handleWSFed)
	mux.HandleFunc("POST /wsfed", s.handleWSFed)
	mux.HandleFunc("GET /FederationMetadata/2007-06/FederationMetadata.xml", s.handleWSFedMetadata)
	mux.HandleFunc("GET /wsfed/org/{org}", s.handleWSFed)
	mux.HandleFunc("POST /wsfed/org/{org}", s.handleWSFed)
	mux.HandleFunc("GET /wsfed/org/{org}/FederationMetadata.xml", s.handleWSFedMetadata)
	mux.HandleFunc("GET /outpost/hello", s.handleOutpostHello)
	mux.HandleFunc("POST /outpost/authenticate", s.handleOutpostAuthenticate)
	mux.HandleFunc("POST /outpost/desktop", s.handleDesktopVerify)
	mux.HandleFunc("POST /outpost/lookup", s.handleOutpostLookup)
	mux.HandleFunc("POST /outpost/list", s.handleOutpostList)
	mux.HandleFunc("POST /outpost/groups", s.handleOutpostGroups)
	mux.HandleFunc("POST /login/prompt", s.handlePromptPost)
	mux.HandleFunc("POST /login/password-change", s.handlePasswordChangePost)
	// OpenID AuthZEN Authorization API 1.0.
	// Shared Signals, inbound (RFC 8935 push). Unauthenticated by design: the
	// signature is the credential. See internal/httpapi/ssfreceive.go.
	mux.HandleFunc("POST /ssf/receive", s.handleSSFReceive)

	// Shared Signals, outbound POLL delivery (RFC 8936). The receiver pulls its
	// queued SETs here and acknowledges them, authenticating as the stream's
	// client. See internal/httpapi/ssfpoll.go.
	mux.HandleFunc("POST /ssf/poll", s.handleSSFPoll)
	mux.HandleFunc("POST "+ssf.VerifyPath, s.handleSSFVerify)
	// And what a receiver may do with its own stream (ssfmanage.go).
	mux.HandleFunc("GET "+ssf.StreamPath, s.handleSSFStreamRead)
	mux.HandleFunc("PATCH "+ssf.StreamPath, s.handleSSFStreamChange(false))
	mux.HandleFunc("PUT "+ssf.StreamPath, s.handleSSFStreamChange(true))
	mux.HandleFunc("POST "+ssf.StreamPath, s.handleSSFStreamNotYours)
	mux.HandleFunc("DELETE "+ssf.StreamPath, s.handleSSFStreamNotYours)
	mux.HandleFunc("GET "+ssf.StatusPath, s.handleSSFStatusRead)
	mux.HandleFunc("POST "+ssf.StatusPath, s.handleSSFStatusUpdate)
	mux.HandleFunc("POST "+ssf.AddSubjectPath, s.handleSSFSubject(false))
	mux.HandleFunc("POST "+ssf.RemoveSubjectPath, s.handleSSFSubject(true))

	mux.HandleFunc("GET /.well-known/authzen-configuration", s.handleAuthzMetadata)
	mux.HandleFunc("GET /.well-known/webauthn", s.handleWebAuthnWellKnown)
	mux.HandleFunc("GET /.well-known/webfinger", s.handleWebFinger)

	// SSF §7.2. The bare path is correct for an issuer with no path component,
	// which is the ordinary case and the only one most implementations serve.
	mux.HandleFunc("GET "+ssf.WellKnownBase, s.handleSSFMetadata)
	// And §7.2.1's other case: an issuer WITH a path component puts the document
	// at /.well-known/ssf-configuration<path>. Registered only when the issuer
	// actually has one, so the ordinary deployment does not carry a duplicate
	// route -- and registering it unconditionally would panic on the collision.
	if p := ssf.WellKnownPath(strings.TrimRight(s.cfg.Issuer, "/")); p != ssf.WellKnownBase {
		mux.HandleFunc("GET "+p, s.handleSSFMetadata)
	}
	// RFC 9728. Signari is a protected resource for its own /oauth2/userinfo,
	// and this document is where MCP's discovery flow begins.
	mux.HandleFunc("GET "+protectedResourcePath, s.handleProtectedResourceMetadata)
	mux.HandleFunc("GET "+store.ResourceMetadataPath+"{id}", s.handleResourceMetadata)
	// OpenID Federation 1.0 §9. Registered only when this instance has a
	// federation key set loaded: a path that answers with an improvised or
	// unsigned Entity Configuration would put a statement into a federation
	// that nobody decided to make.
	if s.fedKeys != nil {
		mux.HandleFunc("GET "+oidfed.WellKnownPath, s.handleEntityConfiguration)
		// §8.4, §8.5 and §8.6, the Trust Mark Issuer endpoints. Registered with
		// the configuration endpoint because they need the same federation key
		// set; ADVERTISED only once this entity has issued a Trust Mark, which is
		// federationMetadata's job. A registered route that is not advertised
		// answers 404 for every query and claims nothing.
		mux.HandleFunc("POST "+trustMarkStatusPath, s.handleTrustMarkStatus)
		mux.HandleFunc("GET "+trustMarkListPath, s.handleTrustMarkList)
		mux.HandleFunc("GET "+trustMarkPath, s.handleTrustMark)
		// §8.1 to §8.3, for the entities this one speaks for.
		mux.HandleFunc("GET "+federationFetchPath, s.handleFederationFetch)
		mux.HandleFunc("GET "+federationListPath, s.handleFederationList)
		mux.HandleFunc("GET "+federationResolvePath, s.handleFederationResolve)
		// §12.2, and it answers 404 until an operator has listed a trust anchor.
		mux.HandleFunc("POST "+federationRegisterPath, s.handleFederationRegister)
	}
	// UMA 2.0. The permission endpoint authenticates the resource server; the
	// grant is dispatched from the token endpoint; the claims interaction
	// endpoint authenticates the REQUESTING PARTY, who is neither.
	mux.HandleFunc("POST /uma2/permission", s.handleUMAPermission)
	// Federated Authorization §3, behind a PAT. Every method reaches the handler,
	// which answers §3.2's 405 for one it does not take.
	mux.HandleFunc("/uma2/resource_set", s.handleUMAResources)
	mux.HandleFunc("/uma2/resource_set/{id}", s.handleUMAResource)
	mux.HandleFunc("GET "+claimsInteractionPath, s.handleUMAClaims)
	mux.HandleFunc("POST "+claimsInteractionPath, s.handleUMAClaims)
	// UMA 2.0 §2: "The discovery document MUST be available at an endpoint
	// formed by concatenating the string /.well-known/uma2-configuration to the
	// issuer". Separate from the OIDC document because the specification says
	// so, and built from the same source, because two descriptions of one server
	// eventually disagree.
	mux.HandleFunc("GET /.well-known/uma2-configuration", s.handleUMAMetadata)

	// CIBA Core 1.0. The backchannel endpoint authenticates the client; the
	// approval page authenticates the person.
	mux.HandleFunc("POST /oauth2/backchannel", formCapped(s.handleBackchannelAuth))
	mux.HandleFunc("/account/requests", s.handleBackchannelRequests)

	mux.HandleFunc("POST /access/v1/evaluation", s.handleAuthzEvaluate)
	mux.HandleFunc("POST /access/v1/evaluations", s.handleAuthzEvaluations)
	mux.HandleFunc("POST /access/v1/search/subject", s.handleAuthzSearchSubject)
	mux.HandleFunc("POST /access/v1/search/resource", s.handleAuthzSearchResource)
	mux.HandleFunc("POST /access/v1/search/action", s.handleAuthzSearchAction)

	mux.HandleFunc("POST /admin/impersonate", s.handleImpersonateStart)
	mux.HandleFunc("POST /admin/impersonate/stop", s.handleImpersonateStop)
	mux.HandleFunc("GET /signup", s.handleSignupGet)
	mux.HandleFunc("POST /signup", s.handleSignupPost)
	mux.HandleFunc("GET /apps", s.handlePortal)
	mux.HandleFunc("GET /rac", s.handleRACIndex)
	mux.HandleFunc("GET /rac/view/{slug}", s.handleRACView)
	mux.HandleFunc("GET /rac.js", s.handleRACJS)
	mux.HandleFunc("GET /static/guacamole-common.js", s.handleGuacamoleJS)
	mux.HandleFunc("GET /rac/connections", s.handleRACList)
	mux.HandleFunc("GET /rac/connect/{slug}", s.handleRACConnect)
	mux.HandleFunc("POST /account/connected/revoke", s.handleConnectedRevoke)
	mux.HandleFunc("POST "+umaResourcePage+"/share", s.handleResourceShare)
	mux.HandleFunc("POST "+umaResourcePage+"/unshare", s.handleResourceShare)
	mux.HandleFunc("GET /account/sessions", s.handleSessions)
	mux.HandleFunc("GET /account/devices", s.handleDevices)
	mux.HandleFunc("GET /account/delete", s.handleAccountDelete)
	mux.HandleFunc("POST /account/delete", s.handleAccountDeletePost)
	mux.HandleFunc("GET /account/export", s.handleAccountExport)
	mux.HandleFunc("POST /account/export", s.handleAccountExportPost)
	mux.HandleFunc("GET /account/email", s.handleEmailChange)
	mux.HandleFunc("POST /account/email", s.handleEmailChangePost)
	mux.HandleFunc("GET /account/profile", s.handleProfile)
	mux.HandleFunc("POST /account/profile", s.handleProfilePost)
	mux.HandleFunc("POST /account/language", s.handleAccountLanguage)
	mux.HandleFunc("GET /account/security", s.handleSecurity)
	mux.HandleFunc("POST /account/security/remove", s.handleSecurityRemove)
	mux.HandleFunc("POST /account/devices/forget", s.handleDevicesForget)
	mux.HandleFunc("POST /account/sessions/revoke", s.handleSessionsRevoke)
	mux.HandleFunc("GET /account/password", s.handleAccountPassword)
	mux.HandleFunc("POST /account/password", s.handleAccountPasswordPost)
	mux.HandleFunc("POST /account/password/remove", s.handlePasswordRemove)
	mux.HandleFunc("GET /account/recovery", s.handleRecoveryCodes)
	mux.HandleFunc("POST /account/recovery", s.handleRecoveryCodesRegenerate)
	mux.HandleFunc("GET /account/link/{slug}", s.handleFederatedLink)
	mux.HandleFunc("POST /account/unlink/{slug}", s.handleAccountUnlink)
	mux.HandleFunc("GET /saml/metadata", s.handleSAMLMetadata)
	mux.HandleFunc("GET /saml/sso", s.handleSAMLSSO)
	mux.HandleFunc("POST /saml/sso", s.handleSAMLSSO)
	mux.HandleFunc("GET "+pathSAMLInit+"{id}", s.handleSAMLInit)
	mux.HandleFunc("GET /saml/slo", s.handleSAMLSLO)
	mux.HandleFunc("POST /saml/slo", s.handleSAMLSLO)
	mux.HandleFunc("POST /saml/artifact", s.handleSAMLArtifactResolve)
	mux.HandleFunc("POST /saml/ecp", s.handleSAMLECP)
	// The same again for an organisation's own providers: see providerAt.
	mux.HandleFunc("GET /saml/org/{org}/metadata", s.handleSAMLMetadata)
	mux.HandleFunc("GET /saml/org/{org}/sso", s.handleSAMLSSO)
	mux.HandleFunc("POST /saml/org/{org}/sso", s.handleSAMLSSO)
	mux.HandleFunc("GET /saml/org/{org}/slo", s.handleSAMLSLO)
	mux.HandleFunc("POST /saml/org/{org}/slo", s.handleSAMLSLO)
	mux.HandleFunc("POST /saml/org/{org}/artifact", s.handleSAMLArtifactResolve)
	mux.HandleFunc("POST /saml/org/{org}/ecp", s.handleSAMLECP)

	// Inbound: signing in FROM an upstream SAML provider. The mirror of the
	// three routes above, which serve applications consuming what we issue.
	mux.HandleFunc("GET /saml/source/{slug}/start", s.handleSAMLSourceStart)
	mux.HandleFunc("POST /saml/source/{slug}/acs", s.handleSAMLSourceACS)
	mux.HandleFunc("GET /saml/source/{slug}/metadata", s.handleSAMLSourceMetadata)
	mux.HandleFunc("GET /saml/source/{slug}/slo", s.handleSAMLSourceSLO)
	mux.HandleFunc("POST /saml/source/{slug}/slo", s.handleSAMLSourceSLO)
	mux.HandleFunc("POST /saml/source/{slug}/slo/soap", s.handleSAMLSourceSOAPLogout)

	// Signing in with a credential from a wallet: this server as an OpenID4VP
	// verifier (oid4vp.go).
	mux.HandleFunc("GET /oid4vp/{slug}/start", s.handleVPStart)
	mux.HandleFunc("GET /oid4vp/{slug}/request/{state}", s.handleVPRequest)
	mux.HandleFunc("POST /oid4vp/{slug}/request/{state}", s.handleVPRequest)
	mux.HandleFunc("POST /oid4vp/{slug}/response", s.handleVPResponse)
	mux.HandleFunc("GET /oid4vp/{slug}/done", s.handleVPDone)
	// The wallet on another device: the page waits, then takes the account's code.
	mux.HandleFunc("GET /oid4vp/{slug}/wait", s.handleVPWait)
	mux.HandleFunc("GET /oid4vp/{slug}/confirm", s.handleVPConfirmPage)
	mux.HandleFunc("POST /oid4vp/{slug}/confirm", s.handleVPConfirm)
	mux.HandleFunc("GET /static/wallet-wait.js", s.handleWalletWaitJS)
	// The browser's Digital Credentials API: the page posts back what it brought.
	mux.HandleFunc("POST /oid4vp/{slug}/dcapi", s.handleVPDCAPI)
	mux.HandleFunc("GET /static/wallet-dcapi.js", s.handleWalletDCAPIJS)

	// SCIM as a source: an upstream provisions users INTO this engine. The
	// mirror of internal/scim's client, which pushes them out.
	mux.HandleFunc("GET /scim/v2/ServiceProviderConfig", s.handleSCIMServiceProviderConfig)
	mux.HandleFunc("GET /scim/v2/ResourceTypes", s.handleSCIMResourceTypes)
	// RFC 7644 §4 names three discovery endpoints and this served two. A client
	// that fetches /Schemas before its first sync -- which is the ordinary
	// sequence -- got a 404 on the one that says which attributes it may send.
	mux.HandleFunc("GET /scim/v2/Schemas", s.handleSCIMSchemas)
	mux.HandleFunc("GET /scim/v2/Schemas/{id}", s.handleSCIMSchemas)
	mux.HandleFunc("/scim/v2/Users", s.handleSCIMUsers)
	mux.HandleFunc("/scim/v2/Users/{id}", s.handleSCIMUser)
	// OID4VCI Credential Issuer (§7, §8, §12.2). The metadata document is
	// advertised only when credential configurations exist, so a deployment that
	// issues nothing publishes nothing.
	mux.HandleFunc("POST "+oidcPathCredential, s.handleCredential)
	mux.HandleFunc("POST "+oidcPathCredentialNonce, s.handleCredentialNonce)
	mux.HandleFunc("POST "+oidcPathCredentialNotification, s.handleCredentialNotification)
	mux.HandleFunc("POST "+oidcPathDeferredCredential, s.handleDeferredCredential)
	mux.HandleFunc("GET "+credentialStatusPath+"{listID}", s.handleCredentialStatus)
	mux.HandleFunc("GET "+oidc.PathGrantManagement+"/{grantID}", s.handleClientGrantQuery)
	mux.HandleFunc("DELETE "+oidc.PathGrantManagement+"/{grantID}", s.handleClientGrantRevoke)
	mux.HandleFunc("GET "+store.CredentialOfferPath+"{handle}", s.handleCredentialOffer)
	mux.HandleFunc("GET /.well-known/openid-credential-issuer", s.handleCredentialIssuerMetadata)
	// SD-JWT VC §3: how a VERIFIER — not the wallet — resolves the key that
	// signed a credential. §2.5 defines only two mechanisms, this and an inline
	// x5c chain, and requires a recipient that can use neither to REJECT the
	// credential. We sign with a `kid` and no `x5c`, so without this route every
	// credential we issue was unverifiable by anyone implementing the spec.
	//
	// The path inserts the well-known string between host and path of the issuer,
	// so a deployment whose issuer carries a path is reachable at the location a
	// verifier actually constructs.
	mux.HandleFunc("GET "+jwtVCIssuerPath(s.cfg.Issuer), s.handleJWTVCIssuerMetadata)

	mux.HandleFunc("/scim/v2/Groups", s.handleSCIMGroups)
	mux.HandleFunc("/scim/v2/Groups/{id}", s.handleSCIMGroup)
	mux.HandleFunc("/scim/v2/Bulk", s.handleSCIMBulk)
	mux.HandleFunc("GET /proxy/verify", s.handleProxyVerify)
	mux.HandleFunc("GET "+pathProxyVerifyRedirect, s.handleProxyVerify)
	// Envoy's ext_authz, which appends the request's path and keeps its method.
	mux.HandleFunc(pathProxyVerifyRedirect+"/{rest...}", s.handleProxyVerify)
	mux.HandleFunc("GET /proxy/start", s.handleProxyStart)
	mux.HandleFunc("GET "+pathProxyBegin, s.handleProxyBegin)
	mux.HandleFunc("GET "+pathProxyCallback, s.handleProxyCallback)
	mux.HandleFunc("GET /passkey.js", s.handlePasskeyJS)
	mux.HandleFunc("GET /login", s.handleLoginGet)
	mux.HandleFunc("POST /login", s.rateLimitedLogin)
	mux.HandleFunc("GET /login/accounts", s.handleAccountsGet)
	mux.HandleFunc("POST /login/accounts", s.handleAccountsPost)
	mux.HandleFunc("POST /login/email", s.handleEmailSignInStart)
	mux.HandleFunc("POST /login/email/verify", s.handleEmailSignInVerify)
	mux.HandleFunc("POST /login/mfa", s.handleMFAPost)
	mux.HandleFunc("POST /login/mfa/sms", s.handleMFASMSSend)
	mux.HandleFunc("POST /login/mfa/webauthn/begin", s.handleMFAKeyBegin)
	mux.HandleFunc("POST /login/enrol-mfa/start", s.handleEnrolMFAStart)
	mux.HandleFunc("POST /login/enrol-mfa", s.handleEnrolMFAConfirm)
	mux.HandleFunc("POST /login/enrol-mfa/continue", s.handleEnrolMFAContinue)
	mux.HandleFunc("POST /login/verify-email", s.handleVerifyEmailPost)
	mux.HandleFunc("POST /login/verify-email/resend", s.handleVerifyEmailResend)
	mux.HandleFunc("POST /consent", s.handleConsentPost)
	mux.HandleFunc("GET /recover", s.handleRecoverGet)
	mux.HandleFunc("POST /recover", s.handleRecoverPost)
	mux.HandleFunc("GET /recover/cancel", s.handleRecoverCancel)
	mux.HandleFunc("GET /recover/reset", s.handleResetGet)
	mux.HandleFunc("POST /recover/reset", s.handleResetPost)
	mux.HandleFunc("POST /recover/reset/factor", s.handleResetFactor)
	mux.HandleFunc("GET /account/mfa/totp", s.handleTOTPPage)
	mux.HandleFunc("POST /account/mfa/totp/start", s.handleTOTPStart)
	mux.HandleFunc("POST /account/mfa/totp", s.handleTOTPConfirm)
	mux.HandleFunc("POST /account/passkeys/begin", s.handlePasskeyRegisterBegin)
	mux.HandleFunc("POST /account/passkeys/finish", s.handlePasskeyRegisterFinish)
	// NIST SP 800-63B-4 §4.5 requires invalidation "when requested by the
	// subscriber". There was no way to request it: store.DeleteCredential existed,
	// was tested, and had no caller.
	mux.HandleFunc("POST /account/passkeys/delete", s.handlePasskeyDelete)
	// A passkey registered from an emailed link, with no session (passkeylink.go).
	mux.HandleFunc("GET /enrol/passkey", s.handlePasskeyLinkPage)
	mux.HandleFunc("POST /enrol/passkey/begin", s.handlePasskeyLinkBegin)
	mux.HandleFunc("POST /enrol/passkey/finish", s.handlePasskeyLinkFinish)
	mux.HandleFunc("POST /login/passkey/begin", s.handlePasskeyLoginBegin)
	mux.HandleFunc("POST /login/passkey/finish", s.handlePasskeyLoginFinish)
	mux.HandleFunc("POST "+pathHeadlessStart, s.handleHeadlessStart)
	mux.HandleFunc("POST "+pathHeadlessSubmit, s.handleHeadlessSubmit)
	return mux.ServeMux
}

func (s *Server) handleLoginGet(w http.ResponseWriter, r *http.Request) {
	s.renderLogin(w, r.WithContext(withLoginOrgMemo(r.Context())), r.URL.Query().Get("authz"), "")
}

// rateLimitedLogin rejects forged submissions and caps attempts before any
// hashing happens.
func (s *Server) rateLimitedLogin(w http.ResponseWriter, r *http.Request) {
	r = r.WithContext(withLoginOrgMemo(r.Context()))
	if err := r.ParseForm(); err != nil {
		http.Error(w, "malformed form", http.StatusBadRequest)
		return
	}

	// CSRF is checked BEFORE the rate limiter, not after: charging forged
	// cross-site posts against somebody's budget would let one attacker page
	// spend the limit of every visitor who loads it.
	if !checkCSRF(r) {
		// Re-rendered rather than returned as a bare error: the common real cause
		// is a cookie the browser dropped or a form left open across a restart,
		// and handing the user a working form is the useful response. The mint in
		// renderLogin gives them a fresh token.
		s.renderLoginStatus(w, r, r.PostForm.Get("authz"),
			"Your sign-in session expired. Please try again.", http.StatusForbidden)
		return
	}

	// A cheap in-process guard FIRST, set high enough that it is not the
	// security limit.
	//
	// Its job is protecting the database from a flood, not bounding guesses: the
	// shared limits below cost a round trip each, and an unbounded flood of them
	// is its own denial of service. Deliberately generous, so a real deployment
	// never sees it and an attacker hits the keyed limits instead.
	if !s.login.Allow() {
		w.Header().Set("Retry-After", "2")
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many sign-in attempts")
		return
	}

	if !s.allowSignInAttempt(w, r) {
		return
	}
	// "Stay signed in", kept for a second factor that completes the sign-in
	// in a later request.
	s.noteRemember(w, r)
	s.handleLoginPost(w, r)
}

// Sign-in limits, shared by every instance.
//
// Two keys, because one is not enough and each answers a different attack:
//
//	per address     stops one source grinding through many accounts
//	per account     stops many sources grinding through ONE account
//
// The old design had neither. It had a single global bucket in process memory,
// which failed in both directions at once: one attacker could exhaust it and
// rate-limit the whole organisation, while guessing spread across accounts was
// never counted per account at all. And being per process, it multiplied by the
// number of instances -- measured at 26 attempts allowed on one instance and 40
// of 40 across two.
const (
	// signInPerIPLimit bounds FAILED attempts from one address.
	//
	// Failures, not attempts, and that is the correction. A successful sign-in
	// costs nothing, so the office above is unaffected however many people work
	// there -- while an address grinding through passwords is bounded exactly as
	// tightly as before.
	signInPerIPLimit  = 20
	signInPerIPWindow = 5 * time.Minute

	// signInPerAccountLimit is deliberately more generous, because this key is
	// chosen by whoever submits the form.
	//
	// That is the tradeoff worth naming: any per-account limit is a way to
	// degrade one named person's sign-in on purpose. It is bounded here in two
	// ways -- the number is high enough that a real user never reaches it, and
	// it is a RATE limit that expires by itself rather than a lockout needing an
	// administrator. Fifteen minutes of slower sign-in is a far smaller harm
	// than an account somebody has to be talked out of.
	signInPerAccountLimit  = 30
	signInPerAccountWindow = 15 * time.Minute
)

// allowSignInAttempt charges one attempt against both limits.
func (s *Server) allowSignInAttempt(w http.ResponseWriter, r *http.Request) bool {
	ctx := r.Context()

	// The address withEdgeContext resolved, never a header read here.
	// X-Forwarded-For is set by whoever sends it, so honouring it from anyone but
	// a named proxy would let an attacker spend somebody else's budget and keep
	// their own.
	ip := clientIP(r)
	if ip == "" {
		ip = "unknown"
	}

	// Only failure budgets, READ here and charged only when the credential turns
	// out to be wrong -- see recordSignInFailure. A burst of guesses at one account
	// is not what these bound: store.ReserveLoginAttempt spends a guess in one
	// statement before each hash.
	//
	// There is deliberately no per-address ceiling on attempts. One was written
	// and removed: it duplicated the global bucket that already protects CPU,
	// and no value of it is right for a large office behind one public address.
	// A soak test showed both halves of that -- first refusing every sign-in at
	// 20 per five minutes, then capping at exactly the generous ceiling that
	// replaced it. The flood protection belongs where it already was, and this
	// belongs to guessing.
	budgets := []store.RateWindow{{Key: "signin:fail:ip:" + budgetIP(ip), Window: signInPerIPWindow}}
	// The identifier is lowercased so that Alice@example.com and
	// alice@example.com share one budget rather than giving an attacker a fresh
	// one per spelling.
	rawIdent := r.PostForm.Get("username")
	identifier := strings.ToLower(strings.TrimSpace(rawIdent))
	if identifier != "" {
		budgets = append(budgets, store.RateWindow{Key: "signin:fail:user:" + identifier, Window: signInPerAccountWindow})
	}
	var (
		spent       []int
		err         error
		authzQuery  = r.PostForm.Get("authz")
		readClient  func() (store.ClientOrgBudget, error)
		readCreds   func() ([]credential, error)
		batchClient = r.PostForm.Get("sso") == "" && r.PostForm.Get("cancel") == ""
	)
	if batchClient {
		if cid := clientIDFromAuthz(authzQuery); cid != "" {
			var b pgx.Batch
			counts := store.QueueCountRates(&b, budgets...)
			readClient = store.QueueClientOrgAndSignInBudget(&b, cid)
			if rawIdent != "" && !s.captcha.Enabled() {
				var (
					creds    []credential
					credsErr = errors.New("the batch reading credentials was not sent")
				)
				b.Queue(`
					SELECT u.id::text, u.org_id::text, pc.hash,
					       CASE WHEN o.status = 'active' THEN u.status ELSE 'org_suspended' END,
					       o.signin_budget_per_minute
					  FROM core.clients c
					  JOIN core.users u ON u.org_id = c.org_id
					  JOIN core.password_credentials pc ON pc.user_id = u.id
					  JOIN core.organizations o ON o.id = u.org_id
					 WHERE c.client_id = $2
					   AND u.status IN ('active', 'pending')
					   AND ($3::text = '' OR o.instance_id = NULLIF($3, '')::uuid)
					   AND (u.email_fold = lower($1) OR u.username_fold = lower($1))
					 ORDER BY u.org_id
					 LIMIT 5`, rawIdent, cid, s.instanceID).Query(func(rows pgx.Rows) error {
					creds, credsErr = scanCredentials(rows)
					return nil
				})
				readCreds = func() ([]credential, error) { return creds, credsErr }
			}
			if berr := s.db.SendBatch(ctx, &b).Close(); berr != nil {
				err = berr
			} else {
				spent, err = counts()
			}
		}
	}
	if readClient == nil {
		spent, err = store.CountRates(ctx, s.db, budgets...)
	}
	if err != nil {
		// Refused, not waved through. Signing in needs the database anyway -- the
		// credential lookup is one query later -- so failing closed here costs
		// nothing that was going to work, and failing open would turn a database
		// blip into an unlimited guessing window.
		s.log.ErrorContext(ctx, "checking the sign-in rate limit", "err", err)
		writeError(w, http.StatusServiceUnavailable, "unavailable", "please try again")
		return false
	}
	if spent[0] >= signInPerIPLimit {
		s.tooManyAttempts(w, signInPerIPWindow)
		return false
	}
	if identifier != "" && spent[1] >= signInPerAccountLimit {
		s.tooManyAttempts(w, signInPerAccountWindow)
		return false
	}
	if readClient != nil {
		if info, cerr := readClient(); cerr == nil && info.Found && s.serves(info.InstanceID) {
			if memo, _ := ctx.Value(loginOrgKey{}).(*loginOrgMemo); memo != nil {
				memo.asked, memo.query, memo.org = true, authzQuery, info.OrgID
				memo.hasSignInBudget, memo.signInBudget = true, info.SignInBudget
				if readCreds != nil {
					if creds, crerr := readCreds(); crerr == nil {
						memo.hasCreds, memo.credIdentifier, memo.credOrg, memo.creds = true, rawIdent, info.OrgID, creds
					}
				}
			}
		}
	}
	return true
}

// recordSignInFailure charges a wrong credential to both budgets.
//
// Called only when the password was wrong, which is what makes an office behind
// one address work: a successful sign-in spends nothing, so two hundred people
// arriving at nine o'clock are indistinguishable from one, while an address
// working through a password list is bounded exactly as before.
//
// On a context of its own, or a guess whose sender hung up at the right moment would
// go uncharged.
func (s *Server) recordSignInFailure(ctx context.Context, r *http.Request) {
	ctx = context.WithoutCancel(ctx)
	ip := clientIP(r)
	if ip == "" {
		ip = "unknown"
	}
	if _, err := store.AllowRate(ctx, s.db, "signin:fail:ip:"+budgetIP(ip),
		signInPerIPLimit, signInPerIPWindow); err != nil {
		s.log.ErrorContext(ctx, "recording a sign-in failure", "err", err)
	}

	identifier := strings.ToLower(strings.TrimSpace(r.PostForm.Get("username")))
	if identifier == "" {
		return
	}
	if _, err := store.AllowRate(ctx, s.db, "signin:fail:user:"+identifier,
		signInPerAccountLimit, signInPerAccountWindow); err != nil {
		s.log.ErrorContext(ctx, "recording a sign-in failure", "err", err)
	}
}

// tooManyAttempts answers identically whichever limit was reached.
//
// Distinguishing them would say whether the account exists: "too many attempts
// for this account" is only reachable for an account somebody has, which makes
// the limiter a user-enumeration oracle.
func (s *Server) tooManyAttempts(w http.ResponseWriter, retryAfter time.Duration) {
	secs := int(retryAfter.Seconds())
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeError(w, http.StatusTooManyRequests, "rate_limited", "too many sign-in attempts")
}

// renderLogin shows the sign-in form, carrying the parked authorization request
// so the flow can resume after authentication.
func (s *Server) renderLogin(w http.ResponseWriter, r *http.Request, authzQuery, msg string) {
	// A message here always means a rejected credential.
	status := http.StatusOK
	if msg != "" {
		status = http.StatusUnauthorized
	}
	s.renderLoginStatus(w, r, authzQuery, msg, status)
}

func (s *Server) renderLoginStatus(w http.ResponseWriter, r *http.Request, authzQuery, msg string, status int) {
	// One answer to whose page this is for the whole render, as the login page's own
	// handlers have had. The authorization endpoint renders the page too, with no
	// answer kept, and its render asked six times over, a read of the client each: 8 of
	// the 18 statements an authorization request without a session made.
	if _, kept := r.Context().Value(loginOrgKey{}).(*loginOrgMemo); !kept {
		r = r.WithContext(withLoginOrgMemo(r.Context()))
	}
	// Minted before any header is written: Set-Cookie after WriteHeader is
	// silently dropped, which would produce a form whose token can never match.
	csrf, err := s.csrfToken(w, r)
	if err != nil {
		s.log.ErrorContext(r.Context(), "minting csrf token", "err", err)
		writeError(w, http.StatusInternalServerError, "server_error", "sign-in unavailable")
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// A login page must never be cached: it is per-session and carries state.
	w.Header().Set("Cache-Control", "no-store")
	// Defence in depth for a page that renders user-supplied error text.
	// script-src 'self' -- NOT 'unsafe-inline'. The passkey code is served from
	// its own path precisely so this page never has to allow inline script, which
	// would disable script CSP on the one page where an injection is worth most.
	// # CSP and the cost of a CAPTCHA
	//
	// A challenge widget is third-party script running on the sign-in page --
	// the one page where an injection is worth most. So the policy is widened
	// ONLY when a challenge is actually configured, and only to that provider's
	// own origins. A blanket relaxation would leave the hole in place for every
	// deployment, including the ones that never turn this on.
	script, frame, connect := "'self'", "'none'", "'self'"
	if s.captcha.Enabled() {
		if origins := captchaOrigins(s.captcha); origins != "" {
			script += " " + origins
			frame = origins
			connect += " " + origins
		}
	}
	pageOrg := s.loginOrg(r.Context(), authzQuery)
	pageLang := s.pagesFor(r.Context(), pageOrg).Bundle().For(s.langFor(r)).Lang()
	// What the page decides from, in one round trip; asked one by one as before when that
	// could not be read.
	page, read := s.readSignInPage(r.Context(), pageOrg, authzQuery, kerberosHost(r), pageLang)
	if !read {
		page = signInPage{
			brand:        s.brandOf(r.Context(), pageOrg),
			providers:    s.externalProviders(r.Context(), pageOrg, authzQuery),
			signup:       s.signupOffered(r.Context()),
			persistent:   s.persistentOffered(r.Context(), pageOrg),
			singleSignOn: s.singleSignOnOffered(r.Context(), pageOrg),
			passkeys:     s.passkeysOffered(r.Context(), pageOrg),
			kerberos:     s.kerberosLink(r, pageOrg, authzQuery),
		}
	}
	b := page.brand
	setCSP(w, `default-src 'none'; script-src `+script+`; connect-src `+connect+`; `+
		`frame-src `+frame+`; style-src 'unsafe-inline';`+brandImgSrc(b)+
		` form-action 'self'; frame-ancestors 'none'`)
	w.Header().Set("X-Frame-Options", "DENY")
	w.WriteHeader(status)
	// The reference is only shown alongside an error. On a normal page it is
	// noise; on a failure it is the one string that connects what the user saw
	// to the audit rows and log lines for that exact request.
	ref := ""
	if msg != "" {
		ref = shortCode(correlationID(r.Context()))
	}
	data := map[string]any{
		"Authz": authzQuery, "Error": msg, "CSRF": csrf, "CSRFField": csrfFormField,
		"Reference": ref, "LoginHint": loginHint(authzQuery),
		// The external providers are read per render rather than cached at
		// startup: adding one should take effect immediately, and an operator who
		// has to restart the engine to see their new sign-in button will assume it
		// is broken.
		"Providers": page.providers,
		// The ways off this page a person may need, offered only where the
		// deployment would let them through. Neither was linked at all, so
		// recovery and sign-up existed and nobody signing in could find them,
		// while the sign-up page told people to use a link this page lacked.
		"Recover": s.recoveryOffered(r.Context()),
		"Signup":  page.signup,
		// "Stay signed in on this device", where the organisation offers it.
		"StaySignedIn": page.persistent,
		// An emailed code in place of the password, where the sign-in flow takes one.
		"EmailCode": s.emailSignInOffered(r.Context(), pageOrg),
		// Single sign-on by address, where a provider signs in a domain.
		"SingleSignOn": page.singleSignOn,
		// Other accounts this browser is signed in with, to choose instead.
		"Accounts": s.holdsAccounts(r, pageOrg),
		// The passkey button and the ceremony behind it, where they can work.
		"Passkeys": page.passkeys,
		// A Kerberos ticket, where this host has a keytab for the organisation and its
		// flow admits one. Nothing else linked the Negotiate exchange.
		"Kerberos": page.kerberos,
		// Only when this request actually needs one. In adaptive mode a person
		// signing in normally never sees a widget at all.
		"Captcha":         s.captcha.Enabled() && s.captcha.Required(r.Context(), r.RemoteAddr),
		"CaptchaProvider": string(s.captcha.Provider()),
		"CaptchaSiteKey":  s.captcha.SiteKey(),
		"CaptchaClass":    s.captcha.Widget().Class,
		"CaptchaScript":   s.captcha.Widget().ScriptURL,
	}
	if b != nil {
		data["BrandName"] = b.ProductName
		data["BrandLogo"] = b.LogoURL
		data["BrandSupport"] = b.SupportURL
	}
	s.writeBranded(w, r, pageOrg, "login", data, b)
}

// captchaFields adds the widget's template data when a challenge is due.
//
// `Required` rather than `Enabled`: the challenge is adaptive, and asking every
// visitor to prove they are human when nothing suggests otherwise is a cost paid
// by the people who are.
func (s *Server) captchaFields(r *http.Request, data map[string]any) map[string]any {
	if data == nil {
		data = map[string]any{}
	}
	if s.captcha.Enabled() && s.captcha.Required(r.Context(), r.RemoteAddr) {
		return s.captchaWidget(data)
	}
	return data
}

// captchaWidget puts the challenge on the page whatever the adaptive counter
// says, for a form a FLOW demanded a captcha stage on.
//
// The distinction matters and it was a real dead end. captchaFields renders the
// widget only when `Required()` is true, which is right when the adaptive
// counter is what decides. When the operator's flow carries an unconditional
// `captcha` stage, the counter does NOT decide -- the file does -- and a
// submission with no challenge response is refused. Re-rendering through
// captchaFields then produced a form with an error and no captcha on it: the
// person is told to solve a challenge that is not there, and no amount of
// retrying gets them through.
//
// Still gated on Enabled(), because with no provider configured there is no
// widget to draw and claiming otherwise would be a different dead end. A flow
// demanding captcha with no provider configured is a misconfiguration `signari
// doctor` reports.
func (s *Server) captchaWidget(data map[string]any) map[string]any {
	if data == nil {
		data = map[string]any{}
	}
	if s.captcha.Enabled() {
		data["Captcha"] = true
		data["CaptchaProvider"] = string(s.captcha.Provider())
		data["CaptchaSiteKey"] = s.captcha.SiteKey()
		data["CaptchaClass"] = s.captcha.Widget().Class
		data["CaptchaScript"] = s.captcha.Widget().ScriptURL
	}
	return data
}

// firstOrgID returns the organisation whose scope catalogue discovery reflects.
//
// # Why one organisation and not a union
//
// The discovery document is per ISSUER, and an instance may host several
// organisations. Listing every organisation's declared scopes in one document
// would tell each tenant what the others have defined — a scope name is a hint
// about what a company holds, and "clinical_records" leaking between tenants
// discloses something real.
//
// So it reflects the instance's own organisation, which is the single-tenant
// case that actually reads this document. A multi-tenant deployment that needs
// per-tenant discovery needs per-tenant issuers, which is a larger decision than
// this function.
func (s *Server) firstOrgID(ctx context.Context) string {
	id, err := s.defaultOrg(ctx)
	if err != nil {
		return ""
	}
	return id
}

// discoveryDoc holds the precomputed plain and gzipped OIDC discovery
// representations for a single (config_version, keys.Set version) pair.
type discoveryDoc struct {
	version     int64
	keysVersion uint64
	keysSet     *keys.Set
	body        []byte
	etag        string
	etagHeader  []string
	lenHeader   []string
	gzipBody    []byte
	gzipETag    string
	gzipETagHdr []string
	gzipLenHdr  []string
	hasGzip     bool
}

func passwordVerifyConcurrency() int {
	return passwordVerifyConcurrencyFor(runtime.GOMAXPROCS(0))
}

func passwordVerifyConcurrencyFor(n int) int {
	switch {
	case n >= 3:
		return n - 1
	case n < 1:
		return 1
	default:
		return n
	}
}

func (s *Server) verifyPassword(ctx context.Context, stored, password string) (bool, error) {
	if s.verifySlots != nil {
		select {
		case s.verifySlots <- struct{}{}:
			defer func() { <-s.verifySlots }()
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	return s.hasher.Verify(ctx, stored, password)
}

var hdrDiscoveryCacheControl = []string{"public, max-age=300"}[:1:1]

func (s *Server) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	doc, err := s.discoveryDoc(r.Context())
	if err != nil {
		s.log.ErrorContext(r.Context(), "building discovery metadata", "err", err)
		writeError(w, http.StatusInternalServerError, "server_error", "metadata unavailable")
		return
	}
	h := w.Header()
	if len(h["Vary"]) == 0 {
		h["Vary"] = hdrVaryAcceptEncoding
	} else {
		h.Add("Vary", "Accept-Encoding")
	}
	gzipped := doc.hasGzip && takesGzip(r)
	body, etag, etagHdr, lenHdr := doc.body, doc.etag, doc.etagHeader, doc.lenHeader
	if gzipped {
		body, etag, etagHdr, lenHdr = doc.gzipBody, doc.gzipETag, doc.gzipETagHdr, doc.gzipLenHdr
	}
	// Discovery is public, stable, and fetched repeatedly by relying parties.
	h["Cache-Control"] = hdrDiscoveryCacheControl
	h["Etag"] = etagHdr
	if ifNoneMatch(r.Header["If-None-Match"], etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h["Content-Type"] = hdrJSONContentType
	h["Content-Length"] = lenHdr
	if gzipped {
		h["Content-Encoding"] = hdrEncodingGzip
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// discoveryDocument is the document and its ETag, built again only when something it
// says could have changed: the configuration version, read on every request, so a change
// shows on commit as it does everywhere else (ADR-008), and the keys this process holds,
// which a rotation reaches on its own schedule and the version does not describe.
func (s *Server) discoveryDocument(ctx context.Context) ([]byte, string, error) {
	doc, err := s.discoveryDoc(ctx)
	if err != nil {
		return nil, "", err
	}
	return doc.body, doc.etag, nil
}

func (s *Server) discoveryDoc(ctx context.Context) (*discoveryDoc, error) {
	version, verr := store.CurrentConfigVersion(ctx, s.db)
	if verr != nil {
		s.log.ErrorContext(ctx, "reading the configuration version for discovery", "err", verr)
	}
	keysVer := s.cfg.Keys.Version()
	if verr == nil {
		if d := s.discoveryCache.Load(); d != nil && d.version == version && d.keysVersion == keysVer && d.keysSet == s.cfg.Keys {
			return d, nil
		}
	}
	s.discoveryMu.Lock()
	defer s.discoveryMu.Unlock()
	if verr == nil {
		if d := s.discoveryCache.Load(); d != nil && d.version == version && d.keysVersion == keysVer && d.keysSet == s.cfg.Keys {
			return d, nil
		}
	}
	md, err := s.buildDiscovery(ctx)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(md)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	etag := `"` + base64.RawURLEncoding.EncodeToString(sum[:16]) + `"`
	doc := &discoveryDoc{
		version:     version,
		keysVersion: keysVer,
		keysSet:     s.cfg.Keys,
		body:        body,
		etag:        etag,
		etagHeader:  []string{etag}[:1:1],
		lenHeader:   []string{strconv.Itoa(len(body))}[:1:1],
	}
	if len(body) >= compressFrom {
		if gz, ok := gzipBytes(body); ok {
			gzTag := etag
			if tag, cut := strings.CutSuffix(etag, `"`); cut {
				gzTag = tag + `-gzip"`
			}
			doc.gzipBody = gz
			doc.gzipETag = gzTag
			doc.gzipETagHdr = []string{gzTag}[:1:1]
			doc.gzipLenHdr = []string{strconv.Itoa(len(gz))}[:1:1]
			doc.hasGzip = true
		}
	}
	if verr == nil {
		s.discoveryCache.Store(doc)
	}
	return doc, nil
}

func (s *Server) buildDiscovery(ctx context.Context) (*oidc.Metadata, error) {
	md, err := oidc.Build(s.cfg)
	if err != nil {
		return nil, err
	}
	// registration_endpoint is advertised only where dynamic registration is
	// actually enabled. The endpoint exists either way, but a discovery document
	// naming one that answers 401 to every possible caller is the "advertised
	// before it works" mistake this project refuses elsewhere -- and a client
	// that reads it will try, fail, and blame its own configuration.
	if on, cerr := store.AnyRegistrationEnabled(ctx, s.db, s.instanceID); cerr != nil {
		s.log.ErrorContext(ctx, "checking whether dynamic registration is enabled", "err", cerr)
	} else if on {
		md.RegistrationEndpoint = s.cfg.Issuer + "/oauth2/register"
	}

	// A client with no registration can try this only where a rule covers it, and a
	// server with none has nothing to say to one (client ID metadata document §6).
	if rules, rerr := store.ClientMetadataRules(ctx, s.db, s.instanceID); rerr != nil {
		s.log.ErrorContext(ctx, "reading the client metadata rules", "err", rerr)
	} else if len(rules) > 0 {
		md.ClientIDMetadataDocumentSupported = true
	}
	if issues, ierr := store.AnyIDJAGAudience(ctx, s.db, s.instanceID); ierr != nil {
		s.log.ErrorContext(ctx, "reading the id-jag audiences", "err", ierr)
	} else if issues {
		md.IdentityChainingRequestedTokenTypesSupported = []string{oauth.TokenTypeIDJAG}
	}

	// Operator-declared scopes, for organisations that have any.
	//
	// The same rule as everything else in this document: advertised only when a
	// client could actually be granted it. A declared scope may opt out of being
	// advertised, because a scope used between a first-party client and its own
	// resource server is not something a stranger reading discovery needs to
	// learn exists, and every advertised scope is a hint about what this
	// deployment holds.
	//
	// Failure here is not fatal. Discovery must not become unanswerable because
	// an optional catalogue could not be read -- AdvertisedScopes returns the
	// standard set on any error.
	if orgID := s.firstOrgID(ctx); orgID != "" {
		md.ScopesSupported = store.AdvertisedScopes(ctx, s.db, orgID)
	}
	// Advertise the same usable, instance-scoped identifiers as the
	// credential issuer. Stable ordering keeps discovery ETags reproducible.
	ids, err := store.CredentialScopeIDs(ctx, s.db, s.instanceID)
	if err != nil {
		return nil, fmt.Errorf("loading credential scopes: %w", err)
	}
	if len(ids) != 0 {
		seen := make(map[string]bool, len(md.ScopesSupported))
		for _, sc := range md.ScopesSupported {
			seen[sc] = true
		}
		var walletScopes []string
		for id := range ids {
			if sc := s.credentialScope(id); !seen[sc] {
				walletScopes = append(walletScopes, sc)
			}
		}
		slices.Sort(walletScopes)
		md.ScopesSupported = append(md.ScopesSupported, walletScopes...)
	}

	// RFC 9396 §10: advertise the registered authorization details types, and
	// only those. The same rule this file already applies to
	// registration_endpoint -- a type named here that no client may request is a
	// capability advertised before it works.
	if types, terr := store.AllAuthorizationDetailTypes(ctx, s.db, s.instanceID); terr != nil {
		s.log.ErrorContext(ctx, "listing authorization detail types", "err", terr)
	} else if len(types) > 0 {
		md.AuthorizationDetailsTypesSupported = types
	}
	return md, nil
}

// jwksDoc holds the precomputed plain and gzipped JWKS representations for a
// single keys.Set version. Immutable once published via jwksCache.
type jwksDoc struct {
	version     uint64
	body        []byte
	etag        string
	etagHeader  []string
	lenHeader   []string
	gzipBody    []byte
	gzipETag    string
	gzipETagHdr []string
	gzipLenHdr  []string
	hasGzip     bool
}

var (
	hdrJWKSCacheControl = []string{fmt.Sprintf("public, max-age=%d", int(keys.JWKSMaxAge.Seconds()))}[:1:1]
	hdrJWKSContentType  = []string{"application/jwk-set+json"}[:1:1]
	hdrJSONContentType  = []string{"application/json"}[:1:1]
	hdrNoStore          = []string{"no-store"}[:1:1]
	hdrNoCache          = []string{"no-cache"}[:1:1]
	hdrRetryAfter1      = []string{"1"}[:1:1]
	jwksRateLimitedBody = func() []byte {
		b, _ := json.Marshal(map[string]string{
			"error":             "rate_limited",
			"error_description": oauth.ErrorText("too many key set requests"),
		})
		return append(b, '\n')
	}()
	jwksRateLimitedLen = []string{strconv.Itoa(len(jwksRateLimitedBody))}[:1:1]
)

// ifNoneMatch evaluates RFC 9110 §13.1.2 conditional requests across all
// If-None-Match header lines using weak entity-tag comparison. It rejects
// malformed non-quoted substrings while matching `*`, comma-separated lists,
// and weak (`W/`) validators.
func ifNoneMatch(headerValues []string, etag string) bool {
	if len(headerValues) == 0 || etag == "" {
		return false
	}
	if len(headerValues) == 1 && headerValues[0] == etag {
		return true
	}
	want := strings.TrimPrefix(etag, "W/")
	for _, raw := range headerValues {
		s := raw
		for len(s) > 0 {
			for len(s) > 0 && (s[0] == ' ' || s[0] == '\t' || s[0] == ',') {
				s = s[1:]
			}
			if len(s) == 0 {
				break
			}
			if s[0] == '*' {
				rest := strings.TrimLeft(s[1:], " \t")
				if len(rest) == 0 || rest[0] == ',' {
					return true
				}
				return false
			}
			// If-None-Match compares the opaque tag for both weak and strong validators.
			cand := strings.TrimPrefix(s, "W/")
			if len(cand) == 0 || cand[0] != '"' {
				// Skip malformed token up to next comma outside quotes.
				comma := strings.IndexByte(s, ',')
				if comma < 0 {
					break
				}
				s = s[comma+1:]
				continue
			}
			end := strings.IndexByte(cand[1:], '"')
			if end < 0 {
				// Unterminated quoted entity-tag.
				return false
			}
			tag := cand[:end+2]
			after := cand[end+2:]
			trimmed := strings.TrimLeft(after, " \t")
			if len(trimmed) == 0 || trimmed[0] == ',' {
				if tag == want {
					return true
				}
				if len(trimmed) == 0 {
					break
				}
				s = trimmed[1:]
				continue
			}
			// Trailing junk after closing quote (e.g. `"etag"junk`): invalid token.
			comma := strings.IndexByte(trimmed, ',')
			if comma < 0 {
				break
			}
			s = trimmed[comma+1:]
		}
	}
	return false
}

func (s *Server) handleJWKS(w http.ResponseWriter, r *http.Request) {
	// A relying party that refreshes its JWKS whenever it sees an unknown `kid`
	// is a free DoS amplifier: send tokens with random kids and it hammers this
	// endpoint.
	//
	// The first version answered that with a 20/second global limit, which was
	// the wrong lever. JWKS is fetched by EVERY relying party, and they all
	// refetch at once after a key rotation -- precisely the moment throttling
	// must not happen, because a relying party that cannot fetch the key set
	// cannot verify any token. A benchmark found it: 597 of 640 concurrent
	// requests came back 429.
	//
	// So the cost is fixed rather than the traffic. The body only changes when
	// the keys do, so it is marshalled once per keys.Set version and served
	// lock-free from memory, with an ETag so repeat fetchers get a 304 and no
	// body at all. What remains of the limit is an amplification backstop set
	// far above any real estate.
	doc, err := s.jwksDocument()
	if err != nil {
		s.log.ErrorContext(r.Context(), "marshalling jwks", "err", err)
		writeError(w, http.StatusInternalServerError, "server_error", "key set unavailable")
		return
	}
	h := w.Header()
	if len(h["Vary"]) == 0 {
		h["Vary"] = hdrVaryAcceptEncoding
	} else {
		h.Add("Vary", "Accept-Encoding")
	}
	gzipped := doc.hasGzip && takesGzip(r)
	body, etag, etagHdr, lenHdr := doc.body, doc.etag, doc.etagHeader, doc.lenHeader
	if gzipped {
		body, etag, etagHdr, lenHdr = doc.gzipBody, doc.gzipETag, doc.gzipETagHdr, doc.gzipLenHdr
	}
	h["Etag"] = etagHdr
	// A conditional request costs nothing and is not counted against the limit:
	// a client asking "has it changed" is the behaviour we want to encourage.
	if ifNoneMatch(r.Header["If-None-Match"], etag) {
		h["Cache-Control"] = hdrJWKSCacheControl
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if !s.jwks.Allow() {
		h["Retry-After"] = hdrRetryAfter1
		h["Content-Type"] = hdrJSONContentType
		h["Content-Length"] = jwksRateLimitedLen
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write(jwksRateLimitedBody)
		return
	}
	// Well-behaved clients converge within max-age. Never assume they honour it:
	// the rotation dwell in internal/keys is sized for clients that do not.
	h["Cache-Control"] = hdrJWKSCacheControl
	h["Content-Type"] = hdrJWKSContentType
	h["Content-Length"] = lenHdr
	if gzipped {
		h["Content-Encoding"] = hdrEncodingGzip
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// handleHealth answers whether this process is up. Nothing else.
//
// # What this endpoint used to return, and why it stopped
//
// It also reported `algs`, the signing algorithms with an active key. That was
// NOT a disclosure: the value came from `cfg.Keys.Algorithms()`, which is the
// same call that fills `id_token_signing_alg_values_supported` in the discovery
// document — a document OpenID Connect requires to be public and unauthenticated.
// Anyone who could reach /healthz could already read the identical list from
// /.well-known/openid-configuration. The ASVS review said exactly this and was
// right; a later note calling it a leak was wrong.
//
// It is gone anyway, for a different and smaller reason. A liveness endpoint is
// the one thing in a deployment most likely to be exposed on a port, a network or
// a proxy path that the protocol endpoints are not — health checks get wired up
// by infrastructure people who are not thinking about OIDC metadata. Everything
// it returns should therefore be something that is true of the process rather
// than something that describes the configuration, so that the blast radius of
// somebody exposing it wrongly stays zero as this struct grows.
//
// "Is it up" needs one field.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

// BeginDraining marks the process as no longer accepting new work.
//
// Called at the start of shutdown, BEFORE the listener stops. `/readyz` answers
// 503 from this moment, which is what gives a load balancer time to take the
// node out of rotation while it can still finish the requests it already has.
// Without it, graceful shutdown is only half a mechanism: in-flight requests
// drain correctly while new ones keep arriving at a socket that is about to
// close, and the drain window becomes the error window.
func (s *Server) BeginDraining() { s.draining.Store(true) }

// handleReady reports whether this node can serve a request right now.
//
// # Why this is a different question from /healthz, and must fail differently
//
// Liveness asks "is this process wedged, should it be killed". Readiness asks
// "should traffic come here". Answering both from one check is the mistake that
// turns a database blip into a total outage: if /healthz touched the database,
// an orchestrator would see every replica fail liveness at once and restart the
// entire fleet — replacing a degraded service that would have recovered with a
// cold one that cannot start, because the thing it needs in order to become
// healthy is the thing that is down.
//
// So /healthz stays a pure process check and never touches the database, and
// this endpoint is the one that does.
//
// # The timeout is short on purpose
//
// A readiness probe that blocks for the pool's full acquisition timeout is a
// probe that times out at the orchestrator instead of answering, and an
// unanswered probe is usually treated as a failure anyway — with the added cost
// of a connection held for the duration. Two seconds is longer than a healthy
// round trip by orders of magnitude and shorter than any sensible probe timeout.
//
// # It reports no detail
//
// "not ready" and nothing else. A probe endpoint is reachable by whatever can
// reach the port, which in practice is broader than the protocol endpoints, and
// a database error string names the host, the database, the role and often the
// reason. That belongs in the log, where it already is.
func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	if s.draining.Load() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "draining"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.db.Ping(ctx); err != nil {
		s.log.ErrorContext(ctx, "readiness probe failed", "err", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "not_ready"})
		return
	}
	for _, c := range s.readiness {
		if err := c.check(); err != nil {
			s.log.ErrorContext(ctx, "readiness probe failed", "check", c.name, "err", err)
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "not_ready"})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ready"})
}

type readinessCheck struct {
	name  string
	check func() error
}

// AddReadinessCheck makes /readyz fail while check reports an error: a
// condition under which this instance should stop taking traffic though its
// database answers, such as signing keys it can no longer refresh.
func (s *Server) AddReadinessCheck(name string, check func() error) {
	s.readiness = append(s.readiness, readinessCheck{name: name, check: check})
}

var jsonBufPool = sync.Pool{
	New: func() any {
		b := new(bytes.Buffer)
		b.Grow(1024)
		return b
	},
}

func appendJSONStr(dst []byte, s string) ([]byte, error) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c >= 0x80 || c == '"' || c == '\\' || c == '<' || c == '>' || c == '&' {
			b, err := json.Marshal(s)
			if err != nil {
				return nil, err
			}
			return append(dst, b...), nil
		}
	}
	dst = append(dst, '"')
	dst = append(dst, s...)
	dst = append(dst, '"')
	return dst, nil
}

func encodeTokenResponseFast(buf *bytes.Buffer, tr *tokenResponse) bool {
	if tr == nil || len(tr.AuthorizationDetails) > 0 {
		return false
	}
	var err error
	b := buf.Bytes()[:0]
	b = append(b, `{"access_token":`...)
	if b, err = appendJSONStr(b, tr.AccessToken); err != nil {
		return false
	}
	b = append(b, `,"token_type":`...)
	if b, err = appendJSONStr(b, tr.TokenType); err != nil {
		return false
	}
	b = append(b, `,"expires_in":`...)
	b = strconv.AppendInt(b, int64(tr.ExpiresIn), 10)
	if tr.IDToken != "" {
		b = append(b, `,"id_token":`...)
		if b, err = appendJSONStr(b, tr.IDToken); err != nil {
			return false
		}
	}
	if tr.RefreshToken != "" {
		b = append(b, `,"refresh_token":`...)
		if b, err = appendJSONStr(b, tr.RefreshToken); err != nil {
			return false
		}
	}
	if tr.Scope != "" {
		b = append(b, `,"scope":`...)
		if b, err = appendJSONStr(b, tr.Scope); err != nil {
			return false
		}
	}
	if tr.GrantID != "" {
		b = append(b, `,"grant_id":`...)
		if b, err = appendJSONStr(b, tr.GrantID); err != nil {
			return false
		}
	}
	b = append(b, "}\n"...)
	buf.Reset()
	_, _ = buf.Write(b)
	return true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	buf := jsonBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer func() {
		if buf.Cap() <= 65536 {
			jsonBufPool.Put(buf)
		}
	}()
	encoded := false
	if tr, ok := v.(*tokenResponse); ok {
		encoded = encodeTokenResponseFast(buf, tr)
	}
	if !encoded {
		buf.Reset()
		_ = json.NewEncoder(buf).Encode(v)
	}
	h := w.Header()
	h["Content-Type"] = hdrJSONContentType
	h.Set("Content-Length", strconv.Itoa(buf.Len()))
	w.WriteHeader(code)
	_, _ = w.Write(buf.Bytes())
}

// writeError uses the OAuth 2.0 error shape everywhere, including on endpoints
// that are not strictly OAuth, so clients and operators see one format.
func writeError(w http.ResponseWriter, code int, err, desc string) {
	writeJSON(w, code, map[string]string{
		"error":             err,
		"error_description": oauth.ErrorText(desc),
	})
}

// bucket is a token bucket. Global rather than per-IP on purpose: the JWKS
// endpoint is unauthenticated and typically sits behind a proxy, so per-IP
// limiting mostly measures the proxy.
// captchaOrigins returns the script and frame origins a provider needs.
//
// Enumerated rather than derived from the verify URL: the origin that serves a
// widget is often not the origin that verifies it, and guessing would produce a
// policy that silently blocks the challenge from rendering. A Siteverify widget
// is named by its operator, and the script's origin is the one that is known; a
// widget that calls anywhere else needs the theme overridden with it.
func captchaOrigins(v *captcha.Verifier) string {
	switch v.Provider() {
	case captcha.Turnstile:
		return "https://challenges.cloudflare.com"
	case captcha.HCaptcha:
		return "https://hcaptcha.com https://*.hcaptcha.com"
	case captcha.ReCaptcha:
		return "https://www.google.com https://www.gstatic.com"
	case captcha.Siteverify:
		if u, err := url.Parse(v.Widget().ScriptURL); err == nil {
			return u.Scheme + "://" + u.Host
		}
		return ""
	default:
		return ""
	}
}

// captchaFromEnv reads the challenge configuration.
//
// Every value is refused rather than defaulted when it does not parse. A CAPTCHA
// that silently turned itself off because of a typo would be the worst kind of
// control: one an operator believes they have.
func captchaFromEnv() (*captcha.Verifier, error) {
	mode, err := captcha.ParseMode(os.Getenv("SIGNARI_CAPTCHA_MODE"))
	if err != nil {
		return nil, err
	}
	if mode == captcha.ModeOff {
		return nil, nil
	}

	provider, err := captcha.ParseProvider(os.Getenv("SIGNARI_CAPTCHA_PROVIDER"))
	if err != nil {
		return nil, err
	}
	widget := captcha.Widget{
		VerifyURL:     os.Getenv("SIGNARI_CAPTCHA_VERIFY_URL"),
		ScriptURL:     os.Getenv("SIGNARI_CAPTCHA_WIDGET_URL"),
		Class:         os.Getenv("SIGNARI_CAPTCHA_WIDGET_CLASS"),
		ResponseField: os.Getenv("SIGNARI_CAPTCHA_RESPONSE_FIELD"),
	}
	switch {
	case provider == captcha.Siteverify:
		if err := widget.Validate(); err != nil {
			return nil, fmt.Errorf("SIGNARI_CAPTCHA_PROVIDER is siteverify: %w", err)
		}
	case widget != captcha.Widget{}:
		return nil, fmt.Errorf("SIGNARI_CAPTCHA_VERIFY_URL and its neighbours describe a siteverify "+
			"service, and SIGNARI_CAPTCHA_PROVIDER is %q, which would ignore them", provider)
	}
	site := os.Getenv("SIGNARI_CAPTCHA_SITE_KEY")
	secret := os.Getenv("SIGNARI_CAPTCHA_SECRET")
	if site == "" || secret == "" {
		return nil, fmt.Errorf("SIGNARI_CAPTCHA_MODE is %q but SIGNARI_CAPTCHA_SITE_KEY "+
			"or SIGNARI_CAPTCHA_SECRET is missing; a challenge with no keys renders "+
			"an empty box and refuses every sign-in", mode)
	}

	threshold := 3
	if v := os.Getenv("SIGNARI_CAPTCHA_AFTER_FAILURES"); v != "" {
		n, cerr := strconv.Atoi(v)
		if cerr != nil || n < 1 {
			return nil, fmt.Errorf("SIGNARI_CAPTCHA_AFTER_FAILURES must be a positive "+
				"integer, got %q", v)
		}
		threshold = n
	}

	return captcha.New(captcha.Config{
		Mode:                    mode,
		Provider:                provider,
		SiteKey:                 site,
		Secret:                  secret,
		Widget:                  widget,
		FailuresBeforeChallenge: threshold,
		// Opt-in. See captcha.Config for why the default is to stay available.
		FailClosed: os.Getenv("SIGNARI_CAPTCHA_FAIL_CLOSED") == "1",
	}, nil), nil
}

// jwksDocument returns the cached plain and gzipped key-set document for the
// current keys.Set version, rebuilding only on startup or after Replace.
func (s *Server) jwksDocument() (*jwksDoc, error) {
	ver := s.cfg.Keys.Version()
	if d := s.jwksCache.Load(); d != nil && d.version == ver {
		return d, nil
	}
	s.jwksMu.Lock()
	defer s.jwksMu.Unlock()
	ver = s.cfg.Keys.Version()
	if d := s.jwksCache.Load(); d != nil && d.version == ver {
		return d, nil
	}
	body, err := s.cfg.Keys.MarshalJWKS()
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	etag := `"` + base64.RawURLEncoding.EncodeToString(sum[:16]) + `"`
	doc := &jwksDoc{
		version:    ver,
		body:       body,
		etag:       etag,
		etagHeader: []string{etag}[:1:1],
		lenHeader:  []string{strconv.Itoa(len(body))}[:1:1],
	}
	if len(body) >= compressFrom {
		if gz, ok := gzipBytes(body); ok {
			gzTag := etag
			if tag, cut := strings.CutSuffix(etag, `"`); cut {
				gzTag = tag + `-gzip"`
			}
			doc.gzipBody = gz
			doc.gzipETag = gzTag
			doc.gzipETagHdr = []string{gzTag}[:1:1]
			doc.gzipLenHdr = []string{strconv.Itoa(len(gz))}[:1:1]
			doc.hasGzip = true
		}
	}
	s.jwksCache.Store(doc)
	return doc, nil
}
