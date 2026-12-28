package tokens

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"signari.dev/engine/internal/keys"
)

// ErrInvalidToken is the only failure a caller can distinguish. The reason is
// logged, never returned: telling a bearer *why* their token failed is a probing
// oracle.
var ErrInvalidToken = errors.New("token is invalid")

// ErrWrongIssuer is a sound token from an issuer not among those asked about, the
// one failure that asking about more issuers can change.
var ErrWrongIssuer = errors.New("wrong issuer")

// Leeway absorbs clock skew between us and whoever minted the token. Small on
// purpose -- generous leeway extends the life of a revoked token.
const Leeway = 60 * time.Second

// VerifyAccessToken parses and validates one of our own JWT access tokens.
//
// The defences, each of which is a shipped CVE somewhere:
//
//   - The permitted algorithms are passed to the parser explicitly, so the
//     token's own `alg` header can never select the verification method. That is
//     the algorithm-confusion class (RS256 verified as HS256 using the public key
//     as an HMAC secret).
//   - `jku`, `x5u` and an embedded `jwk` are rejected. Each is an SSRF and
//     key-injection primitive: an attacker who can point key resolution at a URL
//     they control has forged a token.
//   - The key is resolved by `kid` against OUR key set only.
//   - `typ` must be at+jwt. Without this a logout token or an ID token can be
//     presented as an access token, since they share a signer.
//
// VerifyAccessToken accepts a token minted under the deployment's own issuer.
func VerifyAccessToken(set *keys.Set, issuer, raw string) (*AccessTokenClaims, error) {
	return VerifyAccessTokenAny(set, []string{issuer}, raw)
}

// VerifyAccessTokenAny accepts any of several issuers.
//
// Needed because a client mid-migration has its tokens minted under a REGISTERED
// legacy issuer (migration 0015), and would otherwise be unable to call our own
// userinfo or introspection with the tokens we just gave it -- the migration
// feature would break the very applications it exists to keep working.
//
// The list is the deployment's issuer plus its registered aliases, and nothing
// else. It is emphatically not "skip the issuer check": an unregistered issuer
// is still refused, which is what keeps this from being a mix-up attack.
func VerifyAccessTokenAny(set *keys.Set, issuers []string, raw string) (*AccessTokenClaims, error) {
	return verifyAccessToken(set, issuers, raw, false)
}

// VerifyEvenExpired is VerifyAccessTokenAny for the one thing a token that has run
// out may still do: say what it held. UMA §3.3.1 lets a client present an RPT that
// "MAY be expired" to have it upgraded. What comes back is a signed statement and no
// authority, and its caller decides again everything it carries.
func VerifyEvenExpired(set *keys.Set, issuers []string, raw string) (*AccessTokenClaims, error) {
	return verifyAccessToken(set, issuers, raw, true)
}

func verifyAccessToken(set *keys.Set, issuers []string, raw string, expiredToo bool) (*AccessTokenClaims, error) {
	// The header and signature checks live in verifiedPayload, shared with
	// VerifyTypedJSON. Two copies of this is one copy that eventually forgets
	// the jku check, which is alg confusion through the back door.
	payload, err := verifiedPayload(set, raw, TypAccessToken)
	if err != nil {
		return nil, err
	}

	var c AccessTokenClaims
	if err := jsonUnmarshal(payload, &c); err != nil {
		return nil, fmt.Errorf("%w: malformed claims", ErrInvalidToken)
	}

	accepted := false
	for _, i := range issuers {
		if i != "" && c.Issuer == i {
			accepted = true
			break
		}
	}

	now := time.Now()
	switch {
	case !accepted:
		return nil, fmt.Errorf("%w: %w", ErrInvalidToken, ErrWrongIssuer)
	case c.Subject == "":
		return nil, fmt.Errorf("%w: no subject", ErrInvalidToken)
	case c.Expiry == 0, !expiredToo && now.After(time.Unix(c.Expiry, 0).Add(Leeway)):
		return nil, fmt.Errorf("%w: expired", ErrInvalidToken)
	case c.IssuedAt == 0 || now.Add(Leeway).Before(time.Unix(c.IssuedAt, 0)):
		return nil, fmt.Errorf("%w: issued in the future", ErrInvalidToken)
	case c.JTI == "":
		// RFC 9068 requires jti; without it replay detection is impossible.
		return nil, fmt.Errorf("%w: no jti", ErrInvalidToken)
	}
	return &c, nil
}

func HasScope(scope, want string) bool {
	if want == "" {
		// "" is not a scope. Fields never yields an empty field, so this cannot
		// match by accident today -- but the old scanner DID return true for
		// HasScope("a  b", ""), and a caller passing a scope it failed to parse
		// should get "no", not "yes".
		return false
	}
	for s := range strings.FieldsSeq(scope) {
		if s == want {
			return true
		}
	}
	return false
}

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

// VerifyIDTokenAudience verifies an ID token and returns its audience.
//
// Used for `id_token_hint` at the end-session endpoint, where the only question is
// which client is asking. Expiry is deliberately NOT enforced: a user signing out
// after their ID token expired is the normal case, and refusing the hint would
// make logout harder precisely when it matters. The signature and issuer still
// must check out, so the hint cannot be forged.
func VerifyIDTokenAudience(set *keys.Set, issuer, raw string) (string, error) {
	_, audience, err := VerifyIDTokenHint(set, issuer, raw)
	return audience, err
}

// VerifyIDTokenHint verifies an `id_token_hint` and returns who it names and whom it was
// for. Past its expiry is no matter, for the reason above: it is a statement of who, and
// an ID token long expired is the usual one a client has to hand.
func VerifyIDTokenHint(set *keys.Set, issuer, raw string) (subject, audience string, err error) {
	c, err := VerifyIDTokenHintClaims(set, issuer, raw)
	if err != nil {
		return "", "", err
	}
	return c.Subject, c.Audience, nil
}

// VerifyIDTokenHintClaims is VerifyIDTokenHint for a caller that needs more of the
// token than who and for whom: the end-session endpoint reads its sid, to tell whether
// the hint is for a session the browser holds.
func VerifyIDTokenHintClaims(set *keys.Set, issuer, raw string) (*IDTokenClaims, error) {
	// Through the SHARED verifier, which is the whole point of there being one.
	//
	// This function used to hand-roll its own copy of the header hardening, and
	// the copy had drifted: it checked the algorithm allow-list, the single
	// signature, the embedded key material and the kid/alg pinning, and it did
	// NOT check `typ`. Every other path here does.
	//
	// The consequence was specific. This is what reads an `id_token_hint` at the
	// end-session endpoint, and its answer decides which client's registered
	// post-logout URIs apply and whether the logout confirmation is skipped. Any
	// token this server signed whose claims unmarshal into IDTokenClaims was
	// accepted — access tokens were safe by accident, because their `aud` is an
	// array and this struct wants a string, but a transaction token carries a
	// string `aud` and sailed through.
	//
	// Found by mutating the shared verifier and watching nothing fail, because
	// the tests went through code that did not use it.
	payload, err := verifiedPayload(set, raw, TypIDToken)
	if err != nil {
		return nil, err
	}
	var c IDTokenClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, fmt.Errorf("%w: malformed claims", ErrInvalidToken)
	}
	if c.Issuer != issuer {
		return nil, fmt.Errorf("%w: wrong issuer", ErrInvalidToken)
	}
	return &c, nil
}

// VerifyIDToken verifies an ID token that is being spent, so unlike a hint it has to be
// in date. `typ` on its own does not make one: OpenID Connect gives ID tokens no type of
// their own, and a signed userinfo response or a W3C credential comes out of here as a
// plain JWT with a subject too, which the `exp` rule and a caller's `sid` lookup leave out.
func VerifyIDToken(set *keys.Set, issuers []string, raw string, now time.Time) (*IDTokenClaims, error) {
	payload, err := verifiedPayload(set, raw, TypIDToken)
	if err != nil {
		return nil, err
	}
	var c IDTokenClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, fmt.Errorf("%w: malformed claims", ErrInvalidToken)
	}
	switch {
	case !slices.Contains(issuers, c.Issuer):
		return nil, fmt.Errorf("%w: %w", ErrInvalidToken, ErrWrongIssuer)
	case c.Subject == "" || c.Audience == "":
		return nil, fmt.Errorf("%w: not an ID token", ErrInvalidToken)
	case c.Expiry == 0, now.After(time.Unix(c.Expiry, 0).Add(Leeway)):
		return nil, fmt.Errorf("%w: expired", ErrInvalidToken)
	}
	return &c, nil
}

// VerifyTyped verifies a token this server issued for its own internal use and
// returns the raw payload.
//
// The `typ` is checked against an expected value, which is what keeps
// single-purpose tokens single-purpose: a pending-authentication token must not
// be accepted where an access token is expected, and vice versa. Enforcing that
// structurally beats relying on every call site to remember.
//
// Deliberately NOT exported for general token verification -- it does not
// enforce subject, jti or audience, because internal tokens carry their own
// shape. Callers must validate their own claims after unmarshalling.
func VerifyTyped(set *keys.Set, issuer, raw, wantTyp string) ([]byte, error) {
	// The THIRD copy of the header hardening used to live here, and it was the
	// one the tests exercised -- so mutating the shared verifier broke nothing and
	// the shared verifier's checks were, in practice, unverified.
	//
	// The comment on VerifyTypedJSON below says the hardening "is the part that
	// is easy to write twice and get right once", and that "the shared part lives
	// in verifiedPayload and both callers use it". That was the intent; there were
	// three hand-rolled copies. They agreed on everything except `typ`, which
	// VerifyIDTokenAudience had quietly dropped.
	//
	// One implementation now, so a mutation to it fails a test.
	payload, err := verifiedPayload(set, raw, wantTyp)
	if err != nil {
		return nil, err
	}
	var probe struct {
		Issuer string `json:"iss"`
	}
	if err := json.Unmarshal(payload, &probe); err != nil {
		return nil, fmt.Errorf("%w: malformed claims", ErrInvalidToken)
	}
	if probe.Issuer != issuer {
		return nil, fmt.Errorf("%w: wrong issuer", ErrInvalidToken)
	}
	return payload, nil
}

// VerifyTypedJSON verifies any JWT we issued and decodes it into `into`.
//
// # Why this shares its checks with VerifyAccessTokenAny
//
// The hardening below -- no embedded key material, kid required, the algorithm
// pinned to the KEY's declared one rather than the header's, exactly one
// signature -- is the part that is easy to write twice and get right once. A
// second verifier that forgot the jku check would accept a token carrying its
// own key, which is the whole of CVE-class "alg confusion" in one line.
//
// So the shared part lives in verifiedPayload and both callers use it. The only
// thing this adds is that `typ` must be the one the caller named, which is what
// stops a token minted for one purpose being presented for another.
func VerifyTypedJSON(set *keys.Set, issuers []string, raw, wantTyp string, into any) error {
	payload, err := verifiedPayload(set, raw, wantTyp)
	if err != nil {
		return err
	}
	if err := jsonUnmarshal(payload, into); err != nil {
		return fmt.Errorf("%w: malformed claims", ErrInvalidToken)
	}
	// The issuer is checked against the decoded form, so a caller passing a
	// struct without an `iss` field cannot skip the check by omission.
	var envelope struct {
		Issuer string `json:"iss"`
	}
	if err := jsonUnmarshal(payload, &envelope); err != nil {
		return fmt.Errorf("%w: malformed claims", ErrInvalidToken)
	}
	for _, i := range issuers {
		if i != "" && envelope.Issuer == i {
			return nil
		}
	}
	return fmt.Errorf("%w: wrong issuer", ErrInvalidToken)
}

var permittedVerifyAlgs = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512,
	jose.PS256, jose.PS384, jose.PS512,
	jose.ES256, jose.ES384, jose.ES512,
	jose.EdDSA,
}

// verifiedPayload does the signature and header checks common to every token we
// verify, and returns the raw payload.
func verifiedPayload(set *keys.Set, raw, wantTyp string) ([]byte, error) {
	tok, err := jose.ParseSignedCompact(raw, permittedVerifyAlgs)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	if len(tok.Signatures) != 1 {
		return nil, fmt.Errorf("%w: expected exactly one signature", ErrInvalidToken)
	}
	h := tok.Signatures[0].Header

	if h.JSONWebKey != nil || h.ExtraHeaders[jose.HeaderKey("jku")] != nil ||
		h.ExtraHeaders[jose.HeaderKey("x5u")] != nil {
		return nil, fmt.Errorf("%w: token carries its own key material", ErrInvalidToken)
	}
	if typ, _ := h.ExtraHeaders[jose.HeaderType].(string); typ != wantTyp {
		return nil, fmt.Errorf("%w: typ is %q, want %q", ErrInvalidToken, typ, wantTyp)
	}
	if h.KeyID == "" {
		return nil, fmt.Errorf("%w: no kid", ErrInvalidToken)
	}
	key, ok := set.ByKID(h.KeyID)
	if !ok {
		return nil, fmt.Errorf("%w: unknown kid %q", ErrInvalidToken, h.KeyID)
	}
	if string(key.Algorithm()) != h.Algorithm {
		return nil, fmt.Errorf("%w: kid %q is %s, token claims %s",
			ErrInvalidToken, h.KeyID, key.Algorithm(), h.Algorithm)
	}
	payload, err := tok.Verify(key.Signer().Public())
	if err != nil {
		return nil, fmt.Errorf("%w: signature does not verify", ErrInvalidToken)
	}
	return payload, nil
}

// AudienceAccepted reports whether an access token was meant for this recipient.
//
// RFC 9700 §2.3 is direct about whose job this is: "every resource server is
// obliged to verify, for every request, whether the access token sent with that
// request was meant to be used for that particular resource server. If it was
// not, the resource server MUST refuse to serve the respective request."
//
// We are a resource server for our own endpoints -- /userinfo above all -- so
// this is our obligation, not somebody else's.
//
// # Why this was missing and why it matters
//
// Verification checked signature, typ, iss, sub, exp, iat and jti, and never
// looked at aud. Meanwhile the mint path sets the audience to the RFC 8707
// `resource` values whenever a client sends them. So a client could ask for a
// token for `https://api.example`, receive one whose audience says exactly
// that, and then spend it at our /userinfo to read the subject's profile.
//
// That is the "Compromised Resource Server" case in RFC 9700 §4.9.2: whoever
// holds a token meant for one API should not be able to turn it on a different
// one. Audience restriction is the countermeasure, and a countermeasure the
// issuer declines to enforce against itself is decoration.
//
// # What is accepted
//
// Either the client the token was issued to (the default audience, so an
// ordinary OIDC flow is unaffected), or this issuer named explicitly as a
// resource. A client that wants one token for both a downstream API and the
// userinfo endpoint asks for both, which is what RFC 8707 §2 means by allowing
// multiple `resource` parameters -- rather than getting the second for free
// because nobody checked.
// AdminAudience is the audience of a token for the Admin API: the
// issuer with /admin, an identifier whether or not anything is served there.
// Asked for alone, by a client the deployment designated, and accepted by the
// Admin API only from such a client, read per request: an application's own
// token carries its client id or a resource's, which the Admin API refuses,
// and a client named with this string is refused there unless designated.
func AdminAudience(issuer string) string {
	return strings.TrimRight(issuer, "/") + "/admin"
}

func AudienceAccepted(c *AccessTokenClaims, issuer string) bool {
	// No audience at all is not a pass. A token that names no recipient cannot
	// be shown to have been meant for this one, and RFC 9068 §4 requires the
	// claim, so its absence is a malformed token rather than a wildcard.
	if len(c.Audience) == 0 {
		return false
	}
	for _, a := range c.Audience {
		if a == c.ClientID || a == issuer {
			return true
		}
	}
	return false
}
