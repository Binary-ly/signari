// Package tokens mints ID tokens and JWT access tokens.
package tokens

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	_ "crypto/sha256" // for crypto.SHA256 in AtHash
	_ "crypto/sha512" // for crypto.SHA384 and crypto.SHA512 in AtHash
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/cryptosigner"

	"signari.dev/engine/internal/keys"
)

// Type values for the JWT `typ` header.
//
// Asserting `typ` on every inbound token is what stops one token class being
// accepted where another is expected -- a logout token presented as an access
// token, for instance.
//
// The two specifications differ in how hard they insist, and the difference is
// worth keeping straight rather than flattening into "both mandate it":
//
//	RFC 9068 §2.1  "JWT access tokens MUST include this media type in the `typ`
//	               header parameter" -- a MUST, and the reason resource servers
//	               may reject anything else.
//	OpenID Connect Back-Channel Logout 1.0 §2.4  "It is RECOMMENDED that Logout
//	               Tokens be explicitly typed... with a value of logout+jwt" --
//	               only a RECOMMENDED.
//
// We set it on both, because being stricter about what we EMIT costs nothing.
// The distinction matters for what we would ACCEPT: a conformant OP may send a
// logout token with no `typ` at all, so anything validating an inbound one must
// not treat its absence as a protocol violation.
const (
	TypIDToken     = "JWT"
	TypAccessToken = "at+jwt"
	TypLogoutToken = "logout+jwt"
)

// IdentityClaims are a person's standard claims, OIDC Core §5.1, as an ID token
// and userinfo release them: one type, so the two cannot release a claim
// differently. Each is omitted when it is not released, and email_verified and
// phone_number_verified are pointers so that false is said and not dropped.
type IdentityClaims struct {
	Email               string   `json:"email,omitempty"`
	EmailVerified       *bool    `json:"email_verified,omitempty"`
	Name                string   `json:"name,omitempty"`
	GivenName           string   `json:"given_name,omitempty"`
	FamilyName          string   `json:"family_name,omitempty"`
	MiddleName          string   `json:"middle_name,omitempty"`
	Nickname            string   `json:"nickname,omitempty"`
	Username            string   `json:"preferred_username,omitempty"`
	Profile             string   `json:"profile,omitempty"`
	Picture             string   `json:"picture,omitempty"`
	Website             string   `json:"website,omitempty"`
	Gender              string   `json:"gender,omitempty"`
	Birthdate           string   `json:"birthdate,omitempty"`
	Zoneinfo            string   `json:"zoneinfo,omitempty"`
	Locale              string   `json:"locale,omitempty"`
	UpdatedAt           int64    `json:"updated_at,omitempty"`
	PhoneNumber         string   `json:"phone_number,omitempty"`
	PhoneNumberVerified *bool    `json:"phone_number_verified,omitempty"`
	Address             *Address `json:"address,omitempty"`
}

// Address is §5.1.1's address claim. Every member is optional.
type Address struct {
	Formatted     string `json:"formatted,omitempty"`
	StreetAddress string `json:"street_address,omitempty"`
	Locality      string `json:"locality,omitempty"`
	Region        string `json:"region,omitempty"`
	PostalCode    string `json:"postal_code,omitempty"`
	Country       string `json:"country,omitempty"`
}

// identityFields maps each identity claim's name to its field.
var identityFields = func() map[string]int {
	t := reflect.TypeOf(IdentityClaims{})
	out := map[string]int{}
	for i := 0; i < t.NumField(); i++ {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		out[name] = i
	}
	return out
}()

// IsIdentityClaim reports whether a name is one of the standard claims above.
func IsIdentityClaim(name string) bool {
	_, ok := identityFields[name]
	return ok
}

// Only is c with every claim not named left out.
func (c IdentityClaims) Only(names []string) IdentityClaims {
	var out IdentityClaims
	from, to := reflect.ValueOf(c), reflect.ValueOf(&out).Elem()
	for _, name := range names {
		if i, ok := identityFields[name]; ok {
			to.Field(i).Set(from.Field(i))
		}
	}
	return out
}

var (
	jsonRawTrue  = json.RawMessage("true")
	jsonRawFalse = json.RawMessage("false")
)

func putJSONStringClaim(out map[string]any, name, val string) error {
	if val == "" {
		return nil
	}
	if _, taken := out[name]; taken {
		return nil
	}
	b, err := appendJSONString(make([]byte, 0, len(val)+2), val)
	if err != nil {
		return err
	}
	out[name] = json.RawMessage(b)
	return nil
}

func putJSONBoolClaim(out map[string]any, name string, val *bool) {
	if val == nil {
		return
	}
	if _, taken := out[name]; taken {
		return
	}
	if *val {
		out[name] = jsonRawTrue
	} else {
		out[name] = jsonRawFalse
	}
}

// Into adds the claims c releases to out, each as the bytes an ID token carries
// it as, and none whose name out already holds.
func (c IdentityClaims) Into(out map[string]any) error {
	for _, f := range []struct{ k, v string }{
		{"email", c.Email},
		{"name", c.Name},
		{"given_name", c.GivenName},
		{"family_name", c.FamilyName},
		{"middle_name", c.MiddleName},
		{"nickname", c.Nickname},
		{"preferred_username", c.Username},
		{"profile", c.Profile},
		{"picture", c.Picture},
		{"website", c.Website},
		{"gender", c.Gender},
		{"birthdate", c.Birthdate},
		{"zoneinfo", c.Zoneinfo},
		{"locale", c.Locale},
		{"phone_number", c.PhoneNumber},
	} {
		if err := putJSONStringClaim(out, f.k, f.v); err != nil {
			return err
		}
	}
	putJSONBoolClaim(out, "email_verified", c.EmailVerified)
	putJSONBoolClaim(out, "phone_number_verified", c.PhoneNumberVerified)
	if c.UpdatedAt != 0 {
		if _, taken := out["updated_at"]; !taken {
			out["updated_at"] = json.RawMessage(strconv.AppendInt(make([]byte, 0, 20), c.UpdatedAt, 10))
		}
	}
	if c.Address != nil {
		if _, taken := out["address"]; !taken {
			raw, err := json.Marshal(c.Address)
			if err != nil {
				return err
			}
			out["address"] = json.RawMessage(raw)
		}
	}
	return nil
}

// AppendUserinfoJSON encodes a standard userinfo JSON response (sub plus the
// released IdentityClaims) directly into dst without allocating a map[string]any
// or invoking reflection for the common string/bool/int fields.
func AppendUserinfoJSON(dst []byte, sub string, c IdentityClaims) ([]byte, error) {
	var err error
	dst = append(dst, `{"sub":`...)
	if dst, err = appendJSONString(dst, sub); err != nil {
		return nil, err
	}
	if dst, err = appendOptStr(dst, `"email":`, c.Email); err != nil {
		return nil, err
	}
	dst = appendOptBool(dst, `"email_verified":`, c.EmailVerified)
	for _, f := range []struct{ k, v string }{
		{`"name":`, c.Name},
		{`"given_name":`, c.GivenName},
		{`"family_name":`, c.FamilyName},
		{`"middle_name":`, c.MiddleName},
		{`"nickname":`, c.Nickname},
		{`"preferred_username":`, c.Username},
		{`"profile":`, c.Profile},
		{`"picture":`, c.Picture},
		{`"website":`, c.Website},
		{`"gender":`, c.Gender},
		{`"birthdate":`, c.Birthdate},
		{`"zoneinfo":`, c.Zoneinfo},
		{`"locale":`, c.Locale},
	} {
		if dst, err = appendOptStr(dst, f.k, f.v); err != nil {
			return nil, err
		}
	}
	if c.UpdatedAt != 0 {
		dst = append(dst, `,"updated_at":`...)
		dst = strconv.AppendInt(dst, c.UpdatedAt, 10)
	}
	if dst, err = appendOptStr(dst, `"phone_number":`, c.PhoneNumber); err != nil {
		return nil, err
	}
	dst = appendOptBool(dst, `"phone_number_verified":`, c.PhoneNumberVerified)
	if c.Address != nil {
		raw, err := json.Marshal(c.Address)
		if err != nil {
			return nil, err
		}
		dst = append(dst, `,"address":`...)
		dst = append(dst, raw...)
	}
	dst = append(dst, "}\n"...)
	return dst, nil
}

// IDTokenClaims is the OIDC ID token payload.
type IDTokenClaims struct {
	Issuer   string `json:"iss"`
	Subject  string `json:"sub"`
	Audience string `json:"aud"`
	Expiry   int64  `json:"exp"`
	IssuedAt int64  `json:"iat"`
	AuthTime int64  `json:"auth_time,omitempty"`

	// Echoed verbatim from the authorization request. Binding the ID token to the
	// nonce the client generated is what stops a token being replayed into a
	// different session.
	Nonce string `json:"nonce,omitempty"`

	// Authentication context. These are properties of the SESSION and must be
	// re-evaluated per authorization request, not frozen at first login --
	// otherwise an acr_values step-up requirement can be satisfied by a stale
	// session that never did the extra factor.
	ACR string   `json:"acr,omitempty"`
	AMR []string `json:"amr,omitempty"`

	// sid ties this token to a session so back-channel logout can address it.
	// Always emitted: a BFF cannot map a logout token to its own session without it.
	SessionID string `json:"sid,omitempty"`

	// azp is required when the audience has more than one value, and harmless
	// otherwise; emitting it always avoids a conditional that is easy to get wrong.
	AuthorizedParty string `json:"azp,omitempty"`

	// at_hash binds the ID token to the access token issued alongside it.
	AccessTokenHash string `json:"at_hash,omitempty"`
	// CodeHash binds the ID token to the authorization code issued beside it in
	// a hybrid response. Without it an ID token delivered through the front
	// channel can be paired with a code from a different authorization.
	CodeHash string `json:"c_hash,omitempty"`

	// The two claims CIBA push mode adds, both with URN names because they were
	// registered by that specification rather than by OpenID Core.
	//
	// CIBA Core 1.0 §10.3.1 requires the ID token in a push callback to bind
	// itself to the request and to every token delivered with it: the hash values
	// "bind the ID Token, the Access Token, and the auth_req_id". In poll and ping
	// the client asked for these tokens and knows which request they answer; in
	// push they arrive unsolicited at an endpoint, so the binding is the only
	// thing tying the payload to a request the client actually made.
	//
	// Emitted for push only. Adding them everywhere would be harmless and would
	// also mean an ID token from an ordinary flow carrying an auth_req_id that
	// never existed.
	BackchannelAuthReqID string `json:"urn:openid:params:jwt:claim:auth_req_id,omitempty"`
	// RefreshTokenHash is required "if a Refresh Token is issued" (§10.3.1).
	RefreshTokenHash string `json:"urn:openid:params:jwt:claim:rt_hash,omitempty"`

	// Actor, RFC 8693 section 4.1. Present when this session was started by an
	// administrator acting as the user.
	//
	// This is the claim that makes support access honest. Without it the token is
	// indistinguishable from one the user obtained themselves, so the audit trail
	// in the application -- the one where the damage would be done -- records the
	// USER as having taken the action, and they cannot prove otherwise. With it,
	// a relying party can refuse the request, label the record, or write its own
	// log entry naming the real actor, without having to trust our log.
	Actor *Actor `json:"act,omitempty"`

	// The person's standard claims, the same type userinfo answers with.
	IdentityClaims
	// Groups is authorization data, not identity: downstream software gates on
	// it. omitempty matters -- an empty array and an absent claim mean different
	// things to a relying party, and "absent" is the honest answer when the
	// client is not released groups at all.
	Groups []string `json:"groups,omitempty"`

	// Extra carries operator-defined claims from a claim mapper.
	//
	// Merged by MarshalJSON, which will NOT let one overwrite a field above.
	// See that method: the refusal is the whole reason this is a separate map
	// rather than the caller assembling one big object.
	Extra map[string]any `json:"-"`
}

// MarshalJSON emits the fixed claims, then any operator-defined ones that do
// not collide.
//
// # A mapped claim can only ever ADD
//
// The merge skips any key the struct already produced. So an operator-defined
// claim cannot replace `sub`, `iss`, `acr`, `amr`, `at_hash` or anything else
// above, and the guarantee holds here rather than depending on the database's
// CHECK constraint or on the mapper resolution filtering correctly.
//
// Three layers say the same thing, deliberately: the schema refuses a protocol
// claim name at configuration time, provider.MayContribute refuses one at merge
// time, and this refuses one at serialisation. A mapper that could set `sub`
// would let an organisation issue tokens impersonating any subject at every
// relying party trusting this issuer, so the property is worth stating in the
// one place that is impossible to route around -- the bytes that get signed.
func (c IDTokenClaims) MarshalJSON() ([]byte, error) {
	// A distinct type, so marshalling it does not re-enter this method.
	type fixed IDTokenClaims
	raw, err := json.Marshal(fixed(c))
	if err != nil {
		return nil, err
	}
	if len(c.Extra) == 0 {
		return raw, nil
	}

	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	for k, v := range c.Extra {
		if _, taken := out[k]; taken {
			// Silently skipped here rather than erroring: the caller has already
			// filtered, so reaching this means a layer above failed and the
			// right outcome is a correct token, not a refused sign-in.
			continue
		}
		out[k] = v
	}
	return json.Marshal(out)
}

// accessTokenFields is every claim name AccessTokenClaims defines, whether a
// given token carries it or not. An operator-defined claim may take none of
// them: a bearer token omits `cnf`, and a mapped or provider-contributed `cnf`
// would make it look bound to whoever reads it; an extra `gid` would tie it to
// somebody else's grant. All of them are protocol claims, unlike the ID token's
// optional profile claims, which a mapper may legitimately supply.
var accessTokenFields = jsonFieldNames(reflect.TypeOf(AccessTokenClaims{}))

func jsonFieldNames(t reflect.Type) map[string]bool {
	out := map[string]bool{}
	for i := 0; i < t.NumField(); i++ {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if name != "" && name != "-" {
			out[name] = true
		}
	}
	return out
}

// Signer mints tokens with a specific key.
type Signer struct {
	key keys.Key
}

// NewSigner binds a signer to one key. Algorithm comes from the key, never from
// a caller-supplied string and never from an inbound token's header -- that is
// the algorithm-confusion defence, applied at the point of construction.
func NewSigner(k keys.Key) *Signer { return &Signer{key: k} }

// KID is the key id this signer stamps into token headers.
func (s *Signer) KID() string { return s.key.KID() }

func (s *Signer) joseAlg() (jose.SignatureAlgorithm, error) {
	switch s.key.Algorithm() {
	case keys.RS256:
		return jose.RS256, nil
	case keys.RS384:
		return jose.RS384, nil
	case keys.RS512:
		return jose.RS512, nil
	case keys.ES256:
		return jose.ES256, nil
	case keys.ES384:
		return jose.ES384, nil
	case keys.ES512:
		return jose.ES512, nil
	case keys.EdDSA:
		return jose.EdDSA, nil
	case keys.PS256:
		return jose.PS256, nil
	case keys.PS384:
		return jose.PS384, nil
	case keys.PS512:
		return jose.PS512, nil
	default:
		return "", fmt.Errorf("unsupported signing algorithm %q", s.key.Algorithm())
	}
}

var payloadBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 512)
		return &b
	},
}

func appendJSONString(dst []byte, s string) ([]byte, error) {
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

func appendJSONStringSlice(dst []byte, ss []string) ([]byte, error) {
	if ss == nil {
		return append(dst, "null"...), nil
	}
	dst = append(dst, '[')
	for i, s := range ss {
		if i > 0 {
			dst = append(dst, ',')
		}
		var err error
		dst, err = appendJSONString(dst, s)
		if err != nil {
			return nil, err
		}
	}
	return append(dst, ']'), nil
}

func appendOptStr(dst []byte, key, val string) ([]byte, error) {
	if val == "" {
		return dst, nil
	}
	dst = append(dst, ',')
	dst = append(dst, key...)
	return appendJSONString(dst, val)
}

func appendOptBool(dst []byte, key string, val *bool) []byte {
	if val == nil {
		return dst
	}
	dst = append(dst, ',')
	dst = append(dst, key...)
	if *val {
		return append(dst, "true"...)
	}
	return append(dst, "false"...)
}

// appendAccessTokenJSON encodes standard AccessTokenClaims directly without
// reflection; claims with optional complex fields fall back to json.Marshal.
func appendAccessTokenJSON(dst []byte, c AccessTokenClaims) ([]byte, bool, error) {
	if c.Act != nil || c.Cnf != nil || len(c.AuthorizationDetails) > 0 || len(c.MayAct) > 0 || len(c.Extra) > 0 {
		return nil, false, nil
	}
	var err error
	dst = append(dst, `{"iss":`...)
	if dst, err = appendJSONString(dst, c.Issuer); err != nil {
		return nil, true, err
	}
	dst = append(dst, `,"sub":`...)
	if dst, err = appendJSONString(dst, c.Subject); err != nil {
		return nil, true, err
	}
	dst = append(dst, `,"aud":`...)
	if dst, err = appendJSONStringSlice(dst, c.Audience); err != nil {
		return nil, true, err
	}
	dst = append(dst, `,"exp":`...)
	dst = strconv.AppendInt(dst, c.Expiry, 10)
	dst = append(dst, `,"iat":`...)
	dst = strconv.AppendInt(dst, c.IssuedAt, 10)
	dst = append(dst, `,"jti":`...)
	if dst, err = appendJSONString(dst, c.JTI); err != nil {
		return nil, true, err
	}
	dst = append(dst, `,"client_id":`...)
	if dst, err = appendJSONString(dst, c.ClientID); err != nil {
		return nil, true, err
	}
	if dst, err = appendOptStr(dst, `"scope":`, c.Scope); err != nil {
		return nil, true, err
	}
	if dst, err = appendOptStr(dst, `"sid":`, c.SessionID); err != nil {
		return nil, true, err
	}
	if dst, err = appendOptStr(dst, `"acr":`, c.ACR); err != nil {
		return nil, true, err
	}
	if c.AuthTime != 0 {
		dst = append(dst, `,"auth_time":`...)
		dst = strconv.AppendInt(dst, c.AuthTime, 10)
	}
	if dst, err = appendOptStr(dst, `"gid":`, c.GrantID); err != nil {
		return nil, true, err
	}
	dst = append(dst, '}')
	return dst, true, nil
}

// appendIDTokenJSON encodes standard IDTokenClaims directly without reflection;
// claims with optional complex fields fall back to json.Marshal.
func appendIDTokenJSON(dst []byte, c IDTokenClaims) ([]byte, bool, error) {
	if c.CodeHash != "" || c.BackchannelAuthReqID != "" || c.RefreshTokenHash != "" ||
		c.Actor != nil || c.Address != nil || len(c.Groups) > 0 || len(c.Extra) > 0 {
		return nil, false, nil
	}
	var err error
	dst = append(dst, `{"iss":`...)
	if dst, err = appendJSONString(dst, c.Issuer); err != nil {
		return nil, true, err
	}
	dst = append(dst, `,"sub":`...)
	if dst, err = appendJSONString(dst, c.Subject); err != nil {
		return nil, true, err
	}
	dst = append(dst, `,"aud":`...)
	if dst, err = appendJSONString(dst, c.Audience); err != nil {
		return nil, true, err
	}
	dst = append(dst, `,"exp":`...)
	dst = strconv.AppendInt(dst, c.Expiry, 10)
	dst = append(dst, `,"iat":`...)
	dst = strconv.AppendInt(dst, c.IssuedAt, 10)
	if c.AuthTime != 0 {
		dst = append(dst, `,"auth_time":`...)
		dst = strconv.AppendInt(dst, c.AuthTime, 10)
	}
	if dst, err = appendOptStr(dst, `"nonce":`, c.Nonce); err != nil {
		return nil, true, err
	}
	if dst, err = appendOptStr(dst, `"acr":`, c.ACR); err != nil {
		return nil, true, err
	}
	if len(c.AMR) > 0 {
		dst = append(dst, `,"amr":`...)
		if dst, err = appendJSONStringSlice(dst, c.AMR); err != nil {
			return nil, true, err
		}
	}
	if dst, err = appendOptStr(dst, `"sid":`, c.SessionID); err != nil {
		return nil, true, err
	}
	if dst, err = appendOptStr(dst, `"azp":`, c.AuthorizedParty); err != nil {
		return nil, true, err
	}
	if dst, err = appendOptStr(dst, `"at_hash":`, c.AccessTokenHash); err != nil {
		return nil, true, err
	}
	if dst, err = appendOptStr(dst, `"email":`, c.Email); err != nil {
		return nil, true, err
	}
	dst = appendOptBool(dst, `"email_verified":`, c.EmailVerified)
	for _, f := range []struct{ k, v string }{
		{`"name":`, c.Name},
		{`"given_name":`, c.GivenName},
		{`"family_name":`, c.FamilyName},
		{`"middle_name":`, c.MiddleName},
		{`"nickname":`, c.Nickname},
		{`"preferred_username":`, c.Username},
		{`"profile":`, c.Profile},
		{`"picture":`, c.Picture},
		{`"website":`, c.Website},
		{`"gender":`, c.Gender},
		{`"birthdate":`, c.Birthdate},
		{`"zoneinfo":`, c.Zoneinfo},
		{`"locale":`, c.Locale},
	} {
		if dst, err = appendOptStr(dst, f.k, f.v); err != nil {
			return nil, true, err
		}
	}
	if c.UpdatedAt != 0 {
		dst = append(dst, `,"updated_at":`...)
		dst = strconv.AppendInt(dst, c.UpdatedAt, 10)
	}
	if dst, err = appendOptStr(dst, `"phone_number":`, c.PhoneNumber); err != nil {
		return nil, true, err
	}
	dst = appendOptBool(dst, `"phone_number_verified":`, c.PhoneNumberVerified)
	dst = append(dst, '}')
	return dst, true, nil
}

// SignIDToken mints a signed ID token.
func (s *Signer) SignIDToken(c IDTokenClaims) (string, error) {
	if c.Issuer == "" || c.Subject == "" || c.Audience == "" {
		return "", fmt.Errorf("iss, sub and aud are all required")
	}
	if c.Expiry == 0 || c.IssuedAt == 0 {
		return "", fmt.Errorf("exp and iat are required")
	}
	bp := payloadBufPool.Get().(*[]byte)
	buf := (*bp)[:0]
	defer func() {
		if cap(buf) <= 16384 {
			*bp = buf[:0]
			payloadBufPool.Put(bp)
		}
	}()
	if fast, ok, err := appendIDTokenJSON(buf, c); ok {
		if err != nil {
			return "", err
		}
		buf = fast
		return s.sign(buf, TypIDToken)
	}
	payload, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	return s.sign(payload, TypIDToken)
}

// SignJSON mints an arbitrary signed payload with an explicit `typ`. Used for
// access tokens and logout tokens, which share the signing path but must never
// share a type.
// SignRaw signs an already-marshalled payload with an explicit typ.
//
// SignJSON marshals for you, which is right for a claims struct. A credential's
// payload is built as a map and must be signed byte-for-byte as constructed --
// re-marshalling it could reorder members, and the SD-JWT digests were computed
// over the bytes.
func (s *Signer) SignRaw(payload []byte, typ string) (string, error) {
	return s.sign(payload, typ)
}

func (s *Signer) SignJSON(payload any, typ string) (string, error) {
	switch v := payload.(type) {
	case AccessTokenClaims:
		bp := payloadBufPool.Get().(*[]byte)
		buf := (*bp)[:0]
		defer func() {
			if cap(buf) <= 16384 {
				*bp = buf[:0]
				payloadBufPool.Put(bp)
			}
		}()
		if fast, ok, err := appendAccessTokenJSON(buf, v); ok {
			if err != nil {
				return "", err
			}
			buf = fast
			return s.sign(buf, typ)
		}
	case *AccessTokenClaims:
		if v != nil {
			bp := payloadBufPool.Get().(*[]byte)
			buf := (*bp)[:0]
			defer func() {
				if cap(buf) <= 16384 {
					*bp = buf[:0]
					payloadBufPool.Put(bp)
				}
			}()
			if fast, ok, err := appendAccessTokenJSON(buf, *v); ok {
				if err != nil {
					return "", err
				}
				buf = fast
				return s.sign(buf, typ)
			}
		}
	case IDTokenClaims:
		bp := payloadBufPool.Get().(*[]byte)
		buf := (*bp)[:0]
		defer func() {
			if cap(buf) <= 16384 {
				*bp = buf[:0]
				payloadBufPool.Put(bp)
			}
		}()
		if fast, ok, err := appendIDTokenJSON(buf, v); ok {
			if err != nil {
				return "", err
			}
			buf = fast
			return s.sign(buf, typ)
		}
	case *IDTokenClaims:
		if v != nil {
			bp := payloadBufPool.Get().(*[]byte)
			buf := (*bp)[:0]
			defer func() {
				if cap(buf) <= 16384 {
					*bp = buf[:0]
					payloadBufPool.Put(bp)
				}
			}()
			if fast, ok, err := appendIDTokenJSON(buf, *v); ok {
				if err != nil {
					return "", err
				}
				buf = fast
				return s.sign(buf, typ)
			}
		}
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return s.sign(b, typ)
}

func (s *Signer) sign(payload []byte, typ string) (string, error) {
	alg, err := s.joseAlg()
	if err != nil {
		return "", err
	}
	opts := (&jose.SignerOptions{}).
		WithType(jose.ContentType(typ)).
		WithHeader(jose.HeaderKey("kid"), s.key.KID())

	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: joseKey(s.key.Signer())}, opts)
	if err != nil {
		return "", fmt.Errorf("building signer: %w", err)
	}
	obj, err := sig.Sign(payload)
	if err != nil {
		return "", fmt.Errorf("signing: %w", err)
	}
	return obj.CompactSerialize()
}

// joseKey is what the JOSE library signs with. It takes the three private key
// types it knows, or an OpaqueSigner, and refuses any other crypto.Signer as an
// unsupported key type, which is what a key held in a module is (keys/backend.go).
// That one is adapted; the others go as they always have.
func joseKey(signer crypto.Signer) any {
	switch signer.(type) {
	case *ecdsa.PrivateKey, *rsa.PrivateKey, ed25519.PrivateKey:
		return signer
	}
	return cryptosigner.Opaque(hashLongSalt{signer})
}

// hashLongSalt signs PS256 with a salt as long as the hash, as the library does
// for a key it holds itself (go-jose v4.1.4 asymmetric.go:294). Its adapter asks
// any other signer for rsa.PSSSaltLengthAuto (cryptosigner.go, SignPayload),
// which a PKCS#11 module cannot be given and crypto11 refuses (rsa.go, signPSS),
// and which would make a module's PS256 signature unlike this server's own.
type hashLongSalt struct{ crypto.Signer }

func (s hashLongSalt) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if pss, ok := opts.(*rsa.PSSOptions); ok && pss.SaltLength == rsa.PSSSaltLengthAuto {
		opts = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: pss.Hash}
	}
	return s.Signer.Sign(rand, digest, opts)
}

// CHash computes the c_hash claim: the same construction as at_hash, over the
// authorization code.
//
// It is what makes a hybrid response safe to hand to a browser. The ID token
// arrives through the front channel where anyone in the redirect's path can
// substitute one; c_hash ties it to the specific code that came with it, so a
// swapped ID token no longer matches the code the client is about to exchange.
func CHash(alg keys.Algorithm, code string) (string, error) {
	return AtHash(alg, code)
}

// AtHash computes the at_hash claim: the base64url of the left-most half of the
// hash of the ASCII access token, using the hash paired with the signing
// algorithm (SHA-256 for ES256, RS256 and PS256, SHA-384 and SHA-512 for theirs).
//
// Getting the "left-most half" wrong is the classic at_hash bug: it is half the
// HASH, not half the token, and it is the raw bytes that are halved, not the
// base64 text.
// RtHash computes CIBA Core 1.0 §10.3.1's rt_hash over a refresh token.
//
// The same construction as at_hash -- left half of the digest, base64url -- which
// is what §10.3.1 means by "the hash value of [the Refresh Token]". Delegated
// rather than repeated: two implementations of one hash is one that eventually
// hashes the whole digest instead of half of it, and the failure is a claim every
// conforming client rejects for a reason nobody can see.
func RtHash(alg keys.Algorithm, refreshToken string) (string, error) {
	return AtHash(alg, refreshToken)
}

func AtHash(alg keys.Algorithm, accessToken string) (string, error) {
	var h crypto.Hash
	switch alg {
	case keys.RS256, keys.ES256, keys.PS256:
		h = crypto.SHA256
	case keys.RS384, keys.ES384, keys.PS384:
		h = crypto.SHA384
	case keys.RS512, keys.ES512, keys.PS512:
		h = crypto.SHA512
	case keys.EdDSA:
		// Ed25519 has no paired hash in the JOSE registry, so at_hash is omitted
		// rather than guessed.
		return "", nil
	default:
		return "", fmt.Errorf("no at_hash defined for %s", alg)
	}
	d := h.New()
	d.Write([]byte(accessToken))
	sum := d.Sum(nil)
	return base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2]), nil
}

// AccessTokenClaims is the RFC 9068 JWT access token payload.
// Confirmation carries the DPoP key thumbprint (RFC 9449 §6.1).
// Confirmation is the RFC 7800 `cnf` claim: what a bearer of this token must
// also prove possession of.
//
// Exactly one member is set. `jkt` is DPoP's key thumbprint (RFC 9449); `x5t#S256`
// is mutual-TLS's certificate thumbprint (RFC 8705). Both omitempty, so a token
// with no binding carries no cnf at all rather than an empty object -- a
// resource server checking for the claim's presence must not be told "yes, and
// it is blank".
type Confirmation struct {
	JKT     string `json:"jkt,omitempty"`
	X5TS256 string `json:"x5t#S256,omitempty"`
}

type AccessTokenClaims struct {
	Issuer  string `json:"iss"`
	Subject string `json:"sub"`
	// Pairwise is what Subject said on the wire when it stood for a person to one
	// sector. The engine verifies a token and reads Subject back to the person, so
	// everything inside it sees one id, and what it hands back says Presented.
	Pairwise string   `json:"-"`
	Audience []string `json:"aud"`
	Expiry   int64    `json:"exp"`
	IssuedAt int64    `json:"iat"`
	// jti is required by RFC 9068 and is what makes replay detection possible.
	JTI       string `json:"jti"`
	ClientID  string `json:"client_id"`
	Scope     string `json:"scope,omitempty"`
	SessionID string `json:"sid,omitempty"`

	// ACR and AuthTime say how and when the person signed in, so a resource server
	// can ask for more itself. Absent on a token with no session behind it.
	ACR      string `json:"acr,omitempty"`
	AuthTime int64  `json:"auth_time,omitempty"`

	// Act is the RFC 8693 §4.1 actor claim: WHO is acting on the subject's
	// behalf. It nests, so a chain of delegation stays visible rather than
	// collapsing into "somebody did this".
	//
	// This is what makes delegated access auditable instead of merely permitted.
	// Without it, a token obtained by exchange is indistinguishable from one the
	// subject requested themselves, and an investigation cannot answer the only
	// question that matters: who actually did this, on whose behalf.
	Act *Actor `json:"act,omitempty"`

	// Cnf is the RFC 7800 confirmation claim. When present the token is
	// SENDER-CONSTRAINED: holding it is not enough, and a resource server must
	// also see a DPoP proof from the key named here. omitempty matters -- an
	// absent cnf means an ordinary bearer token, and emitting an empty one would
	// make every token look constrained while constraining nothing.
	Cnf *Confirmation `json:"cnf,omitempty"`

	// AuthorizationDetails is the RFC 9396 §9.1 claim.
	//
	// §9 is a MUST and it is about the RESOURCE SERVER, not the client:
	//
	//	"In order to enable the RS to enforce the authorization details as
	//	approved in the authorization process, the AS MUST make this data
	//	available to the RS."
	//
	// §7 already returns the granted details to the client in the token
	// response, and it is easy to think that discharges the requirement. It does
	// not. The client is the party being CONSTRAINED; the resource server is the
	// party that has to do the constraining, and it never sees the token
	// response. Without this claim an RS has only `scope` to go on -- which is
	// precisely the coarse grant RAR exists to replace. A detail saying "move
	// EUR 123.50 to this IBAN" would be enforced as "may initiate payments".
	//
	// Typed as json.RawMessage rather than a concrete struct because §2.2 says
	// the allowable values "are determined by the API being protected": this
	// server carries the structure it validated and does not re-encode it.
	AuthorizationDetails json.RawMessage `json:"authorization_details,omitempty"`

	// GrantID names the refresh token family this token was minted from, when
	// there is one.
	//
	// RFC 7009 §2.1: "If the particular token is a refresh token and the
	// authorization server supports the revocation of access tokens, then the
	// authorization server SHOULD also invalidate all access tokens based on the
	// same authorization grant."
	//
	// Revocation is otherwise per-jti, and an access token minted from a grant
	// carries no trace of that grant -- so revoking the refresh token left its
	// access tokens working until they expired. A client that revokes and is
	// answered 200 reasonably believes access has stopped; §2 even instructs
	// clients not to use the token afterwards, which only means anything if the
	// server actually stopped it.
	//
	// Absent when the grant has no refresh token: there is then nothing to
	// revoke that this could cascade from, and emitting an empty one would put a
	// meaningless claim in every token this server issues.
	GrantID string `json:"gid,omitempty"`

	// MayAct is RFC 8693 §4.4's authorized-actor claim.
	//
	//	"The "may_act" claim makes a statement that one party is authorized to
	//	become the actor and act on behalf of another party... [it] can be used
	//	by the authorization server to determine whether the client (or party
	//	identified in the "actor_token") is authorized to engage in the requested
	//	delegation or impersonation."
	//
	// Kept as a raw map because §4.4 does not fix the member set: "the
	// combination of the two claims "iss" and "sub" are sometimes necessary to
	// uniquely identify an authorized actor, while the "email" claim might be
	// used to provide additional useful information". A struct would silently
	// drop members it did not know, and dropping a constraint is the one failure
	// this claim cannot tolerate.
	//
	// It was previously not modelled at all, so a subject token carrying it was
	// parsed and the claim discarded. See oauth.CheckMayAct.
	MayAct map[string]any `json:"may_act,omitempty"`

	// Extra carries operator-defined claims from a claim mapper.
	//
	// Same rule as the ID token's: MarshalJSON below will not let one overwrite
	// a field above. It matters more here, because an access token is presented
	// to resource servers the user never saw a consent screen for -- so a
	// mapped claim that could rewrite `scope` or `cnf` would be granting itself
	// access at systems this deployment does not operate.
	Extra map[string]any `json:"-"`
}

// Presented is the subject as the token's client knows it, for anything said back
// to the outside about a token: Subject once the engine has read it back.
func (c AccessTokenClaims) Presented() string {
	if c.Pairwise != "" {
		return c.Pairwise
	}
	return c.Subject
}

// MarshalJSON emits the fixed claims, then any operator-defined ones that do
// not collide. See IDTokenClaims.MarshalJSON; the rule and the reasoning are
// identical, and both exist so the guarantee lives in the bytes that get signed
// rather than only in the layers above.
func (c AccessTokenClaims) MarshalJSON() ([]byte, error) {
	type fixed AccessTokenClaims
	raw, err := json.Marshal(fixed(c))
	if err != nil {
		return nil, err
	}
	if len(c.Extra) == 0 {
		return raw, nil
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	for k, v := range c.Extra {
		if _, taken := out[k]; taken || accessTokenFields[k] {
			continue
		}
		out[k] = v
	}
	return json.Marshal(out)
}

// Actor identifies a party acting for someone else. Nested, so A-acting-for-B
// -acting-for-C is representable -- which is exactly the shape an AI agent
// operating under a user's authority takes.
type Actor struct {
	Subject string `json:"sub"`
	Act     *Actor `json:"act,omitempty"`
}

// MaxActorDepth is how many parties a delegation chain may name. Each exchange adds
// one, and two clients exchanging a token back and forth would otherwise grow it until
// it no longer fits in a header, signing more every time.
const MaxActorDepth = 8

// Depth is how many parties the chain names; none is 0.
func (a *Actor) Depth() int {
	n := 0
	for ; a != nil; a = a.Act {
		n++
	}
	return n
}

// Lifetime bounds. Short access tokens are how revocation stays bounded without
// forcing introspection on every request -- see ADR-007.
const (
	DefaultAccessTokenTTL = 5 * time.Minute
	DefaultIDTokenTTL     = 5 * time.Minute
	MaxAccessTokenTTL     = 1 * time.Hour
)
