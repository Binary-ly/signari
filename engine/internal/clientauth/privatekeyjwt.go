// Package clientauth verifies how a client proves who it is at the token
// endpoint.
//
// # private_key_jwt
//
// The client signs a short-lived assertion with a key we hold only the public
// half of. The private half never crosses the network, so our database leaking
// discloses nothing that authenticates as that client -- unlike a secret hash,
// which can be attacked offline, or the plaintext some products still store.
//
// # What the assertion must prove, and what goes wrong without each check
//
//	iss == sub == client_id   otherwise a client asserts on behalf of another
//	aud is US                 otherwise an assertion made for a DIFFERENT
//	                          authorization server can be replayed here --
//	                          the audience is the ONLY thing stopping a
//	                          client's assertion to one AS being reused at
//	                          another, and it is the check most often skipped
//	exp present and short     otherwise the assertion is a bearer credential
//	                          with no expiry, which is a client secret again
//	jti unique                otherwise a captured assertion is replayable
//	                          within its lifetime
//	signature by a registered key   otherwise anybody may sign one
//	asymmetric alg            otherwise the client's own secret verifies it,
//	                          which is client_secret_jwt wearing this name
package clientauth

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// AssertionType is the fixed value RFC 7523 requires.
const AssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// MaxAssertionLifetime bounds how long an assertion may claim to be valid.
//
// The client mints one per request and holds the key, so there is no legitimate
// reason for a long one. An assertion valid for a day is a bearer credential
// valid for a day -- which is the shared secret this mechanism exists to remove.
const MaxAssertionLifetime = 5 * time.Minute

const MaxClockSkew = 10 * time.Second

// maxAssertionBytes bounds the parameter before any parsing.
const maxAssertionBytes = 16 << 10

// allowedAlgs is asymmetric only.
//
// A symmetric algorithm here would be verified with a key both sides hold --
// which is client_secret_jwt, a different mechanism with different properties.
// Accepting it under this name means a client configured for private_key_jwt
// could be authenticated by something an attacker who read our database can
// forge.
var allowedAlgs = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512,
	jose.PS256, jose.PS384, jose.PS512,
	jose.ES256, jose.ES384, jose.ES512,
	jose.EdDSA,
}

// MinRSABits and MinECBits are the key-strength floor.
//
// FAPI 2.0 Security Profile (Final, 22 February 2025) §5.4.1:
//
//	"RSA keys shall have a minimum length of 2048 bits."
//	"Elliptic curve keys shall have a minimum length of 224 bits."
//
// Nothing enforced this. A client could register a 1024-bit RSA public key and
// authenticate with it indefinitely -- an assertion signed by a key that has been
// below every recognised floor since NIST withdrew 1024-bit RSA in 2013, and that
// a well-resourced attacker can factor.
//
// The client is the party harmed, which is exactly why the authorization server
// has to be the one checking: the client that registers a weak key is the client
// least likely to notice. The same floor is already enforced on SAML encryption
// certificates in internal/saml/encrypt.go, so this was an inconsistency inside
// one codebase rather than a considered position.
const (
	MinRSABits = 2048
	MinECBits  = 224
)

// keyStrength reports why a key is too weak, or nil.
//
// Checked against the key that ACTUALLY verified rather than by filtering the
// registered set up front. A client with one strong key and one legacy weak key
// keeps working on the strong one; a client that signed with the weak one gets an
// error naming the key and the bit length, instead of the "no registered key
// verified it" message that sends an integrator looking at the wrong thing.
func keyStrength(k *jose.JSONWebKey) error {
	switch pub := k.Key.(type) {
	case *rsa.PublicKey:
		if n := pub.N.BitLen(); n < MinRSABits {
			return fmt.Errorf("the assertion was signed by a %d-bit RSA key; the "+
				"minimum is %d (FAPI 2.0 §5.4.1, and NIST withdrew 1024-bit RSA "+
				"in 2013)", n, MinRSABits)
		}
	case *ecdsa.PublicKey:
		if pub.Curve == nil {
			return fmt.Errorf("the assertion was signed by an EC key with no curve")
		}
		if n := pub.Curve.Params().BitSize; n < MinECBits {
			return fmt.Errorf("the assertion was signed by a %d-bit EC key; the "+
				"minimum is %d (FAPI 2.0 §5.4.1)", n, MinECBits)
		}
	}
	// Ed25519 has one size and it is fine. An unknown key type never reaches
	// here: jose.ParseSigned pins the algorithms, and a key that matches none of
	// them cannot have produced the signature we just verified.
	return nil
}

// Assertion is a verified client assertion.
type Assertion struct {
	ClientID string
	JTI      string
	Expiry   time.Time
	// Algorithm is what signed it. Audience is `aud` when it is one string and
	// empty when it is a list, for a profile that accepts only the string.
	Algorithm string
	Audience  string
}

type assertionClaims struct {
	Issuer    string          `json:"iss"`
	Subject   string          `json:"sub"`
	Audience  json.RawMessage `json:"aud"`
	Expiry    int64           `json:"exp"`
	IssuedAt  int64           `json:"iat"`
	NotBefore int64           `json:"nbf"`
	JTI       string          `json:"jti"`
}

// VerifyPrivateKeyJWT checks a client assertion.
//
// clientID is what the request claims; jwksJSON is the client's registered
// public key set. audiences is every value we accept in `aud` -- the issuer and
// the token endpoint URL, because implementations legitimately differ about
// which to use and rejecting one breaks real clients.
func VerifyPrivateKeyJWT(assertion, clientID, jwksJSON string, audiences []string, now time.Time) (*Assertion, error) {
	if assertion == "" {
		return nil, fmt.Errorf("no client assertion")
	}
	if len(assertion) > maxAssertionBytes {
		return nil, fmt.Errorf("the client assertion is %d bytes, over the limit", len(assertion))
	}
	if strings.TrimSpace(jwksJSON) == "" {
		return nil, fmt.Errorf("this client has no registered keys, so a signed " +
			"assertion cannot be verified")
	}

	var jwks jose.JSONWebKeySet
	if err := json.Unmarshal([]byte(jwksJSON), &jwks); err != nil {
		return nil, fmt.Errorf("the client's registered key set did not parse: %w", err)
	}
	if len(jwks.Keys) == 0 {
		return nil, fmt.Errorf("the client's registered key set is empty")
	}

	tok, err := jose.ParseSignedCompact(assertion, allowedAlgs)
	if err != nil {
		return nil, fmt.Errorf("the client assertion did not parse: %w", err)
	}

	// Verified against the REGISTERED keys, never against a key carried in the
	// assertion's own header. A `jwk` header here would let the assertion name
	// the key that verifies it, which authenticates nobody.
	var payload []byte
	var verifiedBy *jose.JSONWebKey
	var lastErr error
	for _, k := range jwks.Keys {
		if !k.IsPublic() {
			// A private key in a client's registered set is a configuration
			// error serious enough to refuse: it means somebody pasted the wrong
			// half, and it is now in our database.
			return nil, fmt.Errorf("the client's registered key set contains private " +
				"key material; register the PUBLIC keys only")
		}
		if k.Use == "enc" {
			continue
		}
		if p, verr := tok.Verify(k); verr == nil {
			payload = p
			key := k
			verifiedBy = &key
			break
		} else {
			lastErr = verr
		}
	}
	if payload == nil {
		return nil, fmt.Errorf("the client assertion was not signed by any registered key: %w", lastErr)
	}
	// The key verified the signature. Whether it was strong enough to mean
	// anything is a separate question, and it is asked after rather than before
	// so the answer can name the key the client actually used.
	if err := keyStrength(verifiedBy); err != nil {
		return nil, err
	}

	var c assertionClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, fmt.Errorf("the client assertion claims did not parse: %w", err)
	}

	// iss and sub must both be the client. RFC 7523 §3: for client
	// authentication they are the client id, and accepting a mismatch lets one
	// client present an assertion asserting another's identity.
	if c.Issuer != clientID || c.Subject != clientID {
		return nil, fmt.Errorf("the assertion's iss/sub (%q/%q) do not both match the "+
			"client id %q", c.Issuer, c.Subject, clientID)
	}

	// THE audience check. Without it, an assertion this client made for a
	// different authorization server can be replayed here -- and clients
	// legitimately talk to several. It is the check most often skipped, because
	// everything works without it right up until it matters.
	if !audienceMatches(c.Audience, audiences) {
		return nil, fmt.Errorf("the assertion's audience is not this server; it was "+
			"made for somebody else (accepted: %s)", strings.Join(audiences, ", "))
	}

	if c.JTI == "" {
		return nil, fmt.Errorf("the assertion has no jti, so a replay could not be detected")
	}
	// Not the only thing standing: with exp absent, time.Unix(0, 0) is 1970 and
	// the expiry check below refuses it anyway. This exists so the refusal names
	// the real fault -- "the assertion expired at 1970-01-01" sends an integrator
	// to look at their clock instead of at the claim they never set.
	if c.Expiry == 0 {
		return nil, fmt.Errorf("the assertion has no exp, so it would never expire")
	}
	exp := time.Unix(c.Expiry, 0)
	if now.After(exp) {
		return nil, fmt.Errorf("the assertion expired at %s", exp.UTC().Format(time.RFC3339))
	}
	if exp.Sub(now) > MaxAssertionLifetime {
		// A long-lived assertion is a bearer credential, which is the thing this
		// mechanism replaces. Refused rather than trimmed, because trimming would
		// accept a credential the client believes is still valid.
		return nil, fmt.Errorf("the assertion is valid for %s, over the %s limit",
			exp.Sub(now).Round(time.Second), MaxAssertionLifetime)
	}
	if c.NotBefore != 0 && time.Unix(c.NotBefore, 0).After(now.Add(MaxClockSkew)) {
		return nil, fmt.Errorf("the assertion is not valid until %s, more than %s from now",
			time.Unix(c.NotBefore, 0).UTC().Format(time.RFC3339), MaxClockSkew)
	}

	// iat was parsed into the claims and never read -- a field that looked
	// validated and was not. An assertion issued an hour in the future was
	// accepted, because the only bound on time was MaxAssertionLifetime, which
	// measures `exp` against now and says nothing about where the window sits.
	//
	// Future-dating does not lengthen the window; it MOVES it. Combined with a
	// replay cache that forgets a jti once its assertion has expired, an
	// assertion whose window has not opened yet is a credential the server has
	// agreed to honour later, which is not what anybody reviewing this thought
	// they were agreeing to.
	if c.IssuedAt != 0 {
		iat := time.Unix(c.IssuedAt, 0)
		if iat.After(now.Add(MaxClockSkew)) {
			return nil, fmt.Errorf("the assertion says it was issued at %s, which is in "+
				"the future by more than %s", iat.UTC().Format(time.RFC3339), MaxClockSkew)
		}
		// And the other end. MaxAssertionLifetime is meant to stop an assertion
		// being a long-lived bearer credential, and it only measures forwards --
		// so one minted an hour ago with `exp` two minutes out slipped past it,
		// having been usable for that whole hour.
		if now.Sub(iat) > MaxAssertionLifetime {
			return nil, fmt.Errorf("the assertion was issued %s ago, over the %s limit; "+
				"a client mints one per request and holds the key, so there is no "+
				"reason for an old one",
				now.Sub(iat).Round(time.Second), MaxAssertionLifetime)
		}
	}

	var audience string
	if json.Unmarshal(c.Audience, &audience) != nil {
		audience = ""
	}
	return &Assertion{ClientID: clientID, JTI: c.JTI, Expiry: exp,
		Algorithm: tok.Signatures[0].Header.Algorithm, Audience: audience}, nil
}

// audienceMatches accepts a string or an array, and requires an exact match.
func audienceMatches(raw json.RawMessage, accepted []string) bool {
	if len(raw) == 0 {
		return false
	}
	ok := func(v string) bool {
		for _, a := range accepted {
			if v == a {
				return true
			}
		}
		return false
	}
	var one string
	if err := json.Unmarshal(raw, &one); err == nil {
		return ok(one)
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err == nil {
		for _, v := range many {
			if ok(v) {
				return true
			}
		}
	}
	return false
}
