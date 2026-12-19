package clientauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

func signObject(t *testing.T, key *ecdsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	object, err := signer.Sign(raw)
	if err != nil {
		t.Fatal(err)
	}
	out, err := object.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// §4: a string stays one, a number is a number, and what is structured stays JSON, as
// `claims` and `authorization_details` are read as, but for `resource`, which repeats.
// The JWT's own claims are not parameters, or `exp` would reach the sign-in as one.
// A key marked for encryption is not a key the client signs with, whatever it signed.
func TestAKeyMarkedForEncryptionVerifiesNothing(t *testing.T) {
	k := newKey(t, "k1")
	k.pub.Use, k.pub.Algorithm = "enc", ""
	if _, err := VerifyPrivateKeyJWT(k.sign(t, goodClaims()), testClientID, k.jwks(t), testAudiences, time.Now()); err == nil {
		t.Error("an assertion verified against a key marked for encryption")
	}
	now := time.Now()
	object := signObject(t, k.priv, map[string]any{"iss": "app", "aud": "https://id.test", "client_id": "app",
		"exp": now.Add(time.Minute).Unix(), "scope": "openid"})
	if _, err := VerifyRequestObject(object, "app", k.jwks(t), []string{"https://id.test"}, now, RequestObjectRules{}); err == nil {
		t.Error("a request object verified against a key marked for encryption")
	}
}

// FAPI 2.0 Message Signing §5.3.1, on top of what every request object is held to.
func TestAProfileAddsToWhatARequestObjectIsHeldTo(t *testing.T) {
	k := newKey(t, "k1")
	now := time.Now()
	claims := func(extra map[string]any) map[string]any {
		out := map[string]any{"iss": "app", "aud": "https://id.test", "client_id": "app", "scope": "openid",
			"nbf": now.Unix(), "exp": now.Add(10 * time.Minute).Unix()}
		for name, value := range extra {
			if value == nil {
				delete(out, name)
				continue
			}
			out[name] = value
		}
		return out
	}
	verify := func(rules RequestObjectRules, extra map[string]any) error {
		t.Helper()
		_, err := VerifyRequestObject(signObject(t, k.priv, claims(extra)), "app", k.jwks(t),
			[]string{"https://id.test"}, now, rules)
		return err
	}
	strict := RequestObjectRules{Dated: true, Algorithms: []string{"ES256"}}
	if err := verify(strict, nil); err != nil {
		t.Fatalf("what the rules ask for: %v", err)
	}
	for name, tc := range map[string]struct {
		rules RequestObjectRules
		extra map[string]any
		says  string
	}{
		"no nbf":           {strict, map[string]any{"nbf": nil}, "both nbf and exp"},
		"no exp":           {strict, map[string]any{"exp": nil}, "both nbf and exp"},
		"nbf long ago":     {strict, map[string]any{"nbf": now.Add(-61 * time.Minute).Unix()}, "over the"},
		"the wrong signer": {RequestObjectRules{Algorithms: []string{"PS256"}}, nil, "signed with ES256"},
	} {
		if err := verify(tc.rules, tc.extra); err == nil || !strings.Contains(err.Error(), tc.says) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// None of which anybody else is held to.
	if err := verify(RequestObjectRules{}, map[string]any{"nbf": nil, "exp": nil}); err != nil {
		t.Errorf("no profile: %v", err)
	}
}

// RFC 9101 §6.3 and §10.2: a request object is the client's, for this server, and
// current. Each claim below is the one thing wrong with an otherwise good object.
func TestARequestObjectIsTheClientsForThisServerAndCurrent(t *testing.T) {
	k := newKey(t, "k1")
	now := time.Unix(1_800_000_000, 0)
	limit := int64(MaxRequestObjectLifetime / time.Second)
	verify := func(extra map[string]any) error {
		t.Helper()
		claims := map[string]any{"iss": "app", "aud": "https://id.test", "client_id": "app", "scope": "openid",
			"nbf": now.Unix(), "exp": now.Add(time.Minute).Unix()}
		for name, value := range extra {
			if value == nil {
				delete(claims, name)
				continue
			}
			claims[name] = value
		}
		_, err := VerifyRequestObject(signObject(t, k.priv, claims), "app", k.jwks(t),
			[]string{"https://id.test"}, now, RequestObjectRules{})
		return err
	}
	for name, extra := range map[string]map[string]any{
		"as it is":                           nil,
		"for this server among others":       {"aud": []string{"https://other.test", "https://id.test"}},
		"good for exactly the limit":         {"exp": now.Unix() + limit},
		"expiring this second":               {"exp": now.Unix()},
		"no nbf, good for exactly the limit": {"nbf": nil, "exp": now.Unix() + limit},
	} {
		if err := verify(extra); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, tc := range map[string]struct {
		extra map[string]any
		says  string
	}{
		"for another server":         {map[string]any{"aud": "https://other.test"}, "audience"},
		"for other servers":          {map[string]any{"aud": []string{"https://other.test"}}, "audience"},
		"with no audience":           {map[string]any{"aud": nil}, "audience"},
		"another client's":           {map[string]any{"client_id": "other"}, "client_id"},
		"issued by another client":   {map[string]any{"iss": "other"}, "iss"},
		"expired":                    {map[string]any{"exp": now.Unix() - 1}, "expired"},
		"good for a second too long": {map[string]any{"exp": now.Unix() + limit + 1}, "over the"},
		"not valid yet":              {map[string]any{"nbf": now.Add(MaxClockSkew).Unix() + 1}, "not valid until"},
		"carrying a request":         {map[string]any{"request": "x"}, "may not contain request"},
		"carrying a request_uri":     {map[string]any{"request_uri": "x"}, "may not contain request_uri"},
	} {
		if err := verify(tc.extra); err == nil || !strings.Contains(err.Error(), tc.says) {
			t.Errorf("%s: %v, want an error saying %q", name, err, tc.says)
		}
	}
	// The size limit is the largest allowed.
	if _, err := VerifyRequestObject(strings.Repeat("x", maxRequestObjectBytes), "app", k.jwks(t), nil, now, RequestObjectRules{}); err == nil || strings.Contains(err.Error(), "over the limit") {
		t.Errorf("an object of exactly the size limit was refused for its size: %v", err)
	}
}

func TestARequestObjectBecomesItsParameters(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public()}}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	got, err := VerifyRequestObject(signObject(t, key, map[string]any{
		"iss": "app", "aud": []string{"https://id.test"}, "client_id": "app", "exp": now.Add(time.Minute).Unix(),
		"nbf": now.Unix(), "iat": now.Unix(), "jti": "j1",
		"scope": "openid", "max_age": 600, "resource": []string{"https://a.test", "https://b.test"},
		"claims":                map[string]any{"userinfo": map[string]any{"email": nil}},
		"authorization_details": []any{map[string]any{"type": "payment"}},
	}), "app", string(jwks), []string{"https://id.test"}, now, RequestObjectRules{})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"client_id": {"app"}, "scope": {"openid"}, "max_age": {"600"},
		"resource":              {"https://a.test", "https://b.test"},
		"claims":                {`{"userinfo":{"email":null}}`},
		"authorization_details": {`[{"type":"payment"}]`},
	}
	if !reflect.DeepEqual(map[string][]string(got), want) {
		t.Errorf("the parameters are\n%v\nwant\n%v", got, want)
	}
}

// The other half of the claims a request needs: a key with private material in it is a
// mistake to refuse, as it is for an assertion, and a weak key proves nothing.
func TestARequestObjectIsHeldToTheClientsKeys(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{"iss": "app", "aud": "https://id.test", "client_id": "app"}
	object := signObject(t, key, claims)
	private, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ jwks, want string }{
		{"", "no registered keys"},
		{"not json", "did not parse"},
		{string(private), "private key material"},
	} {
		_, err := VerifyRequestObject(object, "app", c.jwks, []string{"https://id.test"}, time.Now(), RequestObjectRules{})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("with keys %q it gave %v, want %q", c.jwks, err, c.want)
		}
	}
	if _, err := VerifyRequestObject(strings.Repeat("x", maxRequestObjectBytes+1), "app", string(private), nil, time.Now(), RequestObjectRules{}); err == nil {
		t.Error("an enormous object was read")
	}
}
