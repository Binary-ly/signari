package main

// Service comparisons include the client's response checks in the timed
// operation. Pin the lab's discovery addresses and public keys before timing.
// These are workload checks, not a resource server's authorization policy.
import (
	"bytes"
	"context"
	"crypto/rsa"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/json"
	"github.com/go-jose/go-jose/v4/jwt"
)

var errServiceResponse = errors.New("unexpected comparison response")

const serviceMethod = "each-response-v1"

type serviceChecks struct {
	Method string `json:"method"`
	Ops    int    `json:"warmup_ops"`
	Errors int    `json:"warmup_errors"`
	Shed   int    `json:"warmup_shed"`
}

type serviceSnapshot struct {
	md             discovery
	document, keys []byte
	signing        map[string]*rsa.PublicKey
}

// Keep response bodies, headers and request addresses out of comparison errors.
func serviceBody(hc *http.Client, req *http.Request) ([]byte, error) {
	body, next, err := loginResponse(hc, req)
	if errors.Is(err, errLoginLimited) {
		return nil, shedError{"fixture refused the request"}
	}
	if err != nil || next != nil || len(body) == 0 {
		return nil, errServiceResponse
	}
	return body, nil
}

func serviceGet(ctx context.Context, hc *http.Client, address string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, errServiceResponse
	}
	return serviceBody(hc, req)
}

func signingKeys(body []byte) (map[string]*rsa.PublicKey, error) {
	var set jose.JSONWebKeySet
	if json.Unmarshal(body, &set) != nil {
		return nil, errServiceResponse
	}
	keys := make(map[string]*rsa.PublicKey)
	seen := map[string]bool{}
	for _, jwk := range set.Keys {
		if !jwk.IsPublic() || !jwk.Valid() {
			return nil, errServiceResponse
		}
		if jwk.KeyID == "" {
			continue
		}
		if seen[jwk.KeyID] {
			return nil, errServiceResponse
		}
		seen[jwk.KeyID] = true
		key, ok := jwk.Key.(*rsa.PublicKey)
		if ok && key.N.BitLen() == 2048 && (jwk.Use == "" || jwk.Use == "sig") && (jwk.Algorithm == "" || jwk.Algorithm == "RS256") {
			keys[jwk.KeyID] = key
		}
	}
	if len(keys) == 0 {
		return nil, errServiceResponse
	}
	return keys, nil
}

func (s *serviceSnapshot) checkToken(body []byte, c *config) error {
	var response struct {
		AccessToken string          `json:"access_token"`
		TokenType   string          `json:"token_type"`
		Error       json.RawMessage `json:"error"`
	}
	if json.Unmarshal(body, &response) != nil || response.Error != nil || !strings.EqualFold(response.TokenType, "Bearer") {
		return errServiceResponse
	}
	token, err := jwt.ParseSigned(response.AccessToken, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || len(token.Headers) != 1 {
		return errServiceResponse
	}
	key := s.signing[token.Headers[0].KeyID]
	var claims struct {
		jwt.Claims
		ClientID        string `json:"client_id"`
		AuthorizedParty string `json:"azp"`
	}
	if key == nil || token.Claims(key, &claims) != nil {
		return errServiceResponse
	}
	now := time.Now()
	if claims.Issuer != c.Issuer || claims.Expiry == nil || !now.Before(claims.Expiry.Time()) ||
		(claims.NotBefore != nil && now.Before(claims.NotBefore.Time())) ||
		(claims.ClientID != "" && claims.ClientID != c.ClientID) ||
		(claims.AuthorizedParty != "" && claims.AuthorizedParty != c.ClientID) {
		return errServiceResponse
	}
	return nil
}

// Providers can reorder JSON object members without changing the content.
// Comparing the entire document also catches a partial response with status 200.
func sameDocument(body, pinned []byte, keySet bool) bool {
	if bytes.Equal(body, pinned) {
		return true
	}
	var got, want map[string]any
	if json.Unmarshal(body, &got) != nil || json.Unmarshal(pinned, &want) != nil {
		return false
	}
	if keySet {
		// RFC 7517 §5.1. A different order alone is not a rotation.
		// Match every key, including its metadata, exactly once.
		for _, doc := range []map[string]any{got, want} {
			items, ok := doc["keys"].([]any)
			if !ok {
				return false
			}
			counts := make(map[string]int, len(items))
			for _, item := range items {
				encoded, err := json.Marshal(item)
				if err != nil {
					return false
				}
				counts[string(encoded)]++
			}
			doc["keys"] = counts
		}
	}
	return reflect.DeepEqual(got, want)
}

func (s *serviceSnapshot) operation(ctx context.Context, hc *http.Client, c *config, name string) error {
	if name == "client-credentials" {
		form := url.Values{"grant_type": {"client_credentials"}}
		if c.CCScope != "" {
			form.Set("scope", c.CCScope)
		}
		req, err := formRequest(ctx, s.md.TokenEndpoint, c, form)
		if err != nil {
			return errServiceResponse
		}
		body, err := serviceBody(hc, req)
		if err != nil {
			return err
		}
		return s.checkToken(body, c)
	}
	var endpoint string
	var pinned []byte
	switch name {
	case "discovery":
		endpoint, pinned = discoveryURL(c.Issuer), s.document
	case "jwks":
		endpoint, pinned = s.md.JWKSURI, s.keys
	default:
		return errServiceResponse
	}
	body, err := serviceGet(ctx, hc, endpoint)
	if err != nil {
		return err
	}
	if !sameDocument(body, pinned, name == "jwks") {
		return errServiceResponse
	}
	return nil
}

func checkFixture(ctx context.Context, c *config) error {
	hc := httpClient(c)
	defer hc.CloseIdleConnections()
	// Recheck the original snapshot between visits. A rotation during
	// the study must not switch signing work midway through the schedule.
	if c.service != nil {
		for _, name := range []string{"discovery", "jwks", "client-credentials"} {
			if err := c.service.operation(ctx, hc, c, name); err != nil {
				return err
			}
		}
		return nil
	}
	doc, err := serviceGet(ctx, hc, discoveryURL(c.Issuer))
	var md discovery
	if err != nil || json.Unmarshal(doc, &md) != nil || checkDiscovery(c.Issuer, md) != nil || checkOrigin(c.Issuer, md) != nil {
		return errors.New("issuer or discovery check failed")
	}
	keys, err := serviceGet(ctx, hc, md.JWKSURI)
	if err != nil {
		return err
	}
	signing, err := signingKeys(keys)
	if err != nil {
		return errors.New("expected a public RS256 signing key with 2048 bits")
	}
	snapshot := &serviceSnapshot{md: md, document: doc, keys: keys, signing: signing}
	if err := snapshot.operation(ctx, hc, c, "client-credentials"); err != nil {
		return err
	}
	c.service = snapshot
	return nil
}
