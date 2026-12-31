package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/oid4vci"
)

func TestCredentialMetadataNegotiationAndDiscovery(t *testing.T) {
	c := newCredentialFlow(t)
	s := c.f.srv
	issuer := s.cfg.Issuer
	scope := c.publishedScope(t, "OpenCredential")
	get := func(accept string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", oid4vci.WellKnownPath, nil)
		if accept != "" {
			r.Header.Set("Accept", accept)
		}
		w := httptest.NewRecorder()
		s.handleCredentialIssuerMetadata(w, r)
		return w
	}
	if !json.Valid(get("").Body.Bytes()) {
		t.Fatal("missing unsigned metadata")
	}
	md, err := s.buildDiscovery(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if scope == "" || !slices.Contains(md.ScopesSupported, scope) {
		t.Error("advertised wallet scope missing in authorization server metadata")
	}
	key, err := s.cfg.Keys.Active(keys.ES256)
	if err != nil {
		t.Fatal(err)
	}
	path := credentialPathFor(t, key, issuer)
	chains, err := oid4vci.NewSigningChains(issuer, [][]byte{path.bundle()}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err = s.SetCredentialSigningChains(chains); err != nil {
		t.Fatal(err)
	}
	var plain map[string]any
	for _, accept := range []string{"", "application/json", "*/*", "application/jwt;q=0, application/json", "application/json, application/jwt;q=0.1"} {
		w := get(accept)
		if w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Content-Type"), "application/json") || !slices.Contains(w.Header().Values("Vary"), "Accept") || json.Unmarshal(w.Body.Bytes(), &plain) != nil {
			t.Errorf("unsigned response for %q: %d, Vary %q", accept, w.Code, w.Header().Get("Vary"))
		}
	}
	for _, accept := range []string{"application/jwt", "application/json;q=0.2, application/jwt", "application/jwt, */*"} {
		w := get(accept)
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/jwt" || !slices.Contains(w.Header().Values("Vary"), "Accept") {
			t.Fatalf("no signed response for %q", accept)
		}
		raw := w.Body.String()
		checkCredentialChain(t, raw, "openidvci-issuer-metadata+jwt", &path)
		data, err := base64.RawURLEncoding.DecodeString(strings.Split(raw, ".")[1])
		if err != nil {
			t.Fatal(err)
		}
		var obj map[string]any
		if json.Unmarshal(data, &obj) != nil || obj["sub"] != issuer || obj["iss"] != issuer || obj["iat"] == nil || obj["exp"] == nil {
			t.Fatal("signed metadata missing issuer or time")
		}
		if seconds := obj["exp"].(float64) - obj["iat"].(float64); seconds <= 0 || seconds > 300 {
			t.Error("unexpected metadata lifetime")
		}
		for _, k := range []string{"iss", "sub", "iat", "exp"} {
			delete(obj, k)
		}
		a, _ := json.Marshal(plain)
		b, _ := json.Marshal(obj)
		if string(a) != string(b) {
			t.Fatal("metadata claims differ from JSON")
		}
	}
	old, err := keys.WithState(key, keys.StatePassive)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.cfg.Keys.Replace(old, activeCredentialKey(t)); err != nil {
		t.Fatal(err)
	}
	w := get("application/jwt")
	if w.Code != 500 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("uncovered key returned signed or cacheable metadata")
	}
}
