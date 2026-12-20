package main

import (
	"fmt"
	"net/url"
	"strings"
)

type discoveryMetadata struct {
	Version string `json:"version"`
	Warmup  string `json:"warmup"`
	Window  string `json:"window"`
}

// Check metadata outside the timing window. The benchmark only fetches
// discovery. Never follow an endpoint advertised by a test deployment here.
func discoveryAddress(raw string, issuer bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.Contains(raw, "#") || (issuer && (u.RawQuery != "" || u.ForceQuery)) {
		return fmt.Errorf("expected an absolute HTTPS address without credentials or a fragment")
	}
	return nil
}

func checkDiscovery(want string, d discovery) error {
	if want == "" || d.Issuer != want {
		return fmt.Errorf("discovery issuer differs from the requested issuer")
	}
	for _, endpoint := range []struct{ name, raw string }{
		{"authorization_endpoint", d.AuthorizationEndpoint},
		{"token_endpoint", d.TokenEndpoint},
		{"jwks_uri", d.JWKSURI},
	} {
		if err := discoveryAddress(endpoint.raw, false); err != nil {
			return fmt.Errorf("discovery %s: %w", endpoint.name, err)
		}
	}
	return nil
}
