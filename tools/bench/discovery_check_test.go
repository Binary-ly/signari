package main

import (
	"io"
	"testing"
)

func TestDiscoveryChecksEvidence(t *testing.T) {
	const issuer = "https://id.example.test/one"
	d := discovery{Issuer: issuer, AuthorizationEndpoint: issuer + "/authorize", TokenEndpoint: issuer + "/token", JWKSURI: "https://keys.example.test/set"}
	if err := checkDiscovery(issuer, d); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "http://id.example.test", "https://user@id.example.test", "/relative", "https://example.test/#x"} {
		for i := 0; i < 4; i++ {
			altered := d
			fields := []*string{&altered.Issuer, &altered.AuthorizationEndpoint, &altered.TokenEndpoint, &altered.JWKSURI}
			*fields[i] = bad
			if checkDiscovery(issuer, altered) == nil {
				t.Errorf("accepted field %d with %q", i, bad)
			}
		}
	}
	if checkDiscovery(issuer+"/", d) == nil {
		t.Error("accepted different issuer")
	}
	if discoveryAddress(issuer+"?extra", true) == nil {
		t.Error("accepted issuer query")
	}
}

func TestComparisonRejectsIncompleteMethod(t *testing.T) {
	for _, args := range [][]string{
		{"-repeat", "1", "discovery"}, {"-repeat", "5", "-insecure", "discovery"},
		{"-repeat", "5", "-warmup", "0s", "discovery"}, {"-repeat", "5", "jwks"},
	} {
		err := runBench(append([]string{"-issuer", "https://id.example.test", "-discovery-version", "1.0.0"}, args...), io.Discard)
		if err == nil {
			t.Errorf("accepted %v", args)
		}
	}
}
