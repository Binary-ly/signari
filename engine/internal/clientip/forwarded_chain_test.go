package clientip

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientIPAndBudgetCanonicalEquivalence(t *testing.T) {
	res, err := Parse("x-forwarded-for", "127.0.0.1/32,10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		remote string
		xff    []string
		wantIP string
		wantB  string
	}{
		{"loopback_trusted_all", "127.0.0.1:12345", []string{"127.0.0.1"}, "127.0.0.1", "127.0.0.1"},
		{"single_ipv4_client", "127.0.0.1:12345", []string{"198.51.100.42"}, "198.51.100.42", "198.51.100.42"},
		{"multi_hop_xff", "127.0.0.1:12345", []string{"203.0.113.5, 198.51.100.9, 10.1.2.3"}, "198.51.100.9", "198.51.100.9"},
		{"ipv4_mapped_ipv6", "127.0.0.1:12345", []string{"::ffff:192.0.2.7"}, "192.0.2.7", "192.0.2.7"},
		{"ipv6_subnet_budget", "127.0.0.1:12345", []string{"2001:0db8:0001:0002::99"}, "2001:db8:1:2::99", "2001:db8:1:2::/64"},
		{"untrusted_peer", "198.51.100.1:54321", []string{"203.0.113.99"}, "198.51.100.1", "198.51.100.1"},
		{"invalid_hop_falls_back_to_peer", "127.0.0.1:12345", []string{"not-an-ip"}, "127.0.0.1", "127.0.0.1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tc.remote
			for _, h := range tc.xff {
				req.Header.Add("X-Forwarded-For", h)
			}
			got := res.ClientIP(req)
			if got != tc.wantIP {
				t.Errorf("ClientIP = %q, want %q", got, tc.wantIP)
			}
			if b := Budget(got); b != tc.wantB {
				t.Errorf("Budget(%q) = %q, want %q", got, b, tc.wantB)
			}
		})
	}
	// Also test Budget directly on non-canonical forms.
	if b := Budget("::ffff:192.0.2.7"); b != "192.0.2.7" {
		t.Errorf("Budget(::ffff:192.0.2.7) = %q", b)
	}
	if b := Budget(" 192.0.2.7:443 "); b != "192.0.2.7" {
		t.Errorf("Budget( 192.0.2.7:443 ) = %q", b)
	}
}
