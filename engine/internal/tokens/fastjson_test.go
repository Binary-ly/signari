package tokens

import (
	"encoding/json"
	"testing"
)

func TestFastJSONParity(t *testing.T) {
	yes, no := true, false
	atCases := []AccessTokenClaims{
		{
			Issuer: "https://idp.example", Subject: "u-1", Audience: []string{"c-1"},
			Expiry: 1700000300, IssuedAt: 1700000000, JTI: "jti-1", ClientID: "c-1",
			Scope: "openid profile email", SessionID: "sid-1", ACR: "1", AuthTime: 1699999900,
			Cnf: &Confirmation{JKT: "thumb-1"}, GrantID: "gid-1",
		},
		{
			Issuer: "https://idp.example", Subject: "svc", Audience: []string{"svc", "https://api.example"},
			Expiry: 1700000300, IssuedAt: 1700000000, JTI: "jti-2", ClientID: "svc",
			Cnf: &Confirmation{X5TS256: "cert-thumb"},
		},
		{
			Issuer: "https://idp.example", Subject: "svc", Audience: nil,
			Expiry: 1700000300, IssuedAt: 1700000000, JTI: "jti-3", ClientID: "svc",
		},
		{
			Issuer: "https://idp.example", Subject: "svc", Audience: []string{},
			Expiry: 1700000300, IssuedAt: 1700000000, JTI: "jti-4", ClientID: "svc",
		},
	}
	for i, c := range atCases {
		fast, ok := appendAccessTokenClaimsJSON(nil, c)
		if !ok {
			t.Fatalf("atCase %d unexpectedly fell back", i)
		}
		std, err := json.Marshal(c)
		if err != nil {
			t.Fatalf("atCase %d std marshal: %v", i, err)
		}
		if string(fast) != string(std) {
			t.Fatalf("atCase %d mismatch:\nfast=%s\nstd =%s", i, fast, std)
		}
	}
	if _, ok := appendAccessTokenClaimsJSON(nil, AccessTokenClaims{
		Issuer: "https://idp.example", Subject: `a"b`, Audience: []string{"c"},
		Expiry: 1, IssuedAt: 1, JTI: "j", ClientID: "c",
	}); ok {
		t.Fatal("expected fallback for quote in subject")
	}
	if _, ok := appendAccessTokenClaimsJSON(nil, AccessTokenClaims{
		Issuer: "https://idp.example", Subject: "u", Audience: []string{"c"},
		Expiry: 1, IssuedAt: 1, JTI: "j", ClientID: "c", Extra: map[string]any{"x": 1},
	}); ok {
		t.Fatal("expected fallback for Extra claims")
	}

	idCases := []IDTokenClaims{
		{
			Issuer: "https://idp.example", Subject: "u-1", Audience: "c-1",
			Expiry: 1700000300, IssuedAt: 1700000000, AuthTime: 1699999900,
			Nonce: "n-1", ACR: "1", AMR: []string{"pwd"}, SessionID: "sid-1",
			AuthorizedParty: "c-1", AccessTokenHash: "ath-1",
			IdentityClaims: IdentityClaims{
				Email: "ada@example.test", EmailVerified: &yes,
				Name: "Ada Lovelace", UpdatedAt: 1699999000,
				PhoneNumber: "+15550001111", PhoneNumberVerified: &no,
			},
			Groups: []string{"eng", "ops"},
		},
	}
	for i, c := range idCases {
		fast, ok := appendIDTokenClaimsJSON(nil, c)
		if !ok {
			t.Fatalf("idCase %d unexpectedly fell back", i)
		}
		std, err := json.Marshal(c)
		if err != nil {
			t.Fatalf("idCase %d std marshal: %v", i, err)
		}
		if string(fast) != string(std) {
			t.Fatalf("idCase %d mismatch:\nfast=%s\nstd =%s", i, fast, std)
		}
	}

	ic := IdentityClaims{
		Email: "ada@example.test", EmailVerified: &yes,
		Name: "Ada Lovelace", UpdatedAt: 1699999000,
	}
	fastUI, ok := ic.AppendUserinfoJSON(nil, "sub-123")
	if !ok {
		t.Fatal("AppendUserinfoJSON unexpectedly fell back")
	}
	var gotUI, wantUI map[string]any
	if err := json.Unmarshal(fastUI, &gotUI); err != nil {
		t.Fatalf("unmarshal fast userinfo: %v", err)
	}
	out := map[string]any{"sub": "sub-123"}
	if err := ic.Into(out); err != nil {
		t.Fatal(err)
	}
	stdUI, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(stdUI, &wantUI); err != nil {
		t.Fatal(err)
	}
	gotCanon, _ := json.Marshal(gotUI)
	wantCanon, _ := json.Marshal(wantUI)
	if string(gotCanon) != string(wantCanon) {
		t.Fatalf("userinfo parity mismatch:\ngot =%s\nwant=%s", gotCanon, wantCanon)
	}
	if _, ok := (IdentityClaims{Name: "Ümlaut"}).AppendUserinfoJSON(nil, "sub-1"); ok {
		t.Fatal("expected fallback for non-ASCII name")
	}
}
