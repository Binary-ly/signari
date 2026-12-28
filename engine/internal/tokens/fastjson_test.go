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

// A single claim that needs the general encoder must force a fallback even
// when none of the other exceptional fields is set. Otherwise the fast path
// would silently drop a constraint or the identity of the acting party.
func TestFastJSONPreservesClaimsThatNeedTheGeneralEncoder(t *testing.T) {
	actor := &Actor{Subject: "support"}
	extra := map[string]any{"department": "sales"}
	for name, claims := range map[string]AccessTokenClaims{
		"custom":                {Extra: extra},
		"permitted actor":       {MayAct: map[string]any{"sub": "backend"}},
		"actor":                 {Act: actor},
		"authorization details": {AuthorizationDetails: json.RawMessage(`[{"type":"account","actions":["read"]}]`)},
	} {
		if _, ok := appendAccessTokenClaimsJSON(nil, claims); ok {
			t.Errorf("access token with %s took the fast path", name)
		}
	}
	for name, claims := range map[string]IDTokenClaims{
		"custom":  {Extra: extra},
		"actor":   {Actor: actor},
		"address": {IdentityClaims: IdentityClaims{Address: &Address{Country: "LY"}}},
	} {
		if _, ok := appendIDTokenClaimsJSON(nil, claims); ok {
			t.Errorf("ID token with %s took the fast path", name)
		}
	}
}

func TestFastJSONSingleByteEscaping(t *testing.T) {
	// Invalid single-byte UTF-8 and characters escaped by encoding/json
	// must never be copied verbatim into a signed payload.
	for i := 0; i <= 255; i++ {
		s := string([]byte{byte(i)})
		standard, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		got, ok := appendSimpleJSONStr(nil, s)
		wantSimple := string(standard) == `"`+s+`"`
		if ok != wantSimple || (ok && string(got) != string(standard)) {
			t.Errorf("byte %02x: fast path %t, got %q, standard encoder %q", i, ok, got, standard)
		}
	}
}

func TestFastJSONBufferRetentionLimit(t *testing.T) {
	// Only buffers accepted for reuse have their lengths reset. Check that
	// synchronously, before another test can use the pool. A subsequent Get
	// need not return the same buffer, especially under the race detector.
	for _, capacity := range []int{32767, 32768, 32769} {
		buf := make([]byte, 1, capacity)
		putJSONBuf(&buf)
		if reset := len(buf) == 0; reset != (capacity <= 32768) {
			t.Errorf("capacity %d: reset for reuse = %t", capacity, reset)
		}
	}
}
