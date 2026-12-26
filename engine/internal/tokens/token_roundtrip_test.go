package tokens

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"signari.dev/engine/internal/keys"
)

func TestJWSVerifyAllAlgorithmsAndEquivalence(t *testing.T) {
	for _, alg := range keys.AllAlgorithms {
		k, err := keys.Generate(keys.NewKID(), alg)
		if err != nil {
			t.Fatalf("%s generate: %v", alg, err)
		}
		active, err := keys.WithState(k, keys.StateActive)
		if err != nil {
			t.Fatalf("%s state: %v", alg, err)
		}
		set, err := keys.NewSet(active)
		if err != nil {
			t.Fatalf("%s set: %v", alg, err)
		}
		signer := NewSigner(active)
		iters := 5
		if alg == keys.ES256 || alg == keys.ES384 || alg == keys.ES512 {
			// Many ECDSA signatures exercise leading-zero trimming, 0x80 sign padding,
			// and two-byte ASN.1 SEQUENCE lengths on P-521 (ES512).
			iters = 60
		}
		for i := 0; i < iters; i++ {
			c := validClaims()
			raw, err := signer.SignJSON(c, TypAccessToken)
			if err != nil {
				t.Fatalf("%s sign %d: %v", alg, i, err)
			}
			got, err := VerifyAccessToken(set, testIssuer, raw)
			if err != nil {
				t.Fatalf("%s verify %d: %v", alg, i, err)
			}
			if got.Subject != c.Subject || got.JTI != c.JTI {
				t.Fatalf("%s claims mismatch: %+v", alg, got)
			}
			// Cross-check the exact same compact JWS verifies identically under go-jose.
			jtok, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.SignatureAlgorithm(alg)})
			if err != nil {
				t.Fatalf("%s go-jose parse %d: %v", alg, i, err)
			}
			if _, err := jtok.Verify(active.Signer().Public()); err != nil {
				t.Fatalf("%s go-jose verify %d: %v", alg, i, err)
			}
		}

		// Concurrent verification under -race.
		raw, err := signer.SignJSON(validClaims(), TypAccessToken)
		if err != nil {
			t.Fatalf("%s race sign: %v", alg, err)
		}
		var wg sync.WaitGroup
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := 0; j < 10; j++ {
					if _, err := VerifyAccessToken(set, testIssuer, raw); err != nil {
						t.Errorf("%s concurrent verify: %v", alg, err)
					}
				}
			}()
		}
		wg.Wait()
	}
}

func TestJWSVerifySecurityNegativeCases(t *testing.T) {
	set, key := testSet(t)
	valid, err := NewSigner(key).SignJSON(validClaims(), TypAccessToken)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(valid, ".")

	// Duplicate header parameter must be rejected.
	dupHdr := base64.RawURLEncoding.EncodeToString([]byte(
		`{"alg":"ES256","alg":"RS256","kid":"` + key.KID() + `","typ":"at+jwt"}`))
	if _, err := VerifyAccessToken(set, testIssuer, dupHdr+"."+parts[1]+"."+parts[2]); err == nil {
		t.Fatal("duplicate header key was accepted")
	}

	// Unsupported crit header must be rejected.
	critHdr := base64.RawURLEncoding.EncodeToString([]byte(
		`{"alg":"ES256","kid":"` + key.KID() + `","typ":"at+jwt","crit":["exp"]}`))
	if _, err := VerifyAccessToken(set, testIssuer, critHdr+"."+parts[1]+"."+parts[2]); err == nil {
		t.Fatal("crit header was accepted")
	}

	// Case-variant ALG must not satisfy alg check.
	upperHdr := base64.RawURLEncoding.EncodeToString([]byte(
		`{"ALG":"ES256","kid":"` + key.KID() + `","typ":"at+jwt"}`))
	if _, err := VerifyAccessToken(set, testIssuer, upperHdr+"."+parts[1]+"."+parts[2]); err == nil {
		t.Fatal("uppercase ALG header was accepted")
	}

	// Trailing data after JSON header must be rejected.
	trailHdr := base64.RawURLEncoding.EncodeToString([]byte(
		`{"alg":"ES256","kid":"` + key.KID() + `","typ":"at+jwt"}{}`))
	if _, err := VerifyAccessToken(set, testIssuer, trailHdr+"."+parts[1]+"."+parts[2]); err == nil {
		t.Fatal("trailing json after header was accepted")
	}

	// Padded base64url segment must be rejected.
	if _, err := VerifyAccessToken(set, testIssuer, parts[0]+"=."+parts[1]+"."+parts[2]); err == nil {
		t.Fatal("padded base64url header was accepted")
	}

	// Zero ECDSA signature components must be rejected.
	zeroSig := base64.RawURLEncoding.EncodeToString(make([]byte, 64))
	if _, err := VerifyAccessToken(set, testIssuer, parts[0]+"."+parts[1]+"."+zeroSig); err == nil {
		t.Fatal("all-zero ECDSA signature was accepted")
	}

	// Verify an RSA token as well as the default algorithm.
	kRSA, err := keys.Generate(keys.NewKID(), keys.RS256)
	if err != nil {
		t.Fatal(err)
	}
	kRSAActive, _ := keys.WithState(kRSA, keys.StateActive)
	setRSA, _ := keys.NewSet(kRSAActive)
	rsaRaw, err := NewSigner(kRSAActive).SignJSON(validClaims(), TypAccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAccessToken(setRSA, testIssuer, rsaRaw); err != nil {
		t.Fatalf("valid RS256 token rejected: %v", err)
	}
	// Flip one bit in signature -> must reject.
	sigBytes, _ := base64.RawURLEncoding.DecodeString(strings.Split(rsaRaw, ".")[2])
	sigBytes[0] ^= 0x01
	rp := strings.Split(rsaRaw, ".")
	rp[2] = base64.RawURLEncoding.EncodeToString(sigBytes)
	if _, err := VerifyAccessToken(setRSA, testIssuer, strings.Join(rp, ".")); err == nil {
		t.Fatal("bit-flipped RS256 signature was accepted")
	}
}

func TestHasScopeMatchesStringsFields(t *testing.T) {
	scopes := []string{
		"", "openid", "openid profile email", "  openid\tprofile\nemail\r\n",
		"openid\u00a0email", "openid_extra email", "profile",
	}
	wants := []string{"", "openid", "profile", "email", "groups", "open", "openid_extra"}
	for _, sc := range scopes {
		fields := strings.Fields(sc)
		for _, w := range wants {
			want := false
			if w != "" {
				for _, f := range fields {
					if f == w {
						want = true
						break
					}
				}
			}
			if got := HasScope(sc, w); got != want {
				t.Errorf("HasScope(%q, %q) = %v, want %v", sc, w, got, want)
			}
		}
	}
}

func TestAppendUserinfoJSONMatchesIntoMarshal(t *testing.T) {
	tTrue, tFalse := true, false
	cases := []struct {
		name string
		sub  string
		ic   IdentityClaims
	}{
		{
			name: "minimal",
			sub:  "u-1",
			ic:   IdentityClaims{},
		},
		{
			name: "typical_oidc",
			sub:  "11111111-1111-1111-1111-111111111111",
			ic: IdentityClaims{
				Email:         "user001@bench.invalid",
				EmailVerified: &tTrue,
				Name:          "Bench User",
				Username:      "user001",
				UpdatedAt:     time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC).Unix(),
			},
		},
		{
			name: "escaping_false_bools_and_address",
			sub:  `sub"<\>&`,
			ic: IdentityClaims{
				Email:               "a&b<c>@example.test",
				EmailVerified:       &tFalse,
				Name:                "O'Brien \"Jr\" \\ <tag>",
				GivenName:           "G",
				FamilyName:          "F",
				MiddleName:          "M",
				Nickname:            "Nick",
				Username:            "nick",
				Profile:             "https://example.test/p?a=1&b=2",
				Picture:             "https://example.test/pic.png",
				Website:             "https://example.test",
				Gender:              "x",
				Birthdate:           "2000-01-01",
				Zoneinfo:            "UTC",
				Locale:              "en-US",
				UpdatedAt:           1700000000,
				PhoneNumber:         "+15550100",
				PhoneNumberVerified: &tFalse,
				Address:             &Address{Formatted: "1 Main St", Country: "US"},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fast, err := AppendUserinfoJSON(nil, tc.sub, tc.ic)
			if err != nil {
				t.Fatalf("AppendUserinfoJSON: %v", err)
			}
			out := map[string]any{"sub": tc.sub}
			if err := tc.ic.Into(out); err != nil {
				t.Fatalf("Into: %v", err)
			}
			ref, err := json.Marshal(out)
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			var gotMap, wantMap map[string]any
			if err := json.Unmarshal(fast, &gotMap); err != nil {
				t.Fatalf("unmarshal fast %q: %v", string(fast), err)
			}
			if err := json.Unmarshal(ref, &wantMap); err != nil {
				t.Fatalf("unmarshal ref: %v", err)
			}
			gotNorm, _ := json.Marshal(gotMap)
			wantNorm, _ := json.Marshal(wantMap)
			if !bytes.Equal(gotNorm, wantNorm) {
				t.Fatalf("JSON mismatch:\ngot:  %s\nwant: %s", gotNorm, wantNorm)
			}
		})
	}
}
