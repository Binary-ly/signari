package tokens

import (
	"bytes"
	"crypto"
	"encoding/json"
	"io"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"signari.dev/engine/internal/keys"
)

type opaqueSignerWrap struct{ crypto.Signer }

func (o opaqueSignerWrap) Public() crypto.PublicKey { return o.Signer.Public() }
func (o opaqueSignerWrap) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return o.Signer.Sign(r, digest, opts)
}

func TestJWSSigningAllAlgorithmsAndOpaqueKey(t *testing.T) {
	now := time.Now().UTC()
	var activeKeys []keys.Key
	for _, alg := range keys.AllAlgorithms {
		var (
			k   keys.Key
			err error
		)
		if alg == keys.RS256 || alg == keys.RS384 || alg == keys.RS512 ||
			alg == keys.PS256 || alg == keys.PS384 || alg == keys.PS512 {
			k, err = keys.GenerateSized(keys.NewKID(), alg, 2048)
		} else {
			k, err = keys.Generate(keys.NewKID(), alg)
		}
		if err != nil {
			t.Fatalf("Generate(%s): %v", alg, err)
		}
		ka, err := keys.WithState(k, keys.StateActive)
		if err != nil {
			t.Fatalf("WithState(%s): %v", alg, err)
		}
		activeKeys = append(activeKeys, ka)
	}

	set, err := keys.NewSet(activeKeys...)
	if err != nil {
		t.Fatalf("NewSet: %v", err)
	}

	// Verify every algorithm through both VerifyAccessToken, VerifyIDToken, and go-jose.
	for _, k := range activeKeys {
		alg := k.Algorithm()
		t.Run(string(alg), func(t *testing.T) {
			s := NewSigner(k)
			atClaims := AccessTokenClaims{
				Issuer:    "https://idp.example",
				Subject:   "user-123",
				Audience:  []string{"client-a"},
				Expiry:    now.Add(5 * time.Minute).Unix(),
				IssuedAt:  now.Unix(),
				JTI:       "jti-" + string(alg),
				ClientID:  "client-a",
				Scope:     "openid profile email",
				SessionID: "sid-1",
				ACR:       "1",
				AuthTime:  now.Unix(),
			}
			at, err := s.SignJSON(atClaims, TypAccessToken)
			if err != nil {
				t.Fatalf("SignJSON(%s): %v", alg, err)
			}
			gotAT, err := VerifyAccessToken(set, "https://idp.example", at)
			if err != nil {
				t.Fatalf("VerifyAccessToken(%s): %v", alg, err)
			}
			if gotAT.Subject != atClaims.Subject || gotAT.JTI != atClaims.JTI || gotAT.Scope != atClaims.Scope {
				t.Fatalf("decoded access token mismatch: %+v", gotAT)
			}
			if _, err := VerifyIDToken(set, []string{"https://idp.example"}, at, now); err == nil {
				t.Fatalf("%s: access token accepted as ID token", alg)
			}

			yes := true
			idClaims := IDTokenClaims{
				Issuer:          "https://idp.example",
				Subject:         "user-123",
				Audience:        "client-a",
				Expiry:          now.Add(5 * time.Minute).Unix(),
				IssuedAt:        now.Unix(),
				AuthTime:        now.Unix(),
				Nonce:           "nonce-1",
				ACR:             "1",
				AMR:             []string{"pwd"},
				SessionID:       "sid-1",
				AuthorizedParty: "client-a",
				IdentityClaims: IdentityClaims{
					Email:         "ada@example.test",
					EmailVerified: &yes,
					Name:          "Ada Lovelace",
					UpdatedAt:     now.Unix(),
				},
			}
			idt, err := s.SignIDToken(idClaims)
			if err != nil {
				t.Fatalf("SignIDToken(%s): %v", alg, err)
			}
			gotID, err := VerifyIDToken(set, []string{"https://idp.example"}, idt, now)
			if err != nil {
				t.Fatalf("VerifyIDToken(%s): %v", alg, err)
			}
			if gotID.Nonce != "nonce-1" || gotID.Email != "ada@example.test" || gotID.EmailVerified == nil || !*gotID.EmailVerified {
				t.Fatalf("decoded ID token mismatch: %+v", gotID)
			}
			if _, err := VerifyAccessToken(set, "https://idp.example", idt); err == nil {
				t.Fatalf("%s: ID token accepted as access token", alg)
			}

			// Explicit go-jose compact parse & verification check.
			parsed, err := jose.ParseSignedCompact(at, []jose.SignatureAlgorithm{jose.SignatureAlgorithm(alg)})
			if err != nil {
				t.Fatalf("jose.ParseSignedCompact(%s): %v", alg, err)
			}
			if _, err := parsed.Verify(k.Signer().Public()); err != nil {
				t.Fatalf("jose Verify(%s): %v", alg, err)
			}
		})
	}

	// Opaque crypto.Signer (simulating HSM/PKCS#11) must fall back to go-jose and verify identically.
	esKey, _ := set.Active(keys.ES256)
	opaqueKey, err := keys.NewSoftwareKey(keys.NewKID(), keys.ES256, keys.StateActive,
		opaqueSignerWrap{esKey.Signer()}, now)
	if err != nil {
		t.Fatalf("NewSoftwareKey(opaque): %v", err)
	}
	opaqueSet, err := keys.NewSet(opaqueKey)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := NewSigner(opaqueKey).SignJSON(AccessTokenClaims{
		Issuer: "https://idp.example", Subject: "svc", Audience: []string{"svc"},
		Expiry: now.Add(time.Minute).Unix(), IssuedAt: now.Unix(), JTI: "jti-opaque", ClientID: "svc",
	}, TypAccessToken)
	if err != nil {
		t.Fatalf("opaque SignJSON: %v", err)
	}
	if _, err := VerifyAccessToken(opaqueSet, "https://idp.example", tok); err != nil {
		t.Fatalf("opaque VerifyAccessToken: %v", err)
	}

	// Concurrent signing under -race.
	rsKey, _ := set.Active(keys.RS256)
	rsSigner := NewSigner(rsKey)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				signed, serr := rsSigner.SignJSON(AccessTokenClaims{
					Issuer: "https://idp.example", Subject: "svc", Audience: []string{"svc"},
					Expiry: now.Add(time.Minute).Unix(), IssuedAt: now.Unix(), JTI: "jti-race", ClientID: "svc",
				}, TypAccessToken)
				if serr != nil {
					t.Errorf("concurrent SignJSON: %v", serr)
					return
				}
				if _, verr := VerifyAccessToken(set, "https://idp.example", signed); verr != nil {
					t.Errorf("concurrent VerifyAccessToken: %v", verr)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestFastJSONClaimsEquivalence(t *testing.T) {
	no, yes := false, true
	atCases := []AccessTokenClaims{
		{
			Issuer: "https://idp.example", Subject: "sub-1", Audience: []string{"aud-1"},
			Expiry: 1800000000, IssuedAt: 1799999700, JTI: "jti-1", ClientID: "c1",
		},
		{
			Issuer: "https://idp.example", Subject: "sub-2", Audience: []string{"a", "b"},
			Expiry: 1800000000, IssuedAt: 1799999700, JTI: "jti-2", ClientID: "c2",
			Scope: "openid profile", SessionID: "sid-2", ACR: "2", AuthTime: 1799999600, GrantID: "g-2",
		},
		{
			Issuer: "https://idp.example", Subject: `user<"&\>日本語`, Audience: nil,
			Expiry: 1800000000, IssuedAt: 1799999700, JTI: "jti-3", ClientID: "c3",
		},
		{
			Issuer: "https://idp.example", Subject: "empty-aud", Audience: []string{},
			Expiry: 1800000000, IssuedAt: 1799999700, JTI: "jti-4", ClientID: "c4",
		},
	}
	for i, tc := range atCases {
		want, err := json.Marshal(tc)
		if err != nil {
			t.Fatalf("atCase %d json.Marshal: %v", i, err)
		}
		got, ok, err := appendAccessTokenJSON(nil, tc)
		if !ok || err != nil {
			t.Fatalf("atCase %d fast path: ok=%v err=%v", i, ok, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("atCase %d mismatch:\n got: %s\nwant: %s", i, got, want)
		}
	}

	idCases := []IDTokenClaims{
		{
			Issuer: "https://idp.example", Subject: "u1", Audience: "c1",
			Expiry: 1800000000, IssuedAt: 1799999700, AuthTime: 1799999690,
			Nonce: "n1", ACR: "1", AMR: []string{"pwd"}, SessionID: "s1",
			AuthorizedParty: "c1", AccessTokenHash: "h1",
			IdentityClaims: IdentityClaims{
				Email: "u1@example.test", EmailVerified: &no,
				Name: "User <One> & Co", Username: "u1", UpdatedAt: 1799999000,
				PhoneNumber: "+123", PhoneNumberVerified: &yes,
			},
		},
		{
			Issuer: "https://idp.example", Subject: "u2", Audience: "c2",
			Expiry: 1800000000, IssuedAt: 1799999700,
		},
	}
	for i, tc := range idCases {
		want, err := json.Marshal(tc)
		if err != nil {
			t.Fatalf("idCase %d json.Marshal: %v", i, err)
		}
		got, ok, err := appendIDTokenJSON(nil, tc)
		if !ok || err != nil {
			t.Fatalf("idCase %d fast path: ok=%v err=%v", i, ok, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("idCase %d mismatch:\n got: %s\nwant: %s", i, got, want)
		}
	}

	// Verify Extra cannot overwrite protocol claims on either token type.
	withExtra := AccessTokenClaims{
		Issuer: "https://idp.example", Subject: "real", Audience: []string{"c1"},
		Expiry: 1800000000, IssuedAt: 1799999700, JTI: "j1", ClientID: "c1",
		Extra: map[string]any{"sub": "forged", "cnf": map[string]any{"jkt": "bad"}, "custom": "ok"},
	}
	if _, ok, _ := appendAccessTokenJSON(nil, withExtra); ok {
		t.Fatal("expected Extra to fall back to MarshalJSON")
	}
	raw, err := json.Marshal(withExtra)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["sub"] != "real" || decoded["cnf"] != nil || decoded["custom"] != "ok" {
		t.Fatalf("Extra overwrote protocol claim: %v", decoded)
	}
}
