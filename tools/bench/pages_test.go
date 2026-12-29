package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDriverTraceOmitsCallbackAndFormData(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "https://issuer.test/private?code=private", nil)
	resp := &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {"https://client.test/cb?code=private"}}}
	for _, body := range []string{"private", `<form action="/private"><input name="private" value="private"></form>`} {
		line := hopDescription(1, req, resp, []byte(body))
		if strings.Contains(line, "private") || !strings.Contains(line, "POST -> 302 redirect=true") {
			t.Fatal("trace included response data or lost the redirect")
		}
	}
}

func TestDriverChecksFixedQueryAndAllowsFederation(t *testing.T) {
	const callback = "https://client.test/cb?tenant=one"
	for _, address := range []string{
		"https://client.test/cb?code=c&state=s",
		"https://client.test/cb?tenant=two&code=c&state=s",
		"https://client.test/cb?tenant=one&tenant=two&code=c&state=s",
		"https://other.test/cb?tenant=one&code=c&state=s",
	} {
		u, err := url.Parse(address)
		if err != nil {
			t.Fatal(err)
		}
		if reply, err := callbackReply(u, callback, "s"); err == nil || reply != nil {
			t.Error("accepted a different callback")
		}
	}
	upstream, err := url.Parse("https://issuer.test/federation?code=internal&state=other")
	if err != nil {
		t.Fatal(err)
	}
	if reply, err := callbackReply(upstream, callback, "s"); err != nil || reply != nil {
		t.Error("confused a federation redirect with the final callback")
	}
}

func TestDriverCallbackRequiresTheRegisteredAddressAndState(t *testing.T) {
	for _, kind := range []string{"valid", "wrong-path", "duplicate-code", "duplicate-state", "fragment", "missing-code", "wrong-state", "refusal"} {
		t.Run(kind, func(t *testing.T) {
			var exchanges atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/token" {
					exchanges.Add(1)
					fmt.Fprint(w, `{"access_token":"synthetic"}`)
					return
				}
				if r.URL.Path != "/authorize" {
					t.Error("followed a malformed callback")
					http.Error(w, "unexpected", http.StatusBadRequest)
					return
				}
				q := r.URL.Query()
				result := url.Values{"code": {"example"}, "state": {q.Get("state")}}
				suffix, fragment := "", ""
				switch kind {
				case "wrong-path":
					suffix = "-different"
				case "duplicate-code":
					result.Add("code", "extra")
				case "duplicate-state":
					result.Add("state", "again")
				case "fragment":
					fragment = "#other"
				case "missing-code":
					result.Del("code")
				case "wrong-state":
					result.Set("state", "changed")
				case "refusal":
					result.Set("error", "access_denied")
					result.Set("error_description", "private-response")
				}
				http.Redirect(w, r, q.Get("redirect_uri")+suffix+"?"+result.Encode()+fragment, http.StatusFound)
			}))
			t.Cleanup(server.Close)
			e := &env{cfg: &config{Issuer: server.URL, ClientID: "app", RedirectURI: server.URL + "/cb", Scope: "openid"}, md: discovery{AuthorizationEndpoint: server.URL + "/authorize", TokenEndpoint: server.URL + "/token"}}
			start, err := e.authorizeRequest(t.Context(), "app")
			if err != nil {
				t.Fatal(err)
			}
			_, walkErr := walkPages(t.Context(), httpClient(e.cfg), start, e.cfg.RedirectURI, nil)
			_, loginErr := signIn(t.Context(), httpClient(e.cfg), e)
			if kind == "valid" {
				if walkErr != nil || loginErr != nil || exchanges.Load() != 1 {
					t.Errorf("valid response: %v %v %d", walkErr, loginErr, exchanges.Load())
				}
			} else if walkErr == nil || loginErr == nil || exchanges.Load() != 0 || strings.Contains(fmt.Sprint(walkErr, loginErr), "private-response") {
				t.Error("accepted a bad callback, exchanged its code, or echoed a response")
			}
		})
	}
}

func TestDriverWalksTheNamedProviderAndPasskeyForm(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{cfg: &config{ClientID: "example", RedirectURI: "https://client.test/cb?tenant=one", Scope: "openid"},
		passkey: &softPasskey{id: []byte("sample"), handle: []byte("user"), key: key, rpID: "id.test", origin: "https://id.test"}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/authorize":
			fmt.Fprint(w, `<a href="/partner?name=other"><span>Other</span></a><a href="/partner?name=lab&amp;state=`+r.URL.Query().Get("state")+`"><span>Lab</span></a>`)
		case "/partner":
			if r.URL.Query().Get("name") != "lab" {
				t.Error("wrong provider")
			}
			fmt.Fprint(w, `<form id="password" action="/wrong"><input name="password"></form><form id="passkey" action="/verify"><input type="hidden" name="state" value="`+r.URL.Query().Get("state")+`"></form>`)
		case "/verify":
			decode := func(name string) []byte {
				b, err := base64.RawURLEncoding.DecodeString(r.PostFormValue(name))
				if err != nil {
					t.Error(err)
				}
				return b
			}
			cdj := decode("clientDataJSON")
			var data struct{ Type, Challenge, Origin string }
			if json.Unmarshal(cdj, &data) != nil || data.Type != "webauthn.get" || data.Challenge != "test-challenge" || data.Origin != "https://id.test" || r.PostForm.Has("password") {
				t.Error("wrong form response")
			}
			hash := sha256.Sum256(cdj)
			digest := sha256.Sum256(append(decode("authenticatorData"), hash[:]...))
			if !ecdsa.VerifyASN1(&key.PublicKey, digest[:], decode("signature")) {
				t.Error("invalid assertion")
			}
			http.Redirect(w, r, "https://client.test/cb?code=verified&tenant=one&state="+r.PostFormValue("state"), http.StatusSeeOther)
		default:
			t.Error("wrong destination")
			http.Error(w, "unexpected", http.StatusBadRequest)
		}
	}))
	t.Cleanup(server.Close)
	e.md.AuthorizationEndpoint = server.URL + "/authorize"
	start, err := e.authorizeRequest(t.Context(), e.cfg.ClientID)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := walkPages(t.Context(), httpClient(e.cfg), start, e.cfg.RedirectURI, func(page string, at *url.URL) (*http.Request, error) {
		if link, ok := namedLink("/partner")(page, "Lab"); ok {
			next, err := at.Parse(link)
			if err != nil {
				return nil, err
			}
			return http.NewRequestWithContext(t.Context(), http.MethodGet, next.String(), nil)
		}
		action, fields, ok := formWithID(page, "passkey")
		if !ok {
			return nil, fmt.Errorf("missing passkey form")
		}
		client, auth, sig, err := e.passkey.assertParts("test-challenge")
		if err != nil {
			return nil, err
		}
		fields.Set("clientDataJSON", b64raw(client))
		fields.Set("authenticatorData", b64raw(auth))
		fields.Set("signature", b64raw(sig))
		return postFields(t.Context(), at, action, fields)
	})
	if err != nil || reply.Get("code") != "verified" {
		t.Fatalf("did not reach callback: %v", err)
	}
}
