package main

// The paired benchmark has no remote mode. It uses synthetic local accounts
// and treats a password sign-in as complete only after a verified profile.
import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptrace"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
)

const (
	pairCallback = "https://app.test/callback"
	pairUsers    = 2400
	pairWorkers  = 12
)

type loginFixture struct {
	Version  string `json:"version"`
	Issuer   string `json:"issuer"`
	Client   string `json:"client"`
	Secret   string `json:"secret"`
	Password string `json:"password"`
}

func readLoginPair(r io.Reader) ([]loginFixture, error) {
	var pair []loginFixture
	input := &io.LimitedReader{R: r, N: (32 << 10) + 1}
	dec := json.NewDecoder(input)
	dec.DisallowUnknownFields()
	bad := errors.New("expected two local sign-in fixtures in column order")
	if dec.Decode(&pair) != nil || dec.Decode(new(any)) != io.EOF || input.N == 0 || len(pair) != 2 {
		return nil, bad
	}
	for i, f := range pair {
		u, err := url.Parse(f.Issuer)
		if err != nil || discoveryAddress(f.Issuer, true) != nil || u.Host != []string{"a.test", "b.test"}[i] ||
			!(releasePattern.MatchString(f.Version) || (i == 0 && buildPattern.MatchString(f.Version))) ||
			f.Client == "" || f.Secret == "" || f.Password == "" {
			return nil, bad
		}
	}
	return pair, nil
}

// Every hop, including form actions, is checked before sending cookies,
// passwords, client credentials or tokens. The registered callback is parsed
// in memory. There is no listener for it.
type fixtureHTTP struct {
	host string
	base *http.Transport
}

func (f fixtureHTTP) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" || r.URL.Host != f.host || r.Host != f.host ||
		r.URL.User != nil || r.URL.Fragment != "" || r.URL.Opaque != "" {
		return nil, errors.New("outside the fixture origin")
	}
	return f.base.RoundTrip(r)
}

func (f fixtureHTTP) client(browser bool) *http.Client {
	hc := &http.Client{Transport: f, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if browser {
		hc.Jar, _ = cookiejar.New(nil)
	}
	return hc
}

func loopbackTransport() *http.Transport {
	t := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, IdleConnTimeout: 90 * time.Second}
	t.Protocols = &http.Protocols{}
	t.Protocols.SetHTTP1(true)
	localTLS(t, "8443")
	return t
}

type loginProvider struct {
	meter    *resourceMeter
	fixture  loginFixture
	host     string
	md       discovery
	verifier *oidc.IDTokenVerifier
}

// Read only public signing keys. A rotation invalidates the run, so no
// connection used by discovery or key loading contaminates a timing window.
func prepareLogin(ctx context.Context, f loginFixture, tr *http.Transport) (*loginProvider, error) {
	defer tr.CloseIdleConnections()
	u, err := url.Parse(f.Issuer)
	if err != nil {
		return nil, errors.New("bad fixture issuer")
	}
	p := &loginProvider{fixture: f, host: u.Host}
	hc := fixtureHTTP{p.host, tr}.client(false)
	b, err := get(ctx, hc, discoveryURL(f.Issuer), "")
	if err != nil || json.Unmarshal(b, &p.md) != nil || checkDiscovery(f.Issuer, p.md) != nil ||
		checkOrigin(f.Issuer, p.md) != nil || discoveryAddress(p.md.UserinfoEndpoint, false) != nil {
		return nil, errors.New("discovery check failed")
	}
	info, _ := url.Parse(p.md.UserinfoEndpoint)
	if info.Host != p.host {
		return nil, errors.New("unexpected profile origin")
	}
	b, err = get(ctx, hc, p.md.JWKSURI, "")
	var published jose.JSONWebKeySet
	if err != nil || json.Unmarshal(b, &published) != nil {
		return nil, errors.New("public key check failed")
	}
	keys := &oidc.StaticKeySet{}
	for _, key := range published.Keys {
		k, ok := key.Key.(*rsa.PublicKey)
		if ok && k.N.BitLen() == 2048 && (key.Use == "" || key.Use == "sig") && (key.Algorithm == "" || key.Algorithm == oidc.RS256) {
			keys.PublicKeys = append(keys.PublicKeys, k)
		}
	}
	if len(keys.PublicKeys) == 0 {
		return nil, errors.New("expected an RS256 signing key with 2048 bits")
	}
	p.verifier = oidc.NewVerifier(f.Issuer, keys, &oidc.Config{ClientID: f.Client, SupportedSigningAlgs: []string{oidc.RS256}})
	return p, nil
}

var (
	errLoginResponse = errors.New("invalid response in local sign-in")
	errLoginLimited  = errors.New("fixture rate limited the request")
)

func loginResponse(hc *http.Client, req *http.Request) ([]byte, *url.URL, error) {
	resp, err := hc.Do(req)
	if err != nil {
		return nil, nil, errLoginResponse
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		return nil, nil, errLoginResponse
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return data, nil, nil
	case http.StatusFound, http.StatusSeeOther:
		at, err := resp.Location()
		if err != nil {
			return nil, nil, errLoginResponse
		}
		return nil, at, nil
	case http.StatusTooManyRequests:
		return nil, nil, errLoginLimited
	default:
		return nil, nil, errLoginResponse
	}
}

func (p *loginProvider) authorize(ctx context.Context, hc *http.Client, user int, state, nonce, verifier string) (string, error) {
	q := url.Values{"client_id": {p.fixture.Client}, "response_type": {"code"}, "redirect_uri": {pairCallback},
		"scope": {"openid profile"}, "state": {state}, "nonce": {nonce}, "code_challenge_method": {"S256"}, "code_challenge": {pkceChallenge(verifier)}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.md.AuthorizationEndpoint, nil)
	if err != nil {
		return "", errLoginResponse
	}
	req.URL.RawQuery = q.Encode()
	sentPassword := false
	for range 16 {
		body, next, err := loginResponse(hc, req)
		if err != nil {
			return "", err
		}
		if next != nil {
			if next.Host == "app.test" {
				args, err := url.ParseQuery(next.RawQuery)
				next.RawQuery = ""
				if err != nil || !sentPassword || next.String() != pairCallback || len(args["state"]) != 1 ||
					args.Get("state") != state || len(args["code"]) != 1 || args.Get("code") == "" || args.Has("error") ||
					(args.Has("iss") && (len(args["iss"]) != 1 || args.Get("iss") != p.fixture.Issuer)) {
					return "", errLoginResponse
				}
				return args.Get("code"), nil
			}
			req, err = http.NewRequestWithContext(ctx, http.MethodGet, next.String(), nil)
			if err != nil {
				return "", errLoginResponse
			}
			continue
		}
		action, fields, found := parseForm(string(body))
		if !found {
			return "", errLoginResponse
		}
		switch {
		case fields.Has("password") && fields.Has("username") && !sentPassword:
			fields.Set("username", fmt.Sprintf("bench-%d@bench.invalid", user))
			fields.Set("password", p.fixture.Password)
			sentPassword = true
		case sentPassword && fields.Has("decision") && !fields.Has("password"):
			fields.Set("decision", "allow")
		case sentPassword && fields.Has("accept") && !fields.Has("password"):
			fields.Set("accept", "Yes")
			fields.Del("cancel")
		default:
			return "", errLoginResponse
		}
		req, err = postFields(ctx, req.URL, action, fields)
		if err != nil {
			return "", errLoginResponse
		}
	}
	return "", errLoginResponse
}

func (p *loginProvider) exchange(ctx context.Context, hc *http.Client, code, verifier, nonce string) (string, string, error) {
	c := &config{ClientID: p.fixture.Client, ClientSecret: p.fixture.Secret}
	req, err := formRequest(ctx, p.md.TokenEndpoint, c, url.Values{"grant_type": {"authorization_code"},
		"code": {code}, "redirect_uri": {pairCallback}, "code_verifier": {verifier}})
	if err != nil {
		return "", "", errLoginResponse
	}
	b, next, err := loginResponse(hc, req)
	if err != nil {
		return "", "", err
	}
	var tok tokenResponse
	if next != nil || json.Unmarshal(b, &tok) != nil || tok.IDToken == "" || tok.AccessToken == "" {
		return "", "", errLoginResponse
	}
	id, err := p.verifier.Verify(ctx, tok.IDToken)
	if err != nil || id.Nonce != nonce || id.Subject == "" || id.IssuedAt.IsZero() || len(id.Audience) != 1 ||
		(id.AccessTokenHash != "" && id.VerifyAccessToken(tok.AccessToken) != nil) {
		return "", "", errLoginResponse
	}
	var party struct {
		Authorized string `json:"azp"`
	}
	if id.Claims(&party) != nil || (party.Authorized != "" && party.Authorized != p.fixture.Client) {
		return "", "", errLoginResponse
	}
	return tok.AccessToken, id.Subject, nil
}

func (p *loginProvider) profile(ctx context.Context, hc *http.Client, access, sub string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.md.UserinfoEndpoint, nil)
	if err != nil {
		return errLoginResponse
	}
	req.Header.Set("Authorization", "Bearer "+access)
	b, next, err := loginResponse(hc, req)
	if err != nil {
		return err
	}
	var profile struct {
		Sub string `json:"sub"`
	}
	if next != nil || json.Unmarshal(b, &profile) != nil || profile.Sub != sub {
		return errLoginResponse
	}
	return nil
}

type loginSample struct {
	total, form, exchange, profile time.Duration
	handshakes                     int
}

// A worker owns its transport. Every attempt, even on a reused connection,
// starts with a new cookie jar. Browser cookies never go to the token endpoint.
func (p *loginProvider) login(parent context.Context, user int, mode string, shared *http.Transport, factory func() *http.Transport) (out loginSample, err error) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	var tlsOK atomic.Int32
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{TLSHandshakeDone: func(cs tls.ConnectionState, err error) {
		if err == nil && !cs.DidResume {
			tlsOK.Add(1)
		}
	}})
	defer func() { out.handshakes = int(tlsOK.Load()); out.total = time.Since(start) }()
	browser := shared
	if mode != "reused" {
		browser = factory()
		defer browser.CloseIdleConnections()
	}
	app := browser
	if mode == "split" {
		app = factory()
		defer app.CloseIdleConnections()
	}
	hc := fixtureHTTP{p.host, browser}.client(true)
	rp := fixtureHTTP{p.host, app}.client(false)
	state, nonce, verifier := randomString(16), randomString(16), randomString(32)
	code, err := p.authorize(ctx, hc, user, state, nonce, verifier)
	if err != nil {
		return out, err
	}
	authorized := time.Now()
	out.form = authorized.Sub(start)
	access, sub, err := p.exchange(ctx, rp, code, verifier, nonce)
	if err != nil {
		return out, err
	}
	exchanged := time.Now()
	out.exchange = exchanged.Sub(authorized)
	if err = p.profile(ctx, rp, access, sub); err != nil {
		return out, err
	}
	out.profile = time.Since(exchanged)
	if mode == "fresh" && tlsOK.Load() != 1 || mode == "split" && tlsOK.Load() != 2 {
		return out, errLoginResponse
	}
	return out, nil
}
