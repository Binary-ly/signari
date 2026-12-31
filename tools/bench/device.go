package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-jose/go-jose/v4/json"
)

// Both workloads deliberately leave the code unapproved. Never include a
// URL from discovery, a response body or a transport error in the report.
// Even a failing response can contain a code or a usable token.
func discoverDevice(ctx context.Context, e *env) error {
	c := e.cfg
	if c.Insecure || discoveryAddress(c.Issuer, true) != nil || strings.TrimSpace(c.ClientID) == "" {
		return errors.New("device tests need a verified HTTPS issuer and a client ID")
	}
	hc := httpClient(c)
	defer hc.CloseIdleConnections()
	b, err := serviceGet(ctx, hc, discoveryURL(c.Issuer))
	if err != nil || json.Unmarshal(b, &e.md) != nil || e.md.Issuer != c.Issuer {
		return errors.New("device discovery failed or the issuer differs")
	}
	issuer, _ := url.Parse(c.Issuer)
	for _, addr := range []string{e.md.DeviceEndpoint, e.md.TokenEndpoint} {
		u, err := url.Parse(addr)
		if err != nil || discoveryAddress(addr, false) != nil || !strings.EqualFold(issuer.Host, u.Host) {
			return errors.New("device tests need both endpoints on the issuer origin")
		}
	}
	return nil
}

func deviceClient(c *config) *http.Client {
	hc := httpClient(c)
	hc.Jar = nil
	return hc
}

func deviceStartWorker(_ context.Context, e *env) (func(context.Context) error, error) {
	hc := deviceClient(e.cfg)
	return func(ctx context.Context) error {
		_, err := startDevice(ctx, hc, e)
		return err
	}, nil
}

func devicePollWorker(ctx context.Context, e *env) (func(context.Context) error, error) {
	hc := deviceClient(e.cfg)
	grant, err := startDevice(ctx, hc, e)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) error {
		answer, err := pollDevice(ctx, hc, e, grant.code)
		if answer == "slow_down" {
			e.slowDown.Add(1)
		}
		return err
	}, nil
}

var (
	errDeviceTimeout = errors.New("device request timed out")
	errDeviceReply   = errors.New("invalid device response")
)

func deviceError(err error) error {
	var timed net.Error
	if errors.As(err, &timed) && timed.Timeout() {
		return errDeviceTimeout
	}
	return errors.New("device request failed")
}

// The strict decoder rejects duplicate names and matches fields exactly.
// A start or pending poll must never double as a token response.
func devicePost(ctx context.Context, hc *http.Client, c *config, addr string, form url.Values, want int) (map[string]json.RawMessage, error) {
	req, err := formRequest(ctx, addr, c, form)
	if err != nil {
		return nil, deviceError(err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, deviceError(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, shedError{"device endpoint answered 429"}
	}
	if resp.StatusCode != want {
		return nil, fmt.Errorf("unexpected device status %d", resp.StatusCode)
	}
	if err != nil {
		return nil, deviceError(err)
	}
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	var fields map[string]json.RawMessage
	if err != nil || media != "application/json" || len(body) > 1<<20 || !utf8.Valid(body) ||
		json.Unmarshal(body, &fields) != nil || fields == nil {
		return nil, errDeviceReply
	}
	for _, name := range []string{"access_token", "id_token", "refresh_token", "token_type"} {
		if fields[name] != nil {
			return nil, errDeviceReply
		}
	}
	return fields, nil
}

type deviceGrant struct {
	code               string
	interval, lifetime time.Duration
}

func deviceSeconds(value json.RawMessage) time.Duration {
	var n int32
	if json.Unmarshal(value, &n) != nil || n <= 0 {
		return 0
	}
	return time.Duration(n) * time.Second
}

func startDevice(ctx context.Context, hc *http.Client, e *env) (deviceGrant, error) {
	// Send client_id even with Basic authentication for providers that require both.
	f, err := devicePost(ctx, hc, e.cfg, e.md.DeviceEndpoint, url.Values{"scope": {"openid"}, "client_id": {e.cfg.ClientID}}, http.StatusOK)
	if err != nil {
		return deviceGrant{}, err
	}
	var code, short string
	if f["error"] != nil || json.Unmarshal(f["device_code"], &code) != nil || strings.TrimSpace(code) == "" ||
		json.Unmarshal(f["user_code"], &short) != nil || strings.TrimSpace(short) == "" {
		return deviceGrant{}, errDeviceReply
	}
	for _, name := range []string{"verification_uri", "verification_uri_complete"} {
		if name == "verification_uri_complete" && f[name] == nil {
			continue
		}
		var link string
		if json.Unmarshal(f[name], &link) != nil || discoveryAddress(link, false) != nil {
			return deviceGrant{}, errDeviceReply
		}
	}
	g := deviceGrant{code: code, interval: 5 * time.Second, lifetime: deviceSeconds(f["expires_in"])}
	if f["interval"] != nil {
		g.interval = deviceSeconds(f["interval"])
	}
	if g.interval == 0 || g.lifetime == 0 {
		return deviceGrant{}, errDeviceReply
	}
	return g, nil
}

func pollDevice(ctx context.Context, hc *http.Client, e *env, code string) (string, error) {
	f, err := devicePost(ctx, hc, e.cfg, e.md.TokenEndpoint, url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "device_code": {code},
	}, http.StatusBadRequest)
	if err != nil {
		return "", err
	}
	var answer string
	if f["device_code"] != nil || f["user_code"] != nil || json.Unmarshal(f["error"], &answer) != nil ||
		(answer != "authorization_pending" && answer != "slow_down") {
		return "", errDeviceReply
	}
	return answer, nil
}
