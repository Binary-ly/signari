package main

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"regexp"

	"github.com/go-jose/go-jose/v4/json"
)

// One fresh state machine per synthetic browser visit, even if a provider
// redirects between separate login and consent flows.
type loginProgress struct {
	name, requestID                   string
	sentName, sentPassword, consented bool
}

func (s *loginProgress) fillForm(host string, f url.Values, password string) bool {
	if f.Has("skip") || f.Has("otp") || f.Has("code") {
		return false
	}
	if host == "d.test" {
		id := f.Get("authRequestID")
		if id == "" || len(f["authRequestID"]) != 1 || len(f["loginName"]) != 1 || s.sentPassword {
			return false
		}
		switch {
		case !s.sentName && !f.Has("password"):
			s.sentName, s.requestID = true, id
		case s.sentName && s.requestID == id && len(f["password"]) == 1:
			f.Set("password", password)
			s.sentPassword = true
		default:
			return false
		}
		f.Del("register")
		f.Set("loginName", s.name)
		return true
	}

	switch {
	case f.Has("password") && f.Has("username") && !s.sentPassword:
		f.Set("username", s.name)
		f.Set("password", password)
		s.sentPassword = true
	case s.sentPassword && !s.consented && f.Has("decision") && !f.Has("password"):
		f.Set("decision", "allow")
		s.consented = true
	case s.sentPassword && !s.consented && f.Has("accept") && !f.Has("password"):
		f.Set("accept", "Yes")
		f.Del("cancel")
		s.consented = true
	default:
		return false
	}
	return true
}

var (
	flowPage   = regexp.MustCompile(`^/if/flow/([A-Za-z0-9_-]+)/?$`)
	csrfCookie = regexp.MustCompile(`^([A-Za-z0-9]+)_csrf$`)
)

type loginChallenge struct {
	Component      string                     `json:"component"`
	To             string                     `json:"to"`
	Token          string                     `json:"token"`
	PasswordFields bool                       `json:"password_fields"`
	Errors         map[string]json.RawMessage `json:"response_errors"`
}

func (s *loginProgress) answer(c loginChallenge, password string) ([]byte, error) {
	reply := map[string]string{"component": c.Component}
	switch c.Component {
	case "ak-stage-identification":
		if s.sentName {
			return nil, errLoginResponse
		}
		reply["uid_field"], s.sentName = s.name, true
		if c.PasswordFields {
			reply["password"], s.sentPassword = password, true
		}
	case "ak-stage-password":
		if !s.sentName || s.sentPassword {
			return nil, errLoginResponse
		}
		reply["password"], s.sentPassword = password, true
	case "ak-stage-consent":
		if !s.sentPassword || s.consented || c.Token == "" {
			return nil, errLoginResponse
		}
		reply["token"], s.consented = c.Token, true
	default:
		// Stop for other stages, including enrollment and second factors.
		return nil, errLoginResponse
	}
	return json.Marshal(reply)
}

// Send the browser's CSRF cookie in the matching header when issued.
// Cookie selection and redirects stay confined to the local fixture.
func challengeHeaders(req *http.Request, page *url.URL, jar http.CookieJar) error {
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://"+page.Host)
	req.Header.Set("Referer", page.String())
	var set bool
	for _, cookie := range jar.Cookies(req.URL) {
		if match := csrfCookie.FindStringSubmatch(cookie.Name); match != nil {
			if set || cookie.Value == "" {
				return errLoginResponse
			}
			req.Header.Set("X-"+match[1]+"-CSRF", cookie.Value)
			set = true
		}
	}
	return nil
}

// The shell page boots a JSON flow. Pass its raw query as a single
// parameter so nested continuations survive the round trip unchanged.
func (s *loginProgress) challengeFlow(ctx context.Context, hc *http.Client, page *url.URL, password string) (*url.URL, error) {
	match := flowPage.FindStringSubmatch(page.EscapedPath())
	if match == nil || hc.Jar == nil {
		return nil, errLoginResponse
	}
	executor := "https://c.test/api/v3/flows/executor/" + match[1] + "/?" + url.Values{"query": {page.RawQuery}}.Encode()
	var reply []byte
	for range 12 {
		method := http.MethodGet
		if reply != nil {
			method = http.MethodPost
		}
		req, err := http.NewRequestWithContext(ctx, method, executor, bytes.NewReader(reply))
		if err != nil || (reply != nil && challengeHeaders(req, page, hc.Jar) != nil) {
			return nil, errLoginResponse
		}
		req.Header.Set("Accept", "application/json")
		body, next, err := loginResponse(hc, req)
		if err != nil {
			return nil, err
		}
		if next != nil {
			if next.String() != executor || reply == nil {
				return nil, errLoginResponse
			}
			reply = nil
			continue
		}
		var c loginChallenge
		if json.Unmarshal(body, &c) != nil || len(c.Errors) != 0 {
			return nil, errLoginResponse
		}
		if c.Component == "xak-flow-redirect" {
			target, err := page.Parse(c.To)
			if err != nil || c.To == "" || target.User != nil || target.Fragment != "" || target.Scheme != "https" ||
				(target.Host != page.Host && target.Host != "app.test") {
				return nil, errLoginResponse
			}
			return target, nil
		}
		reply, err = s.answer(c, password)
		if err != nil {
			return nil, err
		}
	}
	return nil, errLoginResponse
}
