package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
)

func TestFourSignInSchedule(t *testing.T) {
	var buf bytes.Buffer
	if err := pairedSignins([]string{"-four", "-plan"}, nil, &buf); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(&buf)
	var total int
	for round, order := range []string{"ABCD", "BCDA", "CDAB", "DABC", "DCBA"} {
		for _, mode := range []string{"reused", "fresh"} {
			for pos, col := range order {
				var row struct {
					Target, Order, Mode      string
					Round, Position, Workers int
					Warm                     int `json:"warmup_s"`
					Duration                 int `json:"window_s"`
				}
				if err := dec.Decode(&row); err != nil {
					t.Fatal(err)
				}
				w, d := 120, 360
				if mode == "fresh" {
					w, d = 10, 65
				}
				if row.Target != string(col) || row.Mode != mode || row.Round != round+1 || row.Position != pos+1 || row.Workers != 12 || row.Order != order || row.Warm != w || row.Duration != d {
					t.Fatalf("unexpected visit %+v", row)
				}
				total += row.Warm + row.Duration
			}
		}
	}
	if total != 11100 || dec.Decode(new(any)) != io.EOF {
		t.Fatal("wrong duration or extra visit")
	}
}

type formTranscript struct {
	host  string
	step  int
	fault string
}

func (s *formTranscript) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != s.host || r.Host != s.host || r.URL.Scheme != "https" {
		return nil, fmt.Errorf("crossed fixture boundary")
	}
	s.step++
	resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Request: r}
	text := ""
	redirect := func(target string) { resp.StatusCode = http.StatusSeeOther; resp.Header.Set("Location", target) }
	if s.step == 1 {
		if r.URL.Query().Get("state") != "bound" || r.URL.Query().Get("code_challenge_method") != "S256" {
			return nil, fmt.Errorf("no state or PKCE")
		}
		if s.host == "d.test" {
			text = `<form action="/name" method="POST"><input type="hidden" name="authRequestID" value="ref"><input type="hidden" name="csrf" value="aa"><input name="loginName"><button name="register" value="true"></button></form>`
		} else {
			redirect("/if/flow/sign-in/?next=%2Fcontinue%3Fx%3D1")
		}
	} else if s.host == "d.test" {
		if r.PostFormValue("authRequestID") != "ref" || r.PostFormValue("loginName") != "bench-1@bench.invalid" || r.PostForm.Has("register") {
			return nil, fmt.Errorf("wrong fixture name or state")
		}
		switch s.step {
		case 2:
			if r.PostFormValue("csrf") != "aa" || r.PostForm.Has("password") {
				return nil, fmt.Errorf("first form")
			}
			id := "ref"
			if s.fault == "request" {
				id = "other"
			}
			text = `<form action="/password" method="POST"><input type="hidden" name="authRequestID" value="` + id + `"><input type="hidden" name="csrf" value="bb"><input name="loginName"><input name="password" type="password"></form>`
		case 3:
			if r.PostFormValue("csrf") != "bb" || r.PostFormValue("password") != "sample" {
				return nil, fmt.Errorf("second form")
			}
			if s.fault == "mfa" {
				text = `<form action="/setup"><button name="skip"></button></form>`
			} else {
				redirect(pairCallback + "?state=bound&code=ok")
			}
		default:
			return nil, fmt.Errorf("unexpected request")
		}
	} else if s.step == 2 {
		resp.Header.Set("Set-Cookie", "lab_csrf=cookie; Path=/; Secure")
		if s.fault == "ambiguous" {
			resp.Header.Add("Set-Cookie", "alt_csrf=other; Path=/; Secure")
		}
		text = "<html></html>"
	} else {
		if r.URL.Path != "/api/v3/flows/executor/sign-in/" || r.URL.Query().Get("query") != "next=%2Fcontinue%3Fx%3D1" {
			return nil, fmt.Errorf("wrong flow path or continuation")
		}
		var reply map[string]string
		if r.Method == "POST" {
			if r.Header.Get("X-lab-CSRF") != "cookie" || r.Header.Get("Origin") != "https://c.test" || json.NewDecoder(r.Body).Decode(&reply) != nil {
				return nil, fmt.Errorf("missing challenge binding")
			}
		}
		switch s.step {
		case 3:
			text = `{"component":"ak-stage-identification","password_fields":false}`
			if s.fault == "combined" {
				text = `{"component":"ak-stage-identification","password_fields":true}`
			}
		case 4:
			if reply["component"] != "ak-stage-identification" || reply["uid_field"] != "bench-1@bench.invalid" {
				return nil, fmt.Errorf("missing identifier")
			}
			if s.fault == "combined" {
				if reply["password"] != "sample" {
					return nil, fmt.Errorf("missing password")
				}
				text = `{"component":"xak-flow-redirect","to":"https://app.test/callback?state=bound&code=ok"}`
			} else {
				if _, exists := reply["password"]; exists {
					return nil, fmt.Errorf("premature password")
				}
				redirect(r.URL.String())
			}
		case 5:
			text = `{"component":"ak-stage-password"}`
		case 6:
			if reply["component"] != "ak-stage-password" || reply["password"] != "sample" {
				return nil, fmt.Errorf("no password")
			}
			text = `{"component":"ak-stage-consent","token":"once"}`
			switch s.fault {
			case "offsite":
				text = `{"component":"xak-flow-redirect","to":"https://a.test/continue"}`
			case "duplicate":
				text = `{"component":"ak-stage-password","component":"ak-stage-consent","token":"once"}`
			case "early":
				text = `{"component":"ak-stage-consent","token":""}`
			case "limited":
				resp.StatusCode = http.StatusTooManyRequests
			case "declined":
				text = `{"component":"ak-stage-password","response_errors":{"password":["rejected"]}}`
			case "repeat":
				text = `{"component":"ak-stage-password"}`
			case "mfa":
				text = `{"component":"ak-stage-authenticator-validate"}`
			}
		case 7:
			if reply["component"] != "ak-stage-consent" || reply["token"] != "once" {
				return nil, fmt.Errorf("wrong consent")
			}
			text = `{"component":"xak-flow-redirect","to":"https://app.test/callback?state=bound&code=ok"}`
		default:
			return nil, fmt.Errorf("unexpected flow request")
		}
	}
	resp.Body = io.NopCloser(strings.NewReader(text))
	return resp, nil
}

func TestFourSignInPages(t *testing.T) {
	for _, tc := range []struct {
		host, fault string
		steps       int
		ok          bool
	}{
		{"d.test", "", 3, true}, {"d.test", "request", 2, false}, {"d.test", "mfa", 3, false},
		{"c.test", "", 7, true}, {"c.test", "combined", 4, true},
		{"c.test", "offsite", 6, false}, {"c.test", "ambiguous", 3, false},
		{"c.test", "duplicate", 6, false}, {"c.test", "early", 6, false}, {"c.test", "limited", 6, false},
		{"c.test", "declined", 6, false}, {"c.test", "repeat", 6, false}, {"c.test", "mfa", 6, false},
	} {
		t.Run(tc.host+"-"+tc.fault, func(t *testing.T) {
			script := &formTranscript{host: tc.host, fault: tc.fault}
			hc := fixtureHTTP{}.client(true)
			hc.Transport = script
			p := loginProvider{fixture: loginFixture{Issuer: "https://" + tc.host, Client: "app", Password: "sample"}, host: tc.host, md: discovery{AuthorizationEndpoint: "https://" + tc.host + "/authorize"}}
			code, err := p.authorize(t.Context(), hc, 1, "bound", "nonce", "verifier")
			if (err == errLoginLimited) != (tc.fault == "limited") || (err == nil) != tc.ok || script.step != tc.steps || tc.ok && code != "ok" || !tc.ok && code != "" {
				t.Fatalf("completed=%t after %d steps, want %t after %d", err == nil, script.step, tc.ok, tc.steps)
			}
		})
	}
}

func TestFourSignInPreflight(t *testing.T) {
	base, srv, ca, fault, completed := mockLoginServer(t)
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	fixtures := make([]loginFixture, 4)
	for i := range fixtures {
		fixtures[i] = base
		fixtures[i].Issuer = fmt.Sprintf("https://%c.test", 'a'+i)
	}
	args := []string{"-four", "-check", "-ca", ca, "-port", port}
	run := func(args []string) error {
		t.Helper()
		raw, err := json.Marshal(fixtures)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		err = pairedSignins(args, bytes.NewReader(raw), &out)
		if out.Len() != 0 || (err != nil && (strings.Contains(err.Error(), base.Secret) || strings.Contains(err.Error(), base.Password))) {
			t.Fatal("preflight produced results or disclosed input")
		}
		return err
	}
	if err := run(args); err != nil {
		t.Fatal(err)
	}
	for i := range completed {
		if completed[i].Load() != 4 {
			t.Fatalf("fixture %d: expected four profile checks", i+1)
		}
	}
	for _, invalid := range [][]string{{"-four", "-run"}, {"-four", "-plan", "-port", "1234"}, {"-four", "-check", "-port", "443"}, {"-four", "-check", "-port", "65536"}} {
		if err := run(invalid); err == nil {
			t.Fatalf("accepted %v", invalid)
		}
	}
	fault.Store("sub")
	if err := run(args); err == nil {
		t.Fatal("wrong subject accepted")
	}
	fault.Store("")
	fixtures[3].Issuer = "https://c.test"
	if err := run(args); err == nil {
		t.Fatal("substituted host accepted")
	}
}
