package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fake is a deployment that answers as Signari does, with one part broken on request.
func fake(t *testing.T, broken string) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			if broken == "discovery" {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
			iss := srv.URL
			if broken == "issuer" {
				iss = "https://elsewhere.example"
			}
			fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q,"token_endpoint":%q}`, iss, srv.URL+"/oauth2/jwks", srv.URL+"/oauth2/token")
		case "/oauth2/jwks":
			if broken == "keys" {
				fmt.Fprint(w, `{"keys":[]}`)
				return
			}
			fmt.Fprint(w, `{"keys":[{"kid":"a","kty":"EC"}]}`)
		case "/login":
			if broken == "login" {
				fmt.Fprint(w, `<html><title>Something went wrong</title></html>`)
				return
			}
			fmt.Fprint(w, `<form method="post"><input type="password" name="password"></form>`)
		case "/oauth2/token":
			if broken == "database" {
				w.WriteHeader(http.StatusServiceUnavailable)
				fmt.Fprint(w, `{"error":"temporarily_unavailable"}`)
				return
			}
			if u, _, ok := r.BasicAuth(); !ok || u != "uptime-probe-unregistered" {
				t.Errorf("the token endpoint was asked as %q", u)
			}
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"invalid_client","error_description":"unknown client"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestAProbeOfAHealthyDeploymentPasses(t *testing.T) {
	srv := fake(t, "")
	p := probe(srv.Client(), srv.URL, time.Now())
	if !p.OK {
		t.Fatalf("a healthy deployment failed at %s: %s", p.Step, p.Detail)
	}
}

func TestEachStepThatFailsIsNamed(t *testing.T) {
	for broken, step := range map[string]string{
		"discovery": "discovery",
		"issuer":    "discovery",
		"keys":      "signing keys",
		"login":     "sign-in page",
		"database":  "token endpoint",
	} {
		srv := fake(t, broken)
		p := probe(srv.Client(), srv.URL, time.Now())
		if p.OK || p.Step != step {
			t.Errorf("%s broken: ok %v at %q (%s), want a failure at %q", broken, p.OK, p.Step, p.Detail, step)
		}
	}
	// Nobody there at all.
	p := probe(&http.Client{Timeout: time.Second}, "http://127.0.0.1:1", time.Now())
	if p.OK || p.Step != "discovery" {
		t.Errorf("nothing listening: ok %v at %q", p.OK, p.Step)
	}
}

func TestTheSummaryGroupsIncidentsAndGaps(t *testing.T) {
	t0 := time.Date(2026, 12, 11, 15, 0, 0, 0, time.UTC)
	at := func(min int) time.Time { return t0.Add(time.Duration(min) * time.Minute) }
	probes := []Probe{
		{At: at(0), OK: true},
		{At: at(5), OK: false, Step: "token endpoint", Detail: "503"},
		{At: at(10), OK: false, Step: "discovery", Detail: "refused"},
		{At: at(15), OK: true},
		{At: at(60), OK: true}, // 45 minutes with no probe
		{At: at(65), OK: false, Step: "sign-in page", Detail: "no password form"},
	}
	s := summarise("https://id.example", probes)
	if s.Probes != 6 || s.Failed != 3 || s.UptimePercent != 50 {
		t.Errorf("probes %d, failed %d, uptime %v", s.Probes, s.Failed, s.UptimePercent)
	}
	if len(s.Incidents) != 2 {
		t.Fatalf("incidents: %+v", s.Incidents)
	}
	first := s.Incidents[0]
	if first.Probes != 2 || first.Minutes != 10 || first.Step != "token endpoint" || first.End == nil || !first.End.Equal(at(15)) {
		t.Errorf("first incident: %+v", first)
	}
	if last := s.Incidents[1]; last.End != nil || last.Probes != 1 {
		t.Errorf("an incident still going has no end: %+v", last)
	}
	if len(s.NotProbed) != 1 || !s.NotProbed[0].From.Equal(at(15)) || !s.NotProbed[0].To.Equal(at(60)) {
		t.Errorf("not probed: %+v", s.NotProbed)
	}
	if s.NinetyDays {
		t.Error("an hour of probes counted as ninety days")
	}
	long := summarise("https://id.example", []Probe{{At: t0, OK: true}, {At: t0.Add(90 * 24 * time.Hour), OK: true}})
	if !long.NinetyDays || long.Days != 90 {
		t.Errorf("ninety days of probes: %+v", long)
	}
	short := summarise("https://id.example", []Probe{{At: t0, OK: true}, {At: t0.Add(90*24*time.Hour - time.Minute), OK: true}})
	if short.NinetyDays {
		t.Error("a minute short of ninety days counted as ninety")
	}
}

func TestTheRecordKeepsEveryProbe(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 31, 23, 58, 0, 0, time.UTC)
	for i, p := range []Probe{
		{At: t0, OK: true, Millis: 120},
		{At: t0.Add(5 * time.Minute), OK: false, Millis: 15000, Step: "discovery", Detail: `said "no", then, | more`},
	} {
		if err := keep(dir, "https://id.example", p); err != nil {
			t.Fatalf("probe %d: %v", i, err)
		}
	}
	// The second probe falls in the next month, so in its own file.
	for _, name := range []string{"2026-12.csv", "2027-01.csv", "summary.json", "README.md"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	probes, err := load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(probes) != 2 || probes[1].Detail != `said "no", then, | more` {
		t.Fatalf("read back: %+v", probes)
	}
	var s Summary
	b, _ := os.ReadFile(filepath.Join(dir, "summary.json"))
	if err := json.Unmarshal(b, &s); err != nil || s.Probes != 2 || s.Failed != 1 || len(s.Incidents) != 1 {
		t.Errorf("summary.json: %s (%v)", b, err)
	}
	readme, _ := os.ReadFile(filepath.Join(dir, "README.md"))
	if !strings.Contains(string(readme), "| Probes | 2, 1 failed |") || !strings.Contains(string(readme), "said \"no\", then, / more") {
		t.Errorf("README.md:\n%s", readme)
	}
}
