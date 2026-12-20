// Command uptime probes a public Signari deployment once, adds the result to a record
// kept in a directory, and rewrites the record's summary: when probing began, how many
// probes there were and how many failed, the uptime they show, and every incident.
//
//	uptime -issuer https://conformance.signari.dev -record ./record
//
// A probe is what someone about to sign in needs, asked from outside, with no credential:
//
//  1. discovery answers 200 and names the issuer;
//  2. the published signing keys answer 200 with at least one key;
//  3. the sign-in page answers 200 with its password form;
//  4. the token endpoint refuses an application it has never heard of with 401
//     invalid_client, which it can say only after looking in its database.
//
// The probe passes when all four do, each within 15 seconds. The record is one CSV file a
// month (time, result, milliseconds, the step that failed and what it saw), README.md, and
// summary.json for programs. An incident is a run of failed probes, from the first until
// the next that passed. A gap of more than 30 minutes between probes is listed as not
// probed, since the scheduler that runs this can be late, and it counts neither way.
//
// The exit status is 0 whatever the probe saw, and 1 only when the record could not be
// written: a failed probe is a result to keep, not a failure of this command.
package main

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	// notProbed is the longest gap between two probes that still counts as watched.
	notProbed = 30 * time.Minute
	// ninetyDays is the claim's span: G4.4 in release/v1.json.
	ninetyDays = 90 * 24 * time.Hour
	// Alert once on the third timeout, even if the outage continues.
	timeoutThreshold = 3
)

func main() {
	issuer := flag.String("issuer", "", "the deployment's issuer")
	record := flag.String("record", "", "the record's directory")
	report := flag.String("runner-report", "", "optional encrypted runner diagnostic for a failed probe")
	flag.Parse()
	if *issuer == "" || *record == "" {
		fmt.Fprintln(os.Stderr, "usage: uptime -issuer https://login.example.com -record DIR")
		os.Exit(2)
	}
	p := probe(probeClient(), strings.TrimSuffix(*issuer, "/"), time.Now().UTC())
	if p.OK {
		fmt.Printf("%s: up, %d ms\n", p.At.Format(time.RFC3339), p.Millis)
	} else {
		fmt.Printf("%s: DOWN at %s: %s\n", p.At.Format(time.RFC3339), p.Step, p.Detail)
	}
	if err := keep(*record, *issuer, p); err != nil {
		fmt.Fprintln(os.Stderr, "keeping the probe:", err)
		os.Exit(1)
	}
	// Diagnostics must never replace the observation or prevent its publication.
	if !p.OK && *report != "" {
		client := probeClient()
		client.Timeout = 4 * time.Second
		if err := writeRunnerReport(client, *report, p.At); err != nil {
			fmt.Fprintln(os.Stderr, "runner diagnostic unavailable:", err)
		}
	}
}

func probeClient() *http.Client {
	return &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Probe is one probe's result.
type Probe struct {
	At     time.Time
	OK     bool
	Millis int64
	Step   string
	Detail string
}

func probe(hc *http.Client, issuer string, now time.Time) Probe {
	start := time.Now()
	p := Probe{At: now}
	fail := func(step string, err error) Probe {
		p.Step, p.Detail = step, oneLine(err.Error())
		p.Millis = time.Since(start).Milliseconds()
		return p
	}
	var disc struct {
		Issuer        string `json:"issuer"`
		JWKSURI       string `json:"jwks_uri"`
		TokenEndpoint string `json:"token_endpoint"`
	}
	if err := getJSON(hc, issuer+"/.well-known/openid-configuration", &disc); err != nil {
		return fail("discovery", err)
	}
	if disc.Issuer != issuer {
		return fail("discovery", fmt.Errorf("names the issuer %q", disc.Issuer))
	}
	var keys struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := getJSON(hc, disc.JWKSURI, &keys); err != nil {
		return fail("signing keys", err)
	}
	if len(keys.Keys) == 0 {
		return fail("signing keys", errors.New("none published"))
	}
	page, err := get(hc, issuer+"/login")
	if err != nil {
		return fail("sign-in page", err)
	}
	if !strings.Contains(strings.ToLower(string(page)), `type="password"`) {
		return fail("sign-in page", errors.New("no password form"))
	}
	req, err := http.NewRequest("POST", disc.TokenEndpoint, strings.NewReader(url.Values{"grant_type": {"client_credentials"}}.Encode()))
	if err != nil {
		return fail("token endpoint", errors.New("invalid endpoint URL"))
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("uptime-probe-unregistered", "none")
	resp, err := send(hc, req)
	if err != nil {
		return fail("token endpoint", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return fail("token endpoint", fmt.Errorf("reading response: %w", err))
	}
	var te struct {
		Error string `json:"error"`
	}
	if resp.StatusCode != http.StatusUnauthorized || json.Unmarshal(body, &te) != nil || te.Error != "invalid_client" {
		return fail("token endpoint", fmt.Errorf("expected 401 invalid_client, got %s", resp.Status))
	}
	p.OK = true
	p.Millis = time.Since(start).Milliseconds()
	return p
}

func send(hc *http.Client, req *http.Request) (*http.Response, error) {
	// A timeout before the request reaches the web server looks like a slow
	// application otherwise. Trace callbacks can run on other goroutines.
	var phase atomic.Value
	phase.Store("connecting")
	trace := &httptrace.ClientTrace{
		DNSStart:          func(httptrace.DNSStartInfo) { phase.Store("DNS lookup") },
		ConnectStart:      func(string, string) { phase.Store("TCP connect") },
		TLSHandshakeStart: func() { phase.Store("TLS handshake") },
		GotConn:           func(httptrace.GotConnInfo) { phase.Store("writing request") },
		WroteRequest:      func(httptrace.WroteRequestInfo) { phase.Store("waiting for response") },
	}
	resp, err := hc.Do(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
	if err != nil {
		where := phase.Load().(string)
		var networkError net.Error
		if where == "TCP connect" && errors.As(err, &networkError) && networkError.Timeout() {
			where = "TCP connect timeout"
		}
		return nil, fmt.Errorf("%s: %w", where, err)
	}
	return resp, nil
}

func get(hc *http.Client, u string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return nil, errors.New("invalid endpoint URL")
	}
	resp, err := send(hc, req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", u, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}
	return body, nil
}

func getJSON(hc *http.Client, u string, into any) error {
	body, err := get(hc, u)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, into); err != nil {
		return fmt.Errorf("%s: %w", u, err)
	}
	return nil
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

// keep appends the probe to its month's file and rewrites the summary from every file.
func keep(dir, issuer string, p Probe) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	name := filepath.Join(dir, p.At.Format("2006-01")+".csv")
	_, statErr := os.Stat(name)
	f, err := os.OpenFile(name, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	w := csv.NewWriter(f)
	if errors.Is(statErr, os.ErrNotExist) {
		_ = w.Write([]string{"time", "result", "ms", "step", "detail"})
	}
	result := "up"
	if !p.OK {
		result = "down"
	}
	_ = w.Write([]string{p.At.Format(time.RFC3339), result, strconv.FormatInt(p.Millis, 10), p.Step, p.Detail})
	w.Flush()
	if err := w.Error(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	probes, err := load(dir)
	if err != nil {
		return err
	}
	s := summarise(issuer, probes)
	js, _ := json.MarshalIndent(s, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "summary.json"), append(js, '\n'), 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "README.md"), []byte(readme(s)), 0o644)
}

func load(dir string) ([]Probe, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.csv"))
	if err != nil {
		return nil, err
	}
	var out []Probe
	for _, name := range files {
		f, err := os.Open(name)
		if err != nil {
			return nil, err
		}
		rows, err := csv.NewReader(f).ReadAll()
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		for _, r := range rows {
			if len(r) != 5 || r[0] == "time" {
				continue
			}
			at, err := time.Parse(time.RFC3339, r[0])
			if err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			ms, _ := strconv.ParseInt(r[2], 10, 64)
			out = append(out, Probe{At: at, OK: r[1] == "up", Millis: ms, Step: r[3], Detail: r[4]})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At.Before(out[j].At) })
	return out, nil
}

// Summary is the record in numbers.
type Summary struct {
	Issuer          string     `json:"issuer"`
	Since           time.Time  `json:"since"`
	Last            time.Time  `json:"last"`
	LastOK          bool       `json:"last_ok"`
	LastStep        string     `json:"last_step,omitempty"`
	LastDetail      string     `json:"last_detail,omitempty"`
	ConnectTimeouts int        `json:"consecutive_connect_timeouts"`
	Alert           bool       `json:"alert"`
	Days            int        `json:"days"`
	ObservedSeconds int64      `json:"observed_seconds"`
	NinetyDays      bool       `json:"ninety_days"`
	Probes          int        `json:"probes"`
	Failed          int        `json:"failed"`
	UptimePercent   float64    `json:"uptime_percent"`
	Incidents       []Incident `json:"incidents"`
	NotProbed       []Gap      `json:"not_probed"`
}

// Incident is a run of failed probes.
type Incident struct {
	Start       time.Time  `json:"start"`
	End         *time.Time `json:"end"`
	Minutes     int        `json:"minutes"`
	Interrupted bool       `json:"interrupted,omitempty"`
	Probes      int        `json:"probes"`
	Step        string     `json:"step"`
	Detail      string     `json:"detail"`
}

// Gap is a stretch longer than notProbed with no probe.
type Gap struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

func (p Probe) connectTimeout() bool {
	if p.OK {
		return false
	}
	if strings.HasPrefix(p.Detail, "TCP connect timeout:") {
		return true
	}
	// Before the explicit timeout label the CSV included only the phase
	// and Go's error. Keep a streak across the upgrade without changing rows.
	detail, ok := strings.CutPrefix(p.Detail, "TCP connect: ")
	return ok && (detail == "timeout" || strings.Contains(detail, "context deadline exceeded") ||
		strings.HasSuffix(detail, "i/o timeout") || strings.HasSuffix(detail, "connection timed out"))
}

func summarise(issuer string, probes []Probe) Summary {
	s := Summary{Issuer: issuer, Incidents: []Incident{}, NotProbed: []Gap{}}
	if len(probes) == 0 {
		return s
	}
	last := probes[len(probes)-1]
	s.Since, s.Last, s.LastOK = probes[0].At, last.At, last.OK
	// An incident describes its first failure. The runner needs this sample's
	// failure even when the sequence began at a different step.
	if !last.OK {
		s.LastStep, s.LastDetail = last.Step, last.Detail
	}
	span := s.Last.Sub(s.Since)
	s.Days = int(span / (24 * time.Hour))
	var observed time.Duration
	var open *Incident
	for i, p := range probes {
		s.Probes++
		if i > 0 {
			prev := probes[i-1].At
			if gap := p.At.Sub(prev); gap <= notProbed {
				observed += gap
			} else {
				s.ConnectTimeouts = 0
				if open != nil {
					open.Interrupted = true
					open.Minutes = int(prev.Sub(open.Start).Round(time.Minute) / time.Minute)
					s.Incidents = append(s.Incidents, *open)
					open = nil
				}
				s.NotProbed = append(s.NotProbed, Gap{From: prev, To: p.At})
			}
		}
		if p.connectTimeout() {
			s.ConnectTimeouts++
		} else {
			s.ConnectTimeouts = 0
		}
		if !p.OK {
			s.Failed++
			if open == nil {
				open = &Incident{Start: p.At, Step: p.Step, Detail: p.Detail}
			}
			open.Probes++
			continue
		}
		if open != nil {
			end := p.At
			open.End = &end
			open.Minutes = int(end.Sub(open.Start).Round(time.Minute) / time.Minute)
			s.Incidents = append(s.Incidents, *open)
			open = nil
		}
	}
	if open != nil {
		open.Minutes = int(s.Last.Sub(open.Start).Round(time.Minute) / time.Minute)
		s.Incidents = append(s.Incidents, *open)
	}
	s.ObservedSeconds = int64(observed / time.Second)
	s.Alert = !s.LastOK && (s.ConnectTimeouts == 0 || s.ConnectTimeouts == timeoutThreshold)
	s.NinetyDays = observed >= ninetyDays
	s.UptimePercent = float64(int(float64(s.Probes-s.Failed)/float64(s.Probes)*100000)) / 1000
	return s
}

func readme(s Summary) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Uptime of %s\n\n", s.Issuer)
	b.WriteString("The workflow requests a probe of Signari's public deployment every five\n")
	b.WriteString("minutes (`tools/uptime`). Actual intervals vary. A probe asks for discovery,\n")
	b.WriteString("the signing keys and the sign-in page, and has the token endpoint refuse an unknown\n")
	b.WriteString("application, which needs its database. Each month's probes are in its CSV file.\n\n")
	if s.Probes == 0 {
		b.WriteString("No probe yet.\n")
		return b.String()
	}
	fmt.Fprintf(&b, "| | |\n|---|---|\n")
	fmt.Fprintf(&b, "| Probed since | %s |\n", s.Since.Format("2 January 2006 15:04 UTC"))
	fmt.Fprintf(&b, "| Last probe | %s |\n", s.Last.Format("2 January 2006 15:04 UTC"))
	fmt.Fprintf(&b, "| Calendar days | %d |\n", s.Days)
	fmt.Fprintf(&b, "| Observed hours (gaps excluded) | %.2f |\n", float64(s.ObservedSeconds)/3600)
	fmt.Fprintf(&b, "| Probes | %d, %d failed |\n", s.Probes, s.Failed)
	fmt.Fprintf(&b, "| Success rate | %.3f%% of probes |\n", s.UptimePercent)
	fmt.Fprintf(&b, "| Incidents | %d |\n\n", len(s.Incidents))
	b.WriteString("## Incidents\n\n")
	if len(s.Incidents) == 0 {
		b.WriteString("None.\n\n")
	} else {
		b.WriteString("| Began | Ended | Minutes | Failed probes | First failure |\n|---|---|---|---|---|\n")
		for i := len(s.Incidents) - 1; i >= 0; i-- {
			in := s.Incidents[i]
			end := "not yet"
			if in.Interrupted {
				end = "unknown (gap)"
			} else if in.End != nil {
				end = in.End.Format("2006-01-02 15:04")
			}
			fmt.Fprintf(&b, "| %s | %s | %d | %d | %s: %s |\n", in.Start.Format("2006-01-02 15:04"), end, in.Minutes, in.Probes, in.Step, strings.ReplaceAll(in.Detail, "|", "/"))
		}
		b.WriteString("\n")
	}
	b.WriteString("## Not probed\n\n")
	b.WriteString("Stretches of more than 30 minutes with no probe, when the scheduler ran late. They\n")
	b.WriteString("count neither as up nor as down.\n\n")
	if len(s.NotProbed) == 0 {
		b.WriteString("None.\n")
	} else {
		for _, g := range s.NotProbed {
			fmt.Fprintf(&b, "- %s to %s\n", g.From.Format("2006-01-02 15:04"), g.To.Format("2006-01-02 15:04"))
		}
	}
	return b.String()
}
