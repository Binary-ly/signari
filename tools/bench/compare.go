package main

// compare runs only against five local fixtures. The private input supplies
// client credentials. A measurement must never include request bodies,
// endpoint addresses, tokens, client identifiers or error messages.
import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type fixture struct {
	Version string `json:"version"`
	Issuer  string `json:"issuer"`
	Client  string `json:"client"`
	Secret  string `json:"secret"`
	Scope   string `json:"scope"`
}

var releasePattern = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+$`)
var buildPattern = regexp.MustCompile(`^[a-f0-9]{12}$`)

type comparisonCase struct {
	name                     string
	workers, warmup, seconds int
}

func comparisonCases(services bool) []comparisonCase {
	if services {
		return []comparisonCase{
			{"discovery", 4, 8, 25}, {"jwks", 4, 8, 25},
			{"client-credentials", 4, 8, 30}, {"client-credentials", 8, 8, 30},
			{"client-credentials", 12, 8, 30}, {"client-credentials", 32, 8, 30},
		}
	}
	return []comparisonCase{{"discovery", 4, 2, 5}, {"jwks", 4, 2, 5}, {"client-credentials", 4, 2, 5}}
}

func readFixtures(r io.Reader) ([]fixture, error) {
	var fs []fixture
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	if d.Decode(&fs) != nil || d.Decode(new(any)) != io.EOF || len(fs) != 5 {
		return nil, errors.New("expected an array of five release fixtures on stdin")
	}
	for i, f := range fs {
		u, err := url.Parse(f.Issuer)
		versionOK := releasePattern.MatchString(f.Version) || (i == 0 && buildPattern.MatchString(f.Version))
		if err != nil || discoveryAddress(f.Issuer, true) != nil || u.Host != fmt.Sprintf("%c.test", 'a'+i) || !versionOK || f.Client == "" || f.Secret == "" {
			return nil, fmt.Errorf("invalid issuer, release or credentials for fixture %d", i+1)
		}
	}
	return fs, nil
}

// Rotating the start by one each round gives each provider every position.
func position(round, slot int) int { return (round + slot) % 5 }

// Keep the issuer URL and SNI unchanged when a local fixture listens on
// an unprivileged port. Only the actual loopback socket changes.
func localTLS(t *http.Transport, listener string) {
	t.Proxy = nil
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		_, port, err := net.SplitHostPort(addr)
		if err != nil || port != "443" {
			return nil, errors.New("expected a local TLS fixture")
		}
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", listener))
	}
}

type comparisonRecord struct {
	result
	Version  string `json:"version"`
	Position int    `json:"position"`
	Warmup   int    `json:"warmup_s"`
	Window   int    `json:"window_s"`
	Signing  string `json:"signing"`
}

// The plan contains no addresses or credentials. A dry run emits exactly
// the schedule used by the timing loop, without reading private input.
type plannedWindow struct {
	Round    int    `json:"round"`
	Position int    `json:"position"`
	Target   string `json:"target"`
	Scenario string `json:"scenario"`
	Workers  int    `json:"concurrency"`
	Warmup   int    `json:"warmup_s"`
	Seconds  int    `json:"window_s"`
}

func comparisonPlan(services bool) []plannedWindow {
	var plan []plannedWindow
	for round := range 5 {
		for _, w := range comparisonCases(services) {
			for slot := range 5 {
				plan = append(plan, plannedWindow{
					Round: round + 1, Position: slot + 1, Target: string(rune('A' + position(round, slot))),
					Scenario: w.name, Workers: w.workers, Warmup: w.warmup, Seconds: w.seconds,
				})
			}
		}
	}
	return plan
}

func compare(args []string) error {
	return runComparison(args, os.Stdin, os.Stdout)
}

func runComparison(args []string, in io.Reader, out io.Writer) error {
	opts := flag.NewFlagSet("compare", flag.ContinueOnError)
	opts.SetOutput(io.Discard)
	onlyCheck := opts.Bool("check", false, "check fixtures without timing")
	services := opts.Bool("services", false, "measure the six service rows at their documented loads")
	planOnly := opts.Bool("plan", false, "print the schedule without contacting any fixture")
	groups := opts.String("cgroups", "", "private Linux cgroup v2 mapping")
	ca := opts.String("ca", "", "PEM trust bundle for the five lab hosts")
	port := opts.Int("port", 443, "local TLS listener on 127.0.0.1")
	if err := opts.Parse(args); err != nil || opts.NArg() != 0 || (*port != 443 && (*port < 1024 || *port > 65535)) ||
		(*planOnly && (*onlyCheck || *groups != "" || *ca != "" || *port != 443)) {
		return errors.New("usage: bench compare [-check|-plan] [-services] [-cgroups FILE] [-ca FILE] [-port PORT] < fixtures.json")
	}
	plan := comparisonPlan(*services)
	enc := json.NewEncoder(out)
	if *planOnly {
		for _, w := range plan {
			if err := enc.Encode(w); err != nil {
				return err
			}
		}
		return nil
	}
	fs, err := readFixtures(in)
	if err != nil {
		return err
	}
	roots, err := labRoots(*ca)
	if err != nil {
		return err
	}
	meters, err := loadMeters(*groups, len(fs))
	if err != nil {
		return err
	}
	ctx := context.Background()
	configs := make([]*config, len(fs))
	for i, f := range fs {
		c := &config{Issuer: f.Issuer, ClientID: f.Client, ClientSecret: f.Secret, CCScope: f.Scope,
			Concurrency: 4, DiscoveryVersion: f.Version, comparisonPort: strconv.Itoa(*port), httpRoots: roots, meter: meters[i]}
		configs[i] = c
		if err := c.meter.preflight(func() error { return checkFixture(ctx, c) }); err != nil {
			return fmt.Errorf("fixture %c: %w", 'A'+i, err)
		}
		fmt.Fprintf(os.Stderr, "fixture %c %s checked\n", 'A'+i, f.Version)
	}
	if *onlyCheck {
		return nil
	}
	failed := false
	for _, w := range plan {
		i := int(w.Target[0] - 'A')
		c := *configs[i]
		c.Concurrency = w.Workers
		c.Warmup = time.Duration(w.Warmup) * time.Second
		c.Duration = time.Duration(w.Seconds) * time.Second
		if w.Scenario == "client-credentials" {
			if err := checkFixture(ctx, &c); err != nil {
				return fmt.Errorf("fixture %s: %w", w.Target, err)
			}
		}
		res, measureErr := measure(ctx, &c, w.Scenario, scenarios[w.Scenario])
		if measureErr != nil && res.Seconds == 0 {
			if errors.Is(measureErr, errCounters) {
				return fmt.Errorf("round %d fixture %s: %w", w.Round, w.Target, errCounters)
			}
			return fmt.Errorf("round %d fixture %s: %s setup failed", w.Round, w.Target, w.Scenario)
		}
		res.Round, res.Target = w.Round, w.Target
		res.FirstError, res.FirstShed = "", ""
		if res.Ops == 0 || res.Errors > 0 || res.Checks == nil || res.Checks.Errors > 0 || res.Checks.Ops == 0 {
			failed = true
		}
		if err := enc.Encode(comparisonRecord{res, fs[i].Version, w.Position, w.Warmup, w.Seconds, "RS256/2048"}); err != nil {
			return err
		}
		if measureErr != nil {
			// After the workers have run, measure only returns a sanitized
			// counter error. Never echo a fixture's setup response.
			return fmt.Errorf("round %d fixture %s: %w", w.Round, w.Target, measureErr)
		}
	}
	if failed {
		return errors.New("one or more warm-up or measurement windows failed")
	}
	return nil
}

func checkOrigin(raw string, md discovery) error {
	origin, err := url.Parse(raw)
	if err != nil {
		return err
	}
	for _, addr := range []string{md.AuthorizationEndpoint, md.TokenEndpoint, md.JWKSURI} {
		u, err := url.Parse(addr)
		if err != nil || u.Scheme != "https" || !strings.EqualFold(origin.Host, u.Host) || u.User != nil {
			return errors.New("fixture advertised an endpoint outside its origin")
		}
	}
	return nil
}
