package main

// compare runs only against five local fixtures. The private input supplies
// client credentials. A measurement must never include request bodies,
// endpoint addresses, tokens, client identifiers or error messages.
import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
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

func localTransport(t *http.Transport) {
	localTLS(t, "443")
}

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

type publicKeySet struct {
	Keys []struct{ Kid, Kty, N, E string } `json:"keys"`
}

// Outside the timing window check that a client actually receives a signed
// access token and that all products perform the same signing operation.
// This is a workload check, not a general-purpose token validator.
func checkSample(token string, keys publicKeySet) error {
	bad := errors.New("expected a signed RS256 token with a matching 2048-bit published key")
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return bad
	}
	decode := base64.RawURLEncoding.DecodeString
	var header struct{ Alg, Kid string }
	h, err := decode(parts[0])
	if err != nil || json.Unmarshal(h, &header) != nil || header.Alg != "RS256" || header.Kid == "" {
		return bad
	}
	payload, err := decode(parts[1])
	var claims struct{ Exp int64 }
	if err != nil || json.Unmarshal(payload, &claims) != nil || claims.Exp <= time.Now().Unix() {
		return bad
	}
	sig, err := decode(parts[2])
	if err != nil {
		return bad
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	for _, k := range keys.Keys {
		if k.Kid != header.Kid || k.Kty != "RSA" {
			continue
		}
		n, ne := decode(k.N)
		e, ee := decode(k.E)
		if ne != nil || ee != nil || len(e) > 4 {
			continue
		}
		key := rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if key.N.BitLen() == 2048 && rsa.VerifyPKCS1v15(&key, crypto.SHA256, digest[:], sig) == nil {
			return nil
		}
	}
	return bad
}

func checkFixture(ctx context.Context, c *config) error {
	e, err := newEnv(ctx, c, true)
	if err != nil {
		return errors.New("issuer or discovery check failed")
	}
	hc := httpClient(c)
	defer hc.CloseIdleConnections()
	body, err := get(ctx, hc, e.md.JWKSURI, "")
	var keys publicKeySet
	if err != nil || json.Unmarshal(body, &keys) != nil || len(keys.Keys) == 0 {
		return errors.New("no public keys")
	}
	tok, err := clientCredentials(ctx, hc, e)
	if err != nil {
		return errors.New("client credentials grant failed")
	}
	return checkSample(tok.AccessToken, keys)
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
	opts := flag.NewFlagSet("compare", flag.ContinueOnError)
	opts.SetOutput(io.Discard)
	onlyCheck := opts.Bool("check", false, "check fixtures without timing")
	services := opts.Bool("services", false, "measure the six service rows at their documented loads")
	planOnly := opts.Bool("plan", false, "print the schedule without contacting any fixture")
	groups := opts.String("cgroups", "", "private Linux cgroup v2 mapping")
	if err := opts.Parse(args); err != nil || opts.NArg() != 0 || (*planOnly && (*onlyCheck || *groups != "")) {
		return errors.New("usage: bench compare [-check|-plan] [-services] [-cgroups FILE] < fixtures.json")
	}
	plan := comparisonPlan(*services)
	enc := json.NewEncoder(os.Stdout)
	if *planOnly {
		for _, w := range plan {
			if err := enc.Encode(w); err != nil {
				return err
			}
		}
		return nil
	}
	fs, err := readFixtures(os.Stdin)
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
			Concurrency: 4, DiscoveryVersion: f.Version, LocalComparison: true, meter: meters[i]}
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
		if res.Ops == 0 || res.Errors > 0 {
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
		return errors.New("one or more measured windows failed")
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
