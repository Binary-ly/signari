package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"
)

// A lookup on the same runner estimates its public egress address. NAT
// can choose a different address for the connection to the issuer.
type runnerReport struct {
	ProbeAt    time.Time  `json:"probe_at"`
	ObservedAt time.Time  `json:"observed_at"`
	RunID      string     `json:"run_id"`
	Attempt    string     `json:"run_attempt"`
	Runner     string     `json:"runner"`
	Source     string     `json:"source"`
	IPv4       netip.Addr `json:"public_ipv4"`
}

// Keep IPs out of the public history, logs and job summary. Only the public
// recipient key is available in Actions. Never write plaintext to disk.
func writeRunnerReport(client *http.Client, path string, at time.Time) error {
	block, _ := pem.Decode([]byte(os.Getenv("UPTIME_REPORT_PUBLIC_KEY")))
	if block == nil || block.Type != "PUBLIC KEY" {
		return errors.New("missing or invalid UPTIME_REPORT_PUBLIC_KEY")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	pub, ok := key.(*rsa.PublicKey)
	if err != nil || !ok || pub.N.BitLen() < 3072 {
		return errors.New("expected a 3072-bit or larger RSA public key")
	}
	for _, source := range []string{"https://api.ipify.org", "https://checkip.amazonaws.com"} {
		ip, ok := publicIPv4(client, source)
		if !ok {
			continue
		}
		report := runnerReport{
			ProbeAt: at.UTC().Truncate(time.Second), ObservedAt: time.Now().UTC().Truncate(time.Second),
			RunID: os.Getenv("GITHUB_RUN_ID"), Attempt: os.Getenv("GITHUB_RUN_ATTEMPT"),
			Runner: os.Getenv("RUNNER_NAME"), Source: source, IPv4: ip,
		}
		data, err := json.Marshal(report)
		if err != nil {
			return errors.New("cannot encode runner report")
		}
		sealed, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, data, nil)
		if err != nil {
			return errors.New("cannot encrypt runner report")
		}
		return os.WriteFile(path, sealed, 0o600)
	}
	return errors.New("neither address service returned a public IPv4 address")
}

func publicIPv4(client *http.Client, source string) (netip.Addr, bool) {
	res, err := client.Get(source)
	if err != nil {
		return netip.Addr{}, false
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return netip.Addr{}, false
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 65))
	if err != nil || len(body) > 64 {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(string(body)))
	return ip, err == nil && ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate() &&
		!netip.MustParsePrefix("100.64.0.0/10").Contains(ip)
}
