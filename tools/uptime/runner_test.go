package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRunnerReportIsPrivateAndUsesFallback(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("UPTIME_REPORT_PUBLIC_KEY", string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
	t.Setenv("GITHUB_RUN_ID", "98765432100")
	t.Setenv("GITHUB_RUN_ATTEMPT", "2")
	t.Setenv("RUNNER_NAME", "GitHub Actions 123456")
	dir := t.TempDir()
	at := time.Now().UTC().Truncate(time.Second)
	const address = "1.1.1.1"
	client := probeClient()
	var calls int
	client.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.Scheme != "https" || req.URL.RawQuery != "" || req.Header.Get("Authorization") != "" {
			t.Fatal("unexpected lookup request")
		}
		body := "not an address"
		if req.URL.Host == "checkip.amazonaws.com" {
			body = address + "\n"
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	path := filepath.Join(dir, "runner-ip.enc")
	if err := writeRunnerReport(client, path, at); err != nil {
		t.Fatal(err)
	}
	ciphertext, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 || bytes.Contains(ciphertext, []byte(address)) {
		t.Fatal("expected a sealed report from the fallback lookup")
	}
	plain, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, key, ciphertext, nil)
	if err != nil {
		t.Fatal(err)
	}
	var report runnerReport
	if err := json.Unmarshal(plain, &report); err != nil {
		t.Fatal(err)
	}
	if report.IPv4.String() != address || !report.ProbeAt.Equal(at) || report.ObservedAt.Before(at) ||
		report.RunID != "98765432100" || report.Attempt != "2" || report.Runner != "GitHub Actions 123456" {
		t.Fatal("missing or incorrect diagnostic metadata")
	}
	missing := filepath.Join(dir, "missing.enc")
	client.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return nil, io.ErrUnexpectedEOF
	})
	if err := writeRunnerReport(client, missing, at); err == nil {
		t.Fatal("both address services failed")
	}
	t.Setenv("UPTIME_REPORT_PUBLIC_KEY", "")
	if err := writeRunnerReport(client, missing, at); err == nil {
		t.Fatal("missing public key accepted")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("failed lookup or missing key wrote a diagnostic")
	}
}

func TestRunnerIPRejectsInvalidOrLocalReplies(t *testing.T) {
	for _, body := range []string{"", "127.0.0.1", "169.254.1.1", "10.1.2.3", "100.64.0.1",
		"::1", "1.1.1.1\nsecond line", "1.1.1.1" + strings.Repeat(" ", 65)} {
		client := probeClient()
		client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})
		if _, ok := publicIPv4(client, "https://example.test"); ok {
			t.Errorf("accepted %q", body)
		}
	}
}
