package signari

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// NewClient uses the operator's trust settings for this Admin API alone.
// Certificate paths never enter a Terraform plan or its state.
func NewClient(endpoint, token string) (*Client, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" || u.User != nil || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("expected an Admin API base URL without user information, query or fragment")
	}
	ca := os.Getenv("SIGNARI_ADMIN_CA_FILE")
	cert, key := os.Getenv("SIGNARI_ADMIN_CLIENT_CERT"), os.Getenv("SIGNARI_ADMIN_CLIENT_KEY")
	if (cert == "") != (key == "") {
		return nil, errors.New("set SIGNARI_ADMIN_CLIENT_CERT and SIGNARI_ADMIN_CLIENT_KEY together")
	}
	if u.Scheme != "https" {
		// Match the local HTTP exception of signari api. Never silently
		// discard a requested authority or client certificate.
		local := u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback()
		if u.Scheme != "http" || !local || ca != "" || cert != "" {
			return nil, errors.New("use HTTPS for the Admin API endpoint. HTTP is only for a local test without TLS settings")
		}
	}

	conf := &tls.Config{MinVersion: tls.VersionTLS12}
	if ca != "" {
		data, err := os.ReadFile(ca)
		if err != nil {
			return nil, fmt.Errorf("reading SIGNARI_ADMIN_CA_FILE: %w", err)
		}
		conf.RootCAs = x509.NewCertPool()
		if !conf.RootCAs.AppendCertsFromPEM(data) {
			return nil, errors.New("SIGNARI_ADMIN_CA_FILE must contain a PEM certificate")
		}
	}
	if cert != "" {
		pair, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			return nil, fmt.Errorf("loading the Admin API client certificate and key: %w", err)
		}
		conf.Certificates = []tls.Certificate{pair}
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = conf
	if cert != "" {
		// Preserve the direct connection used for mutual TLS.
		transport.Proxy = nil
	}
	return &Client{
		Endpoint: strings.TrimRight(endpoint, "/"),
		Token:    token,
		HTTP: &http.Client{
			Timeout:   30 * time.Second,
			Transport: transport,
			// Only the configured endpoint may receive the token and write body.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}
