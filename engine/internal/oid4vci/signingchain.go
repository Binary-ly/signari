package oid4vci

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"time"
)

// SigningChains contains only operator-supplied public certificates. Each file
// pins its own CA. A wallet proof or the system trust store cannot add a root.
type SigningChains struct {
	issuer string
	chains []signingChain
}

type signingChain struct {
	leaf   *ecdsa.PublicKey
	path   []*x509.Certificate
	header []string
}

// NewSigningChains accepts a separate leaf-first PEM bundle for each signing
// key. Loading the next key's chain before promotion allows a rolling upgrade.
func NewSigningChains(issuer string, bundles [][]byte, now time.Time) (*SigningChains, error) {
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || len(bundles) == 0 {
		return nil, errors.New("credential signing needs an HTTPS issuer and at least one certificate chain")
	}
	out := &SigningChains{issuer: issuer}
	for i, b := range bundles {
		c, err := parseSigningChain(issuer, b, now)
		if err != nil {
			return nil, fmt.Errorf("credential signing chain %d: %w", i+1, err)
		}
		for _, prior := range out.chains {
			if c.leaf.Equal(prior.leaf) {
				return nil, errors.New("multiple certificates for the same credential signing key")
			}
		}
		out.chains = append(out.chains, c)
	}
	return out, nil
}

func parseSigningChain(issuer string, b []byte, now time.Time) (signingChain, error) {
	var c signingChain
	for b = bytes.TrimSpace(b); len(b) > 0; b = bytes.TrimSpace(b) {
		// pem.Decode can skip unrelated input. Reject any such prefix and
		// private key material, even if a valid certificate follows it.
		block, rest := pem.Decode(b)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) > 0 || !bytes.HasPrefix(b, []byte("-----BEGIN CERTIFICATE-----")) || bytes.Count(b[:len(b)-len(rest)], []byte("-----BEGIN ")) != 1 {
			return c, errors.New("expected only PEM certificates")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return c, err
		}
		c.path = append(c.path, cert)
		if len(c.path) > MaxX5CChainLength+1 {
			return c, errors.New("certificate chain too long")
		}
		b = rest
	}
	if len(c.path) < 2 {
		return c, errors.New("include the signing certificate and its CA root")
	}
	leaf := c.path[0]
	pk, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || pk.Curve != elliptic.P256() || leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		len(leaf.UnknownExtKeyUsage) > 0 || (len(leaf.ExtKeyUsage) > 0 && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny)) {
		return c, errors.New("expected a P-256 signing certificate with digitalSignature and no restricted extended usage")
	}
	if !slices.ContainsFunc(leaf.URIs, func(uri *url.URL) bool { return uri.String() == issuer }) {
		return c, errors.New("the signing certificate must name the exact issuer in a URI subject alternative name")
	}
	root := c.path[len(c.path)-1]
	if !root.IsCA || !bytes.Equal(root.RawIssuer, root.RawSubject) || root.CheckSignatureFrom(root) != nil {
		return c, errors.New("the last certificate must be the self-signed CA root")
	}
	opts := x509.VerifyOptions{Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool(), CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}
	opts.Roots.AddCert(root)
	for _, parent := range c.path[1 : len(c.path)-1] {
		if pk.Equal(parent.PublicKey) || parent.CheckSignatureFrom(parent) == nil {
			return c, errors.New("invalid intermediate certificate")
		}
		opts.Intermediates.AddCert(parent)
	}
	if pk.Equal(root.PublicKey) {
		return c, errors.New("the issuer must use a separate signing key")
	}
	paths, err := leaf.Verify(opts)
	if err != nil {
		return c, fmt.Errorf("verifying signing path: %w", err)
	}
	if !slices.ContainsFunc(paths, func(p []*x509.Certificate) bool { return slices.EqualFunc(p, c.path, (*x509.Certificate).Equal) }) {
		return c, errors.New("supply only the certificates on the verified path, in leaf-first order")
	}
	c.leaf = pk
	// HAIP 1.0 §6.1.1: the trust anchor stays out of both JOSE headers.
	for _, cert := range c.path[:len(c.path)-1] {
		c.header = append(c.header, base64.StdEncoding.EncodeToString(cert.Raw))
	}
	return c, nil
}

// Header selects by the actual signing key, never by a client-supplied kid.
// The validated path is immutable. Recheck every validity window at use.
func (s *SigningChains) Header(issuer string, public crypto.PublicKey, now time.Time) ([]string, error) {
	if issuer != s.issuer {
		return nil, errors.New("credential certificates belong to a different issuer")
	}
	for _, c := range s.chains {
		if !c.leaf.Equal(public) {
			continue
		}
		for _, cert := range c.path {
			if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
				return nil, errors.New("credential signing certificate is outside its validity period")
			}
		}
		return slices.Clone(c.header), nil
	}
	return nil, errors.New("no credential certificate matches the active ES256 signing key")
}
