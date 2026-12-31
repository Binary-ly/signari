// Package admin is the operator's Admin API client: the one route it uses, the
// configuration file's plan and apply (docs/admin-api.md,
// POST /admin/organizations/{orgID}/config).
package admin

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Change is one line of a plan.
type Change struct {
	Action      string `json:"action"`
	Kind        string `json:"kind"`
	Name        string `json:"name"`
	Detail      string `json:"detail"`
	Destructive bool   `json:"destructive"`
}

// Minted is a secret an apply made, answered once and never again.
type Minted struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Secret string `json:"secret"`
}

// Result is the route's answer, to a plan or an apply.
type Result struct {
	DryRun        bool     `json:"dry_run"`
	Changes       []Change `json:"changes"`
	Create        int      `json:"create"`
	Update        int      `json:"update"`
	Delete        int      `json:"delete"`
	ConfigVersion int64    `json:"config_version"`
	Minted        []Minted `json:"minted"`
}

// ErrMoved is an apply refused because the deployment's configuration changed
// after it was planned (412): plan again.
var ErrMoved = errors.New("the configuration changed after it was planned")

// Error is any other refusal, with the route's own error code.
type Error struct {
	Status      int
	Code        string
	Description string
}

func (e *Error) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("%d %s: %s", e.Status, e.Code, e.Description)
	}
	return fmt.Sprintf("%d %s", e.Status, e.Code)
}

// Client plans and applies one organisation's file.
type Client interface {
	Plan(ctx context.Context, org, document string, prune bool) (*Result, error)
	Apply(ctx context.Context, org, document string, prune bool, planned int64) (*Result, error)
}

// New is the client for an endpoint, a token, and the CA that issued the endpoint's
// certificate when it is not one the system trusts.
func New(endpoint, token string, caPEM []byte) (Client, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("expected an Admin API base URL without credentials, query or fragment")
	}
	if u.Scheme != "https" {
		local := u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback()
		if u.Scheme != "http" || !local || len(caPEM) != 0 {
			return nil, errors.New("use HTTPS for the Admin API. HTTP is only for a loopback test without a CA")
		}
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if len(caPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("the CA Secret holds no certificate")
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &client{base: strings.TrimRight(endpoint, "/"), token: token,
		http: &http.Client{Transport: transport, Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}}, nil
}

type client struct {
	base, token string
	http        *http.Client
}

func (c *client) Plan(ctx context.Context, org, document string, prune bool) (*Result, error) {
	return c.post(ctx, org, document, prune, true, 0)
}

// Apply applies the file as it was planned: the planned version goes as If-Match,
// so an apply over a deployment that moved since is refused rather than applying a
// plan nobody saw (RFC 7232; the Terraform provider sends it the same way).
func (c *client) Apply(ctx context.Context, org, document string, prune bool, planned int64) (*Result, error) {
	if planned <= 0 {
		return nil, errors.New("apply requires a positive version from a successful plan")
	}
	return c.post(ctx, org, document, prune, false, planned)
}

func (c *client) post(ctx context.Context, org, document string, prune, dryRun bool, ifMatch int64) (*Result, error) {
	body, err := json.Marshal(map[string]any{"document": document, "prune": prune, "dry_run": dryRun})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.base+"/admin/organizations/"+url.PathEscape(org)+"/config", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	if !dryRun {
		req.Header.Set("If-Match", fmt.Sprintf("%q", fmt.Sprint(ifMatch)))
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	switch {
	case resp.StatusCode == http.StatusPreconditionFailed:
		return nil, ErrMoved
	case resp.StatusCode != http.StatusOK:
		// The route answers {"error": code, "detail": why} (adminapi/configapply.go).
		var e struct {
			Error  string `json:"error"`
			Detail string `json:"detail"`
		}
		_ = json.Unmarshal(raw, &e)
		// The error can become a public Kubernetes condition.
		if c.token != "" {
			e.Error = strings.ReplaceAll(e.Error, c.token, "[redacted]")
			e.Detail = strings.ReplaceAll(e.Detail, c.token, "[redacted]")
		}
		return nil, &Error{Status: resp.StatusCode, Code: e.Error, Description: e.Detail}
	}
	// An absent dry_run must not look like an apply. In particular, an
	// empty JSON object must never make a resource Ready.
	var reply struct {
		Result
		Mode *bool `json:"dry_run"`
	}
	if err := json.Unmarshal(raw, &reply); err != nil {
		return nil, fmt.Errorf("reading the Admin API's answer: %w", err)
	}
	r := &reply.Result
	tags := resp.Header.Values("ETag")
	if reply.Mode == nil || *reply.Mode != dryRun || r.ConfigVersion <= 0 || len(tags) != 1 ||
		tags[0] != fmt.Sprintf(`"%d"`, r.ConfigVersion) || !r.complete() || (dryRun && len(r.Minted) != 0) {
		return nil, errors.New("incomplete configuration response or mismatched version")
	}
	r.DryRun = dryRun
	return r, nil
}

func (r *Result) complete() bool {
	if r.Changes == nil {
		return false
	}
	var creates, updates, deletes int
	for _, change := range r.Changes {
		switch change.Action {
		case "create":
			creates++
		case "update":
			updates++
		case "delete":
			deletes++
		default:
			return false
		}
	}
	return creates == r.Create && updates == r.Update && deletes == r.Delete
}
