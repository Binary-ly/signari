package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"strings"
	"testing"

	"signari.dev/engine/internal/provision"
	"signari.dev/engine/internal/store"
)

// No real client or network fallback. Only the two token requests may write.
type verifyTransport func(*http.Request) (*http.Response, error)

func (f verifyTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestVerifyNativeTargetsReadsEveryLinkedStatus(t *testing.T) {
	e := fedoutSetup(t)
	root, err := rootKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	credentials, err := json.Marshal(map[string]string{
		"type": "service_account", "client_email": "synthetic@example.test",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, spec := range []provision.TargetSpec{
		{Kind: "entra", Slug: "entra", Credentials: []byte(`{"tenant_id":"test","client_id":"app","client_secret":"synthetic"}`)},
		{Kind: "google", Slug: "workspace", Impersonate: "op@example.test", Domain: "example.test", Credentials: credentials},
	} {
		if err := provision.AddTarget(e.ctx, e.db, root, e.org, spec); err != nil {
			t.Fatal(err)
		}
	}
	targets, err := store.LoadSCIMTargets(e.ctx, e.db, root, e.org, "")
	if err != nil || len(targets) != 2 {
		t.Fatalf("targets: %d, %v", len(targets), err)
	}
	current := e.user(t, e.org, "current@example.test")
	departed := e.user(t, e.org, "departed@example.test")
	e.exec(t, `UPDATE core.users SET status='deactivated' WHERE id=$1::uuid`, departed)
	for _, target := range targets {
		for id, remote := range map[string]string{current: "a", departed: "b"} {
			if err := store.RecordSCIMLink(e.ctx, e.db, target.ID, id, e.org, remote, id == current); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, tc := range []struct {
		name, entra, google, verdict string
		wantErr                      bool
	}{
		{"confirmed", `"accountEnabled":false`, `"suspended":true`, "no drift", false},
		{"archived", `"accountEnabled":false`, `"archived":true`, "no drift", false},
		{"active", `"accountEnabled":true`, `"suspended":false`, "CRITICAL", true},
		{"absent", `"displayName":"Former"`, `"name":{}`, "UNKNOWN", true},
		{"null", `"accountEnabled":null`, `"suspended":null`, "UNKNOWN", true},
		{"interrupted", "", "", "UNREACHABLE", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := 0
			respond := func(status int, body string) (*http.Response, error) {
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
			}
			hc := &http.Client{Transport: verifyTransport(func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodPost && (r.URL.String() == "https://oauth2.googleapis.com/token" ||
					r.URL.String() == "https://login.microsoftonline.com/test/oauth2/v2.0/token") {
					return respond(200, `{"access_token":"synthetic","expires_in":3600}`)
				}
				if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer synthetic" {
					t.Errorf("unexpected directory operation %s", r.Method)
					return respond(403, "")
				}
				reads++
				q := r.URL.Query()
				switch r.URL.Host + r.URL.Path {
				case "graph.microsoft.com/v1.0/users":
					if q.Get("$skiptoken") == "second" {
						if tc.entra == "" {
							return respond(403, "private service error")
						}
						return respond(200, `{"value":[{"id":"b","userPrincipalName":"renamed@example.test",`+tc.entra+`}]}`)
					}
					if !strings.Contains(q.Get("$select"), "accountEnabled") {
						t.Error("Graph did not request accountEnabled")
					}
					return respond(200, `{"value":[{"id":"a","accountEnabled":true}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/users?$skiptoken=second"}`)
				case "admin.googleapis.com/admin/directory/v1/users":
					if q.Get("domain") != "example.test" || !strings.Contains(q.Get("fields"), "suspended,archived") {
						t.Error("missing domain or Google status fields")
					}
					if q.Get("pageToken") == "second" {
						if tc.google == "" {
							return respond(403, "private service error")
						}
						return respond(200, `{"users":[{"id":"b","primaryEmail":"renamed@example.test",`+tc.google+`}]}`)
					}
					return respond(200, `{"users":[{"id":"a","suspended":false}],"nextPageToken":"second"}`)
				default:
					t.Errorf("unexpected endpoint %s", r.URL.Host)
					return respond(404, "")
				}
			})}
			out, err := captureStdout(t, func() error { return verifyTargets(e.ctx, e.db, targets, hc) })
			if reads != 4 || (err != nil) != tc.wantErr || strings.Count(out, tc.verdict) != 2 || strings.Contains(out, "private service error") ||
				(tc.wantErr && strings.Contains(out, "agrees")) {
				t.Errorf("%d reads, status %v, output %s", reads, err, out)
			}
			if tc.verdict == "CRITICAL" && strings.Count(out, "renamed@example.test") != 2 {
				t.Error("missed the account after a rename")
			}
		})
	}
}
