package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func TestPlanRejectsInconsistentAnswers(t *testing.T) {
	for _, tc := range []struct{ tag, body string }{
		{`"7"`, `{}`},
		{`"7"`, `{"dry_run":true,"changes":[]}`},
		{`"7"`, `{"dry_run":true,"config_version":8,"changes":[]}`},
		{`"7"`, `{"dry_run":false,"config_version":7,"changes":[]}`},
		{`"7"`, `{"dry_run":true,"config_version":7}`},
		{`"7"`, `{"dry_run":true,"config_version":7,"changes":[],"create":1}`},
		{`W/"7"`, `{"dry_run":true,"config_version":7,"changes":[]}`},
		{"", `{"dry_run":true,"config_version":7,"changes":[]}`},
	} {
		t.Run(tc.tag+tc.body, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.tag != "" {
					w.Header().Set("ETag", tc.tag)
				}
				fmt.Fprint(w, tc.body)
			}))
			defer srv.Close()
			c, err := New(srv.URL, "lab", nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = c.Plan(t.Context(), "org", "version: 1", false); err == nil {
				t.Error("accepted unverified plan")
			}
		})
	}
}

func TestApplyUsesOnlyThePlannedVersion(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var body struct {
			DryRun bool `json:"dry_run"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Error("expected JSON")
			return
		}
		if !body.DryRun {
			if r.Header.Get("If-Match") != `"19"` {
				t.Error("incorrect precondition")
			}
			w.WriteHeader(412)
			return
		}
		w.Header().Set("ETag", `"19"`)
		fmt.Fprint(w, `{"dry_run":true,"config_version":19,"changes":[{"action":"create","kind":"group","name":"ops"}],"create":1}`)
	}))
	defer srv.Close()
	c, err := New(srv.URL, "lab", nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := c.Plan(t.Context(), "org", "version: 1", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []int64{-1, 0} {
		if _, err := c.Apply(t.Context(), "org", "version: 1", false, v); err == nil {
			t.Error("accepted invalid version")
		}
	}
	if _, err := c.Apply(t.Context(), "org", "version: 1", false, p.ConfigVersion); !errors.Is(err, ErrMoved) || calls.Load() != 2 {
		t.Fatalf("got %v after %d calls", err, calls.Load())
	}
}

// The CI job opts into creating a group on its disposable deployment.
// Without that opt-in this checks only an empty plan and version conflicts.
func TestE2EPlanAndApplyAtTheSameVersion(t *testing.T) {
	endpoint, token, org := os.Getenv("SIGNARI_E2E_ENDPOINT"), os.Getenv("SIGNARI_E2E_TOKEN"), os.Getenv("SIGNARI_E2E_ORG_ID")
	if endpoint == "" || token == "" || org == "" {
		t.Skip("set the Admin API fixture variables")
	}
	var ca []byte
	if path := os.Getenv("SSL_CERT_FILE"); path != "" {
		var err error
		ca, err = os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
	}
	c, err := New(endpoint, token, ca)
	if err != nil {
		t.Fatal(err)
	}
	doc := "version: 1\n"
	p, err := c.Plan(t.Context(), org, doc, false)
	if err != nil {
		t.Fatal(err)
	}
	if !p.DryRun || len(p.Changes) != 0 || p.ConfigVersion <= 0 {
		t.Fatal("expected a versioned, empty plan")
	}
	a, err := c.Apply(t.Context(), org, doc, false, p.ConfigVersion)
	if err != nil {
		t.Fatal(err)
	}
	if a.DryRun || len(a.Changes) != 0 || a.ConfigVersion != p.ConfigVersion {
		t.Fatal("the no-op apply changed the version")
	}
	if os.Getenv("SIGNARI_E2E_CONFIG_WRITE") != "1" {
		if _, err = c.Apply(t.Context(), org, doc, false, p.ConfigVersion+1); !errors.Is(err, ErrMoved) {
			t.Fatalf("expected a version conflict, got %v", err)
		}
		return
	}
	doc = "version: 1\ngroups:\n  - name: operator-check\n    display_name: Operator check\n"
	p, err = c.Plan(t.Context(), org, doc, false)
	if err != nil || p.Create != 1 || len(p.Changes) != 1 || p.Changes[0].Name != "operator-check" {
		t.Fatalf("expected a plan to create one group, error %v", err)
	}
	a, err = c.Apply(t.Context(), org, doc, false, p.ConfigVersion)
	if err != nil || a.Create != 1 || a.ConfigVersion != p.ConfigVersion+1 {
		t.Fatalf("expected one versioned change, error %v", err)
	}
	if _, err = c.Apply(t.Context(), org, doc, false, p.ConfigVersion); !errors.Is(err, ErrMoved) {
		t.Fatalf("expected stale plan rejection, got %v", err)
	}
	check, err := c.Plan(t.Context(), org, doc, false)
	if err != nil || len(check.Changes) != 0 || check.ConfigVersion != a.ConfigVersion {
		t.Fatalf("expected the new group to match the file, error %v", err)
	}
	t.Log("verified a new group, stale plan refusal and fresh preview")
}

func TestOperatorConnectsOnlyToItsConfiguredEndpoint(t *testing.T) {
	for _, endpoint := range []string{"http://admin.example.test", "https://user@example.test", "https://example.test/?token=test", "https://example.test/#other"} {
		if _, err := New(endpoint, "test", nil); err == nil {
			t.Errorf("accepted %q", endpoint)
		}
	}
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Location", "/other")
		w.WriteHeader(http.StatusTemporaryRedirect)
		fmt.Fprint(w, `{"error":"redirect","detail":"test-bearer"}`)
	}))
	defer server.Close()
	c, err := New(server.URL, "test-bearer", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Plan(t.Context(), "org", "version: 1", false)
	if err == nil || requests.Load() != 1 || strings.Contains(err.Error(), "test-bearer") {
		t.Error("expected one refused request with no token in the diagnostic")
	}
}
