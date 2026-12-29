package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"signari.dev/terraform-provider-signari/internal/signari"
)

func TestExistingResourcesNeedAVersion(t *testing.T) {
	var writes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writes.Add(1)
		}
		w.Header().Set("ETag", `"42"`)
		fmt.Fprint(w, `{"client_id":"app","org_id":"org-1","client_type":"confidential","enabled":true}`)
	}))
	defer srv.Close()
	r := newResource(t, srv.URL, true)
	_, ty := clientSchema(t)
	for _, v := range []int64{0, -1} {
		if !update(t, r, v).Diagnostics.HasError() {
			t.Error("update allowed without a usable version")
		}
		var out resource.DeleteResponse
		r.Delete(t.Context(), resource.DeleteRequest{State: clientState(t, r, ty, true, v)}, &out)
		if !out.Diagnostics.HasError() {
			t.Error("delete allowed without a usable version")
		}
	}
	if writes.Load() != 0 {
		t.Fatalf("sent %d unprotected changes", writes.Load())
	}
}

func TestConfigurationRejectsUnusablePlans(t *testing.T) {
	for _, tc := range []struct{ tag, body string }{
		{`"7"`, `{"dry_run":true,"config_version":7,"changes":[],"create":1}`},
		{`"7"`, `{}`},
		{`"7"`, `{"dry_run":true,"changes":[]}`},
		{`"7"`, `{"dry_run":true,"config_version":8,"changes":[]}`},
		{`"7"`, `{"dry_run":false,"config_version":7,"changes":[]}`},
		{`"7"`, `{"dry_run":true,"config_version":7}`},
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
			r := configurationResource{data: &providerData{conditional: true, client: &signari.Client{Endpoint: srv.URL}}}
			if _, err := r.send(context.Background(), "org", "version: 1", false, true, 0); err == nil {
				t.Error("accepted an incomplete or inconsistent dry run")
			}
		})
	}
}

func TestUnknownPlannedVersionCannotApply(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		fmt.Fprint(w, `{"dry_run":false,"changes":[],"config_version":7}`)
	}))
	defer srv.Close()
	h := newHarness[configurationModel](t, &configurationResource{}, &providerData{conditional: true, client: &signari.Client{Endpoint: srv.URL}})
	for _, v := range []types.Int64{types.Int64Null(), types.Int64Unknown(), types.Int64Value(0)} {
		m := configurationModel{OrgID: types.StringValue("org"), Document: types.StringValue("version: 1"), Prune: types.BoolValue(false), PlannedAt: v, Changes: types.ListUnknown(types.StringType), Drift: types.ListUnknown(types.StringType), Minted: types.MapUnknown(types.StringType)}
		_, d := h.create(m)
		if !d.HasError() {
			t.Error("applied an unversioned plan")
		}
	}
	if calls.Load() != 0 {
		t.Errorf("sent %d requests without a plan version", calls.Load())
	}
}

func TestUnknownPruneDoesNotReuseAPlan(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
	}))
	defer srv.Close()
	d := &providerData{conditional: true, client: &signari.Client{Endpoint: srv.URL}}
	h := newHarness[configurationModel](t, &configurationResource{}, d)
	plan := configurationModel{OrgID: types.StringValue("org"), Document: types.StringValue("version: 1"),
		Prune: types.BoolUnknown(), PlannedAt: types.Int64Value(7), Changes: types.ListUnknown(types.StringType),
		Drift: types.ListUnknown(types.StringType), Minted: types.MapUnknown(types.StringType)}
	p, diags := h.planned(h.null(), plan)
	if diags.HasError() {
		t.Fatal(diags)
	}
	var deferred configurationModel
	if diag := p.Get(t.Context(), &deferred); diag.HasError() || !deferred.PlannedAt.IsUnknown() {
		t.Fatalf("unknown deletion setting retained an approved version: %v", diag)
	}
	if _, diag := h.createFrom(p); !diag.HasError() || calls.Load() != 0 {
		t.Fatal("sent a request before the deletion setting was known")
	}
}

func TestOnlyOwnedChangesAdvanceTheWriteChain(t *testing.T) {
	d := &providerData{conditional: true}
	sent := int64(0)
	run := func(read, reported int64) {
		t.Helper()
		if err := d.write(observed(read), func(version int64) (int64, error) { sent = version; return reported, nil }); err != nil {
			t.Fatal(err)
		}
	}
	run(17, 18)
	run(17, 18)
	if sent != 18 {
		t.Fatalf("lost the provider's write after no change: %d", sent)
	}
	run(17, 21)
	run(17, 0)
	if sent != 17 {
		t.Fatal("took credit for missing versions")
	}
}

func TestUnchangedConfigurationCannotClaimAnotherWritersVersion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"8"`)
		fmt.Fprint(w, `{"dry_run":false,"changes":[],"config_version":8}`)
	}))
	defer srv.Close()
	d := &providerData{conditional: true, client: &signari.Client{Endpoint: srv.URL}}
	r := configurationResource{data: d}
	if _, err := r.send(t.Context(), "org", "version: 1", false, false, 7); err != nil {
		t.Fatal(err)
	}
	err := d.write(observed(7), func(held int64) (int64, error) {
		if held != 7 {
			t.Fatalf("unchanged application claimed version %d", held)
		}
		return 0, nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestPlanWithNewDocumentAndNoChangesUsesTheLatestRead(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"9"`)
		fmt.Fprint(w, `{"dry_run":true,"changes":[],"config_version":9}`)
	}))
	defer srv.Close()
	d := &providerData{conditional: true, client: &signari.Client{Endpoint: srv.URL}}
	h := newHarness[configurationModel](t, &configurationResource{}, d)
	prior := configurationModel{ID: types.StringValue("org"), OrgID: types.StringValue("org"), Document: types.StringValue("version: 1"), Prune: types.BoolValue(false),
		PlannedAt: types.Int64Value(5), ConfigVersion: types.Int64Value(9), Minted: types.MapNull(types.StringType), Changes: types.ListNull(types.StringType), Drift: types.ListNull(types.StringType)}
	// The last apply was at 5, but the refresh that starts the plan
	// read version 9. The saved plan retains that refresh at apply.
	st := h.state(prior)
	for _, changed := range []bool{false, true} {
		plan := prior
		if changed {
			plan.Document = types.StringValue("version: 1\n")
		}
		got, diags := h.planned(st, plan)
		if diags.HasError() {
			t.Fatal(diags)
		}
		var out configurationModel
		if diag := got.Get(t.Context(), &out); diag.HasError() {
			t.Fatal(diag)
		}
		want := int64(5)
		if changed {
			want = 9
		}
		if out.PlannedAt.ValueInt64() != want {
			t.Errorf("changed=%t, planned at %v, want %d", changed, out.PlannedAt, want)
		}
	}
}

func TestRevocationUsesTheVersionFromTheTokenList(t *testing.T) {
	var deletes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"13"`)
		switch r.Method {
		case http.MethodGet:
			fmt.Fprint(w, `{"tokens":[{"id":"test","name":"test","scopes":["groups:read"]}]}`)
		case http.MethodDelete:
			deletes.Add(1)
			if r.Header.Get("If-Match") != `"13"` {
				t.Error("missing revocation precondition")
			}
			w.WriteHeader(http.StatusPreconditionFailed)
			json.NewEncoder(w).Encode(map[string]int{"expected_version": 13, "current_version": 14})
		default:
			t.Error("unexpected request")
		}
	}))
	defer srv.Close()
	h := newHarness[adminTokenModel](t, &adminTokenResource{}, &providerData{conditional: true, client: &signari.Client{Endpoint: srv.URL}})
	st, diag := h.imported("test")
	if diag.HasError() {
		t.Fatal(diag)
	}
	if h.model(st).ConfigVersion.ValueInt64() != 13 {
		t.Fatal("did not record version from refresh")
	}
	d := h.destroy(st)
	if !d.HasError() || !strings.Contains(fmt.Sprint(d), "changed since") || deletes.Load() != 1 {
		t.Fatalf("improper revocation: %v", d)
	}
}

func TestFilePlanDistinguishesOwnedWritesFromOutsideChanges(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"25"`)
		fmt.Fprint(w, `{"dry_run":true,"changes":[{"kind":"group","action":"update","name":"ops"}],"update":1,"config_version":25}`)
	}))
	defer srv.Close()
	d := &providerData{conditional: true, client: &signari.Client{Endpoint: srv.URL}}
	h := newHarness[configurationModel](t, &configurationResource{}, d)
	before := configurationModel{ID: types.StringValue("org"), OrgID: types.StringValue("org"), Document: types.StringValue("version: 1"),
		Prune: types.BoolValue(false), ConfigVersion: types.Int64Value(24), PlannedAt: types.Int64Value(16),
		Changes: types.ListNull(types.StringType), Drift: types.ListNull(types.StringType), Minted: types.MapNull(types.StringType)}
	proposed := before
	proposed.Document = types.StringValue("version: 1\ngroups:\n  - name: ops\n")
	if _, diag := h.planned(h.state(before), proposed); !diag.HasError() || !strings.Contains(fmt.Sprint(diag), "changed since") {
		t.Fatalf("expected conflict on replan, got %v", diag)
	}
	if err := d.write(observed(24), func(int64) (int64, error) { return 25, nil }); err != nil {
		t.Fatal(err)
	}
	p, diag := h.planned(h.state(before), proposed)
	var plan configurationModel
	if diag.HasError() || p.Get(t.Context(), &plan).HasError() || plan.PlannedAt.ValueInt64() != 24 {
		t.Fatalf("own write moved the reviewed version: %v", diag)
	}
}
