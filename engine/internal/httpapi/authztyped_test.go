package httpapi

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"signari.dev/engine/internal/authzen"
	"signari.dev/engine/internal/store"
)

func permissionQuery(t *testing.T, sf *searchDecideFixture, endpoint string, request any, status int) map[string]any {
	t.Helper()
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	code, out := postAuthz(t, sf.f, sf.token, "/access/v1/"+endpoint, string(raw))
	if code != status {
		t.Fatalf("%s: HTTP %d, want %d (%v)", endpoint, code, status, out["error"])
	}
	return out
}

func typedSearch(t *testing.T, sf *searchDecideFixture, endpoint string, request authzen.SearchRequest) ([]string, string) {
	t.Helper()
	out := permissionQuery(t, sf, "search/"+endpoint, request, 200)
	page, _ := out["page"].(map[string]any)
	next, ok := page["next_token"].(string)
	if !ok {
		t.Fatalf("%s: missing next_token", endpoint)
	}
	items, ok := out["results"].([]any)
	if !ok {
		t.Fatal("missing results array")
	}
	if request.Page != nil && request.Page.Limit > 0 && len(items) > request.Page.Limit {
		t.Errorf("%s: received %d results with limit %d", endpoint, len(items), request.Page.Limit)
	}
	var ids []string
	for _, item := range items {
		m := item.(map[string]any)
		if endpoint == "action" {
			if m["name"] == nil || m["id"] != nil {
				t.Fatal("action did not have a name alone")
			}
			ids = append(ids, m["name"].(string))
		} else {
			wantType := request.Subject.Type
			if endpoint == "resource" {
				wantType = request.Resource.Type
			}
			if m["type"] != wantType {
				t.Errorf("asked for %s, received %v", wantType, m["type"])
			}
			ids = append(ids, m["id"].(string))
		}
	}
	return ids, next
}

func TestAuthZENSeparatesUserAndServiceFacts(t *testing.T) {
	sf := newSearchDecideFixture(t)
	f := sf.f
	ctx := t.Context()
	var group string
	if err := f.pool.QueryRow(ctx, `INSERT INTO core.groups(org_id,name,display_name) VALUES ($1,'finance','Finance') RETURNING id::text`, f.orgID).Scan(&group); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.pool.Exec(context.Background(), "DELETE FROM core.groups WHERE id=$1", group) })
	if _, err := f.pool.Exec(ctx, `INSERT INTO core.group_members(org_id,group_id,user_id) VALUES($1,$2,$3)`, f.orgID, group, f.userID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE core.sessions SET amr=ARRAY['pwd','mfa'] WHERE sid=$1`, f.sid); err != nil {
		t.Fatal(err)
	}
	for _, r := range []store.Relation{
		{SubjectType: "group", SubjectID: "finance", Relation: "reader", ObjectType: "document", ObjectID: "shared"},
		{SubjectType: "service", SubjectID: f.userID, Relation: "reader", ObjectType: "document", ObjectID: sf.docs[0]},
	} {
		if err := store.GrantRelation(ctx, f.pool, f.orgID, r, ""); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		action, doc string
		service     bool
	}{
		{"can_read", "shared", false},
		{"can_read", sf.docs[0], true},
		{"can_view", sf.docs[0], false},
		{"can_edit", sf.docs[0], false},
	} {
		req := authzen.Request{Subject: authzen.Subject{Type: "service", ID: f.userID}, Action: authzen.Action{Name: tc.action}, Resource: authzen.Resource{Type: "document", ID: tc.doc}, Context: map[string]any{"sid": f.sid}}
		if got := permissionQuery(t, sf, "evaluation", req, 200)["decision"]; got != tc.service {
			t.Errorf("service %s %s: got %v", tc.action, tc.doc, got)
		}
		user := req
		user.Subject.Type = "user"
		for _, batch := range [][]authzen.Request{{req, user}, {user, req}} {
			out := permissionQuery(t, sf, "evaluations", map[string]any{"evaluations": batch}, 200)
			answers := out["evaluations"].([]any)
			if len(answers) != 2 {
				t.Fatal("missing batch answers")
			}
			for i, entry := range batch {
				want := entry.Subject.Type == "user" || tc.service
				if got := answers[i].(map[string]any)["decision"]; got != want {
					t.Errorf("batch %s %s %s: got %v, want %t", entry.Subject.Type, tc.action, tc.doc, got, want)
				}
			}
		}
	}
	model, err := store.LoadModel(ctx, f.pool, f.orgID)
	if err != nil {
		t.Fatal(err)
	}
	explanation, _, err := store.Explain(ctx, f.pool, f.orgID, model, "service", f.userID, "can_read", "document", "shared")
	if err != nil || explanation.Held != "" || len(explanation.Groups) > 0 {
		t.Errorf("service was explained using directory groups: %+v %v", explanation, err)
	}
	query := authzen.SearchRequest{Subject: &authzen.Subject{Type: "service", ID: f.userID}, Resource: &authzen.Resource{Type: "document", ID: sf.docs[0]}, Context: map[string]any{"sid": f.sid}}
	actions, _ := typedSearch(t, sf, "action", query)
	if !slices.Equal(actions, []string{"can_read"}) {
		t.Errorf("service actions: %v", actions)
	}
	query.Action = &authzen.Action{Name: "can_read"}
	resources, _ := typedSearch(t, sf, "resource", query)
	if !slices.Equal(resources, []string{sf.docs[0]}) {
		t.Errorf("service documents: %v", resources)
	}
	query.Subject.ID = "ignored"
	subjects, _ := typedSearch(t, sf, "subject", query)
	if !slices.Equal(subjects, []string{f.userID}) {
		t.Errorf("expected only the service, received %v", subjects)
	}
	query.Resource.ID = "shared"
	for typ, expected := range map[string][]string{"group": {"finance"}, "user": {f.userID}, "service": nil} {
		query.Subject.Type = typ
		subjects, _ = typedSearch(t, sf, "subject", query)
		if !slices.Equal(subjects, expected) {
			t.Errorf("shared document, type %s: got %v, want %v", typ, subjects, expected)
		}
	}
}

func TestAuthZENSearchPreservesTheQuestion(t *testing.T) {
	sf := newSearchDecideFixture(t)
	f := sf.f
	ctx := t.Context()
	var email string
	if err := f.pool.QueryRow(ctx, "SELECT email FROM core.users WHERE id=$1", f.userID).Scan(&email); err != nil {
		t.Fatal(err)
	}
	req := authzen.SearchRequest{Subject: &authzen.Subject{Type: "user", ID: email}, Resource: &authzen.Resource{Type: "document", ID: "ignored"}, Action: &authzen.Action{Name: "can_read"}}
	ids, _ := typedSearch(t, sf, "resource", req)
	if !slices.Equal(ids, sf.docs) {
		t.Errorf("a user found by email lost the documents held by ID: %v", ids)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE core.authorization_models SET compiled=jsonb_set(compiled,
  '{types,document,require,can_read}', '{"asserted":{"resource":{"classification":["internal"]}}}') WHERE org_id=$1`, f.orgID); err != nil {
		t.Fatal(err)
	}
	req.Subject.ID = f.userID
	req.Resource.Properties = map[string]any{"classification": "internal"}
	ids, _ = typedSearch(t, sf, "resource", req)
	if !slices.Equal(ids, sf.docs) {
		t.Errorf("search discarded required resource properties: %v", ids)
	}
	req.Resource.Properties = nil
	ids, _ = typedSearch(t, sf, "resource", req)
	if len(ids) > 0 {
		t.Error("search granted a document without the required property")
	}
}

func TestAuthZENSearchTypedWalk(t *testing.T) {
	a := newWalkingModel(t)
	sf := &searchDecideFixture{f: a.f, token: a.token}
	for _, id := range []string{"mail", "sync"} {
		if err := store.GrantRelation(t.Context(), a.f.pool, a.f.orgID, store.Relation{SubjectType: "service", SubjectID: id, Relation: "member", ObjectType: "team", ObjectID: "eng"}, ""); err != nil {
			t.Fatal(err)
		}
	}
	req := authzen.SearchRequest{Subject: &authzen.Subject{Type: "service"}, Resource: &authzen.Resource{Type: "page", ID: "handbook"}, Action: &authzen.Action{Name: "can_read"}, Page: &authzen.PageRequest{Limit: 1}}
	first, token := typedSearch(t, sf, "subject", req)
	if !slices.Equal(first, []string{"mail"}) || token == "" {
		t.Fatalf("first page %v, more %t", first, token != "")
	}
	req.Page.Token = token
	second, next := typedSearch(t, sf, "subject", req)
	if !slices.Equal(second, []string{"sync"}) || next != "" {
		t.Fatalf("second page %v, more %t", second, next != "")
	}
}

func TestAuthZENActionPaginationAndSearchInputs(t *testing.T) {
	sf := newSearchDecideFixture(t)
	req := authzen.SearchRequest{Subject: &authzen.Subject{Type: "user", ID: sf.f.userID}, Resource: &authzen.Resource{Type: "document", ID: sf.docs[0]}, Page: &authzen.PageRequest{Limit: 1}}
	first, token := typedSearch(t, sf, "action", req)
	if !slices.Equal(first, []string{"can_read"}) || token == "" {
		t.Errorf("first action page %v, more %t", first, token != "")
	}
	req.Page.Token = token
	second, next := typedSearch(t, sf, "action", req)
	if !slices.Equal(second, []string{"can_view"}) || next != "" {
		t.Errorf("last action page %v, more %t", second, next != "")
	}
	if token != "" {
		req.Page.Properties = map[string]any{"sort": "descending"}
		permissionQuery(t, sf, "search/action", req, 400)
		req.Page.Properties = nil
		req.Page.Limit = 2
		permissionQuery(t, sf, "search/action", req, 400)
	}
	req.Page.Token = "bad"
	permissionQuery(t, sf, "search/action", req, 400)
	for _, endpoint := range []string{"subject", "resource", "action"} {
		t.Run(endpoint, func(t *testing.T) {
			bad := authzen.SearchRequest{Subject: &authzen.Subject{ID: sf.f.userID}, Action: &authzen.Action{Name: "can_read"}, Resource: req.Resource}
			permissionQuery(t, sf, "search/"+endpoint, bad, 400)
			bad.Subject = nil
			permissionQuery(t, sf, "search/"+endpoint, bad, 400)
		})
	}
	req.Page = nil
	req.Resource.ID = ""
	permissionQuery(t, sf, "search/action", req, 400)
}

func TestAuthZENImplicitPageContinuation(t *testing.T) {
	sf := newSearchDecideFixture(t)
	if _, err := sf.f.pool.Exec(t.Context(), `INSERT INTO core.relations(org_id,subject_type,subject_id,relation,object_type,object_id)
 SELECT $1,'user',$2,'reader','document','more-' || i FROM generate_series(1,$3::int) i`, sf.f.orgID, sf.f.userID, searchScan); err != nil {
		t.Fatal(err)
	}
	req := authzen.SearchRequest{Subject: &authzen.Subject{Type: "user", ID: sf.f.userID}, Resource: &authzen.Resource{Type: "document"}, Action: &authzen.Action{Name: "can_read"}}
	first, token := typedSearch(t, sf, "resource", req)
	if len(first) != searchScan || token == "" {
		t.Fatalf("first page: %d items", len(first))
	}
	req.Page = &authzen.PageRequest{Token: token}
	last, next := typedSearch(t, sf, "resource", req)
	if len(last) != len(sf.docs) || next != "" {
		t.Error("did not finish the search")
	}
}

func TestAuthZENReadsTheWholeQuestion(t *testing.T) {
	sf := newSearchDecideFixture(t)
	for _, route := range []string{"evaluation", "evaluations", "search/action", "search/subject", "search/resource"} {
		t.Run(route, func(t *testing.T) {
			limit := 1 << 20
			if route == "evaluations" {
				limit = 4 << 20
			}
			body := `{"subject":{"type":"user","id":"someone"},"resource":{"type":"document","id":"one"},"action":{"name":"can_read"}}`
			req := httptest.NewRequest("POST", "/access/v1/"+route, strings.NewReader(body+strings.Repeat(" ", limit-len(body))+"{}"))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+sf.token)
			req.Header.Set("X-Request-ID", "guide-test")
			w := httptest.NewRecorder()
			sf.f.srv.Routes().ServeHTTP(w, req)
			if w.Code != 400 || w.Header().Get("X-Request-ID") != "guide-test" || strings.Contains(w.Body.String(), `"decision"`) {
				t.Errorf("overlong question: HTTP %d, request ID %q", w.Code, w.Header().Get("X-Request-ID"))
			}
		})
	}
}
