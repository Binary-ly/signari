package directory

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Microsoft Graph requires the consistency header on each page of an
// advanced query. Only the first URL is ours to construct.
func TestGraphGroupPagesKeepTheirQueryAndConsistency(t *testing.T) {
	const cursor = "?$skiptoken=a%2Fb%2Bc%3D&x=1&x=2"
	var srv *httptest.Server
	var pages atomic.Int32
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			fmt.Fprint(w, `{"access_token":"fake"}`)
		case "/v1.0/users":
			if r.Header.Get("ConsistencyLevel") != "" {
				t.Error("ordinary account reads should not use the group index")
			}
			fmt.Fprint(w, `{"value":[{"id":"u1","mail":"a@example.test","accountEnabled":true}]}`)
		case "/v1.0/users/u1/transitiveMemberOf/microsoft.graph.group":
			if r.Header.Get("ConsistencyLevel") != "eventual" || r.Header.Get("Authorization") != "Bearer fake" {
				t.Error("missing consistency or authorization header")
			}
			if pages.Add(1) == 1 {
				q := r.URL.Query()
				if q.Get("$count") != "true" || q.Get("$top") != "999" || q.Get("$select") != "id" {
					t.Error("missing count, size or field selection")
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"value": []any{}, "@odata.count": 1, "@odata.nextLink": srv.URL + r.URL.Path + cursor})
				return
			}
			if r.URL.RequestURI() != r.URL.Path+cursor {
				t.Error("changed an opaque continuation")
			}
			fmt.Fprint(w, `{"value":[{"id":"team"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	src := entraSource(srv)
	src.Groups = true
	got, err := src.Fetch(t.Context())
	if err != nil || pages.Load() != 2 || len(got) != 1 || len(got[0].Groups) != 1 || got[0].Groups[0] != "team" {
		t.Fatalf("expected both group pages: %v", err)
	}
}

func TestGraphRefusesIncompletePages(t *testing.T) {
	for _, tc := range []struct {
		name, reply string
		groups      bool
	}{
		{"missing users", `{}`, false},
		{"null users", `{"value":null}`, false},
		{"missing account status", `{"value":[{"id":"u2","mail":"b@example.test"}]}`, false},
		{"no immutable identifier", `{"value":[{"accountEnabled":true,"mail":"a@example.test"}]}`, false},
		{"duplicate on next page", `{"value":[{"id":"u1","accountEnabled":false,"mail":"a@example.test"}]}`, false},
		{"extra data", `{"value":[]} {}`, false},
		{"missing groups", `{}`, true},
		{"missing group identifier", `{"value":[{}]}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var srv *httptest.Server
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/token":
					fmt.Fprint(w, `{"access_token":"fake"}`)
				case r.URL.RawQuery == "second":
					fmt.Fprint(w, tc.reply)
				default:
					body := map[string]any{"value": []any{graphUser("u1", "a@example.test", "", true)}}
					if r.URL.Path != "/v1.0/users" {
						body["value"] = []any{map[string]string{"id": "team"}}
					}
					if (r.URL.Path != "/v1.0/users") == tc.groups {
						body["@odata.nextLink"] = srv.URL + r.URL.Path + "?second"
					}
					_ = json.NewEncoder(w).Encode(body)
				}
			}))
			defer srv.Close()
			src := entraSource(srv)
			src.Groups = tc.groups
			if got, err := src.Fetch(t.Context()); err == nil || got != nil {
				t.Fatal("an incomplete directory reached the caller")
			}
		})
	}
}

// A continuation belongs to the same service. A redirect is never a page.
func TestGraphContinuationStaysWithTheConfiguredService(t *testing.T) {
	var calls atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		fmt.Fprint(w, `{"value":[]}`)
	}))
	defer other.Close()
	for _, mode := range []string{"users", "groups", "redirect", "token redirect", "cycle"} {
		t.Run(mode, func(t *testing.T) {
			calls.Store(0)
			var pages atomic.Int32
			var srv *httptest.Server
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/token" {
					if mode == "token redirect" {
						http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
						return
					}
					fmt.Fprint(w, `{"access_token":"fake"}`)
					return
				}
				if mode == "redirect" {
					http.Redirect(w, r, other.URL, http.StatusFound)
					return
				}
				if mode == "groups" && r.URL.Path == "/v1.0/users" {
					fmt.Fprint(w, `{"value":[{"id":"u1","mail":"a@example.test","accountEnabled":true}]}`)
					return
				}
				link := other.URL + "/v1.0/users?opaque=private-cursor"
				if mode == "cycle" {
					link = srv.URL + r.URL.RequestURI()
				}
				if pages.Add(1) > 1 {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"value": []any{}, "@odata.nextLink": link})
			}))
			defer srv.Close()
			src := entraSource(srv)
			src.Groups = mode == "groups"
			got, err := src.Fetch(t.Context())
			if err == nil || got != nil || calls.Load() != 0 || pages.Load() > 1 || strings.Contains(err.Error(), "private-cursor") {
				t.Fatalf("expected local refusal, other calls=%d, page requests=%d", calls.Load(), pages.Load())
			}
		})
	}
}

func TestGoogleDirectorySelectsOnlySyncFields(t *testing.T) {
	var groups atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch r.URL.Path {
		case "/token":
			fmt.Fprint(w, `{"access_token":"fake"}`)
		case "/admin/directory/v1/users":
			if q.Get("fields") != "kind,nextPageToken,users(id,primaryEmail,name/fullName,suspended,archived)" || q.Get("domain") != "example.test" {
				t.Error("missing user fields or domain")
			}
			fmt.Fprint(w, `{"users":[{"id":"1","primaryEmail":"a@example.test","suspended":false}]}`)
		case "/admin/directory/v1/groups":
			if q.Get("fields") != "kind,nextPageToken,groups(email)" || q.Get("userKey") != "1" || q.Has("customer") {
				t.Error("unexpected group request")
			}
			groups.Add(1)
			if q.Get("pageToken") == "" {
				fmt.Fprint(w, `{"kind":"directory#groups","nextPageToken":"a+b/c="}`)
				return
			}
			if q.Get("pageToken") != "a+b/c=" {
				t.Error("lost the page token")
			}
			fmt.Fprint(w, `{"groups":[{"email":"team@example.test"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	src := testSource(t, srv)
	src.Groups = true
	got, err := src.Fetch(t.Context())
	if err != nil || groups.Load() != 2 || len(got) != 1 || len(got[0].Groups) != 1 || got[0].Groups[0] != "team@example.test" {
		t.Fatalf("expected one membership: %v", err)
	}
}

func TestGoogleRefusesIncompletePages(t *testing.T) {
	for _, tc := range []struct {
		name, reply string
		groups      bool
	}{
		{"missing suspension status", `{"users":[{"id":"2","primaryEmail":"b@example.test"}]}`, false},
		{"missing users", `{}`, false},
		{"missing person identifier", `{"users":[{"primaryEmail":"a@example.test","suspended":false}]}`, false},
		{"missing groups", `{}`, true},
		{"missing group address", `{"groups":[{}]}`, true},
		{"extra data", `{"groups":[]} {}`, true},
		{"wrong collection", `{"kind":"directory#users"}`, true},
		{"null array", `{"kind":"directory#groups","groups":null}`, true},
		{"repeated page token", `{"groups":[],"nextPageToken":"next"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var pages atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/token":
					fmt.Fprint(w, `{"access_token":"fake"}`)
				case r.URL.Query().Get("pageToken") != "":
					if pages.Add(1) > 1 {
						w.WriteHeader(http.StatusInternalServerError)
						return
					}
					fmt.Fprint(w, tc.reply)
				case !tc.groups:
					fmt.Fprint(w, `{"users":[{"id":"1","primaryEmail":"a@example.test","suspended":false}],"nextPageToken":"next"}`)
				case strings.HasSuffix(r.URL.Path, "/users"):
					fmt.Fprint(w, `{"users":[{"id":"1","primaryEmail":"a@example.test","suspended":false}]}`)
				default:
					fmt.Fprint(w, `{"groups":[{"email":"team@example.test"}],"nextPageToken":"next"}`)
				}
			}))
			defer srv.Close()
			src := testSource(t, srv)
			src.Groups = tc.groups
			got, err := src.Fetch(t.Context())
			if err == nil || got != nil || pages.Load() != 1 {
				t.Errorf("partial response was accepted or retried, page two requests=%d", pages.Load())
			}
		})
	}
}

// The first response proposes a rename. A failure on the last membership
// page must leave the subject, membership and last successful sync intact.
// A complete response with genuinely empty memberships must then apply.
func TestCloudSyncRequiresTheLastMembershipPage(t *testing.T) {
	pool := testDB(t)
	root := attributeRoot(t)
	for _, kind := range []string{"entra", "google"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			org, _ := fixture(t, pool)
			const team = "staff@example.test"
			var round atomic.Int32
			var api *httptest.Server
			api = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				phase := round.Load()
				address := "before@example.test"
				if phase != 0 {
					address = "after@example.test"
				}
				switch {
				case r.URL.Path == "/token":
					fmt.Fprint(w, `{"access_token":"fixture"}`)
				case strings.HasSuffix(r.URL.Path, "/users"):
					if kind == "entra" {
						_ = json.NewEncoder(w).Encode(map[string]any{"value": []any{graphUser("one", address, address, true)}})
					} else {
						_ = json.NewEncoder(w).Encode(map[string]any{"users": []any{user("one", address, false, false)}})
					}
				case r.URL.Query().Get("pageToken") == "last" || r.URL.Query().Get("$skiptoken") == "last":
					if phase == 1 {
						fmt.Fprint(w, `{}`)
						return
					}
					if kind == "entra" {
						fmt.Fprint(w, `{"value":[]}`)
					} else {
						fmt.Fprint(w, `{"kind":"directory#groups"}`)
					}
				case kind == "entra":
					ids := []map[string]string{}
					if phase == 0 {
						ids = append(ids, map[string]string{"id": team})
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"value": ids, "@odata.count": len(ids), "@odata.nextLink": api.URL + r.URL.Path + "?$skiptoken=last"})
				default:
					groups := []map[string]string{}
					if phase == 0 {
						groups = append(groups, map[string]string{"email": team})
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"groups": groups, "nextPageToken": "last"})
				}
			}))
			defer api.Close()
			// Exercise the real registration, credential loading, preview
			// and mapping paths. Only the service endpoints are local.
			spec := SourceSpec{Slug: "office", Kind: kind, FetchGroups: true}
			var creds any
			if kind == "entra" {
				creds = entraSource(api).Creds
			} else {
				g := testSource(t, api)
				creds = g.Creds
				spec.Impersonate, spec.Domain = g.Impersonate, g.Domain
			}
			data, err := json.Marshal(creds)
			if err != nil {
				t.Fatal(err)
			}
			spec.Credentials = data
			source, err := AddSource(ctx, pool, root, org, spec)
			if err != nil {
				t.Fatal(err)
			}
			var group string
			if err := pool.QueryRow(ctx, `INSERT INTO core.groups(org_id,name,display_name)
                VALUES($1::uuid,'engineering','Engineering') RETURNING id::text`, org).Scan(&group); err != nil {
				t.Fatal(err)
			}
			if err := MapGroup(ctx, pool, org, spec.Slug, team, "engineering"); err != nil {
				t.Fatal(err)
			}
			run := func() (SyncReport, error) {
				t.Helper()
				src, err := loadSource(ctx, pool, root, org, spec.Slug, true)
				if err != nil {
					t.Fatal(err)
				}
				reader, err := src.apiSource()
				if err != nil {
					t.Fatal(err)
				}
				switch r := reader.(type) {
				case *EntraSource:
					r.Client, r.TokenURL, r.BaseURL = api.Client(), api.URL+"/token", api.URL
				case *GoogleSource:
					r.Client, r.BaseURL = api.Client(), api.URL
				default:
					t.Fatal("unexpected source")
				}
				report := SyncReport{DryRunConfigured: src.dryRun}
				err = syncFrom(ctx, pool, root, src, org, reader, true, &report)
				return report, err
			}
			if preview, err := run(); err != nil || preview.Applied || !preview.DryRunConfigured || preview.Upstream != 1 {
				t.Fatalf("expected a preview of one person: %v", err)
			}
			var linked int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM core.directory_links WHERE source_id=$1::uuid`, source).Scan(&linked); err != nil || linked != 0 {
				t.Fatalf("preview wrote links: %v", err)
			}
			// One member in a one-person test group. Let the complete retry
			// remove them, so a failed page cannot hide behind the limit.
			dry, limit := false, 100
			if err := ChangeSource(ctx, pool, org, spec.Slug, SourceChange{DryRun: &dry, MaxDeactivate: &limit}); err != nil {
				t.Fatal(err)
			}
			var subject string
			var last time.Time
			for i := 0; i < 3; i++ {
				round.Store(int32(i))
				report, err := run()
				if i == 1 {
					if err == nil || report.Applied || report.Plan != "" {
						t.Fatal("incomplete fetch reached reconciliation")
					}
				} else if err != nil || !report.Applied {
					t.Fatalf("sync %d: %v", i, err)
				}
				var id, email, failure string
				var member bool
				var at time.Time
				err = pool.QueryRow(ctx, `SELECT u.id::text, u.email,s.last_sync_at,COALESCE(s.last_error,''),
                    EXISTS(SELECT FROM core.group_members m WHERE m.user_id=u.id AND m.group_id=$2::uuid)
                    FROM core.directory_sources s JOIN core.directory_links l ON l.source_id=s.id
                    JOIN core.users u ON l.user_id=u.id WHERE s.id=$1::uuid AND l.remote_id='one' AND u.status='active'`, source, group).Scan(&id, &email, &at, &failure, &member)
				if err != nil {
					t.Fatal(err)
				}
				if i == 0 {
					subject, last = id, at
				}
				if id != subject || member != (i != 2) || (failure != "") != (i == 1) ||
					(i < 2 && (email != "before@example.test" || !at.Equal(last))) || (i == 2 && email != "after@example.test") {
					t.Fatalf("sync %d: unexpected change to account, membership or sync record", i)
				}
			}
		})
	}
}

func TestCloudPageLimits(t *testing.T) {
	for _, limit := range []int{100, 500} {
		pages := pageHistory{}
		for i := 0; i < limit; i++ {
			if err := pages.visit(fmt.Sprint(i), limit); err != nil {
				t.Fatalf("page %d of %d: %v", i+1, limit, err)
			}
		}
		if err := pages.visit("another", limit); err == nil {
			t.Errorf("accepted more than %d pages", limit)
		}
	}
}

func TestGraphGroupCountMustMatchTheCompletedRead(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"@odata.count":2,"value":[{"id":"only-one"}]}`)
	}))
	defer srv.Close()
	if got, err := entraSource(srv).groupIDs(t.Context(), "test", "u1"); err == nil || got != nil {
		t.Fatal("accepted an incomplete membership list")
	}
}

func TestCloudFailuresKeepProviderDataOutOfTheSourceRecord(t *testing.T) {
	for _, mode := range []string{"status", "transfer", "token"} {
		t.Run(mode, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/token" {
					if mode == "token" {
						w.WriteHeader(http.StatusBadRequest)
					}
					fmt.Fprint(w, `{"access_token":"fixture","error_description":"private-marker"}`)
					return
				}
				if mode == "token" {
					t.Error("read users after an unsuccessful token exchange")
					return
				}
				if mode == "transfer" {
					w.Header().Set("Content-Length", "100")
					fmt.Fprint(w, `{"value":[]}`)
					return
				}
				w.WriteHeader(http.StatusTooManyRequests)
				fmt.Fprint(w, `{"error":{"message":"private-marker"}}`)
			}))
			defer srv.Close()
			if got, err := entraSource(srv).Fetch(t.Context()); err == nil || got != nil || strings.Contains(err.Error(), "private-marker") {
				t.Fatal("wanted a sanitised error with no directory")
			}
		})
	}
}
