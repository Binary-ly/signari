package scim

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

// RFC 7644 section 3.4.2.4 allows a service to cap count. The next index
// advances by the number it actually returned.
func TestTargetWithSmallerSCIMPages(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start, _ := strconv.Atoi(r.URL.Query().Get("startIndex"))
		if r.URL.Query().Get("count") != "100" || start < 1 || start > 5 || start%2 == 0 {
			t.Error("wrong page request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		list := ListResponse{StartIndex: start, TotalResults: 5}
		for n := start; n <= 5 && n < start+2; n++ {
			list.Resources = append(list.Resources, User{ID: fmt.Sprint(n)})
		}
		list.ItemsPerPage = len(list.Resources)
		_ = json.NewEncoder(w).Encode(list)
	}))
	defer srv.Close()
	users, err := NewClient(Target{BaseURL: srv.URL, Token: "fixture"}, srv.Client()).ListUsers(t.Context(), 100)
	if err != nil || len(users) != 5 || users[4].ID != "5" {
		t.Fatalf("read %d of 5 accounts: %v", len(users), err)
	}
}

func TestSCIMPartialListsDoNotReachTheCaller(t *testing.T) {
	for _, tc := range []struct{ name, second string }{
		{"premature end", `{"totalResults":2,"Resources":[]}`},
		{"missing total", `{"Resources":[{"id":"b"}]}`},
		{"changed total", `{"totalResults":1,"Resources":[{"id":"b"}]}`},
		{"duplicate ID", `{"totalResults":2,"Resources":[{"id":"a"}]}`},
		{"missing ID", `{"totalResults":2,"Resources":[{}]}`},
		{"wrong position", `{"totalResults":2,"startIndex":1,"Resources":[{"id":"b"}]}`},
		{"undersized", `{"totalResults":2,"startIndex":2,"itemsPerPage":0,"Resources":[{"id":"b"}]}`},
		{"larger than requested", `{"totalResults":2,"startIndex":2,"itemsPerPage":101,"Resources":[{"id":"b"}]}`},
		{"unpositioned capacity", `{"totalResults":2,"itemsPerPage":2,"Resources":[{"id":"b"}]}`},
		{"malformed", `{"totalResults":2}`},
		{"transfer", `{"totalResults":2,"Resources":[{"id":"b"}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("startIndex") == "1" {
					fmt.Fprint(w, `{"totalResults":2,"Resources":[{"id":"a"}]}`)
					return
				}
				if tc.name == "transfer" {
					w.Header().Set("Content-Length", "1000")
				}
				fmt.Fprint(w, tc.second)
			}))
			defer srv.Close()
			users, err := NewClient(Target{BaseURL: srv.URL, Token: "fixture"}, srv.Client()).ListUsers(t.Context(), 1)
			if err == nil || users != nil {
				t.Errorf("expected no partial result, got %d users and %v", len(users), err)
			}
		})
	}
}
