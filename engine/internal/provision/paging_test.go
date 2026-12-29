package provision

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestNativeTargetsRequireCompletePages(t *testing.T) {
	for _, kind := range []string{"entra", "google"} {
		for _, collection := range []string{"users", "members"} {
			for _, mode := range []string{"incomplete", "cycle", "missing ID", "duplicate ID", "extra JSON", "redirect", "foreign", "complete"} {
				if mode == "foreign" && kind == "google" {
					continue
				}
				t.Run(kind+"/"+collection+"/"+mode, func(t *testing.T) {
					var requests atomic.Int32
					var srv *httptest.Server
					srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						n := requests.Add(1)
						if n > 2 {
							w.WriteHeader(http.StatusBadRequest)
							return
						}
						if n == 2 && mode == "incomplete" {
							fmt.Fprint(w, `{}`)
							return
						}
						if n == 1 && mode == "redirect" {
							http.Redirect(w, r, "/different", http.StatusFound)
							return
						}
						id := "a"
						if n == 2 && mode != "duplicate ID" {
							id = "b"
						}
						if n == 2 && mode == "missing ID" {
							id = ""
						}
						body := map[string]any{}
						rows := []map[string]string{{"id": id}}
						if kind == "entra" {
							body["value"] = rows
							if n == 1 || mode == "cycle" {
								body["@odata.nextLink"] = srv.URL + r.URL.Path + "?$skiptoken=opaque%2F%2B%3D"
							}
							if mode == "foreign" {
								body["@odata.nextLink"] = "https://another.invalid/v1.0/users?page=2"
							}
							if mode == "complete" && n == 2 && r.URL.RawQuery != "$skiptoken=opaque%2F%2B%3D" {
								t.Error("rewrote the continuation")
							}
						} else {
							body[collection] = rows
							if n == 1 || mode == "cycle" {
								body["nextPageToken"] = "opaque/+="
							}
							if mode == "complete" && n == 2 && r.URL.Query().Get("pageToken") != "opaque/+=" {
								t.Error("lost the continuation")
							}
						}
						_ = json.NewEncoder(w).Encode(body)
						if n == 2 && mode == "extra JSON" {
							fmt.Fprint(w, "{}")
						}
					}))
					defer srv.Close()
					var target interface {
						Provisioner
						GroupProvisioner
					}
					if kind == "entra" {
						target = &Entra{BaseURL: srv.URL + "/v1.0", HTTP: srv.Client(), token: "fixture", expires: farFuture()}
					} else {
						target = &Google{BaseURL: srv.URL, Domain: "example.test", HTTP: srv.Client(), token: "fixture", expires: farFuture()}
					}
					var count int
					var err error
					if collection == "users" {
						var users []User
						users, err = target.ListUsers(t.Context(), 100)
						count = len(users)
					} else {
						var members []string
						members, err = target.GroupMembers(t.Context(), "test")
						count = len(members)
					}
					if mode == "complete" {
						if err != nil || count != 2 {
							t.Fatalf("wanted two results: %d %v", count, err)
						}
					} else if err == nil || count != 0 || requests.Load() > 2 || ((mode == "redirect" || mode == "foreign") && requests.Load() != 1) {
						t.Errorf("incomplete read: rows=%d requests=%d err=%v", count, requests.Load(), err)
					}
				})
			}
		}
	}
}
