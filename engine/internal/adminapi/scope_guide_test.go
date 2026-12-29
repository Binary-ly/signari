package adminapi

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"

	"signari.dev/engine/internal/store"
)

func TestBrokerScopeGuideWorksThroughTheAPI(t *testing.T) {
	page, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "social-login.md"))
	if err != nil {
		t.Fatal(err)
	}
	blocks := regexp.MustCompile("(?ms)^```json\\n(.*?)^```").FindAllSubmatch(page, -1)
	var body json.RawMessage
	for _, b := range blocks {
		var v scopeRequest
		if json.Unmarshal(b[1], &v) == nil && v.Name == "broker.github" {
			if body != nil {
				t.Fatal("duplicate broker.github declaration")
			}
			body = b[1]
		}
	}
	if body == nil {
		t.Fatal("missing scope example")
	}
	s, _ := newTestServer(t)
	org := newDriftMigrationOrg(t, s, false)
	path := "/admin/organizations/" + org + "/scopes"
	for range 2 {
		resp := call(t, s, http.MethodPut, path, testToken, body)
		if resp.Code != http.StatusOK {
			t.Fatalf("scope declaration returned %d", resp.Code)
		}
	}
	read := call(t, s, http.MethodGet, path, testToken, nil)
	var got struct {
		Scopes []store.Scope `json:"scopes"`
	}
	want := []store.Scope{{Name: "broker.github", DisplayName: "Use your GitHub account", Advertise: false}}
	if read.Code != http.StatusOK || json.Unmarshal(read.Body.Bytes(), &got) != nil || !slices.Equal(got.Scopes, want) {
		t.Fatalf("expected a single unadvertised broker scope, got %d %+v", read.Code, got.Scopes)
	}
}
