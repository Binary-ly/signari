package main

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// Match the examples as text. Only fixed arguments and IDs from the disposable
// database reach the CLI, even if someone changes a command in the guide.
func TestAdminTokenGuide(t *testing.T) {
	const name = "laravel console (prod)"
	const scopes = "users:write,clients:write,groups:write,organizations:write,subjects:erase,subjects:export,config:read"
	page, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "admin-tokens.md"))
	if err != nil {
		t.Fatal(err)
	}
	var commands []string
	for _, match := range regexp.MustCompile("(?ms)^```sh\n(signari admin-token .*?)^```").FindAllStringSubmatch(string(page), -1) {
		text := strings.ReplaceAll(match[1], "\\\n", " ")
		commands = append(commands, strings.Join(strings.Fields(text), " "))
	}
	want := []string{
		`signari admin-token create -name "` + name + `" -org '<org-uuid>' -scopes ` + scopes + " -expires-in 2160h",
		"signari admin-token list",
		"signari admin-token revoke -token-id '<uuid>'",
	}
	if !slices.Equal(commands, want) {
		t.Fatal("the admin token examples and the commands tested here differ")
	}

	url, org, pool := adminAPIFor(t)
	_, other, _ := adminAPIFor(t)
	ctx := t.Context()
	dsn := os.Getenv("SIGNARI_TEST_DSN")
	t.Setenv("SIGNARI_ADMIN_URL", "")
	out, err := brandtCLI(t, dsn, "admin-token", "create", "-name", name, "-org", org, "-scopes", scopes, "-expires-in", "2160h")
	if err != nil {
		t.Fatal(err)
	}
	secret, _, _ := strings.Cut(strings.TrimSpace(out), "\n")
	id := peopleField(out, "id")
	if !strings.HasPrefix(secret, "sgnadm_") || id == "" {
		t.Fatal("missing token or ID")
	}
	var expiry time.Time
	var instance string
	if err := pool.QueryRow(ctx, `SELECT t.expires_at, o.instance_id::text
		FROM core.admin_tokens t JOIN core.organizations o ON o.id = t.org_id
		WHERE t.id = $1 AND t.org_id = $2`, id, org).Scan(&expiry, &instance); err != nil {
		t.Fatal(err)
	}
	if left := time.Until(expiry); left < 90*24*time.Hour-time.Minute || left > 90*24*time.Hour {
		t.Fatalf("wrong lifetime: %v", left)
	}
	listed, err := brandtCLI(t, dsn, "admin-token", "list")
	if err != nil || !strings.Contains(strings.Join(strings.Fields(listed), " "), id+" "+name) || strings.Contains(listed, secret) {
		t.Fatal("list should show the ID and keep the token private")
	}

	// A scoped console can change its own brand. It cannot change another
	// organisation's brand or create a sibling. Use the same client after revoke.
	t.Setenv("SIGNARI_ADMIN_TOKEN", secret)
	client, err := newAPIClient(url, "")
	if err != nil {
		t.Fatal(err)
	}
	path := "/admin/organizations/" + org + "/brand"
	brand := map[string]string{"product_name": "Guide"}
	if err := client.call(ctx, http.MethodPut, path, brand, nil); err != nil {
		t.Fatal(err)
	}
	var read struct {
		ProductName string `json:"product_name"`
	}
	if err := client.call(ctx, http.MethodGet, path, nil, &read); err != nil || read.ProductName != "Guide" {
		t.Fatalf("reading the saved brand: %q, %v", read.ProductName, err)
	}
	refused := func(err error, status int, code string) {
		t.Helper()
		var e apiError
		if !errors.As(err, &e) || e.Status != status || e.Code != code {
			t.Fatalf("want %d %s, got %v", status, code, err)
		}
	}
	refused(client.call(ctx, http.MethodPut, "/admin/organizations/"+other+"/brand", brand, nil),
		http.StatusForbidden, "outside_token_organisation")
	refused(client.call(ctx, http.MethodPost, "/admin/organizations", map[string]string{
		"slug": "sibling-" + org, "display_name": "Sibling", "instance_id": instance,
	}, nil),
		http.StatusForbidden, "outside_token_organisation")
	if _, err := brandtCLI(t, dsn, "admin-token", "revoke", "-token-id", id); err != nil {
		t.Fatal(err)
	}
	refused(client.call(ctx, http.MethodGet, path, nil, nil), http.StatusUnauthorized, "unauthorized")
}
