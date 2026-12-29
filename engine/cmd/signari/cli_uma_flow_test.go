package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"signari.dev/engine/internal/adminapi"
	"signari.dev/engine/internal/httpapi"
	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/oidc"
	"signari.dev/engine/internal/tokens"
	"signari.dev/engine/internal/uma"
)

// Exercise the operator commands in docs/uma.md against the same database as
// the HTTPS endpoints. Only the prerequisite ID token is signed by the fixture.
func TestUMAOwnerDecisionsOverHTTPS(t *testing.T) {
	ctx := t.Context()
	dsn, db, org := authzOrg(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	cli := func(args ...string) string {
		t.Helper()
		out, err := authzCLI(t, dsn, args...)
		check(err)
		return out
	}
	cli("authz", "set-model", "-org", org, "-model-file", authzFile(t, "model.yaml", authzModel))
	cli("uma", "settings", "-org", org, "-owner-intervention", "-poll-interval", "30s")
	// Use the shortest supported wait for the live polls.
	cli("uma", "settings", "-org", org, "-owner-intervention", "-poll-interval", "5s")
	uid := peopleUser(t, dsn, org, "reader@example.test")
	create := func(id, grant string) string {
		t.Helper()
		out := cli("client", "create", "-org", org, "-client-id", id, "-name", id, "-redirect", "https://app.example/cb")
		cli("client", "set-grants", "-client-id", id, "-grant-types", grant)
		return clientsLine(out, "client_secret")
	}
	rs, app := "docs-"+org, "web-"+org
	rsSecret, appSecret := create(rs, "client_credentials"), create(app, uma.GrantType)
	cli("client", "set-claims-redirects", "-client-id", app, "-claims-redirect-uris", "https://app.example/uma/return")
	var issuer string
	check(db.QueryRow(ctx, `SELECT issuer FROM core.instances i JOIN core.organizations o ON o.instance_id=i.id WHERE o.id=$1`, org).Scan(&issuer))
	cfg, err := pgxpool.ParseConfig(dsn)
	check(err)
	cfg.ConnConfig.RuntimeParams["role"] = "signari_maintenance"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	check(err)
	t.Cleanup(pool.Close)
	key, err := keys.Generate(keys.NewKID(), keys.ES256)
	check(err)
	active, err := keys.WithState(key, keys.StateActive)
	check(err)
	set, err := keys.NewSet(active)
	check(err)
	root, err := keys.NewRootKey("test", make([]byte, 32))
	check(err)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	adminToken := "test-" + org
	admin, err := adminapi.New(pool, log, adminToken)
	check(err)
	// Keep the Admin API separate from the public HTTPS listener.
	handler := admin.Routes()
	configure := func(method, path, payload string) {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+adminToken)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("configuring the protection scope with %s returned %d", method, rec.Code)
		}
	}
	configure("PUT", "/admin/organizations/"+org+"/scopes", `{"name":"uma_protection","advertise":false}`)
	configure("PATCH", "/admin/clients/"+rs, `{"scopes":["uma_protection"]}`)
	srv, err := httpapi.New(oidc.Config{Issuer: issuer, Keys: set, Root: root}, pool, log, nil, nil)
	check(err)
	ts := httptest.NewTLSServer(srv.Routes())
	t.Cleanup(ts.Close)
	client := ts.Client()
	client.Timeout = 10 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request := func(method, path, typ, body, bearer string, want int) map[string]any {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, ts.URL+path, strings.NewReader(body))
		check(err)
		if typ != "" {
			req.Header.Set("Content-Type", typ)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := client.Do(req)
		check(err)
		defer resp.Body.Close()
		var out map[string]any
		check(json.NewDecoder(resp.Body).Decode(&out))
		if resp.StatusCode != want {
			t.Fatalf("%s %s returned %d %v, want %d", method, path, resp.StatusCode, out["error"], want)
		}
		return out
	}
	field := func(out map[string]any, name string) string {
		t.Helper()
		s, _ := out[name].(string)
		if s == "" {
			t.Fatalf("missing %s", name)
		}
		return s
	}
	meta := request("GET", "/.well-known/uma2-configuration", "", "", "", 200)
	for name, path := range map[string]string{"issuer": "", "token_endpoint": "/oauth2/token",
		"permission_endpoint": "/uma2/permission", "resource_registration_endpoint": "/uma2/resource_set", "claims_interaction_endpoint": "/uma2/claims"} {
		if meta[name] != issuer+path {
			t.Errorf("unexpected discovery field %s", name)
		}
	}
	token := func(id, secret string, form url.Values, want int) map[string]any {
		t.Helper()
		form.Set("client_id", id)
		form.Set("client_secret", secret)
		return request("POST", "/oauth2/token", "application/x-www-form-urlencoded", form.Encode(), "", want)
	}
	pat := field(token(rs, rsSecret, url.Values{"grant_type": {"client_credentials"}, "scope": {"uma_protection"}}, 200), "access_token")
	now := time.Now()
	idToken, err := tokens.NewSigner(active).SignIDToken(tokens.IDTokenClaims{
		Issuer: issuer, Subject: uid, Audience: app, IssuedAt: now.Unix(), Expiry: now.Add(time.Hour).Unix(),
	})
	check(err)
	ask := func(name string) (resource, decision, poll string) {
		t.Helper()
		reg := request("POST", "/uma2/resource_set", "application/json",
			fmt.Sprintf(`{"resource_scopes":["read"],"type":"document","name":%q}`, name), pat, 201)
		resource = field(reg, "_id")
		perm := request("POST", "/uma2/permission", "application/json",
			fmt.Sprintf(`{"resource_id":%q,"resource_scopes":["read"]}`, resource), pat, 201)
		first := field(perm, "ticket")
		answer := token(app, appSecret, url.Values{"grant_type": {uma.GrantType}, "ticket": {first},
			"claim_token": {idToken}, "claim_token_format": {uma.ClaimTokenFormatIDToken}}, 403)
		poll = field(answer, "ticket")
		if poll == first || answer["error"] != "request_submitted" || answer["interval"] != float64(5) || answer["access_token"] != nil {
			t.Fatal("expected a fresh ticket and five-second interval")
		}
		rows := authzRows(t, cli("uma", "requests", "-org", org, "-o", "json"))
		if len(rows) != 1 || !strings.Contains(cli("uma", "requests", "-org", org), "read on document:"+resource) {
			t.Fatal("the operator did not see the requested document")
		}
		return resource, field(rows[0], "id"), poll
	}
	doc, firstID, approved := ask("Q3 report")
	cli("uma", "approve", "-uma-request", firstID, "-relation", "viewer")
	_, secondID, denied := ask("Q4 report")
	next := time.Now().Add(5 * time.Second)
	cli("uma", "deny", "-uma-request", secondID)
	time.Sleep(time.Until(next))
	poll := func(ticket string, want int) map[string]any {
		t.Helper()
		return token(app, appSecret, url.Values{"grant_type": {uma.GrantType}, "ticket": {ticket}}, want)
	}
	ok := poll(approved, 200)
	claims, err := tokens.VerifyAccessToken(set, issuer, field(ok, "access_token"))
	check(err)
	if claims.Subject != uid || claims.ClientID != app || !slices.Equal(claims.Audience, []string{rs}) ||
		claims.Scope != "document:"+doc+"#read" || ok["scope"] != claims.Scope {
		t.Fatal("the token must allow only this reader, application, API and document scope")
	}
	if no := poll(denied, 403); no["error"] != "request_denied" || no["ticket"] != nil || no["access_token"] != nil {
		t.Fatal("a denial must end the request")
	}
	for _, ticket := range []string{approved, denied} {
		if poll(ticket, 400)["error"] != "invalid_grant" {
			t.Error("a spent ticket was accepted")
		}
	}
	if len(authzRows(t, cli("uma", "requests", "-org", org, "-o", "json"))) != 0 {
		t.Error("polling reopened a decision")
	}
}
