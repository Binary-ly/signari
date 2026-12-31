package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"signari.dev/engine/internal/ratelimit"
	"signari.dev/engine/internal/store"
)

const registerPath = "/oauth2/register"
const exampleRP = `{"client_name":"Example", "redirect_uris":["https://rp.example/cb"]}`

func registrationCall(ctx context.Context, h http.Handler, method, target, bearer, jsonBody string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(ctx, method, target, strings.NewReader(jsonBody))
	r.RemoteAddr = freshAddress() + ":443"
	r.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func registrationBody(t *testing.T, w *httptest.ResponseRecorder, status int) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("registration status %d, want %d, no-store and valid JSON (error %v)", w.Code, status, body["error"])
	}
	return body
}

func registrationBudget(t *testing.T, f *tokenFixture, uses, limit int) string {
	t.Helper()
	ctx := t.Context()
	token := registrationToken(t, f)
	if _, err := f.pool.Exec(ctx, "UPDATE core.registration_tokens SET remaining=$2 WHERE token_hash=$1", store.HashToken(token), uses); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, "UPDATE core.registration_policies SET max_clients=$2 WHERE org_id=$1::uuid", f.orgID, limit); err != nil {
		t.Fatal(err)
	}
	f.srv.register = ratelimit.New(100, 100)
	return token
}

func checkRegistrationBudget(t *testing.T, f *tokenFixture, token string, uses, clients int) {
	t.Helper()
	var remaining, count int
	if err := f.pool.QueryRow(t.Context(), `SELECT remaining,
  (SELECT count(*) FROM core.clients c WHERE c.org_id=t.org_id AND dynamically_registered)
  FROM core.registration_tokens t WHERE token_hash=$1`, store.HashToken(token)).Scan(&remaining, &count); err != nil {
		t.Fatal(err)
	}
	if remaining != uses || count != clients {
		t.Errorf("remaining uses and clients = (%d, %d), want (%d, %d)", remaining, count, uses, clients)
	}
}

func TestRegistrationSpendsOnlyOnCommit(t *testing.T) {
	f := newTokenFixture(t)
	token := registrationBudget(t, f, 2, 1)
	h := f.srv.Routes()
	post := func(body string, status int) map[string]any {
		t.Helper()
		return registrationBody(t, registrationCall(t.Context(), h, "POST", registerPath, token, body), status)
	}
	for _, body := range []string{
		`{"redirect_uris":["http://rp.example/cb"]}`,
		`{"redirect_uris":["https://rp.example/cb"],"frontchannel_logout_uri":"http://rp.example/logout"}`,
	} {
		post(body, 400)
		checkRegistrationBudget(t, f, token, 2, 0)
	}
	first := post(exampleRP, 201)
	checkRegistrationBudget(t, f, token, 1, 1)
	post(exampleRP, 403)
	checkRegistrationBudget(t, f, token, 1, 1)
	path := registerPath + "/" + first["client_id"].(string)
	if w := registrationCall(t.Context(), h, "DELETE", path, first["registration_access_token"].(string), ""); w.Code != 204 {
		t.Fatalf("delete: %d", w.Code)
	}
	post(exampleRP, 201)
	post(exampleRP, 401)
	checkRegistrationBudget(t, f, token, 0, 1)
}

// Hold the policy row while a request is in flight. A separate statement
// after taking the lock must see the decision made by the other writer.
func TestRegistrationWaitsForPolicy(t *testing.T) {
	for _, change := range []string{"disable", "narrow", "revoke", "full", "close open registration"} {
		t.Run(change, func(t *testing.T) {
			f := newTokenFixture(t)
			token := registrationBudget(t, f, 1, 1)
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			bearer := token
			if change == "close open registration" {
				if err := f.pool.QueryRow(ctx, "SELECT instance_id::text FROM core.organizations WHERE id=$1", f.orgID).Scan(&f.srv.instanceID); err != nil {
					t.Fatal(err)
				}
				if err := store.SetRegistrationPolicy(ctx, f.pool, f.orgID, store.RegistrationPolicy{Open: true}); err != nil {
					t.Fatal(err)
				}
				bearer = ""
			}
			tx, err := f.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(context.Background()) }()
			var owner int
			if err := tx.QueryRow(ctx, `SELECT pg_backend_pid() FROM core.registration_policies WHERE org_id=$1::uuid FOR UPDATE`, f.orgID).Scan(&owner); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			h := f.srv.Routes()
			var w *httptest.ResponseRecorder
			go func() {
				w = registrationCall(ctx, h, "POST", registerPath, bearer, exampleRP)
				done <- nil
			}()
			waitForDeviceLock(t, ctx, tx, owner, done)
			status := 401
			switch change {
			case "disable":
				_, err = store.DisableRegistration(ctx, tx, f.orgID)
			case "narrow":
				status = 201
				err = store.SetRegistrationPolicy(ctx, tx, f.orgID, store.RegistrationPolicy{AllowedScopes: []string{"profile"}})
			case "revoke":
				_, err = tx.Exec(ctx, "UPDATE core.registration_tokens SET revoked_at=now() WHERE org_id=$1::uuid", f.orgID)
			case "full":
				status = 403
				_, err = tx.Exec(ctx, `INSERT INTO core.clients (client_id,org_id,display_name,client_type,token_endpoint_auth_method,dynamically_registered)
       VALUES ($1,$2::uuid,'Other registration','public','none',true)`, f.clientID+"-other", f.orgID)
			case "close open registration":
				err = store.SetRegistrationPolicy(ctx, tx, f.orgID, store.RegistrationPolicy{})
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			<-done
			out := registrationBody(t, w, status)
			switch status {
			case 201:
				if out["scope"] != "profile" {
					t.Error("used an earlier scope policy")
				}
				checkRegistrationBudget(t, f, token, 0, 1)
			case 403:
				checkRegistrationBudget(t, f, token, 1, 1)
			default:
				checkRegistrationBudget(t, f, token, 1, 0)
			}
		})
	}
}

func TestRegistrationNoImplicitExtraScope(t *testing.T) {
	f := newTokenFixture(t)
	token := registrationBudget(t, f, 2, 4)
	if err := store.SetRegistrationPolicy(t.Context(), f.pool, f.orgID, store.RegistrationPolicy{AllowedScopes: []string{"profile"}}); err != nil {
		t.Fatal(err)
	}
	h := f.srv.Routes()
	post := func(body string, status int) map[string]any {
		return registrationBody(t, registrationCall(t.Context(), h, "POST", registerPath, token, body), status)
	}
	first := post(exampleRP, 201)
	id := first["client_id"].(string)
	manage := first["registration_access_token"].(string)
	w := registrationCall(t.Context(), h, "PUT", registerPath+"/"+id, manage, `{"client_id":"`+id+`","redirect_uris":["https://rp.example/cb"],"scope":"admin"}`)
	if w.Code != 400 {
		t.Errorf("update with no allowed scopes returned %d", w.Code)
	}
	read := registrationBody(t, registrationCall(t.Context(), h, "GET", registerPath+"/"+id, manage, ""), 200)
	if read["scope"] != "profile" {
		t.Error("replacement granted a scope outside the policy")
	}
	post(`{"redirect_uris":["https://rp.example/cb"],"scope":"admin"}`, 400)
	checkRegistrationBudget(t, f, token, 1, 1)
}

func TestRegistrationReportsStoredMetadata(t *testing.T) {
	f := newTokenFixture(t)
	token := registrationBudget(t, f, 1, 1)
	h := f.srv.Routes()
	body := `{"client_name":"example","redirect_uris":["https://rp.example/cb"],"scope":"openid email admin",
 "dpop_bound_access_tokens":true,"require_pushed_authorization_requests":true,
 "backchannel_logout_uri":"https://rp.example/out","post_logout_redirect_uris":["https://rp.example/after"]}`
	created := registrationBody(t, registrationCall(t.Context(), h, "POST", registerPath, token, body), 201)
	path := registerPath + "/" + created["client_id"].(string)
	manage := created["registration_access_token"].(string)
	for _, method := range []string{"GET", "PUT"} {
		input := ""
		if method == "PUT" {
			input = `{"client_id":"` + created["client_id"].(string) + `",` + body[1:]
		}
		output := registrationBody(t, registrationCall(t.Context(), h, method, path, manage, input), 200)
		if output["client_secret"] != nil || output["registration_access_token"] != nil {
			t.Error("repeated a credential")
		}
		for key, value := range created {
			if key == "registration_access_token" {
				continue
			}
			a, _ := json.Marshal(value)
			b, _ := json.Marshal(output[key])
			if string(a) != string(b) {
				t.Errorf("%s lost or changed %s", method, key)
			}
		}
		if output["backchannel_logout_uri"] != "https://rp.example/out" {
			t.Errorf("%s omitted backchannel logout", method)
		}
	}
}

func TestRegistrationConcurrentLimits(t *testing.T) {
	const applicants = 12
	for _, tc := range []struct {
		name                   string
		uses, limit, rejection int
	}{{"last use", 1, 100, 401}, {"last slot", applicants, 1, 403}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newTokenFixture(t)
			token := registrationBudget(t, f, tc.uses, tc.limit)
			h := f.srv.Routes()
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			start := make(chan struct{})
			results := make([]*httptest.ResponseRecorder, applicants)
			var wg sync.WaitGroup
			for i := range applicants {
				wg.Go(func() {
					<-start
					results[i] = registrationCall(ctx, h, "POST", registerPath, token, exampleRP)
				})
			}
			close(start)
			wg.Wait()
			winners := 0
			for _, w := range results {
				if w.Code == 201 {
					winners++
					continue
				}
				out := registrationBody(t, w, tc.rejection)
				if out["registration_access_token"] != nil || out["client_secret"] != nil {
					t.Error("refusal included credentials")
				}
			}
			if winners != 1 {
				t.Errorf("%d of %d requests created a client, want one", winners, applicants)
			}
			checkRegistrationBudget(t, f, token, tc.uses-1, 1)
		})
	}
}

func TestRegistrationExpiresWhileWaitingForToken(t *testing.T) {
	f := newTokenFixture(t)
	token := registrationBudget(t, f, 1, 2)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	hash := store.HashToken(token)
	if _, err := f.pool.Exec(ctx, `UPDATE core.registration_tokens SET expires_at=clock_timestamp()+interval '1 second' WHERE token_hash=$1`, hash); err != nil {
		t.Fatal(err)
	}
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	var owner int
	if err := tx.QueryRow(ctx, "SELECT pg_backend_pid() FROM core.registration_tokens WHERE token_hash=$1 FOR UPDATE", hash).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	h := f.srv.Routes()
	done := make(chan error, 1)
	var w *httptest.ResponseRecorder
	go func() {
		w = registrationCall(ctx, h, "POST", registerPath, token, exampleRP)
		done <- nil
	}()
	waitForDeviceLock(t, ctx, tx, owner, done)
	if _, err := tx.Exec(ctx, `SELECT pg_sleep_until(expires_at) FROM core.registration_tokens WHERE token_hash=$1`, hash); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	<-done
	registrationBody(t, w, 401)
	checkRegistrationBudget(t, f, token, 1, 0)
}

func TestRegistrationManagementStaysBoundToTheOriginalCredential(t *testing.T) {
	f := newTokenFixture(t)
	token := registrationBudget(t, f, 1, 3)
	h := f.srv.Routes()
	ctx := t.Context()
	if err := store.SetRegistrationPolicy(ctx, f.pool, f.orgID, store.RegistrationPolicy{AllowConfidential: true}); err != nil {
		t.Fatal(err)
	}
	created := registrationBody(t, registrationCall(ctx, h, "POST", registerPath, token, exampleRP), 201)
	id := created["client_id"].(string)
	manage := created["registration_access_token"].(string)
	if created["client_secret"] == nil {
		t.Fatal("missing secret at creation")
	}
	path := registerPath + "/" + id
	for _, method := range []string{"PUT", "GET"} {
		read := registrationBody(t, registrationCall(ctx, h, method, path, manage, `{"client_id":"`+id+`","redirect_uris":["https://rp.example/cb"]}`), 200)
		if read["token_endpoint_auth_method"] != "client_secret_basic" || read["client_secret"] != nil || read["registration_access_token"] != nil {
			t.Errorf("wrong authentication metadata after %s", method)
		}
	}
	c, err := store.LoadRegisteredClient(ctx, f.pool, id, store.HashToken(manage), f.srv.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	// A stale read must not authorize either mutation.
	if _, err = f.pool.Exec(ctx, "UPDATE core.clients SET registration_token_hash=NULL WHERE client_id=$1", id); err != nil {
		t.Fatal(err)
	}
	if _, err = store.UpdateRegisteredClient(ctx, f.pool, c, "new name", nil, c.RedirectURIs, c.Scopes, store.RegisteredSubject{}, ""); err != store.ErrRegistrationClosed {
		t.Fatalf("stale update: %v", err)
	}
	if err = store.DeleteRegisteredClient(ctx, f.pool, c); err != store.ErrRegistrationClosed {
		t.Fatalf("stale delete: %v", err)
	}
	registrationBody(t, registrationCall(ctx, h, "GET", path, manage, ""), 401)
	checkRegistrationBudget(t, f, token, 0, 1)
}

func TestRegistrationOpenRequiresAnUnambiguousCaller(t *testing.T) {
	f := newTokenFixture(t)
	token := registrationBudget(t, f, 1, 3)
	ctx := t.Context()
	if err := f.pool.QueryRow(ctx, "SELECT instance_id::text FROM core.organizations WHERE id=$1", f.orgID).Scan(&f.srv.instanceID); err != nil {
		t.Fatal(err)
	}
	if err := store.SetRegistrationPolicy(ctx, f.pool, f.orgID, store.RegistrationPolicy{Open: true}); err != nil {
		t.Fatal(err)
	}
	h := f.srv.Routes()
	for _, headers := range [][]string{{"Bearer invalid"}, {"Basic invalid"}, {"DPoP " + token}, {"Bearer " + token, "Bearer invalid"}} {
		req := httptest.NewRequestWithContext(ctx, "POST", registerPath, strings.NewReader(exampleRP))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = freshAddress() + ":443"
		for _, header := range headers {
			req.Header.Add("Authorization", header)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		registrationBody(t, w, 401)
	}
	checkRegistrationBudget(t, f, token, 1, 0)
	registrationBody(t, registrationCall(ctx, h, "POST", registerPath, "", exampleRP), 201)
	checkRegistrationBudget(t, f, token, 1, 1)
}

func TestRegistrationChecksIssuerOnCreationAndManagement(t *testing.T) {
	f := newTokenFixture(t)
	other := newTokenFixture(t)
	ctx := t.Context()
	for _, fixture := range []*tokenFixture{f, other} {
		if err := fixture.pool.QueryRow(ctx, "SELECT instance_id::text FROM core.organizations WHERE id=$1", fixture.orgID).Scan(&fixture.srv.instanceID); err != nil {
			t.Fatal(err)
		}
	}
	token := registrationBudget(t, f, 1, 3)
	h := other.srv.Routes()
	registrationBody(t, registrationCall(ctx, h, "POST", registerPath, token, exampleRP), 401)
	checkRegistrationBudget(t, f, token, 1, 0)
	own := f.srv.Routes()
	created := registrationBody(t, registrationCall(ctx, own, "POST", registerPath, token, exampleRP), 201)
	path := registerPath + "/" + created["client_id"].(string)
	manage := created["registration_access_token"].(string)
	for _, method := range []string{"GET", "PUT", "DELETE"} {
		registrationBody(t, registrationCall(ctx, h, method, path, manage, ""), 401)
	}
	registrationBody(t, registrationCall(ctx, own, "GET", path, manage, ""), 200)
	checkRegistrationBudget(t, f, token, 0, 1)
}
