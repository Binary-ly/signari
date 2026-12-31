package httpapi

import (
	"testing"

	"signari.dev/engine/internal/store"
)

func TestThirdPartyLoginRequiresHTTPS(t *testing.T) {
	f := newTokenFixture(t)
	token := registrationBudget(t, f, 1, 3)
	h := f.srv.Routes()
	for _, value := range []string{
		`"http://rp.example/start"`, `"http://localhost/start"`, `"//rp.example/start"`, `"https:opaque"`,
		`"https://:443/start"`, `"https://rp.example@other.example/start"`, `"https://rp.example/%zz"`,
		`"https://rp.example/start?%69ss=https://other.example"`, `"https://rp.example/start?bad=%"`,
		`"https://rp.example/start#frag"`, `"https://rp.example/start here"`, `""`, `null`, `42`, `{}`,
	} {
		body := `{"redirect_uris":["https://rp.example/cb"],"initiate_login_uri":` + value + `}`
		w := registrationCall(t.Context(), h, "POST", registerPath, token, body)
		if w.Code != 400 {
			t.Fatalf("accepted invalid initiation value %s with HTTP %d", value, w.Code)
		}
		if registrationBody(t, w, 400)["error"] != "invalid_client_metadata" {
			t.Errorf("wrong error for %s", value)
		}
		checkRegistrationBudget(t, f, token, 1, 0)
	}
}

func TestThirdPartyLoginRegistrationAndManagement(t *testing.T) {
	f := newTokenFixture(t)
	token := registrationBudget(t, f, 1, 3)
	ctx, h := t.Context(), f.srv.Routes()
	if err := store.SetRegistrationPolicy(ctx, f.pool, f.orgID, store.RegistrationPolicy{AllowConfidential: true}); err != nil {
		t.Fatal(err)
	}
	const uri = "https://rp.example/start?a=%2F&a=b"
	const field = "initiate_login_uri"
	created := registrationBody(t, registrationCall(ctx, h, "POST", registerPath, token,
		`{"redirect_uris":["https://rp.example/cb"],"token_endpoint_auth_method":"client_secret_basic","response_types":["code"],"initiate_login_uri":"`+uri+`"}`), 201)
	if created[field] != uri {
		t.Error("registration did not return the original initiation URI")
	}
	id, manage := created["client_id"].(string), created["registration_access_token"].(string)
	path := registerPath + "/" + id
	read := func() map[string]any {
		t.Helper()
		return registrationBody(t, registrationCall(ctx, h, "GET", path, manage, ""), 200)
	}
	replace := func(fields string, code int) map[string]any {
		t.Helper()
		body := `{"client_id":"` + id + `","redirect_uris":["https://rp.example/cb"]` + fields + `}`
		return registrationBody(t, registrationCall(ctx, h, "PUT", path, manage, body), code)
	}
	if read()[field] != uri {
		t.Error("management read dropped the URI")
	}
	checkPortal := func(want string, approved bool) {
		t.Helper()
		apps, err := store.ListPortalCandidates(ctx, f.pool, f.orgID)
		if err != nil {
			t.Fatal(err)
		}
		for _, app := range apps {
			if app.ClientID == id {
				if app.LaunchURL != want || app.InitiateLogin != approved {
					t.Error("unexpected portal target or approval")
				}
				return
			}
		}
		t.Fatal("missing portal candidate")
	}
	checkPortal("", false)
	if _, err := f.pool.Exec(ctx, "UPDATE core.clients SET initiate_login_uri=$2 WHERE client_id=$1", id, uri); err != nil {
		t.Fatal(err)
	}
	checkPortal(uri, true)
	if replace(`,"initiate_login_uri":"http://rp.example/start"`, 400)["error"] != "invalid_client_metadata" || read()[field] != uri {
		t.Fatal("invalid replacement changed the saved URI")
	}
	const next = "https://rp.example/other"
	if replace(`,"initiate_login_uri":"`+next+`"`, 200)[field] != next || read()[field] != next {
		t.Error("replacement did not persist")
	}
	checkPortal(uri, false)
	for _, out := range []map[string]any{replace("", 200), read()} {
		if _, ok := out[field]; ok {
			t.Error("omission did not clear the registered URI")
		}
	}
	checkPortal(uri, false)
}

func TestThirdPartyLoginPortalOnlySendsIssuerToAnApprovedTarget(t *testing.T) {
	const issuer = "https://issuer.test/tenant"
	for _, target := range []string{"https://rp.example/start", "https://rp.example/start?", "https://rp.example/start?a=%2F&a=b", "https://rp.example/start&"} {
		app := store.PortalApp{LaunchURL: target}
		if portalLaunchURL(app, issuer) != target {
			t.Fatal("ordinary link changed")
		}
		app.InitiateLogin = true
		want := target + "?iss=https%3A%2F%2Fissuer.test%2Ftenant"
		if target == "https://rp.example/start?" {
			want = "https://rp.example/start?iss=https%3A%2F%2Fissuer.test%2Ftenant"
		}
		if target == "https://rp.example/start?a=%2F&a=b" {
			want = target + "&iss=https%3A%2F%2Fissuer.test%2Ftenant"
		}
		if got := portalLaunchURL(app, issuer); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
		if portalLaunchURL(app, "http://localhost") != "" {
			t.Fatal("sent insecure issuer")
		}
	}
}
