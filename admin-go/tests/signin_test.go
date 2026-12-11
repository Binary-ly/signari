package tests

// Signing in through Signari, the Go twin of admin/tests/Feature/SignariSignInTest.php.

import (
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"go.laravel.com/laraveltest"

	"signari.dev/console/handlers/users"
	"signari.dev/console/internal/operator"
	"signari.dev/console/internal/spiketest"
)

// The twin of admin/tests/Feature/FrontDoorTest.php: the console's address answers
// before anybody has signed in, so a load balancer's check and a person who types it both
// get a page. Here it is the way in, the sign-in page, with or without Signari sign-in;
// once signed in, the same address is the dashboard. The framework's health check answers
// too. Every other screen still sends a guest to sign in.
func TestTheFrontDoorAnswers(t *testing.T) {
	engine := spiketest.NewEngine(t)
	for name, client := range map[string]*laraveltest.Client{
		"with Signari sign-in":    console(t, engine, nil),
		"without Signari sign-in": spiketest.App(t, nil, nil),
	} {
		front := client.WithoutRedirects().Get("/")
		if front.Status != 200 {
			t.Fatalf("%s: the front door answered a guest %d, want 200", name, front.Status)
		}
		front.AssertSee("<h1>Sign in</h1>").AssertSee(`action="/sign-in"`)
		client.WithoutRedirects().Get("/up").AssertOK()
		client.WithoutRedirects().Get("/users").AssertRedirect("/sign-in")
	}

	org := spiketest.PlantOrganisation(t, spiketest.Maintenance(t))
	ada := admit(engine, org, users.Scope)
	client := console(t, engine, nil)
	signIn(t, client, engine, ada.ID).AssertOK()
	client.WithoutRedirects().Get("/").AssertOK().AssertSee(ada.DisplayName).AssertSee(`href="/" aria-current="page"`)
}

func TestACompletedSignInMakesThePersonAnOperatorOfTheirOrganisation(t *testing.T) {
	m := spiketest.Maintenance(t)
	org, other := spiketest.PlantOrganisation(t, m), spiketest.PlantOrganisation(t, m)
	mine, theirs := spiketest.PlantUser(t, m, org), spiketest.PlantUser(t, m, other)
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, users.Scope)
	client := console(t, engine, nil)

	// Signing in lands on the dashboard, as on the PHP console, greeting them by name.
	signIn(t, client, engine, ada.ID).AssertRedirect("/").AssertOK().
		AssertSee(ada.DisplayName).AssertSee(`href="/" aria-current="page"`).AssertSee(`href="/users"`)
	client.Get("/users").AssertOK().AssertSee(mine).AssertDontSee(theirs).AssertSee(`href="/users" aria-current="page"`)
	if got := engine.Grants(); !slices.Equal(got, []string{"authorization_code"}) {
		t.Errorf("the engine answered %v, want one authorization_code exchange", got)
	}
}

func TestTheOrganisationIsTheOneTheEngineNames(t *testing.T) {
	m := spiketest.Maintenance(t)
	first, second := spiketest.PlantOrganisation(t, m), spiketest.PlantOrganisation(t, m)
	inFirst, inSecond := spiketest.PlantUser(t, m, first), spiketest.PlantUser(t, m, second)
	engine := spiketest.NewEngine(t)
	ada := admit(engine, first, users.Scope)
	client := console(t, engine, nil)
	signIn(t, client, engine, ada.ID).AssertOK()
	client.Get("/users").AssertOK().AssertSee(inFirst).AssertDontSee(inSecond)

	// Moved to another organisation in Signari: the console follows on the next request,
	// with nothing of the first kept in its session to outlive the move.
	ada.OrgID = second
	engine.Admit(ada)
	client.Get("/users").AssertOK().AssertSee(inSecond).AssertDontSee(inFirst)

	// An organisation in the URL changes nothing: only the engine names it.
	client.Get("/users?org_id=" + first).AssertOK().AssertDontSee(inFirst)
}

func TestAnEndedSignariSessionEndsConsoleAccessOnTheNextRequest(t *testing.T) {
	org := spiketest.PlantOrganisation(t, spiketest.Maintenance(t))
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, users.Scope)
	client := console(t, engine, nil)
	signIn(t, client, engine, ada.ID).AssertOK()

	engine.End(ada.ID)
	client.Get("/users").AssertRedirect("/sign-in").AssertOK().AssertSee(operator.MsgEnded)
	if len(engine.Revoked()) != 1 {
		t.Errorf("the console gave up %d refresh tokens, want the one it held", len(engine.Revoked()))
	}
	client.Get("/users").AssertRedirect("/sign-in").AssertDontSee(operator.MsgEnded)
}

func TestARoleTakenAwayEndsConsoleAccessOnTheNextRequest(t *testing.T) {
	org := spiketest.PlantOrganisation(t, spiketest.Maintenance(t))
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, users.Scope)
	client := console(t, engine, nil)
	signIn(t, client, engine, ada.ID).AssertOK()

	ada.Scopes = nil
	engine.Admit(ada)
	client.Get("/users").AssertRedirect("/sign-in").AssertSee(operator.MsgNoRole)
}

func TestAScreenIsOfferedOnlyToTheRolesThatReadIt(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	someone := spiketest.PlantUser(t, m, org)
	engine := spiketest.NewEngine(t)
	clients := admit(engine, org, "clients:read")
	client := console(t, engine, nil)

	// The dashboard is every operator's; the menu offers nothing else to this role yet.
	signIn(t, client, engine, clients.ID).AssertOK().AssertDontSee(someone).AssertDontSee(`href="/users"`)
	// The refusal leads back to the dashboard, which this operator may see, not to a screen
	// that would refuse them again.
	client.Get("/users").AssertForbidden().AssertDontSee(`href="/users"`).
		AssertSee(`<a class="btn btn-quiet" href="/">`)
}

func TestAPersonWithNoRoleIsNotAnOperator(t *testing.T) {
	org := spiketest.PlantOrganisation(t, spiketest.Maintenance(t))
	engine := spiketest.NewEngine(t)
	nobody := admit(engine, org)
	client := console(t, engine, nil)

	signIn(t, client, engine, nobody.ID).AssertRedirect("/sign-in").AssertSee(operator.MsgNoRole)
	client.Get("/users").AssertRedirect("/sign-in")
}

func TestAServicesTokenDoesNotSignAnyoneIn(t *testing.T) {
	org := spiketest.PlantOrganisation(t, spiketest.Maintenance(t))
	engine := spiketest.NewEngine(t)
	service := spiketest.Person{ID: spiketest.NewID(), OrgID: org, Scopes: []string{users.Scope}, Kind: "client"}
	engine.Admit(service)
	client := console(t, engine, nil)

	signIn(t, client, engine, service.ID).AssertRedirect("/sign-in").AssertSee(operator.MsgNotAPerson)
	client.Get("/users").AssertRedirect("/sign-in")
}

func TestACallbackThisConsoleDidNotStartIsRefused(t *testing.T) {
	org := spiketest.PlantOrganisation(t, spiketest.Maintenance(t))
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, users.Scope)
	client := console(t, engine, nil)

	client.Get("/signari/callback?code=planted&state=planted").AssertRedirect("/sign-in").AssertSee(operator.MsgNotStarted)
	client.Get("/signari/callback?error=access_denied").AssertRedirect("/sign-in").AssertSee(operator.MsgNotSignedIn)

	// A sign-in begun in this browser, and a callback with another state, as PHP's test
	// sends: refused before its code is exchanged, and the browser is still nobody.
	begun := client.WithoutRedirects().Get("/signari/redirect")
	forged, err := url.Parse(engine.Authorize(t, begun.Header.Get("Location"), ada.ID))
	if err != nil {
		t.Fatal(err)
	}
	q := forged.Query()
	q.Set("state", "forged")
	forged.RawQuery = q.Encode()
	client.Get(forged.String()).AssertRedirect("/sign-in").AssertSee(operator.MsgNotStarted)
	if got := engine.Grants(); len(got) != 0 {
		t.Fatalf("a callback with a forged state had its code exchanged: %v", got)
	}
	client.WithoutRedirects().Get("/users").AssertRedirect("/sign-in")

	// A callback used once is not used again, by this browser or another.
	start := client.WithoutRedirects().Get("/signari/redirect")
	back := engine.Authorize(t, start.Header.Get("Location"), ada.ID)
	client.Get(back).AssertRedirect("/").AssertOK()
	client.NewBrowser().Get(back).AssertRedirect("/sign-in").AssertSee(operator.MsgNotStarted)
	client.Get(back).AssertRedirect("/sign-in").AssertSee(operator.MsgNotStarted)
}

func TestTheSessionIsANewOneAfterSigningIn(t *testing.T) {
	org := spiketest.PlantOrganisation(t, spiketest.Maintenance(t))
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, users.Scope)
	client := console(t, engine, nil)

	before := client.Get("/sign-in").AssertOK().Request.Session().ID()
	after := signIn(t, client, engine, ada.ID).AssertOK().Request.Session().ID()
	if before == "" || before == after {
		t.Fatalf("the session ID was %q before signing in and %q after: a planted session would become the signed-in one", before, after)
	}
}

func TestATokenAboutToExpireIsRefreshed(t *testing.T) {
	org := spiketest.PlantOrganisation(t, spiketest.Maintenance(t))
	engine := spiketest.NewEngine(t)
	engine.ExpiresIn = 60
	ada := admit(engine, org, users.Scope)
	client := console(t, engine, nil)
	signIn(t, client, engine, ada.ID).AssertOK()

	client.Travel(20 * time.Second) // 40 seconds left: more than the 30 the console allows
	client.Get("/users").AssertOK()
	client.Travel(15 * time.Second) // 25 left: refreshed before it is used
	before := len(engine.Bearers())
	client.Get("/users").AssertOK()
	client.Get("/users").AssertOK()
	if got := engine.Grants(); !slices.Equal(got, []string{"authorization_code", "refresh_token"}) {
		t.Fatalf("the engine answered %v, want the sign-in and then one refresh", got)
	}
	// The access token the refresh gave is the one used from then on, not the old one,
	// which the engine would still take until it expired.
	issued := engine.Issued() // the sign-in's access and refresh tokens, then the refresh's
	for _, bearer := range engine.Bearers()[before:] {
		if bearer != issued[2] {
			t.Fatalf("after the refresh the console asked with %q, want the new access token %q", bearer, issued[2])
		}
	}

	// A refresh the engine refuses ends the console session.
	engine.End(ada.ID)
	client.Travel(time.Hour)
	client.Get("/users").AssertRedirect("/sign-in").AssertSee(operator.MsgEnded)
}

// Signing out of the console signs the person out of Signari too: the console gives up its
// refresh token and empties its session, then sends the browser to Signari's end-session
// endpoint with the sign-in's ID token as the hint, so Signari ends its own session without
// asking and sends them back to the sign-in page. Without it, the next sign-in went
// straight through on the Signari session still open, with no password asked.
func TestSigningOutGivesUpTheRefreshTokenAndEndsTheSignariSession(t *testing.T) {
	org := spiketest.PlantOrganisation(t, spiketest.Maintenance(t))
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, users.Scope)
	client := console(t, engine, nil)
	signIn(t, client, engine, ada.ID).AssertOK().AssertSee(`action="/sign-out"`)

	out := client.WithoutRedirects().Post("/sign-out", nil).AssertStatus(302)
	// The refresh token it held, said to be one: the sign-in's second token.
	revoked, hints, issued := engine.Revoked(), engine.Hints(), engine.Issued()
	if len(revoked) != 1 || revoked[0] != issued[1] || hints[0] != "refresh_token" {
		t.Fatalf("the console revoked %v with hints %v, want the refresh token it held, %q, as a refresh_token", revoked, hints, issued[1])
	}
	// The console's own session ended before the browser left for Signari.
	client.WithoutRedirects().Get("/users").AssertRedirect("/sign-in")
	client.Get(engine.SignOut(t, out.Header.Get("Location"), ada.ID)).AssertOK().AssertSee("<h1>Sign in</h1>")
}

// The hint is the sign-in's ID token after the access token has been refreshed, as the
// engine issues no new one with a refresh.
func TestSigningOutAfterARefreshStillNamesTheSignIn(t *testing.T) {
	org := spiketest.PlantOrganisation(t, spiketest.Maintenance(t))
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, users.Scope)
	client := console(t, engine, nil)
	signIn(t, client, engine, ada.ID).AssertOK()

	client.Travel(10 * time.Minute)
	client.Get("/users").AssertOK()
	if grants := engine.Grants(); !slices.Contains(grants, "refresh_token") {
		t.Fatalf("the engine answered %v, want a refresh, so this checks nothing", grants)
	}
	out := client.WithoutRedirects().Post("/sign-out", nil).AssertStatus(302)
	engine.SignOut(t, out.Header.Get("Location"), ada.ID)
}

// Where Signari names no end-session endpoint, or names one on another origin than its
// own, which the console's policy would not let the browser follow, the console still
// signs the person out of itself and shows the sign-in page.
func TestSigningOutWithoutSignarisEndSessionEndsTheConsoleOnly(t *testing.T) {
	for name, endpoint := range map[string]string{
		"none named":     "",
		"another origin": "https://elsewhere.example.test/oauth2/logout",
	} {
		t.Run(name, func(t *testing.T) {
			org := spiketest.PlantOrganisation(t, spiketest.Maintenance(t))
			engine := spiketest.NewEngine(t)
			ada := admit(engine, org, users.Scope)
			client := console(t, engine, nil)
			signIn(t, client, engine, ada.ID).AssertOK()

			engine.EndSession = endpoint
			client.WithoutRedirects().Post("/sign-out", nil).AssertRedirect("/sign-in")
			if len(engine.Revoked()) != 1 {
				t.Errorf("the console gave up %d refresh tokens, want the one it held", len(engine.Revoked()))
			}
			client.WithoutRedirects().Get("/users").AssertRedirect("/sign-in")
		})
	}
}

// The console's forms may lead to Signari, and to nowhere else, so the browser follows
// Sign out's redirect there: browsers hold it to form-action as they hold the form.
func TestTheFormsMayLeadToSignariAndNowhereElse(t *testing.T) {
	engine := spiketest.NewEngine(t)
	for name, c := range map[string]struct {
		client *laraveltest.Client
		want   string
	}{
		"with Signari sign-in":    {console(t, engine, nil), "'self' " + engine.URL},
		"without Signari sign-in": {spiketest.App(t, nil, nil), "'self'"},
	} {
		policy := c.client.Get("/sign-in").AssertOK().Header.Get("Content-Security-Policy")
		var got string
		for _, d := range strings.Split(policy, ";") {
			if value, ok := strings.CutPrefix(strings.TrimSpace(d), "form-action "); ok {
				got = value
			}
		}
		if got != c.want {
			t.Errorf("%s: form-action is %q, want %q", name, got, c.want)
		}
	}
}

func TestSigningOutFromAnotherSiteIsRefused(t *testing.T) {
	org := spiketest.PlantOrganisation(t, spiketest.Maintenance(t))
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, users.Scope)
	client := console(t, engine, nil)
	signIn(t, client, engine, ada.ID).AssertOK()

	// Refused as Laravel Go refuses a CSRF failure since v0.3.0, 403 with X-CSRF-Error, and
	// the page says "Page expired", not "Forbidden", as the PHP console's 419 page does.
	client.WithHeader("Sec-Fetch-Site", "cross-site").Post("/sign-out", nil).
		AssertStatus(403).AssertHeader("X-CSRF-Error", "token-mismatch").
		AssertSee("Page expired").AssertDontSee("Forbidden")
	if len(engine.Revoked()) != 0 {
		t.Fatal("a cross-site form signed the operator out")
	}
	client.Get("/users").AssertOK()
}

func TestSignariUnreachableIsSaidNotHidden(t *testing.T) {
	org := spiketest.PlantOrganisation(t, spiketest.Maintenance(t))
	engine := spiketest.NewEngine(t)
	ada := admit(engine, org, users.Scope)
	client := console(t, engine, nil)
	signIn(t, client, engine, ada.ID).AssertOK()

	engine.Close()
	client.Get("/users").AssertServiceUnavailable().AssertSee(operator.MsgUnreachable)
}

// Without Signari sign-in, the page is the password form alone: breakglass_test.go's
// TestWithoutSignariSignInEveryAccountSignsInWithAPasswordAndACode.
