// Package tests walks the console as an operator does, end to end: the browser signs in
// through a Signari engine (spiketest.Engine), and every screen reads the suite database
// as signari_admin inside the organisation's transaction. They are the Go twins of
// admin/tests/Feature, and like those they need DATABASE_URL and CONSOLE_MAINTENANCE_URL
// (admin-go/README.md).
package tests

import (
	"maps"
	"testing"

	"go.laravel.com/laraveltest"
	"go.laravel.com/webtest"

	"signari.dev/console/internal/spiketest"
)

// console is the console under test, pointed at engine, with env on top.
func console(t *testing.T, engine *spiketest.Engine, env map[string]string) *laraveltest.Client {
	t.Helper()
	vars := engine.Env()
	maps.Copy(vars, env)
	return spiketest.App(t, nil, vars)
}

// signIn walks person through signing in at the engine, from the console's button to the
// page Signari sends them back to, which it returns.
func signIn(t *testing.T, client *laraveltest.Client, engine *spiketest.Engine, person string) *webtest.Response {
	t.Helper()
	start := client.WithoutRedirects().Get("/signari/redirect")
	if start.Status != 302 {
		t.Fatalf("the sign-in button answered %d, want a redirect to Signari:\n%s", start.Status, start.Body)
	}
	return client.Get(engine.Authorize(t, start.Header.Get("Location"), person))
}

// admit makes a person the engine signs in, who administers org with scopes.
func admit(engine *spiketest.Engine, org string, scopes ...string) spiketest.Person {
	p := spiketest.Person{
		ID:          spiketest.NewID(),
		Email:       "operator-" + spiketest.NewID()[:8] + "@example.test",
		DisplayName: "Ada Operator",
		OrgID:       org,
		Scopes:      scopes,
	}
	engine.Admit(p)
	return p
}
