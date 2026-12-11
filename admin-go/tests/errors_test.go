package tests

// The console's own error pages.

import (
	"errors"
	"testing"

	"go.laravel.com/routing"
	"go.laravel.com/web"

	"signari.dev/console/internal/spiketest"
)

// A server error leads back to the dashboard, as a refusal does, not to a screen that may
// refuse the operator again; and it says only that something failed, not what.
func TestAServerErrorLeadsBackToTheDashboard(t *testing.T) {
	client := spiketest.App(t, func(route *routing.Router) {
		route.Get("/fails", func(r *web.Request) *web.Response {
			return web.Fail(errors.New("console test: a handler failed"))
		})
	}, nil)
	client.Get("/fails").AssertServerError().
		AssertSee("<h1>Server error</h1>").
		AssertSee(`<a class="btn btn-quiet" href="/">`).
		AssertDontSee(`href="/users"`).
		AssertDontSee("a handler failed")
}
