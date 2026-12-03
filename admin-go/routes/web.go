// Package routes registers the console's pages.
package routes

import (
	"go.laravel.com/config"
	"go.laravel.com/routing"

	"signari.dev/console/handlers/auth"
	"signari.dev/console/handlers/home"
	"signari.dev/console/handlers/lists"
	"signari.dev/console/handlers/users"
	"signari.dev/console/internal/operator"
	"signari.dev/console/internal/tenancy"
	"signari.dev/console/resources"
)

// Web registers the browser routes.
//
// Every screen sits behind two middleware, in this order. operator.Require asks Signari
// who the person is on this request and turns away anyone it does not name with a role.
// tenancy.Scope then opens the request's transaction and sets app.org_id to the
// organisation the engine named, so row-level security decides what the screen reads.
func Web(route *routing.Router, cfg *config.Config) {
	route.Get("/assets/{path...}", resources.Serve)

	route.Get("/sign-in", auth.Show)
	route.Get("/signari/redirect", auth.Redirect)
	route.Get("/signari/callback", auth.Callback)
	route.Post("/sign-out", auth.SignOut)

	route.Middleware(operator.Require{}, tenancy.Scope{Organisation: operator.Organisation}).Group(func(route *routing.Router) {
		route.Get("/", home.Show)
		route.Get("/users", users.Index)
		for _, screen := range lists.All {
			route.Get(screen.Path(), screen.Index)
		}
	})
}
