// Package routes registers the console's pages.
package routes

import (
	"go.laravel.com/config"
	"go.laravel.com/routing"

	"signari.dev/console/handlers/auth"
	"signari.dev/console/handlers/home"
	"signari.dev/console/handlers/lists"
	"signari.dev/console/handlers/pages"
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
	route.Post("/sign-in", auth.Password)
	route.Get("/sign-in/code", auth.ShowCode)
	route.Post("/sign-in/code", auth.Code)
	route.Get("/sign-in/enrol", auth.ShowEnrol)
	route.Post("/sign-in/enrol", auth.Enrol)
	route.Get("/signari/redirect", auth.Redirect)
	route.Get("/signari/callback", auth.Callback)
	route.Post("/sign-out", auth.SignOut)

	route.Middleware(operator.Require{}, tenancy.Scope{Organisation: operator.Organisation}).Group(func(route *routing.Router) {
		route.Get("/", home.Show)
		for _, screen := range lists.All {
			screen.Routes(route)
		}
		route.Get("/"+pages.BrandKey, pages.ShowBrand)
		route.Post("/"+pages.BrandKey, pages.SaveBrand)
		route.Post("/"+pages.BrandKey+"/remove", pages.RemoveBrand)
		route.Get("/"+pages.JourneysKey, pages.ShowJourneys)
	})
}
