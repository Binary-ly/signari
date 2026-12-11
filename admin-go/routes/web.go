// Package routes registers the console's pages.
package routes

import (
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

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

	// The front door answers anybody with a page, as the PHP console's does, so a load
	// balancer's check and a person who types the address both get one: a guest the way
	// in, the sign-in page, and anybody signed in, or begun to, the dashboard, behind the
	// same two middleware as every screen. The guest's turn is a middleware ahead of them,
	// not a call to them from the handler: the views' functions (operator, menu) read the
	// request the framework's chain passes on, and a chain run by hand passes it nowhere.
	route.Middleware(web.MiddlewareFunc(frontDoor), operator.Require{}, tenancy.Scope{Organisation: operator.Organisation}).Group(func(route *routing.Router) {
		route.Get("/", home.Show)
	})

	route.Middleware(operator.Require{}, tenancy.Scope{Organisation: operator.Organisation}).Group(func(route *routing.Router) {
		for _, screen := range lists.All {
			screen.Routes(route)
		}
		route.Get("/"+pages.BrandKey, pages.ShowBrand)
		route.Post("/"+pages.BrandKey, pages.SaveBrand)
		route.Post("/"+pages.BrandKey+"/remove", pages.RemoveBrand)
		route.Get("/"+pages.JourneysKey, pages.ShowJourneys)
	})
}

// frontDoor shows a guest the sign-in page, and passes anybody who has signed in, or begun
// to, on to the dashboard's middleware.
func frontDoor(r *web.Request, next web.Next) *web.Response {
	if !operator.Started(r) {
		return auth.Show(r)
	}
	return next(r)
}
