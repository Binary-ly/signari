// Package home is the console's front door: it sends a signed-in operator to their first
// screen, as the PHP console's panel home does.
package home

import "go.laravel.com/web"

// Show redirects to the Users screen.
func Show(r *web.Request) *web.Response {
	return web.Redirect("/users")
}
