// Package home is the console's front door: it sends a signed-in operator to their first
// screen, as the PHP console's panel home does.
package home

import (
	"go.laravel.com/web"

	"signari.dev/console/handlers/lists"
	"signari.dev/console/internal/kit"
)

// Show redirects to the first screen of the menu the operator's roles read. With none of
// those roles, there is nothing here for them.
func Show(r *web.Request) *web.Response {
	if first := kit.First(r.Context(), lists.Menu); first != "" {
		return web.Redirect(first)
	}
	return web.Abort(403)
}
