// Package home is the console's front door: the dashboard, as the PHP console's Filament
// panel has one. It greets the operator by name and offers to sign out, as Filament's
// account widget does, and the menu beside it lists the screens their roles read.
package home

import (
	"go.laravel.com/web"
)

// Key is the dashboard's key in the menu.
const Key = "dashboard"

// Page is what home/index.html renders.
type Page struct{}

// Screen names the dashboard for the menu.
func (Page) Screen() string { return Key }

// Show is the dashboard. Every signed-in operator has one, whatever their roles: an
// operator with none sees it and nothing else, as on the PHP console.
func Show(r *web.Request) *web.Response {
	return web.View("home.index", Page{})
}
