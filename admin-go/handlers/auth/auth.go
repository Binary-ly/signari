// Package auth is signing in to the console and signing out: through Signari, ported from
// admin/app/Http/Controllers/SignariSignInController.php, and with a password and a code
// for the break-glass account, or for any account on a console with no Signari sign-in,
// as the PHP console's Filament login does (password.go, internal/breakglass).
package auth

import (
	"errors"
	"log/slog"

	"go.laravel.com/web"

	"signari.dev/console/internal/breakglass"
	"signari.dev/console/internal/locale"
	"signari.dev/console/internal/operator"
	"signari.dev/console/internal/signin"
	"signari.dev/console/services"
)

// Page is what the sign-in view renders.
type Page struct {
	Configured bool
}

// Show is the sign-in page.
func Show(r *web.Request) *web.Response {
	return web.View("auth.sign-in", Page{Configured: services.From(r.Context()).SignIn.Configured()})
}

// Redirect sends the browser to Signari to sign in.
func Redirect(r *web.Request) *web.Response {
	if !services.From(r.Context()).SignIn.Configured() {
		return web.Abort(404)
	}
	location, err := operator.Begin(r)
	if err != nil {
		slog.ErrorContext(r.Context(), "starting a console sign-in", "error", err)
		return back(r, operator.MsgUnreachable, nil)
	}
	return web.Redirect(location)
}

// Callback is where Signari sends the browser back.
func Callback(r *web.Request) *web.Response {
	if !services.From(r.Context()).SignIn.Configured() {
		return web.Abort(404)
	}
	query := r.URL.Query()
	if query.Has("error") || query.Get("code") == "" {
		return back(r, operator.MsgNotSignedIn, nil)
	}
	err := operator.Complete(r, query.Get("state"), query.Get("code"))
	var refused *signin.Refused
	switch {
	case errors.As(err, &refused):
		return back(r, refused.Reason, map[string]string{"error": refused.Detail})
	case err != nil:
		slog.ErrorContext(r.Context(), "completing a console sign-in", "error", err)
		return back(r, operator.MsgUnreachable, nil)
	}
	// Home, which knows the roles the engine named and so the first screen they read.
	return web.Redirect("/")
}

// SignOut gives the sign-in up and empties the session: a sign-in through Signari, an
// account signed in with its password, or one waiting for its code. A person signed in
// through Signari then goes on to Signari, which ends its own session too and sends them
// back to the sign-in page, so signing out of the console signs them out of Signari.
func SignOut(r *web.Request) *web.Response {
	to := operator.SignOutURL(r)
	breakglass.Forget(r)
	operator.Forget(r)
	if to == "" {
		to = "/sign-in"
	}
	return web.Redirect(to)
}

func back(r *web.Request, message string, replace map[string]string) *web.Response {
	return web.Redirect("/sign-in").With(operator.KeyError, locale.Message(r.Context(), message, replace))
}
