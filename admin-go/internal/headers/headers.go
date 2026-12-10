// Package headers sets the console's security headers on every response.
//
// The policy is stricter than the PHP console's, which had to allow 'unsafe-eval' for
// its client framework and inline styles for its component library. This console has
// neither: pages are rendered on the server, and the only script and stylesheet are the
// console's own files. So nothing is allowed by default, and each kind of resource is
// allowed from the console's own origin only. No nonce is needed, because no page
// carries an inline script or style; the views test holds every view to that.
package headers

import (
	"strings"

	"go.laravel.com/web"
)

// Policy is the Content-Security-Policy every response of a console with no Signari
// sign-in carries.
var Policy = PolicyFor("")

// PolicyFor is the policy of a console that signs in through the Signari at origin, a
// scheme and host as signin.Origin gives them. Its forms may lead there as well as to the
// console: Sign out is a form, and it ends at Signari's end-session endpoint, so the
// person's Signari session ends with the console's. Browsers hold the redirect a form
// leads to to form-action as they hold the form.
func PolicyFor(origin string) string {
	form := "form-action 'self'"
	if origin != "" {
		form += " " + origin
	}
	return strings.Join([]string{
		"default-src 'none'",
		"script-src 'self'",
		"style-src 'self'",
		"img-src 'self' data:",
		"font-src 'self'",
		"connect-src 'self'",
		form,
		"frame-ancestors 'none'",
		"base-uri 'none'",
	}, "; ")
}

// Secure is the middleware.
type Secure struct {
	// Signari is the origin of the Signari the console signs in through, empty for none.
	Signari string
}

// Handle sets the headers on the response the rest of the request produced.
func (s Secure) Handle(r *web.Request, next web.Next) *web.Response {
	res := next(r).
		WithHeader("Content-Security-Policy", PolicyFor(s.Signari)).
		// The legacy spelling of frame-ancestors, for anything that predates it.
		WithHeader("X-Frame-Options", "DENY").
		WithHeader("X-Content-Type-Options", "nosniff").
		WithHeader("Referrer-Policy", "same-origin").
		WithHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()").
		WithHeader("Cross-Origin-Opener-Policy", "same-origin")
	// Over HTTPS: the connection's own, or a trusted proxy's in front that ended it
	// (TRUSTED_PROXIES). A forwarded https from anyone else is not believed.
	if r.IsSecure() {
		res = res.WithHeader("Strict-Transport-Security", "max-age=31536000")
	}

	return res
}
