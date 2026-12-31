package clients

import (
	"fmt"
	"net/url"
	"strings"
)

var ForbiddenRedirectParams = map[string]bool{
	"code": true, "id_token": true, "access_token": true, "token_type": true,
	"expires_in": true, "state": true, "scope": true, "iss": true,
	"error": true, "error_description": true, "error_uri": true,
	"session_state": true,
}

// ParseLoginUI checks the application's registered sign-in page both when it
// is saved and when it is used. Only Signari supplies the authz parameter.
func ParseLoginUI(page string) (*url.URL, error) {
	u, err := url.Parse(page)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.Contains(page, "#") {
		return nil, fmt.Errorf("a login page needs a host and no user information or fragment")
	}
	local := u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return nil, fmt.Errorf("a login page is https, or http on this machine")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || q.Has("authz") {
		return nil, fmt.Errorf("a login page needs a valid query without the reserved authz parameter")
	}
	return u, nil
}

// SecureLaunchURL reports whether a portal launch URL is safe to put on a
// person's portal: https, or http to this machine, with no user information.
//
// Parsed rather than prefix-matched. `strings.HasPrefix(u, "http://localhost")`
// is true for `http://localhost.evil.com`, and `strings.HasPrefix(u, "https://")`
// is true for `https://good.example@evil.example` -- a host that reads as one
// name and resolves to another. Shared by `signari apply` and the client PATCH,
// which had a copy each to drift.
func SecureLaunchURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.User != nil {
		return false
	}
	switch u.Scheme {
	case "https":
		return u.Host != ""
	case "http":
		h := u.Hostname()
		return h == "localhost" || h == "127.0.0.1" || h == "::1"
	}
	return false
}

// ValidateRedirectURI checks a URI before it is registered.
//
// ONE validator, called from every registration path: the CLI, the admin API,
// dynamic registration (RFC 7591) and the importer. Four sites each doing their
// own checking is three sites that eventually disagree, and the weakest is the
// one an attacker registers through -- dynamic registration being open to
// anybody is exactly the wrong place to have the lenient copy.
func ValidateRedirectURI(raw string) error {
	if raw == "" {
		return fmt.Errorf("a redirect URI is required")
	}
	if strings.Contains(raw, "*") {
		return fmt.Errorf("%q contains a wildcard; redirect URIs are compared by "+
			"exact string match (OAuth 2.1, RFC 9700 section 4.1.3), so register "+
			"each URI in full", raw)
	}
	// Absolute only. A relative URI has no origin, so "does this belong to the
	// client" has no answer.
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("that redirect URI does not parse: %w", err)
	}
	if !u.IsAbs() {
		return fmt.Errorf("%q must be an absolute URI", raw)
	}
	// http only on loopback, the documented native-app pattern (RFC 8252).
	// Anywhere else the authorization code crosses the network in the clear.
	if u.Scheme == "http" {
		host := u.Hostname()
		if host != "localhost" && host != "127.0.0.1" && host != "::1" {
			return fmt.Errorf("%q uses http on a non-loopback host; the "+
				"authorization code would cross the network in the clear. Use "+
				"https, or http on a loopback address for local development", raw)
		}
	}

	// An ALLOW-LIST of schemes: https, loopback http, or an RFC 8252 private-use
	// scheme, which is reverse-domain and therefore contains a dot.
	//
	// This rule already existed, in the dynamic-registration path, whose comment
	// said it "applies the same rules an operator-registered client gets". It did
	// not: there were two validators for one rule and they disagreed. This one --
	// the one the CLI and the admin API use -- rejected only http on a
	// non-loopback host, so `javascript:`, `data:`, `vbscript:` and `file:` were
	// all accepted as redirect URIs for an operator-registered client.
	//
	// The practical risk was small: it takes an operator to register one, and a
	// browser will not navigate to `javascript:` or `data:` from a Location
	// header. It is not nothing, though -- the authorization code is appended to
	// whatever is registered, so a `file:` or bespoke scheme hands the code to a
	// local handler, and an embedded webview is far less careful than a browser.
	//
	// One implementation now, so the two paths cannot drift again.
	switch {
	case u.Scheme == "https", u.Scheme == "http":
		// Covered above.
	case strings.Contains(u.Scheme, "."):
		// RFC 8252 §7.1: "com.example.app:/oauth2redirect/example-provider".
	default:
		return fmt.Errorf("%q uses the %q scheme; a redirect URI must be https, "+
			"http on a loopback address, or a private-use scheme in reverse-domain "+
			"form -- anything else hands the authorization code to whatever on the "+
			"device claims that scheme", raw, u.Scheme)
	}
	// No user-info. `https://good.example@evil.example/cb` reads as good.example
	// to a person and resolves to evil.example -- and defeating the parse of
	// this component is precisely how CVE-2026-7504 worked.
	if u.User != nil {
		return fmt.Errorf("a redirect URI must not contain user information " +
			"before the host: it reads as one host and resolves to another")
	}

	// specs/rfc6749.txt:995, "The endpoint URI MUST NOT include a fragment component."
	// Dynamic registration refused one and every other path took it, and a response
	// sent in the fragment then had to be merged into it.
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return fmt.Errorf("%q has a fragment, which a redirect URI must not have "+
			"(RFC 6749 section 3.1.2): a response sent in the fragment would have to "+
			"replace it or be mixed into it", raw)
	}

	if u.RawQuery == "" {
		return nil
	}
	// The same section allows a query "application/x-www-form-urlencoded formatted",
	// and one that does not parse is not. It was let through unchecked, and Go hands
	// back the pairs it could read alongside the error, so `?a;b=1&code=x` registered
	// a `code` for the client to read first.
	vals, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return fmt.Errorf("%q has a query that is not form-encoded (RFC 6749 section "+
			"3.1.2): %v", raw, err)
	}
	for k := range vals {
		if ForbiddenRedirectParams[strings.ToLower(k)] {
			return fmt.Errorf("a redirect URI must not carry %q in its query: "+
				"the authorization response appends that parameter, and a "+
				"relying party that reads the first occurrence would read "+
				"this one instead", k)
		}
	}
	return nil
}
