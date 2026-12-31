package httpapi

import (
	"net/http"
	"net/url"
	"strings"

	"signari.dev/engine/internal/store"
)

// The application portal.
//
// # Why the blocked ones are shown
//
// Every other product in this field silently omits an application a user
// cannot reach. That turns "why can't I get into Payroll?" into a support
// ticket, and the answer -- "you are not in the finance group" -- is one an
// operator has to look up by hand. It is the most common identity support
// burden there is, and it exists only because the product declines to say what
// it already knows.
//
// So a blocked application is listed with the reason it is blocked. The reason
// comes from the access policy, which already produces a human-readable message
// for exactly this purpose.
//
// # What that discloses, and the way out
//
// Listing a blocked application tells the user that application exists. For
// most estates that is not a secret -- people know their employer runs a
// payroll system -- and the support saving is worth it. Where it is a secret,
// `portal_hidden` keeps a client off the portal entirely, and the CLI says so
// when registering one.
//
// The trade is stated rather than assumed, because it IS a trade.

// A normal portal link stays byte-for-byte unchanged. When an operator
// approves the registered login endpoint, append just the issuer (Core §4).
func portalLaunchURL(a store.PortalApp, issuer string) string {
	if !a.InitiateLogin {
		return a.LaunchURL
	}
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	sep := "?"
	if _, query, ok := strings.Cut(a.LaunchURL, "?"); ok {
		sep = "&"
		if query == "" || strings.HasSuffix(query, "&") {
			sep = ""
		}
	}
	return a.LaunchURL + sep + "iss=" + url.QueryEscape(issuer)
}

// handlePortal lists the applications a user can reach, and why not the others.
func (s *Server) handlePortal(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sid, userID, orgID, ok := s.currentSession(r)
	if !ok {
		http.Redirect(w, r, parkLogin("/apps"), http.StatusSeeOther)
		return
	}

	candidates, err := store.ListPortalCandidates(ctx, s.db, orgID)
	if err != nil {
		s.log.ErrorContext(ctx, "listing portal applications", "err", err)
		http.Error(w, "unavailable", http.StatusInternalServerError)
		return
	}

	// The session's factors, read once. The policy is evaluated per application
	// because a policy can name a client, so "may Alice reach this" is a
	// different question for each one.
	mfa, amr := sessionFactors(ctx, s.db, sid)

	type tile struct {
		Name, LaunchURL, LogoURI string
		Blocked                  bool
		Reason                   string
		Unlaunchable             bool
	}
	var open, blocked []tile

	// Each application in the reader's language when it has a name in it,
	// every one's names read at once.
	ids := make([]string, 0, len(candidates))
	for _, a := range candidates {
		ids = append(ids, a.ClientID)
	}
	names, err := store.ClientNamesOf(ctx, s.db, ids)
	if err != nil {
		s.log.WarnContext(ctx, "reading applications' names", "err", err)
	}
	prefs := s.languagePreferences(r)

	for _, a := range candidates {
		name := pickClientName(names[a.ClientID], prefs, a.DisplayName)
		if name == "" {
			name = a.ClientID
		}
		if d := s.checkAccessPolicy(ctx, r, orgID, a.ClientID, userID, "openid", mfa, amr); d != nil {
			blocked = append(blocked, tile{Name: name, Blocked: true, Reason: d.Message})
			continue
		}
		launch := portalLaunchURL(a, s.cfg.Issuer)
		open = append(open, tile{
			Name: name, LaunchURL: launch, LogoURI: a.LogoURI,
			// Reported rather than hidden: an application with no launch URL is
			// a configuration mistake, and omitting it is how it stays one.
			Unlaunchable: launch == "",
		})
	}

	// A service provider that takes a sign-in started here, asked of the policy by
	// its entity id as the assertion will be.
	providers, err := store.ListPortalSAML(ctx, s.db, orgID)
	if err != nil {
		s.log.ErrorContext(ctx, "listing portal SAML applications", "err", err)
		http.Error(w, "unavailable", http.StatusInternalServerError)
		return
	}
	for _, a := range providers {
		if d := s.checkAccessPolicy(ctx, r, orgID, a.EntityID, userID, "openid", mfa, amr); d != nil {
			blocked = append(blocked, tile{Name: a.DisplayName, Blocked: true, Reason: d.Message})
			continue
		}
		open = append(open, tile{Name: a.DisplayName, LaunchURL: pathSAMLInit + a.ID})
	}

	s.renderPage(w, r, "portal", map[string]any{
		"Open": open, "Blocked": blocked,
		"Empty": len(open) == 0 && len(blocked) == 0,
	})
}
