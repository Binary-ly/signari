package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"signari.dev/engine/internal/audit"
	"signari.dev/engine/internal/clients"
	"signari.dev/engine/internal/i18n"
	"signari.dev/engine/internal/oauth"
	"signari.dev/engine/internal/oidc"
	"signari.dev/engine/internal/rar"
	"signari.dev/engine/internal/store"
)

// The consent screen.
//
// Three rules decide whether it appears, and each exists because the alternative
// makes consent worthless:
//
//  1. Only the scopes NOT already granted are shown. Re-listing what the user
//     approved last month trains them to click through without reading, which is
//     the failure mode every consent screen dies of.
//  2. First-party clients skip it. "Acme wants to access your Acme account", on
//     Acme's own login page, teaches the same habit.
//  3. prompt=consent forces it regardless. A client that wants to re-confirm --
//     before a payment, say -- must be able to.

// describeScope turns a scope's name into something a person can act on.
//
// A screen listing `openid profile email offline_access` asks the user to
// approve strings they have no way to evaluate. If we cannot say plainly what a
// scope grants, we have no business asking anyone to consent to it.
// The descriptions live in the message catalogue as scope.<name>, because this
// is the text a person is actually consenting to. A consent screen translated
// everywhere except the list of what is being granted is the worst possible
// half: the chrome speaks the reader's language and the decision does not.
func describeScope(p *i18n.Printer, scope string) string {
	if key := "scope." + scope; p.Has(key) {
		return string(p.T(key))
	}
	// An unknown scope is shown verbatim rather than hidden or glossed. A user
	// approving something we cannot describe should at least see its name.
	//
	// Client-registered scopes land here, and translating them is not ours to
	// do -- the words are the client's. RFC 7591 §2.2 defines how a client can
	// register localised metadata; until that is honoured, this is the honest
	// behaviour rather than a machine translation of somebody else's product.
	return scope
}

type scopeItem struct{ Name, Description string }

// detailItem is one RFC 9396 authorization detail, rendered for a person.
type detailItem struct {
	Type string
	Rows []detailRow
}

type detailRow struct{ Label, Value string }

// describeDetails turns authorization details into something a user can weigh.
//
// §3.1: "When gathering user consent, the AS MUST present the merged set of
// requirements represented by the authorization request." Merged means scopes
// AND details -- showing one and not the other describes a different request
// from the one being authorized.
//
// The values are shown verbatim, not summarised. §2.2 says the allowable values
// "are determined by the API being protected", so this server does not know that
// `instructedAmount` is money or that `creditorAccount` is where it goes. What it
// can do is show every field it was given and let the person read it; a screen
// that paraphrased a payment it did not understand would be worse than one that
// did not try.
func describeDetails(printer *i18n.Printer, details []rar.Detail) []detailItem {
	out := make([]detailItem, 0, len(details))
	for _, d := range details {
		item := detailItem{Type: d.Type}
		add := func(label string, vals []string) {
			if len(vals) > 0 {
				item.Rows = append(item.Rows, detailRow{label, strings.Join(vals, ", ")})
			}
		}
		if d.CredentialConfigurationID != "" {
			add(string(printer.T("consent.credential")), []string{d.CredentialConfigurationID})
			if fields := d.Disclosure; fields != nil {
				add(string(printer.T("consent.fixed")), fields.Fixed)
				add(string(printer.T("consent.selective")), fields.Selective)
				add(string(printer.T("consent.required")), fields.Required)
			}
		}
		add("Actions", d.Actions)
		add("Resources", d.Locations)
		add("Data", d.Datatypes)
		add("Privileges", d.Privileges)
		if d.Identifier != "" {
			item.Rows = append(item.Rows, detailRow{"Identifier", d.Identifier})
		}
		out = append(out, item)
	}
	return out
}

// needsConsent decides whether to interrupt the flow.
func (s *Server) needsConsent(r *http.Request, c *clients.Client, userID string,
	req oauth.AuthzRequest) (store.ConsentDecision, bool, error) {

	requested, _ := oauth.SplitCredentialScopes(splitScopes(req.Scope), req.CredentialScopePrefix)

	// prompt=consent is checked FIRST, before the first-party exemption: a client
	// explicitly asking to re-confirm must get the screen even if it normally
	// skips it, because the request is about this action, not this client.
	if oauth.HasPrompt(req.Prompt, oauth.PromptConsent) {
		d, err := store.CheckConsent(r.Context(), s.db, userID, c.ClientID, requested)
		if err != nil {
			return d, false, err
		}
		// Everything is shown, not just what is missing: the client asked the
		// user to look again.
		d.Missing = nil
		for _, sc := range requested {
			if sc != "openid" {
				d.Missing = append(d.Missing, sc)
			}
		}
		return d, len(d.Missing) > 0 || len(req.AuthorizationDetails) > 0, nil
	}

	// Rich authorization details ALWAYS prompt, and they are checked before the
	// first-party exemption on purpose.
	//
	// Stored consent is keyed on scope names. An authorization detail is not a
	// scope: it carries the particulars of one transaction -- this amount, this
	// account, this document. A user who once approved the scope `payments` has
	// approved a capability, never a payment, so letting a stored grant satisfy a
	// detail would auto-approve every later transfer to any account, silently and
	// with no screen. The first-party exemption has the same hole: it says the
	// relationship is trusted, which cannot be true of a transaction that did not
	// exist when the relationship was established.
	//
	// So details are the one thing here that no prior decision can pre-approve:
	// only the decision being carried out, on the request it was made on.
	if len(req.AuthorizationDetails) > 0 && !detailsApprovedIn(r.Context(), req.AuthorizationDetails) {
		d, err := store.CheckConsent(r.Context(), s.db, userID, c.ClientID, requested)
		if err != nil {
			return d, false, err
		}
		return d, true, nil
	}

	if c.FirstParty {
		return store.ConsentDecision{Granted: true}, false, nil
	}

	d, err := store.CheckConsent(r.Context(), s.db, userID, c.ClientID, requested)
	return d, !d.Granted, err
}

// renderConsent shows what is being asked for.
func (s *Server) renderConsent(w http.ResponseWriter, r *http.Request,
	c *clients.Client, d store.ConsentDecision, details []rar.Detail, authzQuery string) {

	csrf, err := s.csrfToken(w, r)
	if err != nil {
		s.log.ErrorContext(r.Context(), "minting csrf token", "err", err)
		writeError(w, http.StatusInternalServerError, "server_error", "unavailable")
		return
	}

	printer := s.tr(r)

	// The organisation's own descriptions for its own scopes.
	//
	// Precedence, and each step is a decision:
	//
	//  1. The message catalogue, for the standard scopes. Those mean what the
	//     specifications say and are translated into every language we ship.
	//  2. The operator's declared description, for a scope they invented. Their
	//     words, because nobody else can say what `hr_records` grants.
	//  3. The bare name, unchanged.
	//
	// Step 2 is the whole reason scopes are declarable objects rather than
	// strings: a consent screen that cannot explain what is being asked for
	// collects a click rather than a decision. It was built and reached nothing
	// until this line.
	declared := store.DescribeScopes(r.Context(), s.db, c.OrgID, d.Missing)

	items := make([]scopeItem, 0, len(d.Missing))
	for _, sc := range d.Missing {
		desc := describeScope(printer, sc)
		// Only when the catalogue had nothing: a translated standard scope must
		// not be replaced by an operator's untranslated text.
		if desc == sc {
			if s, ok := declared[sc]; ok && s.Description != "" {
				desc = s.Description
			}
		}
		items = append(items, scopeItem{Name: sc, Description: desc})
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	setCSP(w, `default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'`)
	// Clickjacking matters more here than anywhere else in the product: an
	// invisible framed consent screen with a decoy button over "Allow" is how a
	// user grants access they never saw.
	w.Header().Set("X-Frame-Options", "DENY")

	if len(details) > 0 {
		authzQuery = withDetailsShown(authzQuery, details)
	}
	s.renderPage(w, r, "consent", map[string]any{
		// In the reader's language when the client has a name in it.
		"Client": s.clientNameFor(r.Context(), r, c.ClientID, c.DisplayName), "ClientID": c.ClientID,
		"Scopes": items, "Details": describeDetails(printer, details), "Authz": authzQuery,
		"WalletSessionRefresh": len(details) == 1 && details[0].SessionRefresh,
		"CSRF":                 csrf, "CSRFField": csrfFormField,
	})
}

// handleConsentPost records the decision and resumes or aborts the flow.
func (s *Server) handleConsentPost(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := r.ParseForm(); err != nil {
		http.Error(w, "malformed form", http.StatusBadRequest)
		return
	}
	if !checkCSRF(r) {
		// Without this, a page on another site could submit "Allow" on the user's
		// behalf -- consent forged rather than given.
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	_, userID, orgID, ok := s.currentSession(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	authzQuery, detailsShown := takeDetailsShown(r.PostForm.Get("authz"))

	// The client is read from the parked authorization query, NOT from a
	// separate form field.
	//
	// Both were submitted, and two fields that must agree eventually will not.
	// A form saying client_id=B while the authz query says client_id=A records
	// consent for B and then resumes the flow for A: the user is shown one
	// application's name, agrees to it, and a different application is the one
	// that stops asking. The query is authoritative because it is the value the
	// flow actually continues with.
	//
	// Found by a request that omitted the field entirely: consent was recorded
	// for the empty string, which the foreign key refused and the handler
	// reported as an internal error.
	clientID := clientFromAuthz(authzQuery)
	if clientID == "" {
		http.Error(w, "that consent request is incomplete", http.StatusBadRequest)
		return
	}
	if submitted := r.PostForm.Get("client_id"); submitted != "" && submitted != clientID {
		s.log.WarnContext(ctx, "consent form named a different client than the request",
			"form", submitted, "request", clientID,
			"correlation_id", correlationID(ctx))
		http.Error(w, "that consent request could not be verified", http.StatusBadRequest)
		return
	}

	if r.PostForm.Get("decision") != "allow" {
		// RFC 6749 §4.1.2.1: a refusal is reported to the client, not swallowed.
		// A user who clicks Deny and lands on a blank page has no idea whether it
		// worked, and the client waits forever.
		s.auditDetached(ctx, audit.Event{
			Type: "oauth.consent_denied", OrgID: orgID, SubjectID: userID, ClientID: clientID,
			CorrelationID: correlationID(ctx),
		})
		s.denyToClient(w, r, authzQuery)
		return
	}

	// Details are something to approve with no scope beside them.
	scopes, _ := oauth.SplitCredentialScopes(r.PostForm["scope"], s.credentialScopePrefix())
	if len(scopes) == 0 && detailsShown == "" {
		s.denyToClient(w, r, authzQuery)
		return
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if len(scopes) > 0 {
		if err := store.RecordConsent(ctx, tx, userID, clientID, scopes); err != nil {
			s.log.ErrorContext(ctx, "recording consent", "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
	}
	if err := audit.Write(ctx, tx, audit.Event{
		Type: "oauth.consent_granted", OrgID: orgID, SubjectID: userID, ClientID: clientID,
		CorrelationID: correlationID(ctx),
		Detail:        map[string]any{"scopes": scopes},
	}); err != nil {
		s.log.ErrorContext(ctx, "auditing consent", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	// `prompt=consent` is consumed, because it has just been answered.
	//
	// Replaying it re-enters the branch above that forces the screen -- which
	// deliberately ignores the stored grant and re-lists every scope, since the
	// client asked the user to look again. So the decision commits, the browser
	// returns here, and the same page is rendered: an infinite loop in which
	// pressing Allow never gets anywhere.
	//
	// Found by the conformance suite (oidcc-refresh-token, which sends
	// prompt=consent), and the same defect that made prompt=login loop.
	resume := s.answerPrompts(ctx, authzQuery, oauth.PromptConsent)
	if detailsShown != "" {
		s.resumeApproved(w, r, resume, detailsShown)
		return
	}
	http.Redirect(w, r, oidc.PathAuthorize+"?"+resume, http.StatusSeeOther)
}

// detailsShownParam goes on the request a consent form carries when it showed
// authorization details, which is how the answer knows there were any: a pushed
// request parks its handle and not its contents. It decides nothing by being
// there, however it got there, because only a person's Allow reads it, on a form
// that carries a CSRF token, and that form is about this request.
const detailsShownParam = "details_shown"

// The mark detects a change between showing the form and resuming the
// request. It is never an approval on its own. Only a checked consent POST
// sets the request context, even when the original URL was a PAR handle.
func detailVersion(details []rar.Detail) string {
	raw, err := json.Marshal(details)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func withDetailsShown(authzQuery string, details []rar.Detail) string {
	q := parseQuery(authzQuery)
	q.Set(detailsShownParam, detailVersion(details))
	return q.Encode()
}

// takeDetailsShown takes the mark off a parked request, which goes on without it.
func takeDetailsShown(authzQuery string) (string, string) {
	q := parseQuery(authzQuery)
	shown := q.Get(detailsShownParam)
	if shown == "" {
		return authzQuery, ""
	}
	q.Del(detailsShownParam)
	return q.Encode(), shown
}

type detailsApprovedKey struct{}

func detailsApprovedIn(ctx context.Context, details []rar.Detail) bool {
	approved, _ := ctx.Value(detailsApprovedKey{}).(string)
	return approved != "" && approved == detailVersion(details)
}

// resumeApproved carries on with a request whose details were just approved.
//
// In this request and not by a redirect. No prior decision can stand for details
// (see needsConsent), so a redirect back to the authorization endpoint found no
// approval to read and showed the same screen, and Allow went round for ever: a
// rich authorization request could not end in a code in a browser. Anything that
// could say so in a URL, a client could write there. Everything else the endpoint
// checks it checks again, this time with the answer in the context.
func (s *Server) resumeApproved(w http.ResponseWriter, r *http.Request, query, shown string) {
	resume := r.Clone(context.WithValue(r.Context(), detailsApprovedKey{}, shown))
	resume.Method = http.MethodGet
	resume.URL.Path = oidc.PathAuthorize
	resume.URL.RawQuery = query
	resume.Body = http.NoBody
	resume.Form, resume.PostForm = nil, nil
	s.handleAuthorize(w, resume)
}

// denyToClient returns access_denied to the client's redirect_uri, once
// errorToClient has checked the client registered it: the query comes back
// from the consent form, and was redirected to whatever it named.
func (s *Server) denyToClient(w http.ResponseWriter, r *http.Request, authzQuery string) {
	s.errorToClient(w, r, authzQuery, "access_denied", "the user refused the request")
}

// parseQuery re-parses the parked authorization request.
//
// url.ParseQuery, not hand-rolled splitting: the parked query carries a
// redirect_uri and a state that are percent-encoded, and getting the decoding
// subtly wrong here would mean denying to a slightly different URI than the one
// validated at /authorize.
func parseQuery(q string) url.Values {
	vals, err := url.ParseQuery(q)
	if err != nil {
		return url.Values{}
	}
	return vals
}

// clientFromAuthz reads the client id out of a parked authorization query.
func clientFromAuthz(authzQuery string) string {
	q, err := url.ParseQuery(authzQuery)
	if err != nil {
		return ""
	}
	return q.Get("client_id")
}
