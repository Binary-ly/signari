package httpapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"signari.dev/engine/internal/mail"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/audit"
	"signari.dev/engine/internal/brand"
	"signari.dev/engine/internal/i18n"
	"signari.dev/engine/internal/mfa"
	"signari.dev/engine/internal/pages"
	"signari.dev/engine/internal/qr"
	"signari.dev/engine/internal/sms"
	"signari.dev/engine/internal/store"
)

// Self-service TOTP enrolment.
//
// Two rules shape everything here.
//
// FIRST: enrolment requires a LIVE session, and re-authentication is required to
// turn a factor off. Adding a second factor from a hijacked session is a
// nuisance; REMOVING one is how an attacker with a stolen cookie makes their
// access permanent, so the two directions are not symmetrical and must not be
// guarded identically.
//
// SECOND: a credential is unusable until confirmed. The secret is stored the
// moment it is generated -- otherwise it would have to live in a cookie or a
// hidden form field, which is worse -- but `confirmed_at` stays NULL until the
// user proves their app holds the same secret. A scan that silently failed must
// not lock anyone out of their own account.

// currentSession resolves the signed-in user for an account-management request.
func (s *Server) currentSession(r *http.Request) (sid, userID, orgID string, ok bool) {
	found, ok := s.browserSession(r)
	return found.SID, found.UserID, found.OrgID, ok
}

// browserSession is currentSession for a page that goes on to ask more of it.
func (s *Server) browserSession(r *http.Request) (store.BrowserSession, bool) {
	cookie := sessionCookie(r)
	if cookie == "" {
		return store.BrowserSession{}, false
	}
	found, err := store.ResolveBrowserSession(r.Context(), s.db, store.HashToken(cookie), s.instanceID)
	if err != nil || !found.Live {
		return store.BrowserSession{}, false
	}
	return found, true
}

// handleTOTPPage shows the enrolment introduction. It changes nothing.
//
// It used to generate and store the secret, and storing it overwrote a
// confirmed credential with an unconfirmed one. The session cookie is
// SameSite=Lax, which travels on any top-level navigation from another site, so
// a single link turned a signed-in user's second factor off. A GET may not
// write: generating the secret now takes a POST carrying the CSRF token, and
// replacing the credential takes proof that the new secret was scanned.
func (s *Server) handleTOTPPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, userID, _, ok := s.currentSession(r)
	if !ok {
		http.Redirect(w, r, parkLogin("/account/mfa/totp"), http.StatusSeeOther)
		return
	}
	var hasCurrent bool
	if err := s.db.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM core.totp_credentials
		                WHERE user_id = $1::uuid AND confirmed_at IS NOT NULL)`,
		userID).Scan(&hasCurrent); err != nil {
		s.log.ErrorContext(ctx, "reading the TOTP credential", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	csrf, err := s.csrfToken(w, r)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	htmlPageHeaders(w)
	s.renderPage(w, r, "enrol", map[string]any{
		"Begin": true, "HasCurrent": hasCurrent,
		"CSRF": csrf, "CSRFField": csrfFormField,
	})
}

// handleTOTPStart generates a secret and shows it for enrolment.
//
// The secret is stored as an enrolment in progress, apart from any credential
// the user already has: their current authenticator keeps working until the
// new one is confirmed, so abandoning this page -- or being sent here by
// somebody else -- costs them nothing.
func (s *Server) handleTOTPStart(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := r.ParseForm(); err != nil {
		http.Error(w, "malformed form", http.StatusBadRequest)
		return
	}
	if !checkCSRF(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	sid, userID, orgID, ok := s.currentSession(r)
	if !ok {
		http.Redirect(w, r, parkLogin("/account/mfa/totp"), http.StatusSeeOther)
		return
	}
	if s.credentialChangeRefused(w, r, sid, "/account/mfa/totp", false) {
		return
	}

	params := s.enrolmentParams(ctx, orgID)
	if s.enrolmentRefusedUnderFIPS(w, r, params, false) {
		return
	}
	secret, encoded, err := mfa.GenerateSecret(params.Algorithm)
	if err != nil {
		s.log.ErrorContext(ctx, "generating a TOTP secret", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := store.StartTOTPEnrolment(ctx, tx, userID, orgID, secret,
		string(params.Algorithm), params.Digits, params.Period, s.cfg.Root); err != nil {
		s.log.ErrorContext(ctx, "starting a TOTP enrolment", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	// The label is the ORGANISATION's name, not the product's. It is what appears
	// on the user's phone beside a six-digit code, and they recognise the company
	// they signed in to -- not the identity software the company happens to run.
	label := s.orgLabel(ctx, orgID)
	account := s.accountLabel(ctx, userID)

	uri := mfa.ProvisioningURI(label, account, encoded, params)

	// The QR code is a convenience, not the credential. If it fails to build, the
	// page still shows the key for manual entry rather than failing enrolment --
	// losing the ability to turn on a second factor is a far worse outcome than
	// losing the square.
	var qrSVG string
	if code, qerr := qr.Encode([]byte(uri)); qerr == nil {
		qrSVG = code.SVG(4, 4)
	} else {
		s.log.WarnContext(ctx, "rendering the TOTP QR code", "err", qerr)
	}

	csrf, err := s.csrfToken(w, r)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.renderPage(w, r, "enrol", map[string]any{
		"Secret": grouped(encoded),
		// template.URL, because html/template's URL sanitiser only permits known
		// schemes and silently rewrites otpauth:// to "#ZgotmplZ" -- producing a
		// dead link with no error anywhere. Safe to mark: the value is built by
		// net/url from a base32 secret and labels ProvisioningURI has already
		// stripped colons from, so nothing user-supplied reaches it unescaped.
		"URI": template.URL(uri),
		// template.HTML because this is an SVG element we generated ourselves
		// from a matrix of booleans -- there is no user-supplied text anywhere in
		// it, only integers formatted into path coordinates.
		"QR":        template.HTML(qrSVG),
		"CSRF":      csrf,
		"CSRFField": csrfFormField,
	})
}

// handleTOTPConfirm verifies the first code and issues recovery codes.
func (s *Server) handleTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := r.ParseForm(); err != nil {
		http.Error(w, "malformed form", http.StatusBadRequest)
		return
	}
	if !checkCSRF(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	sid, userID, orgID, ok := s.currentSession(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	// Here as well as at the start: confirming is the step that replaces the
	// credential and deletes the recovery codes.
	if s.credentialChangeRefused(w, r, sid, "/account/mfa/totp", false) {
		return
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()

	outcome, codes, replaced, err := s.confirmTOTP(ctx, tx, userID, orgID, r.PostForm.Get("code"))
	switch {
	case err != nil:
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	case outcome == totpExpired:
		// Released before rendering, which takes a connection of its own.
		_ = tx.Rollback(ctx)
		csrf, _ := s.csrfToken(w, r)
		htmlPageHeaders(w)
		s.renderPage(w, r, "enrol", map[string]any{
			"Begin": true, "CSRF": csrf, "CSRFField": csrfFormField,
			"Error": s.tr(r).T("error.totp.expired"),
		})
		return
	case outcome == totpNone:
		http.Redirect(w, r, "/account/mfa/totp", http.StatusSeeOther)
		return
	case outcome == totpMismatch:
		_ = tx.Rollback(ctx)
		csrf, _ := s.csrfToken(w, r)
		s.renderPage(w, r, "enrol", map[string]any{
			"Secret": "", "URI": "", "CSRF": csrf, "CSRFField": csrfFormField,
			"Error": s.tr(r).T("error.totp.mismatch"),
		})
		return
	}
	if err := tx.Commit(ctx); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.announceTOTP(ctx, userID, replaced)

	// Shown ONCE. Only hashes are stored, so this page cannot be reproduced --
	// which is the point: a system that can show a user their recovery codes
	// again can show them to whoever reads the database.
	s.renderPage(w, r, "recovery", map[string]any{"Codes": codes})
}

// What a TOTP confirmation found.
// enrolmentParams is what the organisation enrols new authenticator apps
// with (`signari instance totp-policy`). One it cannot read is the default,
// which every app can scan: the choice is about which apps work, not about
// who gets in.
func (s *Server) enrolmentParams(ctx context.Context, orgID string) mfa.Params {
	p, err := store.LoadTOTPPolicy(ctx, s.db, orgID)
	if err != nil {
		s.log.ErrorContext(ctx, "loading the TOTP policy", "org_id", orgID, "err", err)
	}
	return mfa.Params{Algorithm: mfa.Algorithm(p.Algorithm), Digits: p.Digits, Period: p.Period}
}

// otpParams is a stored authenticator's own, whatever the organisation now
// enrols with, so changing the choice never breaks a phone that works.
func otpParams(c *store.TOTPCredential) mfa.Params {
	return mfa.Params{Algorithm: mfa.Algorithm(c.Algorithm), Digits: c.Digits, Period: c.Period}
}

// enrolmentRefusedUnderFIPS shows the enrolment page's reason, when the
// organisation enrols SHA-1 apps and FIPS 140-only mode refuses HMAC-SHA1: a
// secret shown then is one no code could ever confirm.
func (s *Server) enrolmentRefusedUnderFIPS(w http.ResponseWriter, r *http.Request, p mfa.Params, signIn bool) bool {
	if mfa.Available(p.Algorithm) {
		return false
	}
	csrf, _ := s.csrfToken(w, r)
	s.renderPageStatus(w, r, http.StatusConflict, "enrol", map[string]any{
		"Begin": true, "SignIn": signIn, "CSRF": csrf, "CSRFField": csrfFormField,
		"Error": s.tr(r).T("error.totp.fips"),
	})
	return true
}

type totpOutcome int

const (
	totpConfirmed totpOutcome = iota
	// totpNone is no enrolment in progress.
	totpNone
	// totpExpired is an enrolment begun too long ago.
	totpExpired
	// totpMismatch is a code the shown secret did not produce. Not a lockout
	// path: a failed CONFIRMATION means the app was scanned wrong, and locking
	// someone out of enrolment for mistyping would be a self-inflicted denial
	// of service. Nothing about the user's current factor has changed.
	totpMismatch
)

// confirmTOTP checks the first code from a scanned secret and, when it
// matches, makes the enrolment the person's authenticator, issues recovery
// codes and audits it, in tx. The caller commits and then announces it. Shared
// by the account page and the enrolment a sign-in flow requires, so the two
// cannot differ in what they make.
func (s *Server) confirmTOTP(ctx context.Context, tx pgx.Tx, userID, orgID, code string) (
	outcome totpOutcome, codes []string, replaced bool, err error) {

	pending, err := store.LoadTOTPEnrolment(ctx, tx, userID, s.cfg.Root)
	if errors.Is(err, store.ErrTOTPEnrolmentOld) {
		return totpExpired, nil, false, nil
	}
	if err != nil {
		s.log.InfoContext(ctx, "confirming TOTP without an enrolment in progress", "err", err)
		return totpNone, nil, false, nil
	}
	counter, verr := otpParams(pending).Verify(pending.Secret, code, time.Now(), mfa.DefaultSkew, 0)
	if verr != nil {
		return totpMismatch, nil, false, nil
	}

	replaced, err = store.CompleteTOTPEnrolment(ctx, tx, userID, counter)
	if err != nil {
		s.log.ErrorContext(ctx, "confirming TOTP", "err", err)
		return totpNone, nil, false, err
	}
	// Recovery codes are generated WITH the factor, not offered afterwards.
	// Enrolment that leaves them to a later optional step is how a lost phone
	// becomes an unrecoverable account -- and the pressure that creates is what
	// turns a help desk into the weakest authentication path in the system.
	codes, err = store.GenerateRecoveryCodes(ctx, tx, userID, orgID, 10)
	if err != nil {
		s.log.ErrorContext(ctx, "generating recovery codes", "err", err)
		return totpNone, nil, false, err
	}
	if err := audit.Write(ctx, tx, audit.Event{
		Type: "mfa.totp_enrolled", OrgID: orgID, SubjectID: userID,
		CorrelationID: correlationID(ctx),
		Detail:        map[string]any{"recovery_codes_issued": len(codes), "replaced": replaced},
	}); err != nil {
		s.log.ErrorContext(ctx, "auditing TOTP enrolment", "err", err)
		return totpNone, nil, false, err
	}
	return totpConfirmed, codes, replaced, nil
}

// announceTOTP tells the account holder an authenticator was added or
// replaced. A second factor changing is exactly what they must hear about on
// an independent channel. Best-effort, after the commit: the credential is
// already in place, so a notice that fails must not undo it.
func (s *Server) announceTOTP(ctx context.Context, userID string, replaced bool) {
	tr := s.notifierFor(ctx, userID)
	if replaced {
		_ = s.notifyAccount(ctx, userID, tr.Text("mail.totp.replaced.subject"),
			tr.Text("mail.totp.replaced.body"), tr.Text("sms.totp.replaced"))
	} else {
		_ = s.notifyAccount(ctx, userID, tr.Text("mail.totp.enrolled.subject"),
			tr.Text("mail.totp.enrolled.body"), tr.Text("sms.totp.enrolled"))
	}
}

func (s *Server) orgLabel(ctx context.Context, orgID string) string {
	var name string
	if err := s.db.QueryRow(ctx,
		`SELECT COALESCE(display_name, slug) FROM core.organizations WHERE id = $1::uuid`,
		orgID).Scan(&name); err != nil || strings.TrimSpace(name) == "" {
		return "Signari"
	}
	return name
}

func (s *Server) accountLabel(ctx context.Context, userID string) string {
	var email, username string
	if err := s.db.QueryRow(ctx,
		`SELECT COALESCE(email,''), COALESCE(username,'') FROM core.users WHERE id = $1::uuid`,
		userID).Scan(&email, &username); err != nil {
		return userID
	}
	if email != "" {
		return email
	}
	if username != "" {
		return username
	}
	return userID
}

// grouped breaks a base32 secret into readable blocks for manual entry, which is
// what people fall back to when a camera will not focus.
func grouped(s string) string {
	var b strings.Builder
	for i, r := range s {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// renderPage writes one of the user-facing pages, with the instance's brand.
//
// The brand is injected HERE rather than by each template, so no page can be
// missed. A sign-in page that ignores the brand while the consent page honours
// it does not look like a missing feature -- it looks like the deployment has
// been tampered with, which is the opposite of what branding is for.
// It takes the page's NAME rather than a *template.Template, because the
// template a name resolves to is now a property of the loaded page set -- it may
// be the built-in or an operator's override, and no handler should have to know
// or care which.
func (s *Server) renderPage(w http.ResponseWriter, r *http.Request,
	name string, data map[string]any) {
	s.renderPageStatus(w, r, 0, name, data)
}

// renderPageStatus is renderPage answering with status rather than 200.
//
// The status has to be written HERE, after the headers below. A caller that
// wrote it first and then called renderPage sent the headers it had set before,
// and every one renderPage set was dropped: the second-factor page went out
// with a policy of its own that had no img-src, so a configured logo was
// blocked on it.
func (s *Server) renderPageStatus(w http.ResponseWriter, r *http.Request, status int,
	name string, data map[string]any) {

	orgID := s.pageOrg(r)
	b := s.brandOf(r.Context(), orgID)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	// img-src is widened ONLY when a logo is actually configured. An unbranded
	// deployment keeps default-src 'none', so the permission exists exactly
	// where it is used rather than everywhere in case it is needed.
	// A challenge is third-party script, so the policy is widened only when one
	// is actually on the page, and only to that provider's origins -- the same
	// rule the sign-in page follows. Keyed off the data the caller already set,
	// so a page cannot render a widget that its own policy then blocks.
	policy := `default-src 'none'; style-src 'unsafe-inline';` + brandImgSrc(b) +
		` form-action 'self'; frame-ancestors 'none'`
	var script, connect []string
	// The same rule for this server's own script: /passkey.js and the
	// ceremony's requests, same-origin and never inline, only on a page that
	// says it loads them.
	if on, _ := data["PasskeyScript"].(bool); on {
		script, connect = append(script, "'self'"), append(connect, "'self'")
	}
	// The cross-device wallet page's /static/wallet-wait.js, and the wait address it asks.
	if on, _ := data["WalletScript"].(bool); on && !slices.Contains(script, "'self'") {
		script, connect = append(script, "'self'"), append(connect, "'self'")
	}
	if on, _ := data["Captcha"].(bool); on {
		if origins := captchaOrigins(s.captcha); origins != "" {
			script, connect = append(script, origins), append(connect, origins)
			policy += `; frame-src ` + origins
		}
	}
	if len(script) > 0 {
		policy += `; script-src ` + strings.Join(script, " ")
	}
	if len(connect) > 0 {
		policy += `; connect-src ` + strings.Join(connect, " ")
	}
	setCSP(w, policy)
	w.Header().Set("X-Frame-Options", "DENY")

	if b != nil {
		if data == nil {
			data = map[string]any{}
		}
		data["BrandName"] = b.ProductName
		data["BrandLogo"] = b.LogoURL
		data["BrandSupport"] = b.SupportURL
	}
	// The two forms that set a password say the floor the policy holds it to,
	// in their hint and their minlength, since an administrator may raise it
	// (SIGNARI_PASSWORD_MIN_LENGTH) and a fixed number goes stale.
	if name == "signup" || name == "reset" {
		if data == nil {
			data = map[string]any{}
		}
		data["PasswordMinLength"] = s.pwPolicy.MinLength
	}

	if status != 0 {
		w.WriteHeader(status)
	}
	s.writeBranded(w, r, orgID, name, data, b)
}

// langFor decides which language a request is answered in.
//
// See i18n.Negotiate for the order. What this adds is finding `ui_locales`
// after the authorize request itself: the sign-in flow round-trips the original
// authorization query through a hidden `authz` field, so the parameter the
// relying party sent is still there on the POST that follows, and on the
// consent screen after that. Without this the first page would honour it and
// every page after would quietly fall back to the browser's setting.
func (s *Server) langFor(r *http.Request) string {
	bundle := s.pageSet().Bundle()
	if bundle == nil || r == nil {
		return i18n.Default
	}
	// An organisation's theme may speak a language the deployment's does not.
	if len(s.pageSet().OrgThemes()) > 0 {
		bundle = s.pagesFor(r.Context(), s.pageOrg(r)).Bundle()
	}
	ui := uiLocalesFrom(r)
	// The language the person chose (language.go), after what an application
	// asks for and before what the browser says: Accept-Language is a
	// browser's setting, and a shared or borrowed one says nothing of who is
	// reading.
	if ui == "" {
		if lang := chosenLanguage(r); lang != "" && bundle.Has(lang) {
			return lang
		}
	}
	return bundle.Negotiate(ui, r.Header.Get("Accept-Language")).Lang()
}

// tr is a message printer for the language this request is being answered in.
//
// Handlers need it because some of what a person reads is decided in Go rather
// than in a template -- "that code did not match" is a branch, not a paragraph.
// A page translated everywhere except its error messages is a page that speaks
// the reader's language right up until something goes wrong, which is the
// moment it matters most.
func (s *Server) tr(r *http.Request) *i18n.Printer {
	return s.printerFor(r.Context(), s.pageOrg(r), s.langFor(r))
}

// printerFor is a printer in a language, saying what an organisation has
// reworded. orgID may be empty, for a page that is nobody's yet.
func (s *Server) printerFor(ctx context.Context, orgID, lang string) *i18n.Printer {
	p := s.pagesFor(ctx, orgID).Bundle().For(lang)
	if orgID == "" {
		return p
	}
	if memo, _ := ctx.Value(loginOrgKey{}).(*loginOrgMemo); memo != nil &&
		memo.hasWords && memo.wordsOrg == orgID && memo.wordsLang == p.Lang() {
		return p.With(memo.words)
	}
	words, err := store.OrgWords(ctx, s.db, orgID, p.Lang())
	if err != nil {
		// The catalogue's wording beats no page.
		s.log.WarnContext(ctx, "reading an organisation's words", "org_id", orgID, "err", err)
		return p
	}
	return p.With(words)
}

// pagesFor is the pages an organisation's people read: its theme, when
// SIGNARI_THEME_DIR has one for it, and otherwise everybody's.
func (s *Server) pagesFor(ctx context.Context, orgID string) *pages.Set {
	set := s.pageSet()
	if orgID == "" || len(set.OrgThemes()) == 0 {
		return set
	}
	slug, err := store.OrgSlug(ctx, s.db, orgID)
	if err != nil {
		s.log.WarnContext(ctx, "reading an organisation's slug", "org_id", orgID, "err", err)
		return set
	}
	return set.For(slug)
}

// writePage renders a page in its organisation's theme and words.
func (s *Server) writePage(w io.Writer, r *http.Request, orgID, name string, data map[string]any) error {
	ctx := r.Context()
	return s.pagesFor(ctx, orgID).ExecuteWith(w, s.printerFor(ctx, orgID, s.langFor(r)), name, data)
}

// uiLocalesFrom digs the OIDC ui_locales parameter out of a request.
func uiLocalesFrom(r *http.Request) string {
	query := r.URL.Query()
	if v := query.Get("ui_locales"); v != "" {
		return v
	}
	// r.PostForm rather than FormValue: this runs while rendering, and
	// FormValue would parse the body of a request whose handler may have read
	// it already. Nil until something parsed it, which is the safe reading.
	if r.PostForm != nil {
		if v := r.PostForm.Get("ui_locales"); v != "" {
			return v
		}
	}
	for _, raw := range []string{query.Get("authz"), postForm(r, "authz")} {
		if raw == "" {
			continue
		}
		if parked, err := url.ParseQuery(raw); err == nil {
			if v := parked.Get("ui_locales"); v != "" {
				return v
			}
		}
	}
	return ""
}

func postForm(r *http.Request, key string) string {
	if r.PostForm == nil {
		return ""
	}
	return r.PostForm.Get(key)
}

// builtinPages is the embedded set, built once, for any Server that did not go
// through New.
//
// Load("") reads only the embedded filesystem, so this cannot pick up an
// operator's theme by accident -- a Server that was never configured renders
// what shipped in the binary, which is the only answer that is right without
// knowing what the caller intended.
var builtinPages struct {
	once sync.Once
	set  *pages.Set
}

// pageSet is the page set to render from.
func (s *Server) pageSet() *pages.Set {
	if s.pages != nil {
		return s.pages
	}
	builtinPages.once.Do(func() {
		set, _, err := pages.Load("")
		if err != nil {
			// Nothing can render. Left nil deliberately: Set.Execute answers a nil
			// receiver with an error, so the caller logs "no page" once per request
			// instead of the process dying on a template problem.
			return
		}
		builtinPages.set = set
	})
	return builtinPages.set
}

// renderBare writes a page with no brand chrome and no stylesheet.
//
// For the auto-posting bridges only: the SAML POST binding, the form_post
// response mode, WS-Federation and front-channel logout. A browser reads those
// and submits them within a frame or a redirect; a person never looks at one. A
// logo on a page nobody sees is two extra requests in the middle of a sign-on,
// and a stylesheet on it is one more thing that can fail to load and stall a
// redirect.
//
// They still get every header a page does, because they carry an assertion, and
// the policy is the caller's by parameter because each exists to do what the
// ordinary policy forbids: run a script, post to another origin, frame one. This
// used to call htmlPageHeaders, after each caller had set its own policy, and so
// replaced all four. Every one of those pages then rendered a form no browser would
// submit, or frames none would load, for as long as nobody tried one in a browser.
// A parameter leaves nothing to overwrite.
func (s *Server) renderBare(w http.ResponseWriter, r *http.Request,
	name, policy string, data map[string]any) {

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	setCSP(w, policy)
	// A theme where there are any, and not an organisation's words: nobody reads
	// these, and each statement here is on the path that signs a person in.
	orgID := ""
	if len(s.pageSet().OrgThemes()) > 0 {
		orgID = s.pageOrg(r)
	}
	if err := s.pagesFor(r.Context(), orgID).ExecuteIn(w, s.langFor(r), name, data); err != nil {
		s.log.ErrorContext(r.Context(), "rendering a bridge page", "page", name, "err", err)
	}
}

// writeBranded renders a template and injects the brand's colours.
//
// The colours go into the RENDERED page rather than being referenced by each
// template, so no page can be missed. A sign-in page in the default palette
// followed by a consent page in the customer's colours does not read as a
// missing feature -- it reads as though one of the two pages is not really
// ours, which is the opposite of what branding is for.
var pageBufPool = sync.Pool{
	New: func() any {
		b := new(bytes.Buffer)
		b.Grow(4096)
		return b
	},
}

func (s *Server) writeBranded(w io.Writer, r *http.Request, orgID, name string, data map[string]any, b *brand.Brand) {
	if note := headlessFrom(r.Context()); note != nil {
		note.page, note.data = name, data
	}
	css := ""
	if b != nil {
		css = b.CSS()
	}
	buf := pageBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer func() {
		if buf.Cap() <= 65536 {
			pageBufPool.Put(buf)
		}
	}()
	if err := s.writePage(buf, r, orgID, name, data); err != nil {
		s.log.ErrorContext(r.Context(), "rendering a page", "page", name, "err", err)
		return
	}
	page := buf.Bytes()
	if css != "" {
		// Injected last in <head>, so it overrides the stylesheet above it.
		if i := bytes.LastIndex(page, []byte("</head>")); i >= 0 {
			out := make([]byte, 0, len(page)+len(css)+16)
			out = append(out, page[:i]...)
			out = append(out, "<style>"...)
			out = append(out, css...)
			out = append(out, "</style>"...)
			out = append(out, page[i:]...)
			page = out
		}
	}
	_, _ = w.Write(page)
}

// brandImgSrc is the img-src a brand needs, or "" when it needs none.
//
// Widened only when a logo is actually configured, so an unbranded deployment
// keeps default-src 'none' and the permission exists exactly where it is used.
func brandImgSrc(b *brand.Brand) string {
	if b != nil && b.LogoURL != "" {
		return " img-src https:;"
	}
	return ""
}

// brandOf reads what an organisation's pages and mail wear: its own appearance
// over its instance's. orgID may be empty, for a page that is nobody's yet.
//
// Read per render rather than cached at startup, so `signari brand set` takes
// effect immediately. These are sign-in pages, not a hot path, and two indexed
// rows by primary key are cheaper than the class of bug where an operator changes
// a colour and cannot tell whether it worked.
func (s *Server) brandOf(ctx context.Context, orgID string) *brand.Brand {
	if s.cfg.Issuer == "" {
		return nil
	}
	b, err := store.LoadBrandByIssuer(ctx, s.db, s.cfg.Issuer)
	if err != nil {
		s.log.ErrorContext(ctx, "reading the brand", "err", err)
		return nil
	}
	if orgID == "" {
		return b
	}
	own, err := store.OrgBrandOf(ctx, s.db, orgID)
	if err != nil {
		s.log.ErrorContext(ctx, "reading an organisation's brand", "org_id", orgID, "err", err)
		return b
	}
	return own.Over(b)
}

// handleEmailOTPEnrol turns on email as a second factor.
//
// Enrolment requires proving control of the address by entering a code sent to
// it — the same standard the factor will be held to later. Trusting the address
// on the account record instead would let somebody who has stolen a session
// enrol a factor they already control, which is a way of locking the real owner
// out rather than a way of protecting them.
func (s *Server) handleEmailOTPEnrol(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sid, userID, orgID, ok := s.currentSession(r)
	if !ok {
		http.Redirect(w, r, parkLogin("/account/mfa/email"), http.StatusSeeOther)
		return
	}

	csrf, err := s.csrfToken(w, r)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	// key names the message the page shows, in the reader's language; "" shows none.
	render := func(stage, addr, key string) {
		s.renderPage(w, r, "emailotp", map[string]any{
			"Stage": stage, "Address": addr, "Error": s.pageMessage(r, key),
			"CSRF": csrf, "CSRFField": csrfFormField,
		})
	}

	if r.Method == http.MethodGet {
		var current string
		if err := s.db.QueryRow(ctx,
			`SELECT COALESCE(email,'') FROM core.users WHERE id = $1::uuid`,
			userID).Scan(&current); err != nil {
			s.log.ErrorContext(ctx, "reading the account address", "err", err)
		}
		render("start", current, "")
		return
	}

	if err := r.ParseForm(); err != nil || !checkCSRF(r) {
		render("start", "", "enrol.formexpired")
		return
	}
	if s.credentialChangeRefused(w, r, sid, "/account/mfa/email", false) {
		return
	}

	switch r.PostForm.Get("step") {
	case "verify":
		tx, terr := s.db.Begin(ctx)
		if terr != nil {
			render("start", "", "enrol.generic")
			return
		}
		defer func() { _ = tx.Rollback(ctx) }()

		okCode, replaced, verr := store.ConfirmEmailOTPEnrolment(ctx, tx, userID,
			strings.TrimSpace(r.PostForm.Get("code")))
		if verr != nil {
			s.log.ErrorContext(ctx, "verifying an enrolment code", "err", verr)
			render("start", "", "enrol.generic")
			return
		}
		if !okCode {
			render("code", r.PostForm.Get("address"), "enrol.codemismatch")
			return
		}
		if err := audit.Write(ctx, tx, audit.Event{
			Type: "mfa.email_otp_enrolled", OrgID: orgID, SubjectID: userID,
			CorrelationID: correlationID(ctx),
			Detail:        map[string]any{"replaced": replaced != ""},
		}); err != nil {
			s.log.ErrorContext(ctx, "auditing the email factor enrolment", "err", err)
			render("start", "", "enrol.generic")
			return
		}
		if err := tx.Commit(ctx); err != nil {
			render("start", "", "enrol.generic")
			return
		}

		// A second factor that has just started or moved is what the account
		// holder must hear about. And when it moved, the address that stops
		// getting codes is told directly: it is the one channel an intruder who
		// redirected the factor to themselves cannot also control.
		// Best-effort, after the commit.
		tr := s.notifierFor(ctx, userID)
		_ = s.notifyAccount(ctx, userID, tr.Text("mail.emailotp.enrolled.subject"),
			tr.Text("mail.emailotp.enrolled.body"), tr.Text("sms.emailotp.enrolled"))
		if replaced != "" {
			if err := s.sendMail(ctx, orgID, mail.Message{
				To:      replaced,
				Subject: tr.Text("mail.emailotp.moved.subject"),
				Body:    tr.Text("mail.emailotp.moved.body"),
			}); err != nil {
				s.log.WarnContext(ctx, "telling the previous address its codes have moved", "err", err)
			}
		}
		render("done", "", "")

	default: // send a code to the address being enrolled
		address := strings.TrimSpace(r.PostForm.Get("address"))
		if !strings.Contains(address, "@") || len(address) > 320 {
			render("start", address, "enrol.notemail")
			return
		}

		tx, terr := s.db.Begin(ctx)
		if terr != nil {
			render("start", address, "enrol.generic")
			return
		}
		defer func() { _ = tx.Rollback(ctx) }()

		// Pending only: the address that already works -- if any -- stays the
		// factor until a code sent to this one comes back.
		if err := store.StartEmailOTPEnrolment(ctx, tx, userID, orgID, address); err != nil {
			s.log.ErrorContext(ctx, "enrolling the email factor", "err", err)
			render("start", address, "enrol.generic")
			return
		}
		code, addr, ierr := store.IssueEmailOTPEnrolment(ctx, tx, userID)
		if errors.Is(ierr, store.ErrEmailOTPTooSoon) {
			render("code", address, "enrol.codesent")
			return
		}
		if ierr != nil {
			s.log.ErrorContext(ctx, "issuing an enrolment code", "err", ierr)
			render("start", address, "enrol.generic")
			return
		}
		if err := tx.Commit(ctx); err != nil {
			render("start", address, "enrol.generic")
			return
		}

		// The request's language: this person is enrolling right now, on this
		// form, and will read the mail in a moment.
		tr := s.tr(r)
		if err := s.sendMail(ctx, orgID, mail.Message{
			To:      addr,
			Subject: tr.Text("mail.confirmaddress.subject"),
			Body: tr.Text("mail.confirmaddress.body", map[string]any{
				"Code":    code,
				"Minutes": int(store.EmailOTPLifetime.Minutes()),
			}),
		}); err != nil {
			s.log.ErrorContext(ctx, "sending an enrolment code", "err", err)
			// Said out loud HERE, unlike at sign-in: this person is already
			// authenticated, so there is nothing to disclose, and silently
			// showing a code entry form for mail that never left is cruel.
			render("code", address, "enrol.emailunsent")
			return
		}
		render("code", address, "")
	}
}

// handleSMSOTPEnrol turns on a text message as a second factor.
//
// Two steps, and the second is not optional: a number is enrolled, a code is
// sent to it, and the factor counts only once that code comes back. Enrolling
// and trusting in one step means a typo puts a stranger's phone between a
// person and their own account -- and they find out at the worst moment, when
// they are already locked out.
func (s *Server) handleSMSOTPEnrol(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sid, userID, orgID, ok := s.currentSession(r)
	if !ok {
		http.Redirect(w, r, parkLogin("/account/mfa/sms"), http.StatusSeeOther)
		return
	}

	csrf, err := s.csrfToken(w, r)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	// key names the message the page shows, in the reader's language; "" shows none.
	render := func(stage, number, key string) {
		s.renderPage(w, r, "smsotp", map[string]any{
			"Stage": stage, "Number": number, "Error": s.pageMessage(r, key),
			"CSRF": csrf, "CSRFField": csrfFormField,
			"Configured": s.smsAvailable(),
		})
	}

	if r.Method == http.MethodGet {
		cred, lerr := store.LoadSMSOTP(ctx, s.db, userID)
		switch {
		case lerr == nil && (cred.Pending != "" || cred.PendingHashed):
			// A number being enrolled and not yet proven. Resume where they left
			// off rather than starting again: the number is already stored and
			// re-typing it is another chance to mistype it. A proved number, if
			// there is one, keeps receiving sign-in codes meanwhile.
			render("verify", sms.RedactNumber(cred.Pending), "")
		case lerr == nil && cred.Verified && cred.Hashed:
			render("enrolled", string(s.tr(r).T("smsotp.hashed")), "")
		case lerr == nil && cred.Verified:
			render("enrolled", sms.RedactNumber(cred.Number), "")
		default:
			render("start", "", "")
		}
		return
	}

	if err := r.ParseForm(); err != nil || !checkCSRF(r) {
		render("start", "", "enrol.formexpired")
		return
	}
	if s.credentialChangeRefused(w, r, sid, "/account/mfa/sms", false) {
		return
	}

	// Refused up front when no gateway is configured. Accepting an enrolment
	// that can never deliver a code would be building somebody a lockout.
	if !s.smsAvailable() {
		render("start", "", "enrol.smsunavailable")
		return
	}

	switch r.PostForm.Get("step") {
	case "verify":
		tx, terr := s.db.Begin(ctx)
		if terr != nil {
			render("verify", "", "enrol.generic")
			return
		}
		defer func() { _ = tx.Rollback(ctx) }()

		okCode, replaced, verr := store.ConfirmSMSOTPEnrolment(ctx, tx, userID,
			strings.TrimSpace(r.PostForm.Get("code")), s.smsDelegate())
		if verr != nil {
			s.log.ErrorContext(ctx, "verifying an SMS enrolment code", "err", verr)
			render("verify", "", "enrol.generic")
			return
		}
		if !okCode {
			render("verify", "", "error.verifyemail.mismatch")
			return
		}
		if aerr := audit.Write(ctx, tx, audit.Event{
			Type: "mfa.sms_enrolled", OrgID: orgID, SubjectID: userID,
			CorrelationID: correlationID(ctx),
			Detail:        map[string]any{"replaced": replaced != ""},
		}); aerr != nil {
			s.log.ErrorContext(ctx, "recording the SMS enrolment", "err", aerr)
		}
		if cerr := tx.Commit(ctx); cerr != nil {
			render("verify", "", "enrol.generic")
			return
		}
		// The number codes used to go to hears that they no longer will -- the
		// one notice somebody who moved the factor cannot suppress.
		if replaced != "" {
			if serr := s.sendSMS(ctx, userID, smsNotice, sms.Message{
				To: replaced, Body: s.notifierFor(ctx, userID).Text("sms.smsotp.moved"),
			}); serr != nil {
				s.log.WarnContext(ctx, "telling the previous number its codes have moved", "err", serr)
			}
		}
		// Every channel the account has, as an app or an address being added
		// is told: a number somebody else added in this session is a second
		// factor in their hands.
		trE := s.notifierFor(ctx, userID)
		_ = s.notifyAccount(ctx, userID, trE.Text("mail.smsotp.enrolled.subject"),
			trE.Text("mail.smsotp.enrolled.body"), trE.Text("sms.smsotp.enrolled"))
		cred, _ := store.LoadSMSOTP(ctx, s.db, userID)
		number := ""
		switch {
		case cred != nil && cred.Hashed:
			number = string(s.tr(r).T("smsotp.hashed"))
		case cred != nil:
			number = sms.RedactNumber(cred.Number)
		}
		render("enrolled", number, "")

	case "remove":
		// The same removal as the security page's: audited, the holder told,
		// and the recovery codes gone with the last second factor.
		if _, rerr := s.removeOwnFactor(ctx, userID, orgID, "sms_otp"); rerr != nil &&
			!errors.Is(rerr, store.ErrFactorNotFound) {
			s.log.ErrorContext(ctx, "removing the SMS factor", "err", rerr)
			render("start", "", "enrol.generic")
			return
		}
		render("start", "", "")

	default: // "send"
		// Outside the deployment's countries, refused before the number is
		// stored. Accepting it and refusing every message later would build the
		// person a factor that can never deliver a code.
		if n, nerr := sms.NormaliseNumber(r.PostForm.Get("number")); nerr == nil && !s.smsPolicy.Permits(n) {
			_ = s.refuseSMS(ctx, userID, "refused_country", "enrolment of a number outside "+
				"SIGNARI_SMS_ALLOWED_PREFIXES")
			render("start", r.PostForm.Get("number"), "enrol.smscountry")
			return
		}

		// Read before the transaction, which a second connection must not
		// overlap. An organisation that keeps only hashes stores the number's
		// keyed hash, and the code that proves it goes to the number typed here.
		hashed, herr := store.SMSNumbersHashed(ctx, s.db, orgID)
		if herr != nil {
			s.log.ErrorContext(ctx, "reading how SMS numbers are kept", "err", herr)
			render("start", "", "enrol.generic")
			return
		}
		tx, terr := s.db.Begin(ctx)
		if terr != nil {
			render("start", "", "enrol.generic")
			return
		}
		defer func() { _ = tx.Rollback(ctx) }()

		var hash []byte
		typed, nerr := sms.NormaliseNumber(r.PostForm.Get("number"))
		if nerr == nil && hashed {
			if hash, nerr = s.smsNumberHash(ctx, tx, userID, typed); nerr != nil {
				s.log.ErrorContext(ctx, "hashing an SMS number", "err", nerr)
				render("start", "", "enrol.generic")
				return
			}
		}
		number, nerr := store.EnrollSMSOTP(ctx, tx, userID, orgID, r.PostForm.Get("number"), hash)
		if nerr != nil {
			// The number errors are written for the person typing them and are
			// said in their language: "give the number in international form" is
			// actionable and reveals nothing. Anything else enrolment can fail with
			// is not for them, and is said as a failure.
			key := "enrol.generic"
			var refused *sms.NumberRefusal
			if errors.As(nerr, &refused) {
				key = refused.Key
			} else {
				s.log.ErrorContext(ctx, "enrolling a number", "err", nerr)
			}
			render("start", r.PostForm.Get("number"), key)
			return
		}

		var code, to string
		var ierr error
		if hashed {
			code, to, ierr = store.IssueSMSOTPEnrolmentTo(ctx, tx, userID, number, hash, s.smsVerifier != nil)
		} else {
			code, to, ierr = store.IssueSMSOTPEnrolment(ctx, tx, userID, s.smsVerifier != nil)
		}
		switch {
		case errors.Is(ierr, store.ErrSMSOTPTooSoon):
			// A live code is already on its way. Moving to the verify step is
			// the right answer -- they have one.
			render("verify", sms.RedactNumber(number), "")
			return
		case ierr != nil:
			s.log.ErrorContext(ctx, "issuing an SMS enrolment code", "err", ierr)
			render("start", "", "enrol.generic")
			return
		}
		if cerr := tx.Commit(ctx); cerr != nil {
			render("start", "", "enrol.generic")
			return
		}

		if serr := s.sendSMS(ctx, userID, smsCode, sms.Message{
			To: to,
			Body: fmt.Sprintf("%s: your verification code is %s. It expires in %d minutes.",
				s.cfg.Issuer, code, int(store.SMSOTPLifetime.Minutes())),
		}); serr != nil {
			// Surfaced, unlike a sign-in send. Here the person is setting the
			// factor up and can fix a wrong number; telling them nothing would
			// leave them waiting for a message that is never coming.
			s.log.ErrorContext(ctx, "sending an SMS enrolment code", "err", serr,
				"to", sms.RedactNumber(to))
			render("start", number, "enrol.smsunsent")
			return
		}
		render("verify", sms.RedactNumber(number), "")
	}
}
