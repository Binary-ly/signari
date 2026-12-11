// Package operator is who is signed in to the console, as Signari says on each request, or
// the console's own account signed in with a password and a code (package breakglass).
//
// It is the Go twin of the PHP console's EnsureSignariSession and EnsureSecondFactor
// middleware and of SignariSignIn::may. Signing in keeps the person's tokens in their
// session, encrypted under APP_KEY and never shown. On every request after that, Require
// asks the engine who the token is for (GET /admin/me). The engine checks the Signari
// session, the person, the console's client and their roles each time (ADR-007,
// ADR-012), so a session revoked in Signari, a person deactivated or a role taken away
// ends console access on the next request, with nothing cached here to outlive it.
//
// The console reads its screens from the database views under its own role, not through
// the Admin API. So May, which a screen asks before it shows anything, is what keeps a
// person with one role from reading every screen; the engine still refuses each write
// the role does not allow.
package operator

import (
	"cmp"
	"context"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/web"

	"signari.dev/console/internal/engine"
	"signari.dev/console/internal/locale"
	"signari.dev/console/internal/signin"
	"signari.dev/console/models"
	"signari.dev/console/services"
)

// The session keys, as the PHP console names them.
const (
	keyTokens  = "signari.sign_in"
	keyPending = "signari.sign_in_pending"
	keyPerson  = "signari.user_id"
	// KeyError is the flashed message the sign-in page shows.
	KeyError = "signari_error"
)

// What the console says to the person, English keys of the language catalogues.
const (
	MsgEnded       = "Your Signari sign-in has ended. Sign in again."
	MsgNoRole      = "You hold no administrative role in Signari."
	MsgUnreachable = "Signari cannot be reached to confirm your sign-in. Try again shortly."
	MsgNotSignedIn = "Signari did not sign you in. Start again."
	MsgNotStarted  = "That sign-in was not started here, or was already used. Start again."
	MsgNotAPerson  = "Signari did not sign a person in to administer with."
	MsgRefused     = "Signari refused the sign-in (:error)."
)

// Messages lists every message above, for the test that each has a translation.
var Messages = []string{MsgEnded, MsgNoRole, MsgUnreachable, MsgNotSignedIn, MsgNotStarted, MsgNotAPerson, MsgRefused}

// leeway is how close to expiry a token is refreshed, so a request does not carry a token
// that dies under it.
const leeway = 30 * time.Second

// kept is what the session holds of a sign-in: both tokens encrypted.
type kept struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token,omitempty"`
	ExpiresAt    int64  `json:"expires_at"`
	// IDToken is the sign-in's ID token, the hint Sign out gives Signari (SignOutURL).
	IDToken string `json:"id_token,omitempty"`
}

type meKey struct{}

type localKey struct{}

// From is the person Require confirmed for this request.
func From(ctx context.Context) (signin.Me, bool) {
	me, ok := ctx.Value(meKey{}).(signin.Me)
	return me, ok
}

// Local is the console's own account signed in on this request with a password and a
// code: the break-glass account, or any account on a console with no Signari sign-in. Nil
// for a person signed in through Signari, and for nobody.
func Local(ctx context.Context) *models.Operator {
	op, _ := ctx.Value(localKey{}).(*models.Operator)
	return op
}

// May reports whether the person may use a screen that needs scope: the roles the engine
// named on this request. An account of the console's own may use every screen, as the PHP
// console's may() says: the token it writes with decides what it may change.
func May(ctx context.Context, scope string) bool {
	if Local(ctx) != nil {
		return true
	}
	me, ok := From(ctx)
	return ok && slices.Contains(me.Scopes, scope)
}

// Delegated lists the groups scope is narrowed to for this person, a user manager
// delegated over them; empty for anybody it reaches the whole organisation for.
func Delegated(ctx context.Context, scope string) []string {
	me, _ := From(ctx)
	return me.Delegated[scope]
}

// Funcs are the views' functions: operator is what the console calls the signed-in
// person, empty when nobody is; may reports whether they may use a screen that needs a
// scope, so the menu offers only those.
func Funcs(ctx context.Context) template.FuncMap {
	return template.FuncMap{
		"operator": func() string {
			if op := Local(ctx); op != nil {
				return cmp.Or(op.Name, op.Email)
			}
			if me, ok := From(ctx); ok {
				return me.Label()
			}
			return ""
		},
		"may": func(scope string) bool { return May(ctx, scope) },
	}
}

// Engine is the Admin API acting as the person signed in. It sends their own access
// token, so the engine holds each write to the roles and the reach it gives them on this
// request, as it does every other caller's. It also names them in Signari-Operator for the
// audit trail. The PHP console sends its own user's number there; this console keeps no
// users of its own, so it names the person by their Signari ID, never by an address.
func Engine(r *web.Request) (*engine.Client, error) {
	client := services.From(r.Context()).SignIn
	// An account of the console's own writes with the deployment's token, which the
	// engine records as break-glass, naming the account as the PHP console names it.
	if op := Local(r.Context()); op != nil {
		token := services.From(r.Context()).AdminToken
		if token == "" {
			return nil, &engine.Refusal{Key: engine.MsgNoToken}
		}
		return engine.New(client.AdminURL, client.Admin(), token, "console-user:"+strconv.FormatInt(op.ID, 10)).WithDeploymentToken(), nil
	}
	token, err := accessToken(r)
	if err != nil {
		return nil, &engine.Refusal{Key: engine.MsgSignedOut, Err: err}
	}
	me, _ := From(r.Context())
	return engine.New(client.AdminURL, client.Admin(), token, "signari-user:"+me.User.ID), nil
}

var uuid = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// Organisation is the organisation the engine named for this request's person, for
// tenancy.Scope. Nothing else chooses it: not the URL, not a form, not the session.
func Organisation(r *web.Request) (string, bool) { return OrganisationOf(r.Context()) }

// OrganisationOf is the organisation the engine named for the person signed in on ctx, as
// Organisation is, for a write that names it in its path.
//
// An account of the console's own administers the organisation its row names, as on the
// PHP console: signari:operator-create --org sets it.
func OrganisationOf(ctx context.Context) (string, bool) {
	org := (*string)(nil)
	if op := Local(ctx); op != nil {
		org = op.OrgID
	} else if me, ok := From(ctx); ok {
		org = me.OrgID
	}
	if org == nil || !uuid.MatchString(*org) {
		return "", false
	}
	return *org, true
}

// Begin starts a sign-in: where to send the browser. The state and the PKCE verifier stay
// in the session for Complete.
func Begin(r *web.Request) (string, error) {
	location, pending, err := services.From(r.Context()).SignIn.Begin(r.Context())
	if err != nil {
		return "", err
	}
	r.Session().Put(keyPending, pending)
	return location, nil
}

// Complete finishes a sign-in begun here: the person is kept in a new session.
func Complete(r *web.Request, state, code string) error {
	// Pulled, not read: a callback replayed finds nothing to complete.
	pending, _ := r.Session().Pull[signin.Pending](keyPending)
	me, tokens, err := services.From(r.Context()).SignIn.Complete(r.Context(), pending, state, code)
	if err != nil {
		return err
	}
	// A new session ID, so one planted before the sign-in is not the signed-in one.
	r.Session().Regenerate()
	if err := keep(r, tokens); err != nil {
		return err
	}
	r.Session().Put(keyPerson, me.User.ID)
	return nil
}

// Forget ends the console's hold on the sign-in: the refresh token given up, an account
// of the console's own signed out with its remember token renewed, the session emptied
// under a new ID.
func Forget(r *web.Request) {
	if auth.ID(r.Context()) != "" {
		if err := auth.Logout(r); err != nil {
			slog.WarnContext(r.Context(), "signing a console account out", "error", err)
		}
	}
	if k, ok := r.Session().Value[kept](keyTokens); ok && k.RefreshToken != "" {
		if refresh, err := crypt.DecryptString(r.Context(), k.RefreshToken); err == nil {
			if err := services.From(r.Context()).SignIn.Revoke(r.Context(), refresh); err != nil {
				slog.WarnContext(r.Context(), "revoking the console sign-in's refresh token", "error", err)
			}
		}
	}
	r.Session().Invalidate()
}

// Require admits a request only for a person Signari confirms on this request, with a
// role, or for an account of the console's own signed in with its password and a code;
// everyone else goes to the sign-in page.
type Require struct{}

// Handle implements web.Middleware.
func (Require) Handle(r *web.Request, next web.Next) *web.Response {
	client := services.From(r.Context()).SignIn
	// auth.Session read the account afresh for this request, and ended the session if its
	// password changed since it signed in.
	if auth.ID(r.Context()) != "" {
		op := auth.User[models.Operator](r.Context())
		// An account Signari has since been configured over, or whose authenticator app
		// was taken away, signs in again, and is then refused or sets one up. The PHP
		// console answers the first 403 on every page, and sends the second to the set-up.
		if (client.Configured() && !op.BreakGlass) || !op.Enrolled() {
			Forget(r)
			return web.Redirect("/sign-in")
		}
		return next(r.WithContext(context.WithValue(r.Context(), localKey{}, op)))
	}
	if !client.Configured() {
		return web.Redirect("/sign-in")
	}
	if !r.Session().Has(keyTokens) {
		return web.Redirect("/sign-in")
	}
	token, err := accessToken(r)
	if err != nil {
		return end(r, MsgEnded)
	}
	me, ok, err := client.Me(r.Context(), token)
	if err != nil {
		slog.ErrorContext(r.Context(), "confirming a console sign-in with Signari", "error", err)
		// Rendered here rather than aborted: the framework gives a 5xx view only the
		// status's reason phrase, and the person should read why.
		return web.View("errors.5xx", web.ErrorPage{
			Status:  http.StatusServiceUnavailable,
			Title:   http.StatusText(http.StatusServiceUnavailable),
			Message: locale.Message(r.Context(), MsgUnreachable, nil),
		}).WithStatus(http.StatusServiceUnavailable)
	}
	person, _ := r.Session().Value[string](keyPerson)
	if !ok || me.Kind != "person" || me.User.ID == "" || me.User.ID != person {
		return end(r, MsgEnded)
	}
	if len(me.Scopes) == 0 {
		return end(r, MsgNoRole)
	}

	return next(r.WithContext(context.WithValue(r.Context(), meKey{}, me)))
}

// Started reports whether the browser has signed in, or begun to: an account of the
// console's own, or Signari's tokens kept. Require decides whether it still may; a
// browser with neither is a guest.
func Started(r *web.Request) bool {
	return auth.ID(r.Context()) != "" || r.Session().Has(keyTokens)
}

// end signs the person out of the console and sends them to sign in, saying why.
func end(r *web.Request, message string) *web.Response {
	Forget(r)
	return web.Redirect("/sign-in").With(KeyError, locale.Message(r.Context(), message, nil))
}

var errNoToken = errors.New("operator: no token")

// accessToken is the person's access token, refreshed when it is about to expire. An
// error means there is none and no refresh gives one; the kept tokens are then gone.
func accessToken(r *web.Request) (string, error) {
	k, ok := r.Session().Value[kept](keyTokens)
	if !ok || k.AccessToken == "" {
		return "", errNoToken
	}
	if time.Unix(k.ExpiresAt, 0).After(date.Now(r.Context()).Add(leeway)) {
		return crypt.DecryptString(r.Context(), k.AccessToken)
	}
	r.Session().Forget(keyTokens)
	if k.RefreshToken == "" {
		return "", errNoToken
	}
	refresh, err := crypt.DecryptString(r.Context(), k.RefreshToken)
	if err != nil {
		return "", err
	}
	tokens, err := services.From(r.Context()).SignIn.Refresh(r.Context(), refresh)
	if err != nil {
		return "", err
	}
	if tokens.RefreshToken == "" {
		// A refresh that rotates nothing keeps the token it was given.
		tokens.RefreshToken = refresh
	}
	if tokens.IDToken == "" && k.IDToken != "" {
		// Nor does one that issues no ID token lose the sign-in's, which Sign out needs.
		if tokens.IDToken, err = crypt.DecryptString(r.Context(), k.IDToken); err != nil {
			return "", err
		}
	}
	if err := keep(r, tokens); err != nil {
		return "", err
	}
	return tokens.AccessToken, nil
}

// SignOutURL is where Sign out sends the browser, read before Forget empties the session:
// Signari's end-session endpoint for a person signed in through Signari, so that their
// Signari session ends with the console's and the next sign-in asks for them again. Empty
// for an account of the console's own, and when Signari cannot be asked where that is; the
// console's own sign-out still happens, and the person is sent to the sign-in page.
func SignOutURL(r *web.Request) string {
	k, ok := r.Session().Value[kept](keyTokens)
	if !ok {
		return ""
	}
	hint := ""
	if k.IDToken != "" {
		var err error
		if hint, err = crypt.DecryptString(r.Context(), k.IDToken); err != nil {
			hint = ""
		}
	}
	to, err := services.From(r.Context()).SignIn.SignOutURL(r.Context(), hint)
	if err != nil {
		slog.WarnContext(r.Context(), "finding where Signari signs the person out", "error", err)
		return ""
	}
	return to
}

func keep(r *web.Request, t signin.Tokens) error {
	access, err := crypt.EncryptString(r.Context(), t.AccessToken)
	if err != nil {
		return err
	}
	lifetime := t.ExpiresIn
	if lifetime <= 0 {
		lifetime = 60 // as the PHP console assumes when the engine names none
	}
	k := kept{AccessToken: access, ExpiresAt: date.Now(r.Context()).Add(time.Duration(lifetime) * time.Second).Unix()}
	if t.RefreshToken != "" {
		if k.RefreshToken, err = crypt.EncryptString(r.Context(), t.RefreshToken); err != nil {
			return err
		}
	}
	// Encrypted as the others are: it names the person, and the session is a database row.
	if t.IDToken != "" {
		if k.IDToken, err = crypt.EncryptString(r.Context(), t.IDToken); err != nil {
			return err
		}
	}
	r.Session().Put(keyTokens, k)
	return nil
}
