package auth

import (
	"errors"
	"html/template"
	"log/slog"
	"strconv"
	"strings"
	"time"

	laravelauth "go.laravel.com/auth"
	"go.laravel.com/rate"
	"go.laravel.com/web"

	"signari.dev/console/internal/breakglass"
	"signari.dev/console/internal/kit"
	"signari.dev/console/internal/locale"
	"signari.dev/console/internal/operator"
	"signari.dev/console/models"
)

// What the password and code forms say, Filament's own words, English keys of the language
// catalogues.
const (
	MsgFailed      = "These credentials do not match our records."
	MsgThrottled   = "Too many login attempts"
	MsgTryAgain    = "Please try again in :seconds seconds."
	MsgBadCode     = "The code you entered is invalid."
	MsgBadRecovery = "The recovery code you entered is invalid."
	MsgQR          = "QR code to scan with an authenticator app"
)

// Messages lists what the sign-in pages say from Go, for the test that each has a
// translation.
var Messages = []string{MsgFailed, MsgThrottled, MsgTryAgain, MsgBadCode, MsgBadRecovery, MsgQR}

// The limits on guessing. A password is tried five times a minute from one address, as
// Filament's login allows. A code, once the password is right, five times a minute for
// one account, twenty an hour and fifty a day: with eight steps either side, seventeen
// codes are good at any moment, so Filament's five a minute alone gives a day of guessing
// about one chance in eight.
var (
	passwordLimit = rate.PerMinute(5)
	codeLimits    = []rate.Limit{rate.PerMinute(5), rate.PerHour(20), rate.PerDay(50)}
)

// Password is the password form: a password right for an account that may sign in here
// starts a sign-in that a code completes. Anything else is refused in one sentence, so
// the form does not say which accounts exist or which may sign in here.
func Password(r *web.Request) *web.Response {
	ctx := r.Context()
	form, err := kit.Bind(r)
	if err != nil {
		return web.Fail(err)
	}
	back := web.Redirect("/sign-in").WithInput()
	if _, err := rate.Attempt(ctx, "console-sign-in:"+r.IP(), passwordLimit); err != nil {
		return throttled(r, back, err)
	}
	email, password := strings.TrimSpace(form["email"]), form["password"]
	if email == "" || password == "" {
		return back.With(operator.KeyError, locale.Message(ctx, MsgFailed, nil))
	}
	op, err := laravelauth.Validate[models.Operator](r, email, password)
	if err != nil {
		return web.Fail(err)
	}
	if !breakglass.Admissible(ctx, op) {
		return back.With(operator.KeyError, locale.Message(ctx, MsgFailed, nil))
	}
	breakglass.Start(r, op)
	if !op.Enrolled() {
		return web.Redirect("/sign-in/enrol")
	}
	return web.Redirect("/sign-in/code")
}

// CodePage is what auth/code.html renders.
type CodePage struct{}

// ShowCode asks for a code from the authenticator app, or a recovery code.
func ShowCode(r *web.Request) *web.Response {
	op, err := breakglass.Current(r)
	switch {
	case err != nil:
		return web.Fail(err)
	case op == nil:
		return web.Redirect("/sign-in")
	case !op.Enrolled():
		return web.Redirect("/sign-in/enrol")
	}
	return web.View("auth.code", CodePage{})
}

// Code completes a sign-in with a code from the authenticator app or a recovery code.
func Code(r *web.Request) *web.Response {
	ctx := r.Context()
	op, err := breakglass.Current(r)
	switch {
	case err != nil:
		return web.Fail(err)
	case op == nil:
		return web.Redirect("/sign-in")
	case !op.Enrolled():
		return web.Redirect("/sign-in/enrol")
	}
	form, err := kit.Bind(r)
	if err != nil {
		return web.Fail(err)
	}
	back := web.Redirect("/sign-in/code")
	if _, err := rate.Attempt(ctx, "console-code:"+strconv.FormatInt(op.ID, 10), codeLimits[0], codeLimits[1:]...); err != nil {
		return throttled(r, back, err)
	}
	ok, refused := false, MsgBadCode
	if recovery := strings.TrimSpace(form["recovery_code"]); recovery != "" {
		ok, err = breakglass.RecoveryCode(ctx, op.ID, recovery)
		refused = MsgBadRecovery
	} else {
		ok, err = breakglass.Code(ctx, op, form["code"])
	}
	if err != nil {
		return web.Fail(err)
	}
	if !ok {
		return back.With(operator.KeyError, locale.Message(ctx, refused, nil))
	}
	return signIn(r, op, web.Redirect("/"))
}

// EnrolPage is what auth/enrol.html renders: the image to scan and the secret to type
// instead, for the authenticator app being set up.
type EnrolPage struct {
	QR     template.HTML
	Secret string
}

// ShowEnrol sets up the authenticator app of an account that has none: the account the
// password named, before it is signed in.
func ShowEnrol(r *web.Request) *web.Response {
	ctx := r.Context()
	op, err := breakglass.Current(r)
	switch {
	case err != nil:
		return web.Fail(err)
	case op == nil:
		return web.Redirect("/sign-in")
	case op.Enrolled():
		return web.Redirect("/sign-in/code")
	}
	secret, err := breakglass.Secret(r)
	if err != nil {
		return web.Fail(err)
	}
	svg, err := breakglass.QR(op.Email, secret, locale.Message(ctx, MsgQR, nil))
	if err != nil {
		return web.Fail(err)
	}
	// The image is drawn here, from the secret and the address alone, and nothing in it
	// is the person's to write: it is the one HTML the page takes as it is.
	return web.View("auth.enrol", EnrolPage{QR: template.HTML(svg), Secret: secret}).
		WithHeader("Cache-Control", "no-store")
}

// CodesPage is what auth/codes.html renders: the recovery codes, shown this once.
type CodesPage struct {
	Codes []string
}

// Enrol sets the authenticator app up when the code is the app's, signs the account in,
// and shows its recovery codes, once, on this answer and on no page after it.
func Enrol(r *web.Request) *web.Response {
	ctx := r.Context()
	op, err := breakglass.Current(r)
	switch {
	case err != nil:
		return web.Fail(err)
	case op == nil:
		return web.Redirect("/sign-in")
	case op.Enrolled():
		return web.Redirect("/sign-in/code")
	}
	form, err := kit.Bind(r)
	if err != nil {
		return web.Fail(err)
	}
	back := web.Redirect("/sign-in/enrol")
	if _, err := rate.Attempt(ctx, "console-code:"+strconv.FormatInt(op.ID, 10), codeLimits[0], codeLimits[1:]...); err != nil {
		return throttled(r, back, err)
	}
	secret, err := breakglass.Secret(r)
	if err != nil {
		return web.Fail(err)
	}
	codes, ok, err := breakglass.Enrol(r, op, secret, form["code"])
	switch {
	case errors.Is(err, breakglass.ErrTaken):
		// Set up meanwhile, on this console or the other: sign in again with that one.
		breakglass.Forget(r)
		return web.Redirect("/sign-in").With(operator.KeyError, locale.Message(ctx, operator.MsgNotStarted, nil))
	case err != nil:
		return web.Fail(err)
	case !ok:
		return back.With(operator.KeyError, locale.Message(ctx, MsgBadCode, nil))
	}
	return signIn(r, op, web.View("auth.codes", CodesPage{Codes: codes}).WithHeader("Cache-Control", "no-store"))
}

// signIn signs op in, in a new session, and answers then.
func signIn(r *web.Request, op *models.Operator, then *web.Response) *web.Response {
	breakglass.Forget(r)
	if err := laravelauth.Login(r, op, false); err != nil {
		return web.Fail(err)
	}
	slog.InfoContext(r.Context(), "a console account signed in with its password and a code",
		"account", op.ID, "break_glass", op.BreakGlass)
	return then
}

// throttled says how long to wait, as Filament's notification does, or fails the request
// for an error that is not a limit reached.
func throttled(r *web.Request, back *web.Response, err error) *web.Response {
	var many *rate.TooManyAttemptsError
	if !errors.As(err, &many) {
		return web.Fail(err)
	}
	seconds := max(int64((many.RetryAfter+time.Second-1)/time.Second), 1)
	ctx := r.Context()
	return back.With(operator.KeyError, locale.Message(ctx, MsgThrottled, nil)+". "+
		locale.Message(ctx, MsgTryAgain, map[string]string{"seconds": strconv.FormatInt(seconds, 10)}))
}
