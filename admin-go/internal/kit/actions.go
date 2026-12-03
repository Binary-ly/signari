package kit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"

	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"signari.dev/console/internal/engine"
	"signari.dev/console/internal/locale"
	"signari.dev/console/internal/operator"
)

// Action is something an operator may do to one row of a list, as a Filament record action
// with requiresConfirmation() is: a button on the row, a question to confirm it, then a
// write through the Admin API.
type Action[T any] struct {
	// Key names the action in its address: POST /<list>/<row>/<Key>.
	Key string
	// Label is the button's text and the confirmation's heading, and Done what the console
	// says once it is done: keys of the language catalogues.
	Label, Done string
	// Scope is the role an operator needs to be offered the action, besides the list's.
	Scope string
	// When reports whether the action applies to a row, nil for every row. It is asked
	// again when the operator confirms, of the row as it is by then.
	When func(T) bool
	// Do asks the engine to do it to row, with api held to the configuration version the
	// page was shown at. An error it returns is an *engine.Refusal.
	Do func(ctx context.Context, api *engine.Client, row T) error
}

// Row is one row as lists/index.html shows it: its cells, and what the operator may do to
// it.
type Row struct {
	Cells   []Cell
	Actions []ShownAction
}

// ShownAction is an action on one row: the label on its button, the address its
// confirmation posts to, and the ID that ties the button to its confirmation.
type ShownAction struct {
	ID, Label, Href string
}

// The notice a write leaves, flashed for the page the operator goes back to, which the
// layout shows: a heading (a key of the language catalogues), a detail already in the
// operator's language, and its tone, "ok" or "bad". Underscores, not dots: Laravel Go's
// session nests a dotted key.
const (
	KeyNotice = "console_notice"
	KeyDetail = "console_notice_detail"
	KeyTone   = "console_notice_tone"
)

// MsgGone is what the console says when the row has changed since the page was shown and
// the action no longer applies to it, such as a session somebody else has ended.
const MsgGone = "This record changed after the page was shown, and that no longer applies to it. Nothing was written."

// Messages are what the actions say from Go, for the test that each has a translation.
var Messages = []string{MsgGone}

// offered are the actions the operator may use on this screen.
func (l List[T]) offered(ctx context.Context) []Action[T] {
	var offered []Action[T]
	for _, a := range l.Actions {
		if operator.May(ctx, a.Scope) {
			offered = append(offered, a)
		}
	}
	return offered
}

// shown are the actions of offered that apply to row, the i-th on the page.
func (l List[T]) shown(offered []Action[T], i int, row T) []ShownAction {
	var shown []ShownAction
	for _, a := range offered {
		if a.When == nil || a.When(row) {
			shown = append(shown, ShownAction{
				ID:    fmt.Sprintf("act-%d-%s", i, a.Key),
				Label: a.Label,
				Href:  l.Path() + "/" + url.PathEscape(l.ID(row)) + "/" + a.Key,
			})
		}
	}
	return shown
}

// confirmed is what a confirmation posts: the version the page was shown at, sealed, and
// the address of the list as the operator was looking at it.
type confirmed struct {
	Version string `json:"version"`
	Back    string `json:"back"`
}

// Routes registers the screen's address and its actions'.
func (l List[T]) Routes(route *routing.Router) {
	route.Get(l.Path(), l.Index)
	for _, a := range l.Actions {
		route.Post(l.Path()+"/{row}/"+a.Key, func(r *web.Request) *web.Response { return l.act(r, a) })
	}
}

// act does a to the row the address names, for an operator offered it, and sends them
// back to the list with what came of it.
//
// The row is found the way the list finds it, inside the organisation's transaction and
// narrowed as the list is, so an operator cannot act on a row the list would not show
// them; Filament finds a record action's record through the table's own query. The engine
// then holds the write to the operator's roles and reach, and to the version the page
// carried.
func (l List[T]) act(r *web.Request, a Action[T]) *web.Response {
	ctx := r.Context()
	if !operator.May(ctx, l.Scope) || !operator.May(ctx, a.Scope) {
		return web.Abort(403)
	}
	form, err := r.Bind[confirmed]()
	if err != nil {
		return web.Fail(err)
	}
	back := l.back(form.Back)

	q := model.Query[T]()
	if l.Narrow != nil {
		q = l.Narrow(r, q)
	}
	row, err := q.Find(ctx, r.PathValue("row"))
	if err != nil {
		// Not found answers 404, as for any row this operator cannot see.
		return web.Fail(err)
	}
	if a.When != nil && !a.When(row) {
		return web.Redirect(back).With(KeyNotice, engine.MsgNothingChanged).
			With(KeyDetail, locale.Message(ctx, MsgGone, nil)).With(KeyTone, "bad")
	}

	api, err := operator.Engine(r)
	if err == nil {
		err = a.Do(ctx, api.AsOf(engine.Unseal(ctx, form.Version)), row)
	}
	var refusal *engine.Refusal
	switch {
	case errors.As(err, &refusal):
		slog.WarnContext(ctx, "the engine did not make a console write", "action", l.Key+"/"+a.Key, "error", err)
		return web.Redirect(back).With(KeyNotice, refusal.Title()).
			With(KeyDetail, refusal.Message(ctx)).With(KeyTone, "bad")
	case err != nil:
		return web.Fail(err)
	}
	return web.Redirect(back).With(KeyNotice, a.Done).With(KeyTone, "ok")
}

// back is where an action sends the operator afterwards: the list as they were looking at
// it, its filters and page kept, and never anywhere else.
func (l List[T]) back(carried string) string {
	if carried == l.Path() || strings.HasPrefix(carried, l.Path()+"?") {
		return carried
	}
	return l.Path()
}
