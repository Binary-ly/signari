package kit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"signari.dev/console/internal/engine"
	"signari.dev/console/internal/locale"
	"signari.dev/console/internal/operator"
)

// Action is something an operator may do to one row of a list, as a Filament record action
// is: a button on the row, a modal that asks for its fields or, with none, whether to go on
// (requiresConfirmation()), then a write through the Admin API.
type Action[T any] struct {
	// Key names the action in its address: POST /<list>/<row>/<Key>.
	Key string
	// Label is the button's text and the modal's heading, and Done what the console says
	// once it is done: keys of the language catalogues.
	Label, Done string
	// Scope is the role an operator needs to be offered the action, besides the list's.
	Scope string
	// Color is the action's colour, as Filament's color() sets it: none for the panel's
	// own, ColorDanger for one that takes something away, ColorGray for a quiet one.
	Color string
	// Fields are what the action asks for, in order; each is required.
	Fields []Field
	// When reports whether the action applies to a row, nil for every row. It is asked
	// again when the operator confirms, of the row as it is by then.
	When func(T) bool
	// Do asks the engine to do it to row, with api held to the configuration version the
	// page was shown at, and in what the operator typed into Fields. An error it returns is
	// an *engine.Refusal, or a *Refused for one the console makes itself.
	Do func(ctx context.Context, api *engine.Client, row T, in Input) error
}

// HeaderAction is something an operator may do on a list's screen to no one row, as a
// Filament table's header action is: a button above the list, there when the list is
// empty too, a modal that asks for its fields, then a write through the Admin API. Its
// fields are as an Action's.
type HeaderAction struct {
	// Key names the action in its address: POST /<list>/<Key>.
	Key         string
	Label, Done string
	Scope       string
	Fields      []Field
	// Do asks the engine to do it, as an Action's Do does, of no row.
	Do func(ctx context.Context, api *engine.Client, in Input) error
}

// The colours an Action may be, besides the panel's own, as Filament names them.
const (
	ColorDanger = "danger"
	ColorGray   = "gray"
)

// Field is one input an action asks for, as a Filament action's schema() holds: Name is
// its name in the form, Label its label (a key of the language catalogues), Type the
// input's type. Default is what it holds when the modal opens; Help, a key of the language
// catalogues, is the line under it, as helperText() is; Max, when set, is the most
// characters it takes, as maxLength() sets it.
type Field struct {
	Name, Label, Type string
	Default, Help     string
	Max               int
}

// The types a Field may be.
const (
	FieldText     = "text"
	FieldEmail    = "email"
	FieldTextarea = "textarea"
)

// Input is what the operator typed into an action's fields, by name, trimmed.
type Input map[string]string

// Refused is an action the console refuses before it asks the engine anything: Notice is
// the heading the operator is shown, a key of the language catalogues, and Detail what
// follows it, already in their language, or nothing.
type Refused struct {
	Notice, Detail string
}

func (e *Refused) Error() string { return e.Notice }

// Row is one row as lists/index.html shows it: its cells, and what the operator may do to
// it.
type Row struct {
	Cells   []Cell
	Actions []ShownAction
}

// ShownAction is an action as the page shows it: the label on its button, the address its
// modal posts to, the ID that ties the button to its modal, what the modal asks for, its
// colour, and what its form carries besides: the configuration version the page was shown
// at, sealed, and the address of the list as the operator was looking at it.
type ShownAction struct {
	ID, Label, Href string
	Fields          []Field
	Color           string
	Version, Back   string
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

// What the console says of a field left empty, not an address, or too long, as Laravel's
// validator says it, :attribute the field's label. The browser asks first; these are for a
// form it did not check.
const (
	MsgRequired = "The :attribute field is required."
	MsgEmail    = "The :attribute field must be a valid email address."
	MsgMax      = "The :attribute field must not be greater than :max characters."
)

// Messages are what the actions say from Go, for the test that each has a translation.
var Messages = []string{MsgGone, MsgRequired, MsgEmail, MsgMax}

// offered are the actions the operator may use on this screen's rows.
func (l List[T]) offered(ctx context.Context) []Action[T] {
	var offered []Action[T]
	for _, a := range l.Actions {
		if operator.May(ctx, a.Scope) {
			offered = append(offered, a)
		}
	}
	return offered
}

// heads are the header actions the operator may use, as the page shows them.
func (l List[T]) heads(ctx context.Context, version, back string) []ShownAction {
	var heads []ShownAction
	for _, h := range l.Header {
		if operator.May(ctx, h.Scope) {
			heads = append(heads, ShownAction{
				ID: "head-" + h.Key, Label: h.Label, Href: l.Path() + "/" + h.Key, Fields: h.Fields,
				Version: version, Back: back,
			})
		}
	}
	return heads
}

// shown are the actions of offered that apply to row, the i-th on the page.
func (l List[T]) shown(offered []Action[T], i int, row T, version, back string) []ShownAction {
	var shown []ShownAction
	for _, a := range offered {
		if a.When == nil || a.When(row) {
			shown = append(shown, ShownAction{
				ID:      fmt.Sprintf("act-%d-%s", i, a.Key),
				Label:   a.Label,
				Href:    l.Path() + "/" + url.PathEscape(l.ID(row)) + "/" + a.Key,
				Fields:  a.Fields,
				Color:   a.Color,
				Version: version,
				Back:    back,
			})
		}
	}
	return shown
}

// The names a modal's form gives what it carries besides the fields: the version the page
// was shown at, sealed, and the address of the list as the operator was looking at it. No
// field may take one, nor the form's CSRF token's.
const (
	formVersion = "version"
	formBack    = "back"
	formToken   = "_token"
)

// input is what the operator typed into fields, or what the console says of one left
// empty, not an address, or too long. The field is named by its label with a small first
// letter, as Filament names it (Str::lcfirst); its length is counted in characters, as
// Laravel's max rule counts a string's.
func input(ctx context.Context, fields []Field, form map[string]string) (Input, error) {
	in := Input{}
	for _, f := range fields {
		value := strings.TrimSpace(form[f.Name])
		label := []rune(locale.Message(ctx, f.Label, nil))
		if len(label) > 0 {
			label[0] = unicode.ToLower(label[0])
		}
		attribute := map[string]string{"attribute": string(label)}
		var says string
		switch {
		case value == "":
			says = locale.Message(ctx, MsgRequired, attribute)
		case f.Type == FieldEmail && !isEmail(value):
			says = locale.Message(ctx, MsgEmail, attribute)
		case f.Max > 0 && utf8.RuneCountInString(value) > f.Max:
			attribute["max"] = strconv.Itoa(f.Max)
			says = locale.Message(ctx, MsgMax, attribute)
		}
		if says != "" {
			return nil, &Refused{Notice: engine.MsgNothingChanged, Detail: says}
		}
		in[f.Name] = value
	}
	return in, nil
}

// isEmail reports whether s is one address and nothing more: no name, no angle brackets.
func isEmail(s string) bool {
	a, err := mail.ParseAddress(s)
	return err == nil && a.Address == s
}

// Routes registers the screen's address and its actions'.
func (l List[T]) Routes(route *routing.Router) {
	route.Get(l.Path(), l.Index)
	for _, h := range l.Header {
		route.Post(l.Path()+"/"+h.Key, func(r *web.Request) *web.Response { return l.perform(r, h) })
	}
	for _, a := range l.Actions {
		post := route.Post(l.Path()+"/{row}/"+a.Key, func(r *web.Request) *web.Response { return l.act(r, a) })
		if l.RowKey != nil {
			post.Where("row", l.RowKey)
		}
	}
}

// bind is the form a modal posted, by name. Pointers, as Laravel Go's validation docs advise
// where blank should mean empty: its ConvertEmptyStrings middleware makes a blank value
// null, and a map's plain string refuses null as a field left out, in its own words,
// before the console can say what it means here. The fields are declared per action, so
// there is no struct to bind.
func bind(r *web.Request) (map[string]string, error) {
	bound, err := r.Bind[map[string]*string]()
	if err != nil {
		return nil, err
	}
	form := map[string]string{}
	for name, value := range bound {
		if value != nil {
			form[name] = *value
		}
	}
	return form, nil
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
	form, err := bind(r)
	if err != nil {
		return web.Fail(err)
	}
	back := l.back(form[formBack])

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
	err = write(r, a.Fields, form, func(ctx context.Context, api *engine.Client, in Input) error {
		return a.Do(ctx, api, row, in)
	})
	return l.after(ctx, back, a.Key, a.Done, err)
}

// perform does h, for an operator offered it, and sends them back to the list with what
// came of it.
func (l List[T]) perform(r *web.Request, h HeaderAction) *web.Response {
	ctx := r.Context()
	if !operator.May(ctx, l.Scope) || !operator.May(ctx, h.Scope) {
		return web.Abort(403)
	}
	form, err := bind(r)
	if err != nil {
		return web.Fail(err)
	}
	return l.after(ctx, l.back(form[formBack]), h.Key, h.Done, write(r, h.Fields, form, h.Do))
}

// write checks what was typed into fields, then has do write it as the operator, held to
// the configuration version the form carried.
func write(r *web.Request, fields []Field, form map[string]string, do func(ctx context.Context, api *engine.Client, in Input) error) error {
	ctx := r.Context()
	in, err := input(ctx, fields, form)
	if err != nil {
		return err
	}
	api, err := operator.Engine(r)
	if err != nil {
		return err
	}
	return do(ctx, api.AsOf(engine.Unseal(ctx, form[formVersion])), in)
}

// after sends the operator back with what came of the action named key: done, or why
// not.
func (l List[T]) after(ctx context.Context, back, key, done string, err error) *web.Response {
	var refused *Refused
	var refusal *engine.Refusal
	switch {
	case errors.As(err, &refused):
		redirect := web.Redirect(back).With(KeyNotice, refused.Notice).With(KeyTone, "bad")
		if refused.Detail != "" {
			redirect = redirect.With(KeyDetail, refused.Detail)
		}
		return redirect
	case errors.As(err, &refusal):
		slog.WarnContext(ctx, "the engine did not make a console write", "action", l.Key+"/"+key, "error", err)
		return web.Redirect(back).With(KeyNotice, refusal.Title()).
			With(KeyDetail, refusal.Message(ctx)).With(KeyTone, "bad")
	case err != nil:
		return web.Fail(err)
	}
	return web.Redirect(back).With(KeyNotice, done).With(KeyTone, "ok")
}

// back is where an action sends the operator afterwards: the list as they were looking at
// it, its filters and page kept, and never anywhere else.
func (l List[T]) back(carried string) string {
	if carried == l.Path() || strings.HasPrefix(carried, l.Path()+"?") {
		return carried
	}
	return l.Path()
}
