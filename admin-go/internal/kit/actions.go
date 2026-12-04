package kit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/mail"
	"net/url"
	"slices"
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
	// NotDone, a key of the language catalogues, is the heading over the engine's refusal
	// instead of "Nothing was changed", as the PHP action's own title is, such as "Nothing
	// was rotated". A failure that may have written keeps its own heading.
	NotDone string
	// Heading, when set, is the modal's heading instead of Label, as modalHeading() sets it:
	// a key of the language catalogues in which :<Subject> stands for the row's ID.
	// Description, a key of the language catalogues, is what the modal says instead of
	// asking whether to go on, as modalDescription() sets it.
	Heading, Subject, Description string
	// Scope is the role an operator needs to be offered the action, besides the list's.
	Scope string
	// Color is the action's colour, as Filament's color() sets it: none for the panel's
	// own, ColorDanger for one that takes something away, ColorSuccess for one that gives
	// it back, ColorWarning for one to think twice about, ColorGray for a quiet one.
	Color string
	// Fields are what the action asks for, in order. Confirms, for an action with fields,
	// makes its modal ask whether to go on as well, as requiresConfirmation() does: its
	// button says Confirm rather than Submit. One with no fields always asks it.
	Fields   []Field
	Confirms bool
	// Downloads marks an action whose Do answers with a File, which is what comes of it:
	// it says nothing when done, so it has no Done.
	Downloads bool
	// When reports whether the action applies to a row, nil for every row. It is asked
	// again when the operator confirms, of the row as it is by then.
	When func(T) bool
	// Do asks the engine to do it to row, with api held to the configuration version the
	// page was shown at, and in what the operator typed into Fields, and says what came of
	// it. An error it returns is an *engine.Refusal, or a *Refused for one the console makes
	// itself.
	Do func(ctx context.Context, api *engine.Client, row T, in Input) (Outcome, error)
	// Choices, when set, are what the action's one FieldSelect offers for row, read from the
	// engine when the operator opens the action, each Label already in their language. The
	// row's button then leads to a page of its own that asks, at /<list>/<row>/<Key>, rather
	// than a modal on the list, so showing the list does not ask the engine once for each of
	// its rows; Filament reads them when the modal opens. They are read again when the
	// operator confirms, and what was picked must be one of them, as Filament's Select
	// checks it.
	Choices func(ctx context.Context, api *engine.Client, row T) ([]Option, error)
}

// HeaderAction is something an operator may do on a list's screen to no one row, as a
// Filament table's header action is: a button above the list, there when the list is
// empty too, a modal that asks for its fields, then a write through the Admin API. Its
// fields are as an Action's.
type HeaderAction struct {
	// Key names the action in its address: POST /<list>/<Key>.
	Key                  string
	Label, Done, NotDone string
	Scope                string
	Fields               []Field
	// Do asks the engine to do it, as an Action's Do does, of no row.
	Do func(ctx context.Context, api *engine.Client, in Input) (Outcome, error)
}

// Outcome is what came of an action the engine made, besides its Done heading: Detail,
// already in the operator's language, said under it, and Secret, a credential the engine
// shows once and keeps only as a hash. A secret is shown on the page the action answers
// with and nowhere else: it is not flashed, since the session is stored (in the database,
// in production), nor kept by the browser or a proxy. File, when set, is what the action
// answers with instead of the list: a download, kept by nothing between.
type Outcome struct {
	Detail, Secret string
	File           *File
}

// File is a document an action hands the operator to download: its name, its type, and
// its bytes.
type File struct {
	Name, Type string
	Body       []byte
}

// The colours an Action may be, besides the panel's own, as Filament names them.
const (
	ColorDanger  = "danger"
	ColorSuccess = "success"
	ColorWarning = "warning"
	ColorGray    = "gray"
)

// Field is one input an action asks for, as a Filament action's schema() holds: Name is
// its name in the form, Label its label (a key of the language catalogues), Type the
// input's type. Default is what it holds when the modal opens; Help, a key of the language
// catalogues, is the line under it, as helperText() is; Max and Min, when set, are the
// most and fewest characters it takes, as maxLength() and minLength() set them, and Min
// asks nothing of an optional field left empty. A field is required unless Optional, as
// Filament's are only when required() says so; a toggle is never required. Rows is a text
// area's height in lines, as rows() sets it; none is 4.
type Field struct {
	Name, Label, Type string
	Default, Help     string
	Max, Min, Rows    int
	Optional          bool
}

// The types a Field may be. A toggle is on as "1", as a checkbox sends it; anything else
// is off. A password is typed unseen, and the browser offers no saved one for it. A select
// picks one of its action's Choices.
const (
	FieldText     = "text"
	FieldEmail    = "email"
	FieldURL      = "url"
	FieldTextarea = "textarea"
	FieldToggle   = "checkbox"
	FieldPassword = "password"
	FieldSelect   = "select"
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
// modal posts to, the ID that ties the button to its modal, the modal's heading, with Of,
// the row's ID, standing for :<Subject> in it, and its description, what the modal asks
// for, its colour, and what its form carries besides: the configuration version the page
// was shown at, sealed, and the address of the list as the operator was looking at it.
// Page, set for an action with Choices, is the address of the page that asks instead of a
// modal; Alone is set on that page, which shows Choices.
type ShownAction struct {
	ID, Label, Href      string
	Heading, Subject, Of string
	Description          string
	Fields               []Field
	Confirms             bool
	Color                string
	Version, Back        string
	Page                 string
	Alone                bool
	Choices              []Option
}

// Revealed is what came of an action that made a secret, shown above the list the page
// answers with: the action's Done heading and the Secret.
type Revealed struct {
	Notice, Secret string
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

// MsgSecret is what the console says over a secret it shows, as the PHP console says it.
const MsgSecret = "Copy this now — it is stored only as a hash and cannot be shown again:"

// MsgMore and MsgLess open and close the badges past a list's limit, with a form for each
// count, as Filament's expand_list and collapse_list say it.
const (
	MsgMore = "Show :count more"
	MsgLess = "Show :count less"
)

// What the console says of a field left empty, not an address, too long or too short, or
// a pick that is not offered, as Laravel's validator says it, :attribute the field's
// label. The browser asks first; these are for a form it did not check.
const (
	MsgRequired = "The :attribute field is required."
	MsgEmail    = "The :attribute field must be a valid email address."
	MsgURL      = "The :attribute field must be a valid URL."
	MsgMax      = "The :attribute field must not be greater than :max characters."
	MsgMin      = "The :attribute field must be at least :min characters."
	MsgIn       = "The selected :attribute is invalid."
)

// Messages are what the actions say from Go, for the test that each has a translation.
var Messages = []string{MsgGone, MsgSecret, MsgMore, MsgLess, MsgRequired, MsgEmail, MsgURL, MsgMax, MsgMin, MsgIn}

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

// shown are the actions of offered that apply to row, the i-th on the page. One with
// Choices leads to the page that asks, which reads them, and carries back there.
func (l List[T]) shown(offered []Action[T], i int, row T, version, back string) []ShownAction {
	var shown []ShownAction
	for _, a := range offered {
		if a.When == nil || a.When(row) {
			s := l.show(a, row, fmt.Sprintf("act-%d-%s", i, a.Key), version, back)
			if a.Choices != nil {
				s.Page = s.Href + "?" + url.Values{formBack: {back}}.Encode()
			}
			shown = append(shown, s)
		}
	}
	return shown
}

// show is a as a page shows it for row, under id.
func (l List[T]) show(a Action[T], row T, id, version, back string) ShownAction {
	key := l.ID(row)
	return ShownAction{
		ID:          id,
		Label:       a.Label,
		Href:        l.Path() + "/" + url.PathEscape(key) + "/" + a.Key,
		Heading:     a.Heading,
		Subject:     a.Subject,
		Of:          key,
		Description: a.Description,
		Fields:      a.Fields,
		Confirms:    a.Confirms,
		Color:       a.Color,
		Version:     version,
		Back:        back,
	}
}

// Asking is what lists/ask.html renders: the page of an action with Choices, which asks
// what its modal would on the list, of the row Of names.
type Asking struct {
	Key, Title, Of string
	Action         ShownAction
}

// Screen names the screen for the menu: the list's.
func (a Asking) Screen() string { return a.Key }

// The names a modal's form gives what it carries besides the fields: the version the page
// was shown at, sealed, and the address of the list as the operator was looking at it. No
// field may take one, nor the form's CSRF token's.
const (
	formVersion = "version"
	formBack    = "back"
	formToken   = "_token"
)

// input is what the operator typed into fields, or what the console says of a required one
// left empty, or one not an address, a pick not among choices, or one too long or too
// short. The field is named by its label with a small first letter, as Filament names it
// (Str::lcfirst); its length is counted in characters, as Laravel's max and min rules
// count a string's. A toggle is "1" when on and empty when off.
func input(ctx context.Context, fields []Field, choices []Option, form map[string]string) (Input, error) {
	in := Input{}
	for _, f := range fields {
		value := strings.TrimSpace(form[f.Name])
		if f.Type == FieldToggle {
			if value != "1" {
				value = ""
			}
			in[f.Name] = value
			continue
		}
		label := []rune(locale.Message(ctx, f.Label, nil))
		if len(label) > 0 {
			label[0] = unicode.ToLower(label[0])
		}
		attribute := map[string]string{"attribute": string(label)}
		var says string
		switch {
		case value == "" && f.Optional:
		case value == "":
			says = locale.Message(ctx, MsgRequired, attribute)
		case f.Type == FieldEmail && !isEmail(value):
			says = locale.Message(ctx, MsgEmail, attribute)
		case f.Type == FieldURL && !isURL(value):
			says = locale.Message(ctx, MsgURL, attribute)
		case f.Type == FieldSelect && !slices.ContainsFunc(choices, func(o Option) bool { return o.Value == value }):
			says = locale.Message(ctx, MsgIn, attribute)
		case f.Max > 0 && utf8.RuneCountInString(value) > f.Max:
			attribute["max"] = strconv.Itoa(f.Max)
			says = locale.Message(ctx, MsgMax, attribute)
		case f.Min > 0 && utf8.RuneCountInString(value) < f.Min:
			attribute["min"] = strconv.Itoa(f.Min)
			says = locale.Message(ctx, MsgMin, attribute)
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

// isURL reports whether s is an absolute address with a scheme and a host, as Laravel's
// url rule asks of Filament's url() field. Which scheme the address may use is the
// engine's to say: it refuses anything but https for a page people sign in on, and says
// why.
func isURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme != "" && u.Host != "" && !strings.ContainsAny(s, " \t\r\n")
}

// Bind is the form a page posted, by name, as bind reads an action's.
func Bind(r *web.Request) (map[string]string, error) { return bind(r) }

// Check is what was typed into fields, trimmed and checked as an action's are: a
// *Refused, saying what is wrong with the first field that is wrong, for a form that is
// not right.
func Check(ctx context.Context, fields []Field, form map[string]string) (Input, error) {
	return input(ctx, fields, nil, form)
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
		if a.Choices != nil {
			get := route.Get(l.Path()+"/{row}/"+a.Key, func(r *web.Request) *web.Response { return l.ask(r, a) })
			if l.RowKey != nil {
				get.Where("row", l.RowKey)
			}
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

	row, err := l.find(r)
	if err != nil {
		// Not found answers 404, as for any row this operator cannot see.
		return web.Fail(err)
	}
	if a.When != nil && !a.When(row) {
		return gone(ctx, back)
	}
	var choices []Option
	if a.Choices != nil {
		if choices, err = l.choices(r, a, row); err != nil {
			return l.after(r, back, a.Key, a.Done, a.NotDone, Outcome{}, err)
		}
	}
	out, err := write(r, a.Fields, choices, form, func(ctx context.Context, api *engine.Client, in Input) (Outcome, error) {
		return a.Do(ctx, api, row, in)
	})
	return l.after(r, back, a.Key, a.Done, a.NotDone, out, err)
}

// ask shows the page that asks for a, an action with Choices, of the row the address
// names, for an operator offered it: what its modal would ask on the list, the choices read
// from the engine now. The page reads the configuration version before the row and the
// choices, as a list reads it before its rows, and its form carries it.
func (l List[T]) ask(r *web.Request, a Action[T]) *web.Response {
	ctx := r.Context()
	if !operator.May(ctx, l.Scope) || !operator.May(ctx, a.Scope) {
		return web.Abort(403)
	}
	back := l.back(r.URL.Query().Get(formBack))
	version, err := engine.Version(ctx)
	if err != nil {
		return web.Fail(err)
	}
	sealed, err := engine.Seal(ctx, version)
	if err != nil {
		return web.Fail(err)
	}
	row, err := l.find(r)
	if err != nil {
		return web.Fail(err)
	}
	if a.When != nil && !a.When(row) {
		return gone(ctx, back)
	}
	choices, err := l.choices(r, a, row)
	if err != nil {
		return l.after(r, back, a.Key, a.Done, a.NotDone, Outcome{}, err)
	}
	shown := l.show(a, row, "ask-"+a.Key, sealed, back)
	shown.Alone, shown.Choices = true, choices
	return web.View("lists.ask", Asking{Key: l.Key, Title: l.Title, Of: l.Name(row), Action: shown})
}

// find is the row the address names, found the way the list finds it: inside the
// organisation's transaction and narrowed as the list is, so an operator cannot act on a
// row the list would not show them. Filament finds a record action's record through the
// table's own query.
func (l List[T]) find(r *web.Request) (T, error) {
	q := model.Query[T]()
	if l.Narrow != nil {
		q = l.Narrow(r, q)
	}
	return q.Find(r.Context(), r.PathValue("row"))
}

// choices are what a offers for row, read from the engine as the operator.
func (l List[T]) choices(r *web.Request, a Action[T], row T) ([]Option, error) {
	api, err := operator.Engine(r)
	if err != nil {
		return nil, err
	}
	return a.Choices(r.Context(), api, row)
}

// gone sends the operator back to the list, saying the row changed since the page was
// shown and the action no longer applies to it.
func gone(ctx context.Context, back string) *web.Response {
	return web.Redirect(back).With(KeyNotice, engine.MsgNothingChanged).
		With(KeyDetail, locale.Message(ctx, MsgGone, nil)).With(KeyTone, "bad")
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
	out, err := write(r, h.Fields, nil, form, h.Do)
	return l.after(r, l.back(form[formBack]), h.Key, h.Done, h.NotDone, out, err)
}

// write checks what was typed into fields, a select's pick against choices, then has do
// write it as the operator, held to the configuration version the form carried.
func write(r *web.Request, fields []Field, choices []Option, form map[string]string, do func(ctx context.Context, api *engine.Client, in Input) (Outcome, error)) (Outcome, error) {
	ctx := r.Context()
	in, err := input(ctx, fields, choices, form)
	if err != nil {
		return Outcome{}, err
	}
	api, err := operator.Engine(r)
	if err != nil {
		return Outcome{}, err
	}
	return do(ctx, api.AsOf(engine.Unseal(ctx, form[formVersion])), in)
}

// after answers with what came of the action named key: done, under Done, or why not,
// under NotDone when the engine refused it. The operator is sent back to the list, or
// shown it here when the engine made a secret, or handed the file the action made.
func (l List[T]) after(r *web.Request, back, key, done, notDone string, out Outcome, err error) *web.Response {
	ctx := r.Context()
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
		title := refusal.Title()
		if notDone != "" && !refusal.Unsure {
			title = notDone
		}
		return web.Redirect(back).With(KeyNotice, title).
			With(KeyDetail, refusal.Message(ctx)).With(KeyTone, "bad")
	case err != nil:
		return web.Fail(err)
	case out.File != nil:
		return web.Attachment(out.File.Name, bytes.NewReader(out.File.Body)).
			WithHeader("Content-Type", out.File.Type).WithHeader("Cache-Control", "no-store")
	case out.Secret != "":
		return l.reveal(r, back, Revealed{Notice: done, Secret: out.Secret})
	case done == "":
		// An action that downloads, which answered no file: nothing to say it was done.
		return web.Fail(fmt.Errorf("kit: %s/%s answered no file", l.Key, key))
	}
	redirect := web.Redirect(back).With(KeyNotice, done).With(KeyTone, "ok")
	if out.Detail != "" {
		redirect = redirect.With(KeyDetail, out.Detail)
	}
	return redirect
}

// reveal answers with the list as the operator was looking at it, at back, and what came
// of the action above it, the secret the engine made in it. Not a redirect, since the page
// it led to would have to carry the secret through the session; nor kept, by the browser
// or anything between. Sending the form again is refused, as the version it carries has
// moved on.
func (l List[T]) reveal(r *web.Request, back string, revealed Revealed) *web.Response {
	at, err := url.Parse(back)
	if err != nil {
		return web.Fail(err)
	}
	get := r.Request.Clone(r.Context())
	get.Method = http.MethodGet
	get.URL.Path, get.URL.RawPath, get.URL.RawQuery = at.Path, at.RawPath, at.RawQuery
	return l.index(r.WithHTTP(get), &revealed).WithHeader("Cache-Control", "no-store")
}

// back is where an action sends the operator afterwards: the list as they were looking at
// it, its filters and page kept, and never anywhere else.
func (l List[T]) back(carried string) string {
	if carried == l.Path() || strings.HasPrefix(carried, l.Path()+"?") {
		return carried
	}
	return l.Path()
}
