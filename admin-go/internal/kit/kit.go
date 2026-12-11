// Package kit is what the console's screens are built from: a list over a core_v1 view,
// declared the way a Filament resource declares its table, its rows' actions, and the
// menu.
//
// A screen is data: its title, its columns, the role that reads it, what it searches,
// filters and orders by. List.Index does the rest the same way for every screen: it
// refuses an operator without the role, searches, filters, orders, pages, and works each
// row out into cells. One view, lists/index.html, renders every list. So a list cannot
// forget the role check, escape a search differently or page another way than the others.
//
// Every list reads inside the request's organisation transaction (tenancy.Scope), so
// row-level security, not this code, decides whose rows exist.
package kit

import (
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"signari.dev/console/internal/engine"
	"signari.dev/console/internal/operator"
)

// PageSize is how many rows one page of a list shows.
const PageSize = 25

// Order is a column a list is ordered by.
type Order struct {
	Column string
	Desc   bool
}

// By is what ordering by a column means: the view column it orders by, and whether that
// column can be empty. A list ordered by one that can is paged by offset, as Filament
// pages every list: a cursor cannot hold an empty value, and Laravel Go refuses to make
// one.
type By struct {
	Column string
	Nulls  bool
}

// Filter narrows a list to the rows the operator picks. It is a choice of values, the rows
// whose Column holds the one chosen (Options), or an on-and-off condition (When).
type Filter[T any] struct {
	// Key is the filter's query parameter.
	Key string
	// Label is the filter's label, a key of the language catalogues.
	Label string
	// Column and Options make a choice: Options are the values offered, in order.
	Column  string
	Options []Option
	// When makes an on-and-off filter: what it narrows the rows to when it is on.
	When func(*model.Builder[T]) *model.Builder[T]
}

// Option is one value a filter offers, and its label, a key of the language catalogues; or
// one an action's Choices offer, its label already in the operator's language.
type Option struct{ Value, Label string }

// List is a list screen over the rows of one model, which reads them itself and changes
// them only through the Admin API, by its Actions.
type List[T any] struct {
	// Key names the screen: its path, /<Key>, and its place in the menu.
	Key string
	// Title is the screen's heading and menu label, a key of the language catalogues.
	Title string
	// Scope is the role an operator needs to see the screen.
	Scope string
	// Columns are the columns' headings, keys of the language catalogues.
	Columns []string
	// Hidden is how many of the last columns are hidden until the operator asks for every
	// column, as a Filament column toggled off by default is.
	Hidden int
	// Cells works one row out into a cell for each column, hidden ones included.
	Cells func(T) []Cell
	// Hints say what a column means, shown when the pointer rests on one of its cells, by
	// the column's index: keys of the language catalogues.
	Hints map[int]string
	// Search lists the columns the search box looks in; none means the screen has no
	// search box.
	Search []string
	// Filters are the screen's filters, in the order they are shown.
	Filters []Filter[T]
	// Order is how the list is ordered before the operator picks another order: a column
	// first, then what makes the order total, which paging by cursor needs; its last
	// column must be unique. Sortable is the index in Columns of the column Order orders
	// by, which the operator may turn around, or -1 for none; turning it turns every
	// column of Order, so the order stays one direction.
	Order    []Order
	Sortable int
	// Sorts are the other columns the operator may order by, by their index in Columns.
	// Ordering by one orders by its view column and then by Order's last, unique, column.
	Sorts map[int]By
	// Words are the other keys of the language catalogues the cells show, such as states
	// shown translated, for the test that each has a translation.
	Words []string
	// Narrow, when set, narrows the rows further than the organisation does.
	Narrow func(*web.Request, *model.Builder[T]) *model.Builder[T]
	// Empty and EmptyDetail are what an empty list says.
	Empty, EmptyDetail string
	// Actions are what an operator may do to a row, and ID is a row's key, which their
	// addresses name; a list with no actions needs no ID. RowKey, when set, is what that key
	// must look like, such as routing.UUID for a uuid column: an address naming anything
	// else is not found before the action runs, rather than reaching the database.
	Actions []Action[T]
	ID      func(T) string
	RowKey  routing.Constraint
	// Name is how a row is named on a page of its own, where the list is not there to show
	// which row it is: the page of an action with Choices. A list with such an action needs
	// one.
	Name func(T) string
	// Header are what an operator may do on the screen to no one row, shown above the list.
	Header []HeaderAction
}

// Page is what lists/index.html renders.
type Page struct {
	Key     string
	Title   string
	Columns []Column
	Rows    []Row
	// Acts is set when the operator is offered an action on the rows, so they have a column
	// for them. Header are the header actions the operator is offered.
	Acts       bool
	Header     []ShownAction
	Searchable bool
	Search     string
	Filters    []ShownFilter
	// Narrowed is set when a search or a filter narrows the rows, so there is something to
	// reset.
	Narrowed bool
	// Keep is what the filter form carries over from the request: the order and the
	// columns.
	Keep []Param
	// Every is set when the hidden columns are shown; Toggle is the address that shows
	// or hides them, empty when the screen hides none.
	Every    bool
	Toggle   string
	Next     string
	Previous string
	Empty    string
	Detail   string
	// Revealed is what an action that made a secret came to, shown above the list.
	Revealed *Revealed
}

// Screen names the screen for the menu.
func (p Page) Screen() string { return p.Key }

// Toolbar reports whether the page has a search box or a filter.
func (p Page) Toolbar() bool { return p.Searchable || len(p.Filters) > 0 }

// ShownFilter is a filter as the page shows it: a choice, with the value chosen, or an
// on-and-off switch.
type ShownFilter struct {
	Key, Label string
	Options    []ShownOption
	Switch, On bool
}

// ShownOption is one value of a choice.
type ShownOption struct {
	Value, Label string
	Chosen       bool
}

// Param is one query parameter.
type Param struct{ Name, Value string }

// Column is one heading. Sort is set on a column the operator may order by.
type Column struct {
	Label string
	Sort  *Sort
}

// Sort is a sortable column's state: whether the list is ordered by it now (Active), which
// way, and the address that orders by it, or turns it around when it is active.
type Sort struct {
	Active    bool
	Ascending bool
	Toggle    string
}

// Path is the screen's address.
func (l List[T]) Path() string { return "/" + l.Key }

// Index lists the rows the operator's organisation holds.
func (l List[T]) Index(r *web.Request) *web.Response { return l.index(r, nil) }

// index lists the rows, with what an action revealed above them, if it did.
func (l List[T]) index(r *web.Request, revealed *Revealed) *web.Response {
	if !operator.May(r.Context(), l.Scope) {
		return web.Abort(403)
	}
	offered := l.offered(r.Context())
	here := l.Path()
	if r.URL.RawQuery != "" {
		here += "?" + r.URL.RawQuery
	}
	var sealed string
	if len(offered) > 0 || len(l.heads(r.Context(), "", "")) > 0 {
		// Read before the rows, so the version the actions carry is never newer than what
		// the operator is looking at (engine.Version).
		version, err := engine.Version(r.Context())
		if err != nil {
			return web.Fail(err)
		}
		if sealed, err = engine.Seal(r.Context(), version); err != nil {
			return web.Fail(err)
		}
	}
	query := r.URL.Query()
	search := ""
	if len(l.Search) > 0 {
		search = strings.TrimSpace(query.Get("q"))
	}
	every := l.Hidden > 0 && query.Get("columns") == "all"

	q := model.Query[T]()
	if search != "" {
		like := "%" + EscapeLike(search) + "%"
		q = q.WhereGroup(func(b *model.Builder[T]) *model.Builder[T] {
			for i, column := range l.Search {
				if i == 0 {
					b = b.WhereLike(column, like, false)
				} else {
					b = b.OrWhereLike(column, like, false)
				}
			}
			return b
		})
	}
	page := Page{
		Key:        l.Key,
		Title:      l.Title,
		Searchable: len(l.Search) > 0,
		Search:     search,
		Narrowed:   search != "",
		Every:      every,
		Empty:      l.Empty,
		Detail:     l.EmptyDetail,
		Acts:       len(offered) > 0,
		Header:     l.heads(r.Context(), sealed, here),
		Revealed:   revealed,
	}
	for _, f := range l.Filters {
		chosen := query.Get(f.Key)
		shown := ShownFilter{Key: f.Key, Label: f.Label, Switch: f.When != nil}
		if f.When != nil {
			// On is "1", as a checkbox sends it; anything else leaves the switch off.
			if shown.On = chosen == "1"; shown.On {
				q = f.When(q)
			}
		} else {
			for _, o := range f.Options {
				shown.Options = append(shown.Options, ShownOption{Value: o.Value, Label: o.Label, Chosen: o.Value == chosen})
			}
			// A value the filter does not offer is ignored, as Filament ignores one.
			if slices.ContainsFunc(f.Options, func(o Option) bool { return o.Value == chosen }) {
				q = q.Where(f.Column, "=", chosen)
				shown.On = true
			}
		}
		page.Narrowed = page.Narrowed || shown.On
		page.Filters = append(page.Filters, shown)
	}
	if l.Narrow != nil {
		q = l.Narrow(r, q)
	}

	sorted, by := l.sortedBy(query.Get("sort"))
	desc := query.Get("direction") == "desc"
	var orders []Order
	if sorted >= 0 {
		unique := l.Order[len(l.Order)-1].Column
		orders = []Order{{by.Column, desc}}
		if by.Column != unique {
			orders = append(orders, Order{unique, desc})
		}
	} else {
		orders = append([]Order(nil), l.Order...)
		if direction := query.Get("direction"); l.Sortable >= 0 && (direction == "asc" || direction == "desc") && (direction == "desc") != orders[0].Desc {
			for i := range orders {
				orders[i].Desc = !orders[i].Desc
			}
		}
	}
	for _, o := range orders {
		if o.Desc {
			q = q.OrderByDesc(o.Column)
		} else {
			q = q.OrderBy(o.Column)
		}
	}

	var items []T
	if sorted >= 0 && by.Nulls {
		rows, err := q.SimplePaginate(r.Context(), r.Page(PageSize))
		if err != nil {
			return web.Fail(err)
		}
		rows = rows.WithQueryString()
		items = rows.Items()
		if rows.HasMorePages() {
			page.Next = Relative(rows.NextPageURL())
		}
		if rows.CurrentPage() > 1 {
			page.Previous = Relative(rows.PreviousPageURL())
		}
	} else {
		rows, err := q.CursorPaginate(r.Context(), r.Page(PageSize))
		if err != nil {
			return web.Fail(err)
		}
		rows = rows.WithQueryString()
		items = rows.Items()
		if rows.HasMorePages() {
			page.Next = Relative(rows.NextPageURL())
		}
		if !rows.OnFirstPage() {
			page.Previous = Relative(rows.PreviousPageURL())
		}
	}

	for _, name := range []string{"sort", "direction", "columns"} {
		if value := query.Get(name); value != "" {
			page.Keep = append(page.Keep, Param{name, value})
		}
	}
	shown := len(l.Columns)
	if l.Hidden > 0 {
		if every {
			page.Toggle = l.link(query, true, "columns", "")
		} else {
			page.Toggle = l.link(query, true, "columns", "all")
			shown -= l.Hidden
		}
	}
	for i, label := range l.Columns[:shown] {
		column := Column{Label: label}
		switch {
		case i == l.Sortable && sorted < 0:
			turn := "desc"
			if orders[0].Desc {
				turn = "asc"
			}
			column.Sort = &Sort{Active: true, Ascending: !orders[0].Desc, Toggle: l.link(query, false, "direction", turn)}
		case i == l.Sortable:
			// Back to the order the list starts with.
			column.Sort = &Sort{Toggle: l.link(query, false, "sort", "", "direction", "")}
		case i == sorted:
			turn := "desc"
			if desc {
				turn = "asc"
			}
			column.Sort = &Sort{Active: true, Ascending: !desc, Toggle: l.link(query, false, "sort", strconv.Itoa(i), "direction", turn)}
		default:
			if _, ok := l.Sorts[i]; ok {
				column.Sort = &Sort{Toggle: l.link(query, false, "sort", strconv.Itoa(i), "direction", "asc")}
			}
		}
		page.Columns = append(page.Columns, column)
	}
	for n, row := range items {
		cells := l.Cells(row)[:shown]
		for i := range cells {
			if cells[i].Hint == "" {
				cells[i].Hint = l.Hints[i]
			}
		}
		page.Rows = append(page.Rows, Row{Cells: cells, Actions: l.shown(offered, n, row, sealed, here)})
	}

	return web.View("lists.index", page)
}

// sortedBy is the column the operator picked to order by, by its index, and what ordering
// by it means; -1 when they picked none the screen offers, or the one Order orders by.
func (l List[T]) sortedBy(value string) (int, By) {
	i, err := strconv.Atoi(value)
	if err != nil {
		return -1, By{}
	}
	by, ok := l.Sorts[i]
	if !ok {
		return -1, By{}
	}
	return i, by
}

// link is this screen's address with what the request asked for, and each key of pairs set
// to the value after it, or taken away for an empty value. A new order starts again from
// the first page; showing or hiding columns keeps the page.
func (l List[T]) link(query url.Values, keepPage bool, pairs ...string) string {
	v := url.Values{}
	for k, values := range query {
		v[k] = append([]string(nil), values...)
	}
	if !keepPage {
		v.Del("cursor")
		v.Del("page")
	}
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] == "" {
			v.Del(pairs[i])
		} else {
			v.Set(pairs[i], pairs[i+1])
		}
	}
	if len(v) == 0 {
		return l.Path()
	}
	return l.Path() + "?" + v.Encode()
}

// Keys lists every key of the language catalogues the screen shows, for the test that
// each has a translation.
func (l List[T]) Keys() []string {
	keys := append([]string{l.Title, l.Empty}, l.Columns...)
	if l.EmptyDetail != "" {
		keys = append(keys, l.EmptyDetail)
	}
	for _, i := range slices.Sorted(maps.Keys(l.Hints)) {
		keys = append(keys, l.Hints[i])
	}
	for _, f := range l.Filters {
		keys = append(keys, f.Label)
		for _, o := range f.Options {
			keys = append(keys, o.Label)
		}
	}
	for _, a := range l.Actions {
		keys = append(append(keys, a.Label), fieldKeys(a.Fields)...)
		keys = append(keys, given(a.Done, a.NotDone, a.Heading, a.Description)...)
	}
	for _, h := range l.Header {
		keys = append(append(keys, h.Label, h.Done), fieldKeys(h.Fields)...)
		keys = append(keys, given(h.NotDone)...)
	}
	return append(keys, l.Words...)
}

// given are those of keys that are set.
func given(keys ...string) []string {
	return slices.DeleteFunc(keys, func(k string) bool { return k == "" })
}

// fieldKeys are the keys of the language catalogues fields show: their labels and help.
func fieldKeys(fields []Field) []string {
	var keys []string
	for _, f := range fields {
		keys = append(keys, f.Label)
		if f.Help != "" {
			keys = append(keys, f.Help)
		}
	}
	return keys
}

// Blank is what the screen says when it has no rows: a heading, and a detail or nothing.
func (l List[T]) Blank() (heading, detail string) { return l.Empty, l.EmptyDetail }

// reserved are the query parameters a list keeps for itself, which no filter may take.
var reserved = []string{"q", "sort", "direction", "columns", "cursor", "page"}

// Check reports a declaration that cannot work: a row worked out into more or fewer cells
// than there are columns, a sortable or hidden column that is not there, no order, or a
// filter that is neither a choice nor a switch.
func (l List[T]) Check() error {
	var zero T
	switch {
	case l.Key == "" || l.Title == "" || l.Scope == "" || l.Empty == "":
		return fmt.Errorf("%q: a list needs a key, a title, a role and what it says when empty", l.Key)
	case l.Cells == nil:
		return fmt.Errorf("%q: no cells", l.Key)
	case len(l.Cells(zero)) != len(l.Columns):
		return fmt.Errorf("%q: a row has %d cells for %d columns", l.Key, len(l.Cells(zero)), len(l.Columns))
	case len(l.Order) == 0:
		return fmt.Errorf("%q: no order, so no cursor to page by", l.Key)
	case l.Sortable < -1 || l.Sortable >= len(l.Columns)-l.Hidden:
		return fmt.Errorf("%q: column %d cannot be the sortable one", l.Key, l.Sortable)
	case l.Hidden < 0 || l.Hidden >= len(l.Columns):
		return fmt.Errorf("%q: %d hidden columns of %d", l.Key, l.Hidden, len(l.Columns))
	}
	for i, by := range l.Sorts {
		if i < 0 || i >= len(l.Columns) || i == l.Sortable || by.Column == "" {
			return fmt.Errorf("%q: column %d cannot be sorted by %q", l.Key, i, by.Column)
		}
	}
	for i := range l.Hints {
		if i < 0 || i >= len(l.Columns) {
			return fmt.Errorf("%q: a hint for column %d, which is not there", l.Key, i)
		}
	}
	seen := map[string]bool{}
	for _, f := range l.Filters {
		switch {
		case f.Key == "" || f.Label == "" || slices.Contains(reserved, f.Key) || seen[f.Key]:
			return fmt.Errorf("%q: a filter needs a label and a key of its own, not %q", l.Key, f.Key)
		case (f.When == nil) == (len(f.Options) == 0):
			return fmt.Errorf("%q: filter %q must be a choice or a switch, and only one", l.Key, f.Key)
		case f.When == nil && f.Column == "":
			return fmt.Errorf("%q: choice %q filters no column", l.Key, f.Key)
		}
		seen[f.Key] = true
	}
	if len(l.Actions) > 0 && l.ID == nil {
		return fmt.Errorf("%q: actions, but no key for their addresses to name a row by", l.Key)
	}
	acts := map[string]bool{}
	for _, a := range l.Actions {
		switch {
		case a.Color != "" && !slices.Contains([]string{ColorDanger, ColorSuccess, ColorWarning, ColorGray}, a.Color):
			return fmt.Errorf("%q: action %q is %q, not a colour Filament has", l.Key, a.Key, a.Color)
		case acts[a.Key]:
			return fmt.Errorf("%q: action %q twice", l.Key, a.Key)
		case a.Subject != "" && !strings.Contains(a.Heading, ":"+a.Subject):
			return fmt.Errorf("%q: action %q names the row as :%s, which its heading %q does not have", l.Key, a.Key, a.Subject, a.Heading)
		case a.Choices != nil && l.Name == nil:
			return fmt.Errorf("%q: action %q asks on a page of its own, but nothing names the row there", l.Key, a.Key)
		}
		if err := l.checkAction(a.Key, a.Label, a.Done, a.Scope, a.Do == nil, a.Choices != nil, a.Downloads, a.Fields); err != nil {
			return err
		}
		acts[a.Key] = true
	}
	heads := map[string]bool{}
	for _, h := range l.Header {
		if heads[h.Key] {
			return fmt.Errorf("%q: header action %q twice", l.Key, h.Key)
		}
		if err := l.checkAction(h.Key, h.Label, h.Done, h.Scope, h.Do == nil, false, false, h.Fields); err != nil {
			return err
		}
		heads[h.Key] = true
	}
	return nil
}

// checkAction reports an action, of a row or the screen, that cannot work: no key an
// address can hold, no label, nothing said when done (and something said by one that
// downloads, which never says it), no role, nothing to do, a field that cannot work, or
// choices with no one select to offer them in, or a select with none to offer.
func (l List[T]) checkAction(key, label, done, scope string, idle, choices, downloads bool, fields []Field) error {
	switch {
	case key == "" || strings.ContainsAny(key, "/{}?#"):
		return fmt.Errorf("%q: an action needs a key that an address can hold, not %q", l.Key, key)
	case label == "" || (done == "") != downloads || scope == "" || idle:
		return fmt.Errorf("%q: action %q needs a label, what it says when done unless it downloads, a role and something to do", l.Key, key)
	}
	names := map[string]bool{}
	selects := 0
	for _, f := range fields {
		switch {
		case f.Name == "" || f.Label == "" || slices.Contains([]string{formVersion, formBack, formToken}, f.Name) || names[f.Name]:
			return fmt.Errorf("%q: a field of action %q needs a label and a name of its own, not %q", l.Key, key, f.Name)
		case !slices.Contains([]string{FieldText, FieldEmail, FieldURL, FieldTextarea, FieldToggle, FieldPassword, FieldSelect}, f.Type):
			return fmt.Errorf("%q: field %q of action %q is a %q, not text, email, a URL, a textarea, a toggle, a password or a select", l.Key, f.Name, key, f.Type)
		case f.Max < 0 || f.Max > 0 && utf8.RuneCountInString(f.Default) > f.Max:
			return fmt.Errorf("%q: field %q of action %q takes at most %d characters", l.Key, f.Name, key, f.Max)
		case f.Min < 0 || f.Max > 0 && f.Min > f.Max:
			return fmt.Errorf("%q: field %q of action %q takes at least %d characters and at most %d", l.Key, f.Name, key, f.Min, f.Max)
		case f.Rows < 0 || f.Rows > 0 && f.Type != FieldTextarea:
			return fmt.Errorf("%q: field %q of action %q is %d rows high, which only a text area is", l.Key, f.Name, key, f.Rows)
		}
		if f.Type == FieldSelect {
			selects++
		}
		names[f.Name] = true
	}
	if choices && selects != 1 || !choices && selects > 0 {
		return fmt.Errorf("%q: action %q has %d selects; one action with choices has one, and no other has any", l.Key, key, selects)
	}
	return nil
}

// EscapeLike makes what the operator typed match itself: % and _ are not wildcards.
func EscapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// A cell's kinds, which lists/index.html renders each its own way.
const (
	KindText   = "text"
	KindBadges = "badges"
	KindBool   = "bool"
	KindTime   = "time"
	KindNumber = "number"
)

// A cell's tones: what its colour says.
const (
	ToneOK    = "ok"
	ToneWarn  = "warn"
	ToneBad   = "bad"
	ToneQuiet = "quiet"
	ToneInfo  = "info"
)

// Cell is one table cell.
type Cell struct {
	Kind string
	// Text is shown as it is; Title, when set, is the whole of a Text cut short.
	Text, Title string
	// Translate shows Text, or each badge, by the language catalogues: a state the view
	// names in English.
	Translate bool
	// Sub is a second, quieter line under the cell. Plural is one instead, a key of the
	// language catalogues with a form for each count, shown for Count.
	Sub    string
	Plural string
	Count  int64
	Badges []string
	// Limit, when set, is how many badges are shown before the operator asks for the rest.
	Limit int
	On    bool
	// Time and When are a time cell's moment, as the attribute and as shown.
	Time, When string
	// Missing, a key of the language catalogues, is shown for an empty cell; empty, a
	// dash is.
	Missing string
	// Tone colours the cell's text or badges; none is the plain colour.
	Tone string
	// Hint, a key of the language catalogues, is shown when the pointer rests on the cell.
	Hint string
}

// Text is a cell showing s, or a dash when s is empty.
func Text(s string) Cell { return Cell{Kind: KindText, Text: s} }

// Optional is a cell showing *s, or missing (a key of the language catalogues; empty for
// a dash) when s is nil or empty.
func Optional(s *string, missing string) Cell {
	c := Cell{Kind: KindText, Missing: missing}
	if s != nil {
		c.Text = *s
	}
	return c
}

// Cut is a cell showing s cut to n characters, the whole of it on hover, or a dash.
func Cut(s *string, n int) Cell {
	c := Optional(s, "")
	if runes := []rune(c.Text); len(runes) > n {
		c.Title = c.Text
		c.Text = strings.TrimSpace(string(runes[:n])) + "…"
	}
	return c
}

// Badges is a cell showing each value as a badge, or a dash for none.
func Badges(values ...string) Cell {
	var kept []string
	for _, v := range values {
		if v != "" {
			kept = append(kept, v)
		}
	}
	return Cell{Kind: KindBadges, Badges: kept}
}

// Bool is a cell showing yes or no.
func Bool(on bool) Cell { return Cell{Kind: KindBool, On: on} }

// Number is a cell showing n, set to the end of the cell as figures are.
func Number(n int64) Cell { return Cell{Kind: KindNumber, Text: strconv.FormatInt(n, 10)} }

// Time is a cell showing a moment in UTC, in digits: a month's name would be English in
// every language.
func Time(t time.Time) Cell {
	t = t.UTC()
	return Cell{Kind: KindTime, Time: t.Format(time.RFC3339), When: t.Format("2006-01-02 15:04:05") + " UTC"}
}

// OptionalTime is a time cell, or missing (a key of the language catalogues) for none.
func OptionalTime(t *time.Time, missing string) Cell {
	if t == nil {
		return Cell{Kind: KindText, Missing: missing}
	}
	return Time(*t)
}

// Lasted is a cell showing a length of time as PostgreSQL writes an interval, whole
// seconds: "2 days 03:04:05", or "00:05:12".
func Lasted(d time.Duration) Cell {
	if d < 0 {
		d = 0
	}
	d = d.Truncate(time.Second)
	days := d / (24 * time.Hour)
	d -= days * 24 * time.Hour
	clock := fmt.Sprintf("%02d:%02d:%02d", int(d/time.Hour), int(d%time.Hour/time.Minute), int(d%time.Minute/time.Second))
	switch days {
	case 0:
		return Text(clock)
	case 1:
		return Text("1 day " + clock)
	}
	return Text(fmt.Sprintf("%d days %s", days, clock))
}

// With is c with a second, quieter line under it.
func (c Cell) With(sub string) Cell {
	c.Sub = sub
	return c
}

// Lines is c with a second line counting n, by plural, a key of the language catalogues
// with a form for each count.
func (c Cell) Lines(plural string, n int64) Cell {
	c.Plural, c.Count = plural, n
	return c
}

// Or is c showing missing, a key of the language catalogues, when it is empty.
func (c Cell) Or(missing string) Cell {
	c.Missing = missing
	return c
}

// In is c in tone.
func (c Cell) In(tone string) Cell {
	c.Tone = tone
	return c
}

// Limited is c showing its first n badges, and the rest when the operator asks, as
// Filament's limitList() with expandableLimitedList() does.
func (c Cell) Limited(n int) Cell {
	c.Limit = n
	return c
}

// Head is the badges shown before the operator asks for the rest, Tail, which More counts.
func (c Cell) Head() []string { return c.Badges[:len(c.Badges)-len(c.Tail())] }

func (c Cell) Tail() []string {
	if c.Limit > 0 && len(c.Badges) > c.Limit {
		return c.Badges[c.Limit:]
	}
	return nil
}

func (c Cell) More() int64 { return int64(len(c.Tail())) }

// Translated is c shown by the language catalogues.
func (c Cell) Translated() Cell {
	c.Translate = true
	return c
}

// Hinted is c with hint, a key of the language catalogues, shown on hover.
func (c Cell) Hinted(hint string) Cell {
	c.Hint = hint
	return c
}
