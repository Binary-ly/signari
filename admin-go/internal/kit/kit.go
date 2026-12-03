// Package kit is what the console's screens are built from: a read-only list over a
// core_v1 view, declared the way a Filament resource declares its table, and the menu.
//
// A screen is data: its title, its columns, the role that reads it, what it searches and
// how it is ordered. List.Index does the rest the same way for every screen: it refuses an
// operator without the role, searches, orders, pages by cursor, and works each row out
// into cells. One view, lists/index.html, renders every list. So a list cannot forget
// the role check, escape a search differently or page another way than the others.
//
// Every list reads inside the request's organisation transaction (tenancy.Scope), so
// row-level security, not this code, decides whose rows exist.
package kit

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"go.laravel.com/model"
	"go.laravel.com/web"

	"signari.dev/console/internal/operator"
)

// PageSize is how many rows one page of a list shows.
const PageSize = 25

// Order is a column a list is ordered by.
type Order struct {
	Column string
	Desc   bool
}

// List is a read-only list screen over the rows of one model.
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
	// Search lists the columns the search box looks in; none means the screen has no
	// search box.
	Search []string
	// Order is how the list is ordered: the screen's column first, then what makes the
	// order total, which paging by cursor needs. Sortable is the index in Columns of the
	// column the operator may turn the order around by, or -1 for none; turning it turns
	// every column of Order, so the order stays one direction.
	Order    []Order
	Sortable int
	// Narrow, when set, narrows the rows further than the organisation does.
	Narrow func(*web.Request, *model.Builder[T]) *model.Builder[T]
	// Empty and EmptyDetail are what an empty list says.
	Empty, EmptyDetail string
}

// Page is what lists/index.html renders.
type Page struct {
	Key        string
	Title      string
	Columns    []Column
	Rows       [][]Cell
	Searchable bool
	Search     string
	// Keep is what a search carries over from the request: the order and the columns.
	Keep []Param
	// Every is set when the hidden columns are shown; Toggle is the address that shows
	// or hides them, empty when the screen hides none.
	Every    bool
	Toggle   string
	Next     string
	Previous string
	Empty    string
	Detail   string
}

// Screen names the screen for the menu.
func (p Page) Screen() string { return p.Key }

// Param is one query parameter.
type Param struct{ Name, Value string }

// Column is one heading. Sort is set on the column the operator may sort by.
type Column struct {
	Label string
	Sort  *Sort
}

// Sort is the sortable column's state: which way it is ordered now, and the address
// that turns it around.
type Sort struct {
	Ascending bool
	Toggle    string
}

// Path is the screen's address.
func (l List[T]) Path() string { return "/" + l.Key }

// Index lists the rows the operator's organisation holds.
func (l List[T]) Index(r *web.Request) *web.Response {
	if !operator.May(r.Context(), l.Scope) {
		return web.Abort(403)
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
	if l.Narrow != nil {
		q = l.Narrow(r, q)
	}
	orders := append([]Order(nil), l.Order...)
	if direction := query.Get("direction"); l.Sortable >= 0 && (direction == "asc" || direction == "desc") && (direction == "desc") != orders[0].Desc {
		for i := range orders {
			orders[i].Desc = !orders[i].Desc
		}
	}
	for _, o := range orders {
		if o.Desc {
			q = q.OrderByDesc(o.Column)
		} else {
			q = q.OrderBy(o.Column)
		}
	}

	rows, err := q.CursorPaginate(r.Context(), r.Page(PageSize))
	if err != nil {
		return web.Fail(err)
	}
	rows = rows.WithQueryString()
	page := Page{
		Key:        l.Key,
		Title:      l.Title,
		Searchable: len(l.Search) > 0,
		Search:     search,
		Every:      every,
		Empty:      l.Empty,
		Detail:     l.EmptyDetail,
	}
	for _, name := range []string{"direction", "columns"} {
		if value := query.Get(name); value != "" {
			page.Keep = append(page.Keep, Param{name, value})
		}
	}
	shown := len(l.Columns)
	if l.Hidden > 0 {
		if every {
			page.Toggle = l.link(query, "columns", "", true)
		} else {
			page.Toggle = l.link(query, "columns", "all", true)
			shown -= l.Hidden
		}
	}
	for i, label := range l.Columns[:shown] {
		column := Column{Label: label}
		if i == l.Sortable {
			turn := "desc"
			if orders[0].Desc {
				turn = "asc"
			}
			column.Sort = &Sort{Ascending: !orders[0].Desc, Toggle: l.link(query, "direction", turn, false)}
		}
		page.Columns = append(page.Columns, column)
	}
	for _, row := range rows.Items() {
		page.Rows = append(page.Rows, l.Cells(row)[:shown])
	}
	if rows.HasMorePages() {
		page.Next = Relative(rows.NextPageURL())
	}
	if !rows.OnFirstPage() {
		page.Previous = Relative(rows.PreviousPageURL())
	}

	return web.View("lists.index", page)
}

// link is this screen's address with what the request asked for, and key set to value,
// or taken away for an empty value. A new order starts again from the first page; showing
// or hiding columns keeps the page.
func (l List[T]) link(query url.Values, key, value string, keepPage bool) string {
	v := url.Values{}
	for k, values := range query {
		v[k] = append([]string(nil), values...)
	}
	if !keepPage {
		v.Del("cursor")
	}
	if value == "" {
		v.Del(key)
	} else {
		v.Set(key, value)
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
	return keys
}

// Blank is what the screen says when it has no rows: a heading, and a detail or nothing.
func (l List[T]) Blank() (heading, detail string) { return l.Empty, l.EmptyDetail }

// Check reports a declaration that cannot work: a row worked out into more or fewer cells
// than there are columns, a sortable or hidden column that is not there, or no order.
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
)

// Cell is one table cell.
type Cell struct {
	Kind string
	// Text is shown as it is; Title, when set, is the whole of a Text cut short.
	Text, Title string
	// Sub is a second, quieter line under the cell.
	Sub    string
	Badges []string
	On     bool
	// Time and When are a time cell's moment, as the attribute and as shown.
	Time, When string
	// Missing, a key of the language catalogues, is shown for an empty cell; empty, a
	// dash is.
	Missing string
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

// With is c with a second, quieter line under it.
func (c Cell) With(sub string) Cell {
	c.Sub = sub
	return c
}
