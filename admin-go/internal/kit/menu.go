package kit

import (
	"context"
	"html/template"
	"net/url"

	"signari.dev/console/internal/operator"
)

// Relative keeps a link on this console. The paginator writes an absolute URL from the
// request's Host header, which the console's own links have no need to trust.
func Relative(link string) string {
	u, err := url.Parse(link)
	if err != nil {
		return ""
	}
	return u.RequestURI()
}

// Item is one entry of the menu: a screen and the role that reads it. An entry with no
// role is every signed-in operator's, as the dashboard is.
type Item struct {
	Key, Label, Scope string
	// Href is the screen's address, when it is not /<Key>.
	Href string
	// Count, when set, counts what needs the operator's attention on the screen, such as
	// deliveries that gave up, shown beside its entry when there is any. It reads in the
	// request's organisation transaction, as the screen does.
	Count func(context.Context) (int, error)
	// Tone colours the count: ToneBad for something that has failed, ToneWarn for a
	// configuration that will. None is ToneBad.
	Tone string
}

// Group is a heading of the menu and its entries. A Group with no Label has no heading.
type Group struct {
	Label string
	Items []Item
}

// Shown is a menu group as one operator sees it.
type Shown struct {
	Label string
	Items []ShownItem
}

// ShownItem is a menu entry as shown.
type ShownItem struct {
	Href, Label, Tone string
	Current           bool
	Count             int
}

// Visible is the menu as the operator on ctx sees it: only the entries their roles read,
// the current one marked, each count read, and no group with nothing left in it.
func Visible(ctx context.Context, menu []Group, current string) []Shown {
	var shown []Shown
	for _, g := range menu {
		s := Shown{Label: g.Label}
		for _, item := range g.Items {
			if item.Scope != "" && !operator.May(ctx, item.Scope) {
				continue
			}
			entry := ShownItem{Href: item.Href, Label: item.Label, Tone: item.Tone, Current: item.Key == current}
			if entry.Href == "" {
				entry.Href = "/" + item.Key
			}
			if entry.Tone == "" {
				entry.Tone = ToneBad
			}
			if item.Count != nil {
				// A count that cannot be read is left off: the menu is no place to fail
				// the page, and the screen itself says what is wrong.
				if n, err := item.Count(ctx); err == nil {
					entry.Count = n
				}
			}
			s.Items = append(s.Items, entry)
		}
		if len(s.Items) > 0 {
			shown = append(shown, s)
		}
	}
	return shown
}

// Funcs are the views' functions for the menu: menu takes the current screen's key and
// returns the menu as the operator sees it.
func Funcs(ctx context.Context, menu []Group) template.FuncMap {
	return template.FuncMap{
		"menu": func(current string) []Shown { return Visible(ctx, menu, current) },
	}
}

// MenuKeys lists every key of the language catalogues the menu shows.
func MenuKeys(menu []Group) []string {
	var keys []string
	for _, g := range menu {
		if g.Label != "" {
			keys = append(keys, g.Label)
		}
		for _, item := range g.Items {
			keys = append(keys, item.Label)
		}
	}
	return keys
}
