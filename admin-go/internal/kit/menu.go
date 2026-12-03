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

// Item is one entry of the menu: a screen and the role that reads it.
type Item struct {
	Key, Label, Scope string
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
	Href, Label string
	Current     bool
}

// Visible is the menu as the operator on ctx sees it: only the entries their roles read,
// the current one marked, and no group with nothing left in it.
func Visible(ctx context.Context, menu []Group, current string) []Shown {
	var shown []Shown
	for _, g := range menu {
		s := Shown{Label: g.Label}
		for _, item := range g.Items {
			if operator.May(ctx, item.Scope) {
				s.Items = append(s.Items, ShownItem{Href: "/" + item.Key, Label: item.Label, Current: item.Key == current})
			}
		}
		if len(s.Items) > 0 {
			shown = append(shown, s)
		}
	}
	return shown
}

// First is the address of the first screen the operator on ctx may use, or empty.
func First(ctx context.Context, menu []Group) string {
	if shown := Visible(ctx, menu, ""); len(shown) > 0 {
		return shown[0].Items[0].Href
	}
	return ""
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
