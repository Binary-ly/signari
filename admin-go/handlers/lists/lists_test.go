package lists_test

import (
	"slices"
	"testing"

	"signari.dev/console/handlers/lists"
	"signari.dev/console/internal/kit"
)

func TestEveryScreenIsDeclaredSoThatItWorks(t *testing.T) {
	for _, screen := range lists.All {
		if err := screen.Check(); err != nil {
			t.Error(err)
		}
	}
}

// declared is what a screen takes from its PHP resource.
type declared struct {
	Scope    string
	Columns  []string
	Hidden   int
	Search   []string
	Sortable int
	First    kit.Order
}

func of[T any](l kit.List[T]) declared {
	return declared{l.Scope, l.Columns, l.Hidden, l.Search, l.Sortable, l.Order[0]}
}

// Each screen is the PHP console's resource of the same name, as its table() and
// $readScope declare it in admin/app/Filament/Resources: the role, the columns' labels in
// order (those toggled off by default last, and hidden), the searchable columns, the
// sortable one, and the default sort.
func TestEachScreenIsThePHPScreen(t *testing.T) {
	for name, c := range map[string]struct{ got, php declared }{
		"AuditEventResource": {of(lists.AuditEvents), declared{
			"audit:read", []string{"When", "What", "About", "Client", "Request"}, 1, nil, -1, kit.Order{Column: "id", Desc: true}}},
		"SessionResource": {of(lists.Sessions), declared{
			"users:read", []string{"Person", "Signed in", "How", "Ends", "Live", "Browser"}, 1, nil, 1, kit.Order{Column: "auth_time", Desc: true}}},
		"DirectoryResource": {of(lists.Directories), declared{
			"config:read", []string{"Directory", "Kind", "Enabled", "Dry run", "Last sync", "Last error"}, 0, []string{"slug", "display_name"}, -1, kit.Order{Column: "slug"}}},
		"ScimSourceResource": {of(lists.ScimSources), declared{
			"config:read", []string{"Source", "Enabled", "When it deletes somebody", "Last heard from"}, 0, []string{"slug", "display_name"}, -1, kit.Order{Column: "slug"}}},
		"AttributeResource": {of(lists.Attributes), declared{
			"config:read", []string{"Attribute", "Shown as", "Type", "Personal", "They may change it", "Required"}, 0, []string{"name"}, 0, kit.Order{Column: "name"}}},
		"ClaimMapperResource": {of(lists.ClaimMappers), declared{
			"config:read", []string{"Claim", "From", "Attribute", "Goes into", "Needs scope", "Client"}, 0, []string{"claim_name"}, 0, kit.Order{Column: "claim_name"}}},
		"ScopeResource": {of(lists.Scopes), declared{
			"config:read", []string{"Scope", "Shown as", "Description", "Advertised"}, 0, []string{"name"}, 0, kit.Order{Column: "name"}}},
	} {
		got, php := c.got, c.php
		if got.Scope != php.Scope || !slices.Equal(got.Columns, php.Columns) || got.Hidden != php.Hidden ||
			!slices.Equal(got.Search, php.Search) || got.Sortable != php.Sortable || got.First != php.First {
			t.Errorf("%s:\n got %+v\nPHP %+v", name, got, php)
		}
	}
}

// The menu offers every screen there is a route for, and nothing else.
func TestTheMenuIsTheScreens(t *testing.T) {
	var routed, offered []string
	for _, screen := range lists.All {
		routed = append(routed, screen.Path())
	}
	routed = append(routed, "/users")
	for _, g := range lists.Menu {
		for _, item := range g.Items {
			offered = append(offered, "/"+item.Key)
		}
	}
	slices.Sort(routed)
	slices.Sort(offered)
	if !slices.Equal(routed, offered) {
		t.Errorf("the routes are %v, the menu offers %v", routed, offered)
	}
}
