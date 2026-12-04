package lists_test

import (
	"maps"
	"slices"
	"testing"

	"signari.dev/console/handlers/lists"
	"signari.dev/console/internal/kit"
	"signari.dev/console/models"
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
	// Sortables are the indexes of every column the operator may order by.
	Sortables []int
	// Filters are the filters' keys, a choice's column after it.
	Filters []string
}

func of[T any](l kit.List[T]) declared {
	sortables := slices.Sorted(maps.Keys(l.Sorts))
	if l.Sortable >= 0 {
		sortables = slices.Sorted(slices.Values(append(sortables, l.Sortable)))
	}
	var filters []string
	for _, f := range l.Filters {
		if f.When != nil {
			filters = append(filters, f.Key)
		} else {
			filters = append(filters, f.Key+"="+f.Column)
		}
	}
	return declared{l.Scope, l.Columns, l.Hidden, l.Search, l.Sortable, l.Order[0], sortables, filters}
}

// Each screen is the PHP console's resource of the same name, as its table() and
// $readScope or canViewAny() declare it in admin/app/Filament/Resources: the role, the
// columns' labels in order (those toggled off by default last, and hidden), the
// searchable columns, the column the default sort is on when it is shown, the default
// sort, every sortable column, and the filters.
func TestEachScreenIsThePHPScreen(t *testing.T) {
	for name, c := range map[string]struct{ got, php declared }{
		"AuditEventResource": {of(lists.AuditEvents), declared{
			"audit:read", []string{"When", "What", "About", "Client", "Request"}, 1, nil, -1, kit.Order{Column: "id", Desc: true}, nil, nil}},
		"SessionResource": {of(lists.Sessions), declared{
			"users:read", []string{"Person", "Signed in", "How", "Ends", "Live", "Browser"}, 1, nil, 1, kit.Order{Column: "auth_time", Desc: true}, []int{1}, nil}},
		"DirectoryResource": {of(lists.Directories), declared{
			"config:read", []string{"Directory", "Kind", "Enabled", "Dry run", "Last sync", "Last error"}, 0, []string{"slug", "display_name"}, -1, kit.Order{Column: "slug"}, nil, nil}},
		"ScimSourceResource": {of(lists.ScimSources), declared{
			"config:read", []string{"Source", "Enabled", "When it deletes somebody", "Last heard from"}, 0, []string{"slug", "display_name"}, -1, kit.Order{Column: "slug"}, nil, nil}},
		"AttributeResource": {of(lists.Attributes), declared{
			"config:read", []string{"Attribute", "Shown as", "Type", "Personal", "They may change it", "Required"}, 0, []string{"name"}, 0, kit.Order{Column: "name"}, []int{0}, nil}},
		"ClaimMapperResource": {of(lists.ClaimMappers), declared{
			"config:read", []string{"Claim", "From", "Attribute", "Goes into", "Needs scope", "Client"}, 0, []string{"claim_name"}, 0, kit.Order{Column: "claim_name"}, []int{0}, nil}},
		"GroupResource": {of(lists.Groups), declared{
			"groups:read", []string{"Group", "Members", "OIDC clients", "SAML providers", "Description", "Created"}, 1, []string{"name", "display_name"}, 1,
			kit.Order{Column: "member_count", Desc: true}, []int{0, 1, 5}, nil}},
		"OrgMessageResource": {of(lists.OrgMessages), declared{
			"config:read", []string{"Language", "Message", "Says"}, 0, []string{"key", "body"}, 1, kit.Order{Column: "key"}, []int{0, 1}, nil}},
		"ScopeResource": {of(lists.Scopes), declared{
			"config:read", []string{"Scope", "Shown as", "Description", "Advertised"}, 0, []string{"name"}, 0, kit.Order{Column: "name"}, []int{0}, nil}},
		// No defaultSort: Filament orders by the key, which is the organisation.
		"AccessPolicyResource": {of(lists.AccessPolicies), declared{
			"config:read", []string{"Applied", "Default", "Policy"}, 0, nil, -1, kit.Order{Column: "org_id"}, []int{0}, nil}},
		"AdminTokenResource": {of(lists.AdminTokens), declared{
			"tokens:read", []string{"State", "Name", "Scopes", "Last used", "Expires", "Created"}, 1, []string{"name"}, -1,
			kit.Order{Column: "created_at", Desc: true}, []int{0, 1, 3, 4, 5}, []string{"state=state"}}},
		"AuthorizationModelResource": {of(lists.AuthorizationModels), declared{
			"config:read", []string{"Set", "Model"}, 0, nil, -1, kit.Order{Column: "org_id"}, []int{0}, nil}},
		"IdentityProviderResource": {of(lists.IdentityProviders), declared{
			"config:read", []string{"State", "Provider", "Kind", "Sign-up", "Linking", "Trusts email", "Issuer"}, 1, []string{"display_name", "slug"}, 0,
			kit.Order{Column: "config_state"}, []int{0, 1, 2}, nil}},
		"LogoutDeliveryResource": {of(lists.LogoutDeliveries), declared{
			"config:read", []string{"Status", "Relying party", "Wrong for", "Tries", "Last error", "Endpoint", "Queued", "Delivered"}, 3, []string{"client_id"}, -1,
			kit.Order{Column: "queued_at", Desc: true}, []int{0, 1, 6, 7}, []string{"status=status", "unreachable"}}},
		"RadiusClientResource": {of(lists.RadiusClients), declared{
			"config:read", []string{"State", "Device", "Source range", "Created"}, 1, []string{"name"}, 0, kit.Order{Column: "config_state"}, []int{0, 1, 3}, nil}},
		"RelationResource": {of(lists.Relations), declared{
			"relations:read", []string{"Subject", "Relation", "Object", "Granted", "Expires"}, 0, []string{"subject_id", "relation", "object_id"}, -1,
			kit.Order{Column: "id", Desc: true}, []int{3, 4}, nil}},
		"SamlProviderResource": {of(lists.SamlProviders), declared{
			"config:read", []string{"State", "Service provider", "NameID", "Signed requests", "Encrypted", "Single logout", "Created"}, 1, []string{"display_name", "entity_id"}, 0,
			kit.Order{Column: "config_state"}, []int{0, 1, 6}, []string{"state=config_state"}}},
		"ScimTargetResource": {of(lists.ScimTargets), declared{
			"config:read", []string{"State", "Target", "Users", "Still active", "On deactivate", "Last sync"}, 0, []string{"display_name", "slug", "base_url"}, 0,
			kit.Order{Column: "config_state"}, []int{0, 1, 2}, nil}},
	} {
		got, php := c.got, c.php
		if got.Scope != php.Scope || !slices.Equal(got.Columns, php.Columns) || got.Hidden != php.Hidden ||
			!slices.Equal(got.Search, php.Search) || got.Sortable != php.Sortable || got.First != php.First ||
			!slices.Equal(got.Sortables, php.Sortables) || !slices.Equal(got.Filters, php.Filters) {
			t.Errorf("%s:\n got %+v\nPHP %+v", name, got, php)
		}
	}
	if want := 18; len(lists.All) != want {
		t.Errorf("%d list screens, want %d: each needs its row above", len(lists.All), want)
	}
}

// The menu offers every screen there is a route for, and nothing else.
func TestTheMenuIsTheScreens(t *testing.T) {
	var routed, offered []string
	for _, screen := range lists.All {
		routed = append(routed, screen.Path())
	}
	routed = append(routed, "/users", "/")
	for _, g := range lists.Menu {
		for _, item := range g.Items {
			href := item.Href
			if href == "" {
				href = "/" + item.Key
			}
			offered = append(offered, href)
		}
	}
	slices.Sort(routed)
	slices.Sort(offered)
	if !slices.Equal(routed, offered) {
		t.Errorf("the routes are %v, the menu offers %v", routed, offered)
	}
}

// The menu is in the PHP console's order, as Filament's NavigationManager sorts it (read
// in admin/vendor/filament/filament/src/Navigation/NavigationManager.php): ungrouped first,
// each group by its entries' navigation sort, an entry with none counting as -1, then in
// the order the resources were discovered, which is their folders' names; the groups in
// the order their first entry comes. The screens not ported yet are left out.
func TestTheMenuIsInThePHPConsolesOrder(t *testing.T) {
	want := [][]string{
		{"", "Dashboard", "Logout delivery", "Users"},
		{"Configuration", "Access policy", "Admin tokens", "Attributes", "Authorization model", "Claim mappers",
			"Directories", "Groups", "Sign-in providers", "Messages", "RADIUS clients", "Relations", "SAML providers", "Inbound SCIM",
			"Provisioning", "Scopes"},
		{"Activity", "Audit trail", "Sessions"},
	}
	var got [][]string
	for _, g := range lists.Menu {
		labels := []string{g.Label}
		for _, item := range g.Items {
			labels = append(labels, item.Label)
		}
		got = append(got, labels)
	}
	if !slices.EqualFunc(got, want, slices.Equal[[]string]) {
		t.Errorf("the menu is\n %q\nwant\n %q", got, want)
	}
}

// Sessions' one action is SessionResource's endAction(): "End session", on a live session
// only, for an operator SignariSignIn::may('users:write'), saying "Session ended".
func TestEndSessionIsThePHPAction(t *testing.T) {
	if len(lists.Sessions.Actions) != 1 {
		t.Fatalf("Sessions has %d actions, want End session alone", len(lists.Sessions.Actions))
	}
	a := lists.Sessions.Actions[0]
	if a.Key != "end" || a.Label != "End session" || a.Done != "Session ended" || a.Scope != "users:write" {
		t.Errorf("End session is %q %q %q %q", a.Key, a.Label, a.Done, a.Scope)
	}
	// ->color('danger')->requiresConfirmation(): red, and a question, no fields.
	if a.Color != kit.ColorDanger || len(a.Fields) != 0 {
		t.Errorf("End session is %q with fields %v, want red and a question", a.Color, a.Fields)
	}
	if a.When == nil || !a.When(models.Session{IsLive: true}) || a.When(models.Session{IsLive: false}) {
		t.Error("End session is not offered on a live session alone")
	}
	if id := lists.Sessions.ID(models.Session{ID: "s-1"}); id != "s-1" {
		t.Errorf("a session is addressed by %q, want its sid", id)
	}
}

// Groups' two actions are GroupsTable's memberAction('addMember', true) and
// memberAction('removeMember', false): for an operator SignariSignIn::may('groups:write'),
// on every group, in the primary colour, each asking for a required email address and
// saying "Member added" or "Member removed".
func TestGroupsMemberActionsAreThePHPOnes(t *testing.T) {
	want := []struct{ key, label, done string }{
		{"add-member", "Add a member", "Member added"},
		{"remove-member", "Remove a member", "Member removed"},
	}
	if len(lists.Groups.Actions) != len(want) {
		t.Fatalf("Groups has %d actions, want %d", len(lists.Groups.Actions), len(want))
	}
	for i, a := range lists.Groups.Actions {
		w := want[i]
		if a.Key != w.key || a.Label != w.label || a.Done != w.done || a.Scope != "groups:write" || a.Color != "" || a.When != nil {
			t.Errorf("action %d is %q %q %q %q, colour %q, conditional %v; want %+v for groups:write on every group",
				i, a.Key, a.Label, a.Done, a.Scope, a.Color, a.When != nil, w)
		}
		if !slices.Equal(a.Fields, []kit.Field{{Name: "email", Label: "Email", Type: kit.FieldEmail}}) {
			t.Errorf("%s asks for %+v, want an email address", a.Key, a.Fields)
		}
	}
	if id := lists.Groups.ID(models.Group{ID: "g-1"}); id != "g-1" {
		t.Errorf("a group is addressed by %q, want its id", id)
	}
	// The modal's field is translated with the rest of the screen.
	if !slices.Contains(lists.Groups.Keys(), "Email") {
		t.Error("the field's label is not among the screen's keys, so no test holds its translation")
	}
}

// Messages' two actions are OrgMessagesTable's: rewordAction(), a header action asking for
// the language (en until changed), the message's key and what it says (at most 2,000
// characters), each with its helper text; and removeAction(), "Use the catalogue's", gray,
// confirmed, on every row. Both for an operator SignariSignIn::may('organizations:write').
func TestMessagesActionsAreThePHPOnes(t *testing.T) {
	if len(lists.OrgMessages.Header) != 1 {
		t.Fatalf("Messages has %d header actions, want Reword a message alone", len(lists.OrgMessages.Header))
	}
	h := lists.OrgMessages.Header[0]
	if h.Key != "reword" || h.Label != "Reword a message" || h.Done != "Message reworded" || h.Scope != "organizations:write" {
		t.Errorf("Reword a message is %q %q %q %q", h.Key, h.Label, h.Done, h.Scope)
	}
	want := []kit.Field{
		{Name: "locale", Label: "Language", Type: kit.FieldText, Default: "en", Help: "A language this deployment renders, such as en or ar."},
		{Name: "key", Label: "Message", Type: kit.FieldText, Help: "Its key: `signari i18n keys` prints every one."},
		{Name: "text", Label: "Says", Type: kit.FieldTextarea, Max: 2000, Help: "Plain text. Markup is shown as text."},
	}
	if !slices.Equal(h.Fields, want) {
		t.Errorf("Reword a message asks for\n %+v\nwant\n %+v", h.Fields, want)
	}

	if len(lists.OrgMessages.Actions) != 1 {
		t.Fatalf("Messages has %d row actions, want Use the catalogue's alone", len(lists.OrgMessages.Actions))
	}
	a := lists.OrgMessages.Actions[0]
	if a.Key != "remove" || a.Label != "Use the catalogue's" || a.Done != "Message restored" || a.Scope != "organizations:write" ||
		a.Color != kit.ColorGray || len(a.Fields) != 0 || a.When != nil {
		t.Errorf("Use the catalogue's is %q %q %q %q, colour %q, fields %v, conditional %v", a.Key, a.Label, a.Done, a.Scope,
			a.Color, a.Fields, a.When != nil)
	}
	if id := lists.OrgMessages.ID(models.OrgMessage{ID: "ar/common.continue"}); id != "ar/common.continue" {
		t.Errorf("a message is addressed by %q, want its language and key", id)
	}
	keys := lists.OrgMessages.Keys()
	for _, k := range []string{"Reword a message", "Message reworded", "Use the catalogue's", "Message restored", "Language", "Says",
		"Plain text. Markup is shown as text.", "Its key: `signari i18n keys` prints every one."} {
		if !slices.Contains(keys, k) {
			t.Errorf("%q is not among the screen's keys, so no test holds its translation", k)
		}
	}
}
