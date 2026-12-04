package lists_test

import (
	"maps"
	"slices"
	"testing"

	"signari.dev/console/handlers/lists"
	"signari.dev/console/handlers/pages"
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
		// Username is searched as well as the address, on purpose: somebody with no address
		// is found by nothing else. The PHP screen searched the address alone. Created, the
		// default sort, is toggled off by default.
		"EngineUserResource": {of(lists.Users), declared{
			"users:read", []string{"Email", "Status", "Passkeys", "TOTP", "Hash current", "Migration", "Created"}, 2,
			[]string{"email", "username"}, -1, kit.Order{Column: "created_at", Desc: true}, []int{0, 1, 2, 6},
			[]string{"status=status", "needs_rehash", "passwordless_ready"}}},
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
		// defaultSort('created_at', 'desc'), a column the table does not show.
		"EngineClientResource": {of(lists.Clients), declared{
			"clients:read", []string{"Client id", "Client type", "Enabled", "PKCE", "Redirect URIs", "Logout", "Alg", "AT TTL"}, 2,
			[]string{"client_id"}, -1, kit.Order{Column: "created_at", Desc: true}, []int{0},
			[]string{"client_type=client_type", "disabled", "no_pkce", "no_logout"}}},
	} {
		got, php := c.got, c.php
		if got.Scope != php.Scope || !slices.Equal(got.Columns, php.Columns) || got.Hidden != php.Hidden ||
			!slices.Equal(got.Search, php.Search) || got.Sortable != php.Sortable || got.First != php.First ||
			!slices.Equal(got.Sortables, php.Sortables) || !slices.Equal(got.Filters, php.Filters) {
			t.Errorf("%s:\n got %+v\nPHP %+v", name, got, php)
		}
	}
	if want := 20; len(lists.All) != want {
		t.Errorf("%d list screens, want %d: each needs its row above", len(lists.All), want)
	}
}

// The menu offers every screen there is a route for, the lists and the two pages that are
// not lists, and nothing else.
func TestTheMenuIsTheScreens(t *testing.T) {
	var routed, offered []string
	for _, screen := range lists.All {
		routed = append(routed, screen.Path())
	}
	routed = append(routed, "/", "/"+pages.BrandKey, "/"+pages.JourneysKey)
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
// the order they were registered: the pages before the resources (registerNavigationItems,
// pages first), each kind in the order discovered, which is their files' or folders'
// names; the groups in the order their first entry comes.
func TestTheMenuIsInThePHPConsolesOrder(t *testing.T) {
	want := [][]string{
		{"", "Dashboard", "Logout delivery", "Users", "Clients"},
		{"Configuration", "Brand", "Sign-in journeys", "Access policy", "Admin tokens", "Attributes", "Authorization model", "Claim mappers",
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

// Clients' actions are EngineClientsTable's, for an operator who may write clients:
// createClientAction(), "New client", a header action asking for the client id (required),
// a name, whether it is public (a toggle), the redirect URIs one per line (required, three
// rows) and an existing secret (a password, not required), each with its helper text, and
// refused as "Client not created"; toggleEnabledAction() as two, Disable on an enabled
// client in red and Enable on a disabled one in green, each confirmed under a heading that
// names the client and its own description; and rotateSecretAction(), orange, on a
// confidential client only, refused as "Nothing was rotated".
func TestClientsActionsAreThePHPOnes(t *testing.T) {
	if len(lists.Clients.Header) != 1 {
		t.Fatalf("Clients has %d header actions, want New client alone", len(lists.Clients.Header))
	}
	h := lists.Clients.Header[0]
	if h.Key != "create" || h.Label != "New client" || h.Done != "Client created" || h.NotDone != "Client not created" || h.Scope != "clients:write" {
		t.Errorf("New client is %q %q %q %q %q", h.Key, h.Label, h.Done, h.NotDone, h.Scope)
	}
	want := []kit.Field{
		{Name: "client_id", Label: "Client id", Type: kit.FieldText,
			Help: "What the application sends as client_id. Settable verbatim, so an imported app keeps its own."},
		{Name: "display_name", Label: "Display name", Type: kit.FieldText, Optional: true},
		{Name: "public", Label: "Public client (mobile or SPA)", Type: kit.FieldToggle,
			Help: "Public clients authenticate with PKCE and get no secret: a secret in a distributable binary is not a secret."},
		{Name: "redirect_uris", Label: "Redirect URIs (one per line)", Type: kit.FieldTextarea, Rows: 3,
			Help: "Matched EXACTLY. No wildcards, no trailing-slash tolerance."},
		{Name: "secret", Label: "Existing secret (optional)", Type: kit.FieldPassword, Optional: true,
			Help: "Only when migrating an app that already has one. Leave blank to generate."},
	}
	if !slices.Equal(h.Fields, want) {
		t.Errorf("New client asks for\n %+v\nwant\n %+v", h.Fields, want)
	}

	type shown struct{ key, label, done, notDone, color, heading, description string }
	rows := []shown{
		{"disable", "Disable", "Client disabled", "", kit.ColorDanger, "Disable :client",
			"Every authorization and token request from this client starts failing on the next request. Sessions already issued are not revoked."},
		{"enable", "Enable", "Client enabled", "", kit.ColorSuccess, "Enable :client",
			"This client can request authorization and tokens again from the next request."},
		{"rotate-secret", "Rotate secret", "Secret rotated", "Nothing was rotated", kit.ColorWarning, "Rotate the secret for :client",
			"The current secret stops working IMMEDIATELY. Any deployment still using it will fail to get tokens until it is updated."},
	}
	if len(lists.Clients.Actions) != len(rows) {
		t.Fatalf("Clients has %d row actions, want %d", len(lists.Clients.Actions), len(rows))
	}
	for i, a := range lists.Clients.Actions {
		got := shown{a.Key, a.Label, a.Done, a.NotDone, a.Color, a.Heading, a.Description}
		if got != rows[i] || a.Subject != "client" || a.Scope != "clients:write" || len(a.Fields) != 0 || a.When == nil {
			t.Errorf("action %d is %+v, naming %q, for %q, fields %v; want %+v, naming client, for clients:write, confirmed",
				i, got, a.Subject, a.Scope, a.Fields, rows[i])
		}
	}
	on, off := models.Client{Enabled: true, ClientType: "confidential"}, models.Client{Enabled: false, ClientType: "public"}
	for _, c := range []struct {
		action  int
		row     models.Client
		applies bool
	}{
		{0, on, true}, {0, off, false}, {1, on, false}, {1, off, true}, {2, on, true}, {2, off, false},
	} {
		if got := lists.Clients.Actions[c.action].When(c.row); got != c.applies {
			t.Errorf("%s applies to %+v: %v, want %v", lists.Clients.Actions[c.action].Key, c.row, got, c.applies)
		}
	}
	if id := lists.Clients.ID(models.Client{ID: "web-app"}); id != "web-app" {
		t.Errorf("a client is addressed by %q, want its client_id", id)
	}
	keys := lists.Clients.Keys()
	for _, k := range []string{"Client not created", "Nothing was rotated", "Disable :client", "Rotate the secret for :client",
		"This client can request authorization and tokens again from the next request.", "Existing secret (optional)",
		"Engine config version is now :version.", "confidential", "public"} {
		if !slices.Contains(keys, k) {
			t.Errorf("%q is not among the screen's keys, so no test holds its translation", k)
		}
	}
}

// A public client with PKCE off has no client authentication at all, so the PHP screen
// colours its PKCE cell red and says why; the database has refused such a client since
// 0137_public_client_pkce, so no list test can plant one, and the cells are read here.
func TestAClientAnyoneCanRedeemACodeForIsShownSo(t *testing.T) {
	logout := "https://rp.test/logout"
	for _, c := range []struct {
		client               models.Client
		pkceTone, pkceHint   string
		enabledHint, outHint string
		kindTone, kind, ttl  string
	}{
		{models.Client{ID: "spa", ClientType: "public", Enabled: true, RequirePKCE: false, AccessTokenTTL: 300},
			kit.ToneBad, "Public client with PKCE off: anyone holding the client_id can redeem a code", "Enabled",
			"No back-channel logout endpoint: this client cannot be told its user signed out", kit.ToneInfo, "public", "300s"},
		{models.Client{ID: "web", ClientType: "confidential", Enabled: false, RequirePKCE: false, LogoutURI: &logout, AccessTokenTTL: 60},
			"", "", "Disabled -- rejected on the next request, not the next cache refresh", "", kit.ToneOK, "confidential", "60s"},
		// A public client with PKCE on proves the code reached the application that asked.
		{models.Client{ID: "app", ClientType: "public", Enabled: true, RequirePKCE: true, AccessTokenTTL: 300},
			"", "", "Enabled", "No back-channel logout endpoint: this client cannot be told its user signed out", kit.ToneInfo, "public", "300s"},
	} {
		cells := lists.Clients.Cells(c.client)
		if len(cells) != len(lists.Clients.Columns) {
			t.Fatalf("%d cells for %d columns", len(cells), len(lists.Clients.Columns))
		}
		if cells[3].Tone != c.pkceTone || cells[3].Hint != c.pkceHint {
			t.Errorf("%s: PKCE is %q %q, want %q %q", c.client.ID, cells[3].Tone, cells[3].Hint, c.pkceTone, c.pkceHint)
		}
		if cells[2].Hint != c.enabledHint || cells[2].On != c.client.Enabled {
			t.Errorf("%s: Enabled is %v %q", c.client.ID, cells[2].On, cells[2].Hint)
		}
		if cells[5].Hint != c.outHint || cells[5].On != (c.outHint == "") {
			t.Errorf("%s: Logout is %v %q", c.client.ID, cells[5].On, cells[5].Hint)
		}
		if cells[1].Tone != c.kindTone || !slices.Equal(cells[1].Badges, []string{c.kind}) || !cells[1].Translate {
			t.Errorf("%s: the type is %+v", c.client.ID, cells[1])
		}
		if cells[7].Text != c.ttl {
			t.Errorf("%s: AT TTL is %q, want %q", c.client.ID, cells[7].Text, c.ttl)
		}
	}
	empty := ""
	if (models.Client{LogoutURI: &empty}).CanReceiveLogout() {
		t.Error("an empty logout endpoint can be told of a sign-out")
	}
}
