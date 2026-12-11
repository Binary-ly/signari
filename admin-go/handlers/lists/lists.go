// Package lists declares the console's list screens, ported from the PHP console's
// Filament resources one for one: the same columns, labels, hints, search, filters,
// order, empty states, role and record actions. internal/kit does the rest the same way
// for each.
//
// The actions here write through the Admin API: Users' "New user", "Deactivate",
// "Approve", "Reactivate", "Set password", "Remove a sign-in method", "Email a passkey
// link" and "Erase", and its "Export their data", which reads; Clients' "New client",
// "Disable", "Enable" and "Rotate secret"; Sessions' "End session"; Groups' "Add a member"
// and "Remove a member"; and Messages' "Reword a message" and "Use the catalogue's".
//
// An action is offered only to an operator whose roles let the engine make it; the PHP
// console showed Users' and Clients' to every reader, and the engine refused them. A client's secret
// is shown on the page that answers its action, never flashed through the session, and it
// is selected with a click rather than copied by a button, as the console runs no script.
//
// Two more differences from the PHP console, on purpose. A user manager delegated over groups
// sees only those groups' members' sessions, as they see only those members on the Users
// screen, and so can end only theirs; the PHP screen showed them the whole organisation's,
// and the engine refused the rest. And a member is found by their address whatever its
// case, as the engine keeps addresses unique; the PHP console matched the case exactly,
// and said nobody had an address typed in other capitals.
package lists

import (
	"context"
	"errors"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"signari.dev/console/handlers/home"
	"signari.dev/console/handlers/pages"
	"signari.dev/console/handlers/users"
	"signari.dev/console/internal/engine"
	"signari.dev/console/internal/kit"
	"signari.dev/console/internal/operator"
	"signari.dev/console/models"
)

// The roles that read these screens, as the PHP console's ReadOnlyResource and
// GroupResource name them, and those that write, as their actions ask SignariSignIn::may.
const (
	ConfigRead         = "config:read"
	AuditRead          = "audit:read"
	GroupsRead         = "groups:read"
	UsersWrite         = "users:write"
	GroupsWrite        = "groups:write"
	OrganizationsWrite = "organizations:write"
)

// nobody is what Groups says of an address none of the organisation's people has, and
// unassigned what Messages says to an operator the engine names no organisation for, as
// the PHP console says both.
const (
	nobody     = "Nobody here has that address"
	unassigned = "You are not assigned to an organisation"
)

// Messages are what these screens say from Go, for the test that each has a translation.
var Messages = []string{nobody, unassigned}

// What an empty cell says, when not a dash: keys of the language catalogues.
const (
	never         = "never"
	everyClient   = "every client"
	notRegistered = "not registered"
	notConfigured = "not configured"
)

// Placeholders lists what empty cells say, for the test that each has a translation.
var Placeholders = []string{never, everyClient, notRegistered, notConfigured}

// AuditEvents is the organisation's trail. It has no search: a screen that scanned a
// trail of millions on a keystroke would be the slowest thing in the console.
var AuditEvents = kit.List[models.AuditEvent]{
	Key:     "audit-events",
	Title:   "Audit trail",
	Scope:   AuditRead,
	Columns: []string{"When", "What", "About", "Client", "Request"},
	Hidden:  1,
	Cells: func(e models.AuditEvent) []kit.Cell {
		return []kit.Cell{
			kit.Time(e.OccurredAt), kit.Badges(e.EventType), kit.Optional(e.SubjectID, ""), kit.Optional(e.ClientID, ""),
			kit.Optional(e.CorrelationID, ""),
		}
	},
	Order:    []kit.Order{{Column: "id", Desc: true}},
	Sortable: -1,
	Empty:    "Nothing recorded yet",
}

// Sessions is who is signed in, and who was.
var Sessions = kit.List[models.Session]{
	Key:     "sessions",
	Title:   "Sessions",
	Scope:   users.Scope,
	Columns: []string{"Person", "Signed in", "How", "Ends", "Live", "Browser"},
	Hidden:  1,
	Cells: func(s models.Session) []kit.Cell {
		return []kit.Cell{
			kit.Text(s.UserID), kit.Time(s.AuthTime), kit.Badges(s.AMR.V...), kit.Time(s.NotAfter), kit.Bool(s.IsLive),
			kit.Cut(s.UserAgent, 40),
		}
	},
	Order:    []kit.Order{{Column: "auth_time", Desc: true}, {Column: "sid", Desc: true}},
	Sortable: 1,
	Narrow: func(r *web.Request, q *model.Builder[models.Session]) *model.Builder[models.Session] {
		return users.Within(r, q, "user_id")
	},
	Empty: "Nobody is signed in",
	ID:    func(s models.Session) string { return s.ID },
	Actions: []kit.Action[models.Session]{{
		// The engine ends the session and every token it issued; the person is out on
		// their next request (ADR-007). Offered on a live session only, as in PHP.
		Key: "end", Label: "End session", Done: "Session ended", Scope: UsersWrite,
		When:  func(s models.Session) bool { return s.IsLive },
		Color: kit.ColorDanger,
		Do: func(ctx context.Context, api *engine.Client, s models.Session, _ kit.Input) (kit.Outcome, error) {
			_, err := api.EndSession(ctx, s.ID)
			return kit.Outcome{}, err
		},
	}},
}

// Groups are the organisation's groups, who is in them, and which applications see them.
var Groups = kit.List[models.Group]{
	Key:     "groups",
	Title:   "Groups",
	Scope:   GroupsRead,
	Columns: []string{"Group", "Members", "OIDC clients", "SAML providers", "Description", "Created"},
	Hidden:  1,
	Cells: func(g models.Group) []kit.Cell {
		return []kit.Cell{
			kit.Text(g.DisplayName).With(g.Name), kit.Number(g.MemberCount), kit.Number(g.ReleasedToClients),
			kit.Number(g.ReleasedToSaml), kit.Cut(g.Description, 50), kit.Time(g.CreatedAt),
		}
	},
	// Releases name groups by name, so these are the numbers to check before renaming one:
	// a rename drops the group from every release that named it, and nothing says so.
	Hints: map[int]string{
		2: "Applications allowed to see this membership. Releases match on the group NAME, so renaming the group removes it from these lists",
		3: "Same, for SAML service providers",
	},
	Search:      []string{"name", "display_name"},
	Order:       []kit.Order{{Column: "member_count", Desc: true}, {Column: "id", Desc: true}},
	Sortable:    1,
	Sorts:       map[int]kit.By{0: {Column: "display_name"}, 5: {Column: "created_at"}},
	Empty:       "No groups",
	EmptyDetail: "Create one with `signari group create`.",
	ID:          func(g models.Group) string { return g.ID },
	RowKey:      routing.UUID,
	Actions: []kit.Action[models.Group]{
		member("add-member", "Add a member", "Member added", true),
		member("remove-member", "Remove a member", "Member removed", false),
	},
}

// member adds a person to a group, or takes them out of it. They are found by their address
// among the organisation's own people: the view holds nobody else's, so nobody else can be
// named.
func member(key, label, done string, add bool) kit.Action[models.Group] {
	return kit.Action[models.Group]{
		Key: key, Label: label, Done: done, Scope: GroupsWrite,
		Fields: []kit.Field{{Name: "email", Label: "Email", Type: kit.FieldEmail}},
		Do: func(ctx context.Context, api *engine.Client, g models.Group, in kit.Input) (kit.Outcome, error) {
			person, err := model.Query[models.User]().WhereRaw("lower(email) = lower(?)", in["email"]).First(ctx)
			var none *db.NotFoundError
			switch {
			case errors.As(err, &none):
				return kit.Outcome{}, &kit.Refused{Notice: nobody}
			case err != nil:
				return kit.Outcome{}, err
			}
			_, err = api.SetGroupMember(ctx, g.ID, person.ID, add)
			return kit.Outcome{}, err
		},
	}
}

// OrgMessages is what the organisation's pages and mail say where it has reworded them,
// read from the view and written through the engine, which refuses a key nothing renders
// and escapes the text on the way to a page.
var OrgMessages = kit.List[models.OrgMessage]{
	Key:     "org-messages",
	Title:   "Messages",
	Scope:   ConfigRead,
	Columns: []string{"Language", "Message", "Says"},
	Cells: func(m models.OrgMessage) []kit.Cell {
		return []kit.Cell{kit.Badges(m.Locale), kit.Text(m.Key), kit.Cut(&m.Body, 80)}
	},
	Search:      []string{"key", "body"},
	Order:       []kit.Order{{Column: "key"}, {Column: "id"}},
	Sortable:    1,
	Sorts:       map[int]kit.By{0: {Column: "locale"}},
	Empty:       "Nothing has been reworded",
	EmptyDetail: "Your pages and mail say what the catalogue says.",
	ID:          func(m models.OrgMessage) string { return m.ID },
	Header: []kit.HeaderAction{{
		Key: "reword", Label: "Reword a message", Done: "Message reworded", Scope: OrganizationsWrite,
		Fields: []kit.Field{
			{Name: "locale", Label: "Language", Type: kit.FieldText, Default: "en", Help: "A language this deployment renders, such as en or ar."},
			{Name: "key", Label: "Message", Type: kit.FieldText, Help: "Its key: `signari i18n keys` prints every one."},
			{Name: "text", Label: "Says", Type: kit.FieldTextarea, Max: 2000, Help: "Plain text. Markup is shown as text."},
		},
		Do: func(ctx context.Context, api *engine.Client, in kit.Input) (kit.Outcome, error) {
			org, err := organisation(ctx)
			if err != nil {
				return kit.Outcome{}, err
			}
			_, err = api.SetMessage(ctx, org, in["locale"], in["key"], in["text"])
			return kit.Outcome{}, err
		},
	}},
	Actions: []kit.Action[models.OrgMessage]{{
		Key: "remove", Label: "Use the catalogue's", Done: "Message restored", Scope: OrganizationsWrite,
		Color: kit.ColorGray,
		Do: func(ctx context.Context, api *engine.Client, m models.OrgMessage, _ kit.Input) (kit.Outcome, error) {
			org, err := organisation(ctx)
			if err != nil {
				return kit.Outcome{}, err
			}
			_, err = api.RemoveMessage(ctx, org, m.Locale, m.Key)
			return kit.Outcome{}, err
		},
	}},
}

// organisation is the operator's organisation, which a write to its messages names in its
// path, as the PHP console takes it from the operator's own record; an operator the
// engine names none for is told so, and the engine is not asked.
func organisation(ctx context.Context) (string, error) {
	org, ok := operator.OrganisationOf(ctx)
	if !ok {
		return "", &kit.Refused{Notice: unassigned}
	}
	return org, nil
}

// Directories are the Google and Entra directories people are synced from.
var Directories = kit.List[models.DirectorySource]{
	Key:     "directories",
	Title:   "Directories",
	Scope:   ConfigRead,
	Columns: []string{"Directory", "Kind", "Enabled", "Dry run", "Last sync", "Last error"},
	Cells: func(d models.DirectorySource) []kit.Cell {
		return []kit.Cell{
			kit.Text(d.DisplayName).With(d.Slug), kit.Badges(d.Kind), kit.Bool(d.Enabled), kit.Bool(d.DryRun),
			kit.OptionalTime(d.LastSyncAt, never), kit.Cut(d.LastError, 60),
		}
	},
	Search:      []string{"slug", "display_name"},
	Order:       []kit.Order{{Column: "slug"}, {Column: "id"}},
	Sortable:    -1,
	Empty:       "No directories",
	EmptyDetail: "People are made here, not synced from anywhere.",
}

// ScimSources are the systems that provision people in over SCIM.
var ScimSources = kit.List[models.ScimSource]{
	Key:     "scim-sources",
	Title:   "Inbound SCIM",
	Scope:   ConfigRead,
	Columns: []string{"Source", "Enabled", "When it deletes somebody", "Last heard from"},
	Cells: func(s models.ScimSource) []kit.Cell {
		return []kit.Cell{kit.Text(s.DisplayName).With(s.Slug), kit.Bool(s.Enabled), kit.Badges(s.OnDelete), kit.OptionalTime(s.LastSeenAt, never)}
	},
	Search:      []string{"slug", "display_name"},
	Order:       []kit.Order{{Column: "slug"}, {Column: "id"}},
	Sortable:    -1,
	Empty:       "No SCIM sources",
	EmptyDetail: "Nothing provisions people into this organisation.",
}

// Attributes are the fields the organisation adds to people.
var Attributes = kit.List[models.Attribute]{
	Key:     "attributes",
	Title:   "Attributes",
	Scope:   ConfigRead,
	Columns: []string{"Attribute", "Shown as", "Type", "Personal", "They may change it", "Required"},
	Cells: func(a models.Attribute) []kit.Cell {
		return []kit.Cell{
			kit.Text(a.Name), kit.Optional(&a.DisplayName, ""), kit.Badges(a.ValueType),
			kit.Bool(a.Personal), kit.Bool(a.UserWritable), kit.Bool(a.Required),
		}
	},
	Search:      []string{"name"},
	Order:       []kit.Order{{Column: "name"}, {Column: "id"}},
	Sortable:    0,
	Empty:       "No attributes declared",
	EmptyDetail: "People have the standard fields and nothing added.",
}

// ClaimMappers are the claims the organisation adds to tokens.
var ClaimMappers = kit.List[models.ClaimMapper]{
	Key:     "claim-mappers",
	Title:   "Claim mappers",
	Scope:   ConfigRead,
	Columns: []string{"Claim", "From", "Attribute", "Goes into", "Needs scope", "Client"},
	Cells: func(m models.ClaimMapper) []kit.Cell {
		return []kit.Cell{
			kit.Text(m.ClaimName), kit.Badges(m.Source), kit.Optional(m.Attribute, ""), kit.Text(m.Destination),
			kit.Optional(&m.RequiredScope, ""), kit.Optional(m.ClientID, everyClient),
		}
	},
	Search:      []string{"claim_name"},
	Order:       []kit.Order{{Column: "claim_name"}, {Column: "id"}},
	Sortable:    0,
	Empty:       "No claim mappers",
	EmptyDetail: "Tokens carry the standard claims and nothing added.",
}

// Scopes are the scopes the organisation declares for its clients.
var Scopes = kit.List[models.Scope]{
	Key:     "scopes",
	Title:   "Scopes",
	Scope:   ConfigRead,
	Columns: []string{"Scope", "Shown as", "Description", "Advertised"},
	Cells: func(s models.Scope) []kit.Cell {
		return []kit.Cell{kit.Text(s.Name), kit.Optional(&s.DisplayName, ""), kit.Cut(&s.Description, 60), kit.Bool(s.Advertise)}
	},
	Search:      []string{"name"},
	Order:       []kit.Order{{Column: "name"}, {Column: "id"}},
	Sortable:    0,
	Empty:       "No scopes of its own",
	EmptyDetail: "Declare them in a configuration file, or with `signari scope`.",
}

// The roles of the screens that are not configuration, as the PHP resources name them.
const (
	TokensRead    = "tokens:read"
	RelationsRead = "relations:read"
)

// lines counts a document's lines under its time, as Filament's description does.
const lines = "{1}:count line|[2,*]:count lines"

// count is n, or 0 for a document with no lines to count.
func count(n *int64) int64 {
	if n == nil {
		return 0
	}
	return *n
}

// state colours a view's config_state: ok is fine, disabled is quiet, and anything else
// is what is wrong, in bad.
func state(s, bad string) string {
	switch s {
	case "ok":
		return kit.ToneOK
	case "disabled":
		return kit.ToneQuiet
	}
	return bad
}

// AccessPolicies is the access policy in force: one document, applied with the CLI.
var AccessPolicies = kit.List[models.AccessPolicy]{
	Key:     "access-policies",
	Title:   "Access policy",
	Scope:   ConfigRead,
	Columns: []string{"Applied", "Default", "Policy"},
	Cells: func(p models.AccessPolicy) []kit.Cell {
		verdict, tone := "allow", kit.ToneWarn
		if p.DeniesByDefault {
			verdict, tone = "deny", kit.ToneOK
		}
		return []kit.Cell{
			kit.Time(p.AppliedAt).Lines(lines, count(p.LineCount)), kit.Badges(verdict).Translated().In(tone),
			kit.Cut(&p.Document, 90),
		}
	},
	Hints: map[int]string{
		1: "What happens to a request no rule matched. Absent means allow",
		2: "Applied verbatim with `signari policy apply`, which runs the document’s own tests before installing it",
	},
	Order:       []kit.Order{{Column: "org_id"}},
	Sortable:    -1,
	Sorts:       map[int]kit.By{0: {Column: "applied_at"}},
	Words:       []string{"deny", "allow", lines},
	Empty:       "No access policy is in force",
	EmptyDetail: "Every client is open to every user. That may be correct — if not, write one and apply it with `signari policy apply`.",
}

// tokenStates are the states core_v1.admin_tokens works out, as the filter offers them.
var tokenStates = []kit.Option{
	{Value: "active", Label: "active"},
	{Value: "expiring soon", Label: "expiring soon"},
	{Value: "never used", Label: "never used"},
	{Value: "expired", Label: "expired"},
	{Value: "revoked", Label: "revoked"},
}

// AdminTokens are the Admin API credentials scoped to the organisation. A deployment-wide
// token has no organisation, so no organisation's screen shows it.
var AdminTokens = kit.List[models.AdminToken]{
	Key:     "admin-tokens",
	Title:   "Admin tokens",
	Scope:   TokensRead,
	Columns: []string{"State", "Name", "Scopes", "Last used", "Expires", "Created"},
	Hidden:  1,
	Cells: func(t models.AdminToken) []kit.Cell {
		tone, expires := kit.ToneQuiet, kit.ToneQuiet
		switch t.State {
		case "active":
			tone = kit.ToneOK
		case "expiring soon":
			tone, expires = kit.ToneWarn, kit.ToneWarn
		case "never used":
			tone = kit.ToneWarn
		}
		return []kit.Cell{
			kit.Badges(t.State).Translated().In(tone), kit.Text(t.Name), kit.Badges(t.Scopes...),
			kit.OptionalTime(t.LastUsedAt, never), kit.OptionalTime(t.ExpiresAt, never).In(expires), kit.Time(t.CreatedAt),
		}
	},
	Hints:   map[int]string{2: "What this credential may do. A token holding fewer scopes is less to lose if it leaks"},
	Search:  []string{"name"},
	Filters: []kit.Filter[models.AdminToken]{{Key: "state", Label: "State", Column: "state", Options: tokenStates}},
	Order:   []kit.Order{{Column: "created_at", Desc: true}, {Column: "id", Desc: true}},
	// Created, the column the list starts ordered by, is hidden until asked for, so no
	// arrow shows the order until the operator picks one.
	Sortable: -1,
	Sorts: map[int]kit.By{
		0: {Column: "state"}, 1: {Column: "name"}, 3: {Column: "last_used_at", Nulls: true},
		4: {Column: "expires_at", Nulls: true}, 5: {Column: "created_at"},
	},
	Empty:       "No admin tokens for this organisation",
	EmptyDetail: "Mint one with `signari admin-token create -org <uuid>`. Deployment-wide tokens are not listed here.",
}

// AuthorizationModels is the relationship model the organisation's applications ask about.
var AuthorizationModels = kit.List[models.AuthorizationModel]{
	Key:     "authorization-models",
	Title:   "Authorization model",
	Scope:   ConfigRead,
	Columns: []string{"Set", "Model"},
	Cells: func(m models.AuthorizationModel) []kit.Cell {
		return []kit.Cell{kit.Time(m.UpdatedAt).Lines(lines, count(m.LineCount)), kit.Cut(&m.Source, 90)}
	},
	Hints:       map[int]string{1: "Set verbatim with `signari authz set-model`, which runs its own tests first"},
	Order:       []kit.Order{{Column: "org_id"}},
	Sortable:    -1,
	Sorts:       map[int]kit.By{0: {Column: "updated_at"}},
	Words:       []string{lines},
	Empty:       "No authorization model is set",
	EmptyDetail: "Nothing is permitted: every question an application asks is answered no, and an application with no way to tell that from a refusal cannot say why.",
}

// IdentityProviders are the other places people sign in from.
var IdentityProviders = kit.List[models.IdentityProvider]{
	Key:     "identity-providers",
	Title:   "Sign-in providers",
	Scope:   ConfigRead,
	Columns: []string{"State", "Provider", "Kind", "Sign-up", "Linking", "Trusts email", "Issuer"},
	Hidden:  1,
	Cells: func(p models.IdentityProvider) []kit.Cell {
		return []kit.Cell{
			kit.Badges(p.ConfigState).In(state(p.ConfigState, kit.ToneBad)), kit.Text(p.DisplayName).With(p.Slug),
			kit.Badges(p.Kind), kit.Bool(p.AllowSignup), kit.Bool(p.AllowLinking), kit.Bool(p.TrustEmailVerification),
			kit.Cut(p.Issuer, 40),
		}
	},
	Hints: map[int]string{
		3: "Whether a person with no account here can create one through this provider",
		4: "Whether an existing account can attach this provider. Linking is by (provider, subject) only — there is no email-matching path at any setting",
		5: "Only turn this on for a provider you know verifies addresses. Sign-up refuses without it",
	},
	Search:      []string{"display_name", "slug"},
	Order:       []kit.Order{{Column: "config_state"}, {Column: "id"}},
	Sortable:    0,
	Sorts:       map[int]kit.By{1: {Column: "display_name"}, 2: {Column: "kind"}},
	Empty:       "No external sign-in providers",
	EmptyDetail: "Add one with `signari idp add`.",
}

// LogoutDeliveries are the back-channel logout notices owed to relying parties, and how
// their delivery went. The menu counts the ones that gave up.
var LogoutDeliveries = kit.List[models.LogoutDelivery]{
	Key:     "logout-deliveries",
	Title:   "Logout deliveries",
	Scope:   ConfigRead,
	Columns: []string{"Status", "Relying party", "Wrong for", "Tries", "Last error", "Endpoint", "Queued", "Delivered"},
	Hidden:  3,
	Cells: func(d models.LogoutDelivery) []kit.Cell {
		status, wrong := kit.ToneBad, kit.ToneBad
		switch d.Status {
		case "delivered":
			status, wrong = kit.ToneOK, kit.ToneQuiet
		case "pending":
			status = kit.ToneWarn
		}
		// How long the relying party has been wrong: until the notice arrived, or until now.
		end := time.Now()
		if d.DeliveredAt != nil {
			end = *d.DeliveredAt
		}
		tries := kit.ToneQuiet
		if d.Attempts >= 8 {
			tries = kit.ToneBad
		}
		client := ""
		if d.ClientID != nil {
			client = *d.ClientID
		}
		return []kit.Cell{
			kit.Badges(d.Status).Translated().In(status), kit.Optional(d.ClientName, "").With(client),
			kit.Lasted(end.Sub(d.QueuedAt)).In(wrong), kit.Number(d.Attempts).In(tries), kit.Cut(d.LastError, 60),
			kit.Cut(d.BackchannelLogoutURI, 40).Or(notRegistered), kit.Time(d.QueuedAt), kit.OptionalTime(d.DeliveredAt, ""),
		}
	},
	Search: []string{"client_id"},
	Filters: []kit.Filter[models.LogoutDelivery]{
		{Key: "status", Label: "Status", Column: "status", Options: []kit.Option{
			{Value: "parked", Label: "Parked (gave up)"}, {Value: "pending", Label: "Pending"}, {Value: "delivered", Label: "Delivered"},
		}},
		{Key: "unreachable", Label: "No endpoint registered", When: func(q *model.Builder[models.LogoutDelivery]) *model.Builder[models.LogoutDelivery] {
			return q.WhereNull("backchannel_logout_uri")
		}},
	},
	Order:    []kit.Order{{Column: "queued_at", Desc: true}, {Column: "id", Desc: true}},
	Sortable: -1,
	Sorts: map[int]kit.By{
		0: {Column: "status"}, 1: {Column: "client_name"}, 6: {Column: "queued_at"}, 7: {Column: "delivered_at", Nulls: true},
	},
	Words:       []string{"delivered", "pending", "parked"},
	Empty:       "No logout notices yet",
	EmptyDetail: "Every relying party that saw a session gets a back-channel logout notice when that session ends. Their delivery state appears here.",
}

// Parked counts the logout notices that gave up, for the menu.
func Parked(ctx context.Context) (int, error) {
	return model.Query[models.LogoutDelivery]().Where("status", "=", "parked").Count(ctx)
}

// Unhealthy counts the rows of a configuration screen whose state is not ok, as the PHP
// console's menu counts them for Sign-in providers, RADIUS clients, SAML providers and
// Provisioning: the half-configurations, not the total.
func Unhealthy[T any](ctx context.Context) (int, error) {
	return model.Query[T]().WhereNe("config_state", "ok").Count(ctx)
}

// Lapsing counts the admin tokens that are not active (revoked, expired, expiring within
// fourteen days, or never used in thirty), as the PHP console's menu does.
func Lapsing(ctx context.Context) (int, error) {
	return model.Query[models.AdminToken]().WhereNe("state", "active").Count(ctx)
}

// RadiusClients are the network devices that may ask the RADIUS listener.
var RadiusClients = kit.List[models.RadiusClient]{
	Key:     "radius-clients",
	Title:   "RADIUS clients",
	Scope:   ConfigRead,
	Columns: []string{"State", "Device", "Source range", "Created"},
	Hidden:  1,
	Cells: func(c models.RadiusClient) []kit.Cell {
		return []kit.Cell{
			kit.Badges(c.ConfigState).In(state(c.ConfigState, kit.ToneBad)), kit.Text(c.Name), kit.Badges(c.Network),
			kit.Time(c.CreatedAt),
		}
	},
	Hints:       map[int]string{2: "Requests from outside this range get no reply at all — answering would confirm a RADIUS server is here"},
	Search:      []string{"name"},
	Order:       []kit.Order{{Column: "config_state"}, {Column: "id"}},
	Sortable:    0,
	Sorts:       map[int]kit.By{1: {Column: "name"}, 3: {Column: "created_at"}},
	Empty:       "No RADIUS clients",
	EmptyDetail: "Register one with `signari radius add-client`. The listener refuses to start without any: a server that trusts everybody is an authentication oracle for the whole network.",
}

// Relations are the relations held directly, while they last.
var Relations = kit.List[models.Relation]{
	Key:     "relations",
	Title:   "Relations",
	Scope:   RelationsRead,
	Columns: []string{"Subject", "Relation", "Object", "Granted", "Expires"},
	Cells: func(r models.Relation) []kit.Cell {
		return []kit.Cell{
			kit.Text(r.SubjectType + ":" + r.SubjectID), kit.Badges(r.Relation), kit.Text(r.ObjectType + ":" + r.ObjectID),
			kit.Time(r.GrantedAt), kit.OptionalTime(r.ExpiresAt, never),
		}
	},
	Search:      []string{"subject_id", "relation", "object_id"},
	Order:       []kit.Order{{Column: "id", Desc: true}},
	Sortable:    -1,
	Sorts:       map[int]kit.By{3: {Column: "granted_at"}, 4: {Column: "expires_at", Nulls: true}},
	Empty:       "No relations are held",
	EmptyDetail: "Nobody holds anything directly. Somebody can still hold a relation through a parent or a team, which has no row of its own here.",
}

// samlStates are the states core_v1.saml_providers works out, as the filter offers them.
var samlStates = []kit.Option{
	{Value: "ok", Label: "ok"},
	{Value: "signing required, no certificate", Label: "signing required, no certificate"},
	{Value: "logout configured, no certificate", Label: "logout configured, no certificate"},
	{Value: "disabled", Label: "disabled"},
}

// What a SAML provider's NameID means for the people signing in to it.
const (
	pairwise    = "Pairwise: this provider cannot correlate its users with any other"
	notPairwise = "Not pairwise: the identifier is shared, and changing it creates a new account"
)

// SamlProviders are the service providers people sign in to over SAML.
var SamlProviders = kit.List[models.SamlProvider]{
	Key:     "saml-providers",
	Title:   "SAML providers",
	Scope:   ConfigRead,
	Columns: []string{"State", "Service provider", "NameID", "Signed requests", "Encrypted", "Single logout", "Created"},
	Hidden:  1,
	Cells: func(p models.SamlProvider) []kit.Cell {
		nameID := kit.Badges(p.NameIDFormat).In(kit.ToneWarn).Hinted(notPairwise)
		if p.NameIDFormat == "persistent" {
			nameID = kit.Badges(p.NameIDFormat).In(kit.ToneOK).Hinted(pairwise)
		}
		return []kit.Cell{
			kit.Badges(p.ConfigState).Translated().In(state(p.ConfigState, kit.ToneBad)), kit.Text(p.DisplayName).With(p.EntityID),
			nameID, kit.Bool(p.WantAuthnRequestsSigned), kit.Bool(p.AssertionsEncrypted),
			kit.Cut(p.LogoutURL, 40).Or(notConfigured), kit.Time(p.CreatedAt),
		}
	},
	Hints:       map[int]string{4: "Assertions are encrypted to this provider’s certificate, on top of TLS"},
	Search:      []string{"display_name", "entity_id"},
	Filters:     []kit.Filter[models.SamlProvider]{{Key: "state", Label: "State", Column: "config_state", Options: samlStates}},
	Order:       []kit.Order{{Column: "config_state"}, {Column: "id"}},
	Sortable:    0,
	Sorts:       map[int]kit.By{1: {Column: "display_name"}, 6: {Column: "created_at"}},
	Words:       []string{pairwise, notPairwise},
	Empty:       "No SAML service providers",
	EmptyDetail: "Register one with `signari saml add-sp`.",
}

// ScimTargets are the systems people are provisioned out to.
var ScimTargets = kit.List[models.ScimTarget]{
	Key:     "scim-targets",
	Title:   "Provisioning",
	Scope:   ConfigRead,
	Columns: []string{"State", "Target", "Users", "Still active", "On deactivate", "Last sync"},
	Cells: func(t models.ScimTarget) []kit.Cell {
		still := kit.ToneQuiet
		if t.PendingDeactivations > 0 {
			still = kit.ToneBad
		}
		return []kit.Cell{
			kit.Badges(t.ConfigState).In(state(t.ConfigState, kit.ToneWarn)), kit.Text(t.DisplayName).With(t.BaseURL),
			kit.Number(t.LinkedUsers), kit.Number(t.PendingDeactivations).In(still), kit.Badges(t.OnDeactivate),
			kit.OptionalTime(t.LastSyncedAt, never),
		}
	},
	Hints:       map[int]string{3: "Users deactivated here who are still active at the target. `signari scim verify` reads each one back to confirm"},
	Search:      []string{"display_name", "slug", "base_url"},
	Order:       []kit.Order{{Column: "config_state"}, {Column: "id"}},
	Sortable:    0,
	Sorts:       map[int]kit.By{1: {Column: "display_name"}, 2: {Column: "linked_users"}},
	Empty:       "No provisioning targets",
	EmptyDetail: "Add one with `signari scim add`.",
}

// Screen is what the routes and the tests need of a list, whatever its rows.
type Screen interface {
	Index(r *web.Request) *web.Response
	Routes(route *routing.Router)
	Path() string
	Keys() []string
	Blank() (heading, detail string)
	Check() error
}

// All are the list screens.
var All = []Screen{
	Users, Clients, AuditEvents, Sessions, Groups, OrgMessages, Attributes, ClaimMappers, Directories, ScimSources, Scopes,
	AccessPolicies, AdminTokens, AuthorizationModels, IdentityProviders, LogoutDeliveries, RadiusClients, Relations,
	SamlProviders, ScimTargets,
}

// item is a list's entry in the menu.
func item[T any](l kit.List[T]) kit.Item { return kit.Item{Key: l.Key, Label: l.Title, Scope: l.Scope} }

// counted is a list's entry with a count of what needs attention, in the warning colour
// the PHP console gives every count but Logout delivery's.
func counted[T any](l kit.List[T], count func(context.Context) (int, error)) kit.Item {
	i := item(l)
	i.Count, i.Tone = count, kit.ToneWarn
	return i
}

// Menu is the console's menu in the PHP console's order, which is Filament's: entries with
// no group first, by their navigation sort (the dashboard's is -2, one with none is -1,
// Users is 1 and Clients 2), then the groups in the order their first entry was found;
// within a sort, the order the resources were discovered in, their folders' names. So
// Logout delivery comes before Users, and Configuration before Activity. Each entry is
// shown only to the roles that read it.
var Menu = []kit.Group{
	{Items: []kit.Item{
		{Key: home.Key, Href: "/", Label: "Dashboard"},
		{Key: LogoutDeliveries.Key, Label: "Logout delivery", Scope: LogoutDeliveries.Scope, Count: Parked},
		item(Users),
		item(Clients),
	}},
	{Label: "Configuration", Items: []kit.Item{
		// Filament lists a group's pages before its resources: the two pages come first.
		{Key: pages.BrandKey, Label: "Brand", Scope: pages.ScopeRead},
		{Key: pages.JourneysKey, Label: "Sign-in journeys", Scope: pages.ScopeRead},
		item(AccessPolicies), counted(AdminTokens, Lapsing), item(Attributes), item(AuthorizationModels), item(ClaimMappers),
		item(Directories), item(Groups), counted(IdentityProviders, Unhealthy[models.IdentityProvider]), item(OrgMessages),
		counted(RadiusClients, Unhealthy[models.RadiusClient]), item(Relations), counted(SamlProviders, Unhealthy[models.SamlProvider]),
		item(ScimSources), counted(ScimTargets, Unhealthy[models.ScimTarget]), item(Scopes),
	}},
	{Label: "Activity", Items: []kit.Item{item(AuditEvents), item(Sessions)}},
}
