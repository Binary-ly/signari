// Package lists declares the console's read-only screens, ported from the PHP console's
// Filament resources one for one: the same columns, labels, search, order, empty states
// and role. internal/kit does the rest the same way for each.
//
// Sessions' "End session" action is a write through the Admin API; it comes with the
// Admin API client in phase 3.
//
// One difference from the PHP console, on purpose: a user manager delegated over groups
// sees only those groups' members' sessions, as they see only those members on the Users
// screen. The PHP screen showed them the whole organisation's.
package lists

import (
	"go.laravel.com/model"
	"go.laravel.com/web"

	"signari.dev/console/handlers/users"
	"signari.dev/console/internal/kit"
	"signari.dev/console/models"
)

// The roles that read these screens, as the PHP console's ReadOnlyResource names them.
const (
	ConfigRead = "config:read"
	AuditRead  = "audit:read"
)

// What an empty cell says, when not a dash: keys of the language catalogues.
const (
	never       = "never"
	everyClient = "every client"
)

// Placeholders lists what empty cells say, for the test that each has a translation.
var Placeholders = []string{never, everyClient}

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

// Screen is what the routes and the tests need of a list, whatever its rows.
type Screen interface {
	Index(r *web.Request) *web.Response
	Path() string
	Keys() []string
	Blank() (heading, detail string)
	Check() error
}

// All are the read-only screens, in the menu's order.
var All = []Screen{AuditEvents, Sessions, Attributes, ClaimMappers, Directories, ScimSources, Scopes}

// Menu is the console's menu: Users first, then the trail and the sessions, then the
// configuration, each entry shown only to the roles that read it.
var Menu = []kit.Group{
	{Items: []kit.Item{{Key: "users", Label: "Users", Scope: users.Scope}}},
	{Label: "Activity", Items: []kit.Item{
		{Key: AuditEvents.Key, Label: AuditEvents.Title, Scope: AuditEvents.Scope},
		{Key: Sessions.Key, Label: Sessions.Title, Scope: Sessions.Scope},
	}},
	{Label: "Configuration", Items: []kit.Item{
		{Key: Attributes.Key, Label: Attributes.Title, Scope: Attributes.Scope},
		{Key: ClaimMappers.Key, Label: ClaimMappers.Title, Scope: ClaimMappers.Scope},
		{Key: Directories.Key, Label: Directories.Title, Scope: Directories.Scope},
		{Key: ScimSources.Key, Label: ScimSources.Title, Scope: ScimSources.Scope},
		{Key: Scopes.Key, Label: Scopes.Title, Scope: Scopes.Scope},
	}},
}
