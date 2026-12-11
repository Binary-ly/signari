package lists

import (
	"context"
	"strconv"
	"strings"

	"go.laravel.com/model"

	"signari.dev/console/internal/engine"
	"signari.dev/console/internal/kit"
	"signari.dev/console/internal/locale"
	"signari.dev/console/models"
)

// The roles the Clients screen asks for: to read it, as EngineClientResource's
// canViewAny, and to change a client, as the engine's client routes do.
const (
	ClientsRead  = "clients:read"
	ClientsWrite = "clients:write"
)

// versionNow is what the console says under a client it has enabled or disabled: the
// version is the operator's evidence the change reached the engine.
const versionNow = "Engine config version is now :version."

// Clients are the applications that sign people in through Signari. An operator who may
// change them can register one, stop one and start it again, and rotate a confidential
// one's secret. Every change goes through the engine, which moves the configuration's
// version with it; a secret it makes is shown once, on the page that answers.
var Clients = kit.List[models.Client]{
	Key:     "clients",
	Title:   "Clients",
	Scope:   ClientsRead,
	Columns: []string{"Client id", "Client type", "Enabled", "PKCE", "Redirect URIs", "Logout", "Alg", "AT TTL"},
	Hidden:  2,
	Cells: func(c models.Client) []kit.Cell {
		kind := kit.Badges(c.ClientType).Translated().In(kit.ToneInfo)
		if c.ClientType == "confidential" {
			kind = kind.In(kit.ToneOK)
		}
		// Read on every request, never cached: a disabled client stops on its next one.
		enabled := kit.Bool(c.Enabled).Hinted("Enabled")
		if !c.Enabled {
			enabled = enabled.Hinted("Disabled -- rejected on the next request, not the next cache refresh")
		}
		pkce := kit.Bool(c.RequirePKCE)
		if c.IsUnauthenticated() {
			pkce = pkce.In(kit.ToneBad).Hinted("Public client with PKCE off: anyone holding the client_id can redeem a code")
		}
		logout := kit.Bool(c.CanReceiveLogout())
		if !c.CanReceiveLogout() {
			logout = logout.Hinted("No back-channel logout endpoint: this client cannot be told its user signed out")
		}
		return []kit.Cell{
			kit.Text(c.ID).With(c.DisplayName), kind, enabled, pkce,
			// Matched byte for byte, so shown whole, the first and the rest on request.
			kit.Badges(c.RedirectURIs.V...).Limited(1),
			logout, kit.Badges(c.IDTokenSignedAlg), kit.Text(strconv.FormatInt(c.AccessTokenTTL, 10) + "s"),
		}
	},
	Search: []string{"client_id"},
	Filters: []kit.Filter[models.Client]{
		// The values stay English: they are what the view holds. Only what is read is
		// translated.
		{Key: "client_type", Label: "Client type", Column: "client_type", Options: []kit.Option{
			{Value: "confidential", Label: "Confidential"}, {Value: "public", Label: "Public"},
		}},
		{Key: "disabled", Label: "Disabled only", When: func(q *model.Builder[models.Client]) *model.Builder[models.Client] {
			return q.Where("enabled", "=", false)
		}},
		{Key: "no_pkce", Label: "Public clients without PKCE", When: func(q *model.Builder[models.Client]) *model.Builder[models.Client] {
			return q.Where("client_type", "=", "public").Where("require_pkce", "=", false)
		}},
		{Key: "no_logout", Label: "No back-channel logout endpoint", When: func(q *model.Builder[models.Client]) *model.Builder[models.Client] {
			return q.WhereNull("backchannel_logout_uri")
		}},
	},
	Order:    []kit.Order{{Column: "created_at", Desc: true}, {Column: "client_id", Desc: true}},
	Sortable: -1,
	Sorts:    map[int]kit.By{0: {Column: "client_id"}},
	Words: []string{
		"confidential", "public", "Enabled", "Disabled -- rejected on the next request, not the next cache refresh",
		"Public client with PKCE off: anyone holding the client_id can redeem a code",
		"No back-channel logout endpoint: this client cannot be told its user signed out", versionNow,
	},
	Empty:       "No clients in scope",
	EmptyDetail: "Rows are scoped to your organisation by row-level security. An empty table means no organisation context, not an empty registry.",
	ID:          func(c models.Client) string { return c.ID },
	Header: []kit.HeaderAction{{
		// The existing secret is how an application moving from another provider keeps the
		// credential it has, so the move is one URL rather than a release on their side.
		Key: "create", Label: "New client", Done: "Client created", NotDone: "Client not created", Scope: ClientsWrite,
		Fields: []kit.Field{
			{Name: "client_id", Label: "Client id", Type: kit.FieldText,
				Help: "What the application sends as client_id. Settable verbatim, so an imported app keeps its own."},
			{Name: "display_name", Label: "Display name", Type: kit.FieldText, Optional: true},
			{Name: "public", Label: "Public client (mobile or SPA)", Type: kit.FieldToggle,
				Help: "Public clients authenticate with PKCE and get no secret: a secret in a distributable binary is not a secret."},
			// A text area, one per line, the shape a list pasted from an application's
			// documentation arrives in.
			{Name: "redirect_uris", Label: "Redirect URIs (one per line)", Type: kit.FieldTextarea, Rows: 3,
				Help: "Matched EXACTLY. No wildcards, no trailing-slash tolerance."},
			{Name: "secret", Label: "Existing secret (optional)", Type: kit.FieldPassword, Optional: true,
				Help: "Only when migrating an app that already has one. Leave blank to generate."},
		},
		Do: func(ctx context.Context, api *engine.Client, in kit.Input) (kit.Outcome, error) {
			org, err := organisation(ctx)
			if err != nil {
				return kit.Outcome{}, err
			}
			name := in["display_name"]
			if name == "" {
				name = in["client_id"]
			}
			_, secret, err := api.CreateClient(ctx, engine.NewClient{
				OrgID: org, ClientID: in["client_id"], DisplayName: name, RedirectURIs: perLine(in["redirect_uris"]),
				Public: in["public"] == "1", Secret: in["secret"],
			})
			return kit.Outcome{Secret: secret}, err
		},
	}},
	Actions: []kit.Action[models.Client]{
		// Disabling is the emergency stop for a leaked secret: every sign-in through the
		// client fails from its next request. Each is offered on the state it changes, so a
		// form confirmed against an enabled client cannot enable one somebody else disabled.
		switching(false, "disable", "Disable", "Client disabled", kit.ColorDanger, "Disable :client",
			"Every authorization and token request from this client starts failing on the next request. Sessions already issued are not revoked."),
		switching(true, "enable", "Enable", "Client enabled", kit.ColorSuccess, "Enable :client",
			"This client can request authorization and tokens again from the next request."),
		{
			// No overlap: a window in which the leaked secret still works is what rotating
			// was meant to end.
			Key: "rotate-secret", Label: "Rotate secret", Done: "Secret rotated", NotDone: "Nothing was rotated",
			Scope: ClientsWrite, Color: kit.ColorWarning, Heading: "Rotate the secret for :client", Subject: "client",
			Description: "The current secret stops working IMMEDIATELY. Any deployment still using it will fail to get tokens until it is updated.",
			When:        func(c models.Client) bool { return c.ClientType == "confidential" },
			Do: func(ctx context.Context, api *engine.Client, c models.Client, _ kit.Input) (kit.Outcome, error) {
				_, secret, err := api.RotateClientSecret(ctx, c.ID)
				return kit.Outcome{Secret: secret}, err
			},
		},
	},
}

// switching enables a disabled client, or disables an enabled one, and says the
// configuration's version after it.
func switching(enable bool, key, label, done, color, heading, description string) kit.Action[models.Client] {
	return kit.Action[models.Client]{
		Key: key, Label: label, Done: done, Scope: ClientsWrite, Color: color,
		Heading: heading, Subject: "client", Description: description,
		When: func(c models.Client) bool { return c.Enabled != enable },
		Do: func(ctx context.Context, api *engine.Client, c models.Client, _ kit.Input) (kit.Outcome, error) {
			version, err := api.SetClientEnabled(ctx, c.ID, enable)
			if err != nil {
				return kit.Outcome{}, err
			}
			return kit.Outcome{Detail: locale.Message(ctx, versionNow, map[string]string{"version": strconv.FormatInt(version, 10)})}, nil
		},
	}
}

// perLine is the redirect URIs typed one per line, each trimmed, blank lines left out, as
// the PHP console's splitURIs reads them.
func perLine(typed string) []string {
	var uris []string
	for _, line := range strings.Split(typed, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			uris = append(uris, line)
		}
	}
	return uris
}
