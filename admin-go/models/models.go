// Package models are the console's read models: one struct per core_v1 view.
//
// The console role, signari_admin, holds SELECT on these views and nothing on schema
// core (ADR-004), so a model here can be read and never written: the database refuses
// the write, whatever the code tries. Every write goes through the engine's Admin API.
// A struct names only the columns the console shows; a view may have more.
package models

import (
	"fmt"
	"strings"
	"time"

	"go.laravel.com/db"
)

// Organization is a row of core_v1.organizations.
type Organization struct {
	ID          string    `json:"id" db:"id"`
	InstanceID  string    `json:"instance_id" db:"instance_id"`
	Slug        string    `json:"slug" db:"slug"`
	DisplayName string    `json:"display_name" db:"display_name"`
	CreatedAt   time.Time `json:"created_at" db:"created_at"`
	UpdatedAt   time.Time `json:"updated_at" db:"updated_at"`
}

func (Organization) TableName() string { return "core_v1.organizations" }

// User is a row of core_v1.users.
type User struct {
	ID    string `json:"id" db:"id"`
	OrgID string `json:"org_id" db:"org_id"`
	// Username and Email are each nil for a person known only by the other; the engine
	// requires one of the two (users_has_an_identifier).
	Username        *string    `json:"username" db:"username"`
	Email           *string    `json:"email" db:"email"`
	EmailVerifiedAt *time.Time `json:"email_verified_at" db:"email_verified_at"`
	// Status is active, deactivated, locked, or pending (a self-sign-up waiting for
	// approval).
	Status string `json:"status" db:"status"`
	// MigrationState is pending for a person imported from another provider who has not
	// signed in here yet.
	MigrationState    string    `json:"migration_state" db:"migration_state"`
	HasPassword       bool      `json:"has_password" db:"has_password"`
	PasswordIsCurrent bool      `json:"password_is_current" db:"password_is_current"`
	PasskeyCount      int64     `json:"passkey_count" db:"passkey_count"`
	TOTPEnabled       bool      `json:"totp_enabled" db:"totp_enabled"`
	CreatedAt         time.Time `json:"created_at" db:"created_at"`
	UpdatedAt         time.Time `json:"updated_at" db:"updated_at"`
}

func (User) TableName() string { return "core_v1.users" }

// NeedsRehash reports an imported password hash the engine has not yet upgraded: it does
// so silently at the person's next sign-in.
func (u User) NeedsRehash() bool { return u.HasPassword && !u.PasswordIsCurrent }

// CanGoPasswordless reports a person with two passkeys or more: a second to sign in with
// when one is lost, so their password could be taken away.
func (u User) CanGoPasswordless() bool { return u.PasskeyCount >= 2 }

// OrgBrand is a row of core_v1.org_brands: what an organisation has set of its appearance,
// worn over its instance's. What it leaves out is nil and falls through; the four colours
// are set together or not at all (org_brands_palette_is_whole).
type OrgBrand struct {
	// ID is the organisation: the ORM keys a model by its field named ID, and the view has
	// one row per organisation.
	ID               string  `json:"org_id" db:"org_id"`
	ProductName      *string `json:"product_name" db:"product_name"`
	LogoURL          *string `json:"logo_url" db:"logo_url"`
	SupportURL       *string `json:"support_url" db:"support_url"`
	ColourPrimary    *string `json:"colour_primary" db:"colour_primary"`
	ColourOnPrimary  *string `json:"colour_on_primary" db:"colour_on_primary"`
	ColourBackground *string `json:"colour_background" db:"colour_background"`
	ColourText       *string `json:"colour_text" db:"colour_text"`
}

func (OrgBrand) TableName() string { return "core_v1.org_brands" }

// AuditEvent is a row of core_v1.audit_events, the organisation's trail. The detail is
// not read: no screen shows it.
type AuditEvent struct {
	ID            int64     `json:"id" db:"id"`
	OccurredAt    time.Time `json:"occurred_at" db:"occurred_at"`
	EventType     string    `json:"event_type" db:"event_type"`
	SubjectID     *string   `json:"subject_id" db:"subject_id"`
	ClientID      *string   `json:"client_id" db:"client_id"`
	CorrelationID *string   `json:"correlation_id" db:"correlation_id"`
}

func (AuditEvent) TableName() string { return "core_v1.audit_events" }

// Session is a row of core_v1.sessions: someone signed in.
type Session struct {
	// ID is the session's sid: the ORM keys a model by its field named ID, whatever the
	// column is called.
	ID     string `json:"sid" db:"sid"`
	UserID string `json:"user_id" db:"user_id"`
	// AMR is how they signed in (pwd, otp, hwk...): the view turns the table's text[]
	// into JSON.
	AMR       db.JSON[[]string] `json:"amr" db:"amr"`
	AuthTime  time.Time         `json:"auth_time" db:"auth_time"`
	NotAfter  time.Time         `json:"not_after" db:"not_after"`
	UserAgent *string           `json:"user_agent" db:"user_agent"`
	// IsLive is neither revoked nor past not_after, as the view works it out.
	IsLive bool `json:"is_live" db:"is_live"`
}

func (Session) TableName() string { return "core_v1.sessions" }

// DirectorySource is a row of core_v1.directory_sources: a Google or Entra directory
// people are synced from. Its credentials are not in the view.
type DirectorySource struct {
	ID          string     `json:"id" db:"id"`
	Kind        string     `json:"kind" db:"kind"`
	Slug        string     `json:"slug" db:"slug"`
	DisplayName string     `json:"display_name" db:"display_name"`
	Enabled     bool       `json:"enabled" db:"enabled"`
	DryRun      bool       `json:"dry_run" db:"dry_run"`
	LastSyncAt  *time.Time `json:"last_sync_at" db:"last_sync_at"`
	LastError   *string    `json:"last_error" db:"last_error"`
}

func (DirectorySource) TableName() string { return "core_v1.directory_sources" }

// ScimSource is a row of core_v1.scim_sources: a system that provisions people in over
// SCIM. Its token is not in the view.
type ScimSource struct {
	ID          string     `json:"id" db:"id"`
	Slug        string     `json:"slug" db:"slug"`
	DisplayName string     `json:"display_name" db:"display_name"`
	OnDelete    string     `json:"on_delete" db:"on_delete"`
	Enabled     bool       `json:"enabled" db:"enabled"`
	LastSeenAt  *time.Time `json:"last_seen_at" db:"last_seen_at"`
}

func (ScimSource) TableName() string { return "core_v1.scim_sources" }

// Attribute is a row of core_v1.attribute_schema: a field the organisation adds to people.
type Attribute struct {
	ID           string `json:"id" db:"id"`
	Name         string `json:"name" db:"name"`
	DisplayName  string `json:"display_name" db:"display_name"`
	ValueType    string `json:"value_type" db:"value_type"`
	Personal     bool   `json:"personal" db:"personal"`
	UserWritable bool   `json:"user_writable" db:"user_writable"`
	Required     bool   `json:"required" db:"required"`
}

func (Attribute) TableName() string { return "core_v1.attribute_schema" }

// ClaimMapper is a row of core_v1.claim_mappers: a claim the organisation adds to tokens.
type ClaimMapper struct {
	ID            string  `json:"id" db:"id"`
	ClientID      *string `json:"client_id" db:"client_id"`
	ClaimName     string  `json:"claim_name" db:"claim_name"`
	Destination   string  `json:"destination" db:"destination"`
	RequiredScope string  `json:"required_scope" db:"required_scope"`
	Source        string  `json:"source" db:"source"`
	Attribute     *string `json:"attribute" db:"attribute"`
}

func (ClaimMapper) TableName() string { return "core_v1.claim_mappers" }

// Scope is a row of core_v1.scopes: a scope the organisation declares for its clients.
type Scope struct {
	ID          string `json:"id" db:"id"`
	Name        string `json:"name" db:"name"`
	DisplayName string `json:"display_name" db:"display_name"`
	Description string `json:"description" db:"description"`
	Advertise   bool   `json:"advertise" db:"advertise"`
}

func (Scope) TableName() string { return "core_v1.scopes" }

// Group is a row of core_v1.groups: a group, how many people are in it, and how many
// applications are told of it. Releases name a group by Name, so renaming one takes it out
// of every release that named it, and nothing says so.
type Group struct {
	ID                string    `json:"id" db:"id"`
	Name              string    `json:"name" db:"name"`
	DisplayName       string    `json:"display_name" db:"display_name"`
	Description       *string   `json:"description" db:"description"`
	MemberCount       int64     `json:"member_count" db:"member_count"`
	ReleasedToClients int64     `json:"released_to_clients" db:"released_to_clients"`
	ReleasedToSaml    int64     `json:"released_to_saml" db:"released_to_saml"`
	CreatedAt         time.Time `json:"created_at" db:"created_at"`
}

func (Group) TableName() string { return "core_v1.groups" }

// OrgMessage is a row of core_v1.org_messages: one catalogue message the organisation has
// reworded, in one language. Its ID is the language and the key, as locale/key. Body is
// plain text, escaped on the way to a page.
type OrgMessage struct {
	ID        string    `json:"id" db:"id"`
	OrgID     string    `json:"org_id" db:"org_id"`
	Locale    string    `json:"locale" db:"locale"`
	Key       string    `json:"key" db:"key"`
	Body      string    `json:"body" db:"body"`
	UpdatedAt time.Time `json:"updated_at" db:"updated_at"`
}

func (OrgMessage) TableName() string { return "core_v1.org_messages" }

// Client is a row of core_v1.clients: an application that signs people in through
// Signari. Its secret's hash is not in the view, so it never reaches the console.
type Client struct {
	// ID is the client_id the application sends: the ORM keys a model by its field named
	// ID, whatever the column is called.
	ID               string  `json:"client_id" db:"client_id"`
	OrgID            string  `json:"org_id" db:"org_id"`
	DisplayName      string  `json:"display_name" db:"display_name"`
	ClientType       string  `json:"client_type" db:"client_type"`
	Enabled          bool    `json:"enabled" db:"enabled"`
	RequirePKCE      bool    `json:"require_pkce" db:"require_pkce"`
	IDTokenSignedAlg string  `json:"id_token_signed_alg" db:"id_token_signed_alg"`
	AccessTokenTTL   int64   `json:"access_token_ttl_s" db:"access_token_ttl_s"`
	LogoutURI        *string `json:"backchannel_logout_uri" db:"backchannel_logout_uri"`
	// RedirectURIs are matched byte for byte, so they are shown whole: the view gives them
	// in order, as JSON.
	RedirectURIs db.JSON[[]string] `json:"redirect_uris" db:"redirect_uris"`
	CreatedAt    time.Time         `json:"created_at" db:"created_at"`
}

func (Client) TableName() string { return "core_v1.clients" }

// IsUnauthenticated is a public client with PKCE off: it has no client authentication at
// all, so anyone holding its client_id can redeem a code.
func (c Client) IsUnauthenticated() bool { return c.ClientType == "public" && !c.RequirePKCE }

// CanReceiveLogout is a client with a back-channel logout endpoint, the one way to tell it
// its user signed out now that browsers block third-party cookies.
func (c Client) CanReceiveLogout() bool { return c.LogoutURI != nil && *c.LogoutURI != "" }

// ConfigStatus is core_v1.config_status: the configuration's one version, which every
// change the engine makes moves on. A page reads it before its rows, and a write it leads
// to is held to it (engine.Version).
type ConfigStatus struct {
	// ID is the version: the ORM keys a model by its field named ID.
	ID int64 `json:"version" db:"version"`
}

func (ConfigStatus) TableName() string { return "core_v1.config_status" }

// AccessPolicy is a row of core_v1.access_policies: the policy document in force, one per
// organisation.
type AccessPolicy struct {
	ID              string    `json:"org_id" db:"org_id"`
	Document        string    `json:"document" db:"document"`
	AppliedAt       time.Time `json:"applied_at" db:"applied_at"`
	LineCount       *int64    `json:"line_count" db:"line_count"`
	DeniesByDefault bool      `json:"denies_by_default" db:"denies_by_default"`
}

func (AccessPolicy) TableName() string { return "core_v1.access_policies" }

// AdminToken is a row of core_v1.admin_tokens: a credential for the Admin API scoped to the
// organisation. Its hash is not in the view.
type AdminToken struct {
	ID         string     `json:"id" db:"id"`
	Name       string     `json:"name" db:"name"`
	Scopes     Words      `json:"scopes" db:"scopes"`
	CreatedAt  time.Time  `json:"created_at" db:"created_at"`
	ExpiresAt  *time.Time `json:"expires_at" db:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at" db:"last_used_at"`
	State      string     `json:"state" db:"state"`
}

func (AdminToken) TableName() string { return "core_v1.admin_tokens" }

// AuthorizationModel is a row of core_v1.authorization_models: the organisation's
// relationship model, as it was set.
type AuthorizationModel struct {
	ID        string    `json:"org_id" db:"org_id"`
	Source    string    `json:"source" db:"source"`
	UpdatedAt time.Time `json:"updated_at" db:"updated_at"`
	LineCount *int64    `json:"line_count" db:"line_count"`
}

func (AuthorizationModel) TableName() string { return "core_v1.authorization_models" }

// IdentityProvider is a row of core_v1.identity_providers: somewhere else people sign in.
type IdentityProvider struct {
	ID                     string  `json:"id" db:"id"`
	Slug                   string  `json:"slug" db:"slug"`
	DisplayName            string  `json:"display_name" db:"display_name"`
	Kind                   string  `json:"kind" db:"kind"`
	AllowSignup            bool    `json:"allow_signup" db:"allow_signup"`
	AllowLinking           bool    `json:"allow_linking" db:"allow_linking"`
	TrustEmailVerification bool    `json:"trust_email_verification" db:"trust_email_verification"`
	Issuer                 *string `json:"issuer" db:"issuer"`
	ConfigState            string  `json:"config_state" db:"config_state"`
}

func (IdentityProvider) TableName() string { return "core_v1.identity_providers" }

// LogoutDelivery is a row of core_v1.logout_deliveries: a back-channel logout notice owed
// to a relying party, and how its delivery went.
type LogoutDelivery struct {
	ID                   int64      `json:"id" db:"id"`
	ClientID             *string    `json:"client_id" db:"client_id"`
	ClientName           *string    `json:"client_name" db:"client_name"`
	BackchannelLogoutURI *string    `json:"backchannel_logout_uri" db:"backchannel_logout_uri"`
	QueuedAt             time.Time  `json:"queued_at" db:"queued_at"`
	DeliveredAt          *time.Time `json:"delivered_at" db:"delivered_at"`
	Attempts             int64      `json:"attempts" db:"attempts"`
	LastError            *string    `json:"last_error" db:"last_error"`
	Status               string     `json:"status" db:"status"`
}

func (LogoutDelivery) TableName() string { return "core_v1.logout_deliveries" }

// RadiusClient is a row of core_v1.radius_clients: a network device that may ask. Its
// shared secret is not in the view.
type RadiusClient struct {
	ID          string    `json:"id" db:"id"`
	Name        string    `json:"name" db:"name"`
	Network     string    `json:"network" db:"network"`
	CreatedAt   time.Time `json:"created_at" db:"created_at"`
	ConfigState string    `json:"config_state" db:"config_state"`
}

func (RadiusClient) TableName() string { return "core_v1.radius_clients" }

// Relation is a row of core_v1.relations: a relation somebody holds on something, while
// it lasts.
type Relation struct {
	ID          int64      `json:"id" db:"id"`
	SubjectType string     `json:"subject_type" db:"subject_type"`
	SubjectID   string     `json:"subject_id" db:"subject_id"`
	Relation    string     `json:"relation" db:"relation"`
	ObjectType  string     `json:"object_type" db:"object_type"`
	ObjectID    string     `json:"object_id" db:"object_id"`
	GrantedAt   time.Time  `json:"granted_at" db:"granted_at"`
	ExpiresAt   *time.Time `json:"expires_at" db:"expires_at"`
}

func (Relation) TableName() string { return "core_v1.relations" }

// SamlProvider is a row of core_v1.saml_providers: a service provider people sign in to
// over SAML. Its certificates are not in the view, only whether it has them.
type SamlProvider struct {
	ID                      string    `json:"id" db:"id"`
	EntityID                string    `json:"entity_id" db:"entity_id"`
	DisplayName             string    `json:"display_name" db:"display_name"`
	NameIDFormat            string    `json:"name_id_format" db:"name_id_format"`
	WantAuthnRequestsSigned bool      `json:"want_authn_requests_signed" db:"want_authn_requests_signed"`
	AssertionsEncrypted     bool      `json:"assertions_encrypted" db:"assertions_encrypted"`
	LogoutURL               *string   `json:"logout_url" db:"logout_url"`
	ConfigState             string    `json:"config_state" db:"config_state"`
	CreatedAt               time.Time `json:"created_at" db:"created_at"`
}

func (SamlProvider) TableName() string { return "core_v1.saml_providers" }

// ScimTarget is a row of core_v1.scim_targets: a system people are provisioned out to. Its
// token is not in the view.
type ScimTarget struct {
	ID                   string     `json:"id" db:"id"`
	Slug                 string     `json:"slug" db:"slug"`
	DisplayName          string     `json:"display_name" db:"display_name"`
	BaseURL              string     `json:"base_url" db:"base_url"`
	OnDeactivate         string     `json:"on_deactivate" db:"on_deactivate"`
	LinkedUsers          int64      `json:"linked_users" db:"linked_users"`
	PendingDeactivations int64      `json:"pending_deactivations" db:"pending_deactivations"`
	LastSyncedAt         *time.Time `json:"last_synced_at" db:"last_synced_at"`
	ConfigState          string     `json:"config_state" db:"config_state"`
}

func (ScimTarget) TableName() string { return "core_v1.scim_targets" }

// Words is a PostgreSQL text[] column, such as an admin token's scopes. The driver hands
// an array over as its text, {a,b,"c d"}, which Scan reads back into words.
type Words []string

// Scan reads an array's text, or a list the driver already made.
func (w *Words) Scan(src any) error {
	switch v := src.(type) {
	case nil:
		*w = nil
		return nil
	case []string:
		*w = append(Words(nil), v...)
		return nil
	case []byte:
		return w.parse(string(v))
	case string:
		return w.parse(v)
	}
	return fmt.Errorf("models: a text[] column came as %T", src)
}

// parse reads PostgreSQL's array text: braces around elements separated by commas, an
// element in double quotes when it holds a comma, a brace, a quote, a backslash or a
// space, with \ escaping the next character inside the quotes. NULL is left out.
func (w *Words) parse(s string) error {
	if len(s) < 2 || s[0] != '{' || s[len(s)-1] != '}' {
		return fmt.Errorf("models: %q is not an array", s)
	}
	body := s[1 : len(s)-1]
	words := Words{}
	for i := 0; i < len(body); {
		var word strings.Builder
		quoted := body[i] == '"'
		if quoted {
			i++
			for i < len(body) && body[i] != '"' {
				if body[i] == '\\' && i+1 < len(body) {
					i++
				}
				word.WriteByte(body[i])
				i++
			}
			if i >= len(body) {
				return fmt.Errorf("models: %q has an unclosed quote", s)
			}
			i++ // the closing quote
		} else {
			for i < len(body) && body[i] != ',' {
				word.WriteByte(body[i])
				i++
			}
		}
		if quoted || word.String() != "NULL" {
			words = append(words, word.String())
		}
		if i < len(body) {
			if body[i] != ',' {
				return fmt.Errorf("models: %q has something after a quoted element", s)
			}
			i++
		}
	}
	*w = words
	return nil
}
