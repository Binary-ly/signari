// Package models are the console's read models: one struct per core_v1 view.
//
// The console role, signari_admin, holds SELECT on these views and nothing on schema
// core (ADR-004), so a model here can be read and never written: the database refuses
// the write, whatever the code tries. Every write goes through the engine's Admin API.
// A struct names only the columns the console shows; a view may have more.
package models

import (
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
	ID              string     `json:"id" db:"id"`
	OrgID           string     `json:"org_id" db:"org_id"`
	Username        string     `json:"username" db:"username"`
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
