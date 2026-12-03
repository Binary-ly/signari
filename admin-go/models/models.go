// Package models are the console's read models: one struct per core_v1 view.
//
// The console role, signari_admin, holds SELECT on these views and nothing on schema
// core (ADR-004), so a model here can be read and never written: the database refuses
// the write, whatever the code tries. Every write goes through the engine's Admin API.
// A struct names only the columns the console shows; a view may have more.
package models

import "time"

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
