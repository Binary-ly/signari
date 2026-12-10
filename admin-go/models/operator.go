package models

import (
	"strconv"
	"time"
)

// Operator is a row of the console's own table of accounts, users in schema admin, which
// the PHP console made and both consoles share until the cutover.
//
// Most rows are nobody's to sign in with: an operator who signs in through Signari had one
// made at their first sign-in on the PHP console, and its password is forty random
// characters nobody was shown. The rows signed in with here are the break-glass account
// (signari:operator-create --break-glass), for when Signari itself is what is broken, and,
// on a console with no Signari sign-in, a local account from before. Each signs in with
// its password and a code from an authenticator app, and writes with the deployment's
// SIGNARI_ADMIN_TOKEN, which the engine records as break-glass on every change.
//
// The secret and the recovery codes are stored as the PHP console's Filament stores them,
// encrypted under APP_KEY (the recovery codes as a JSON list of bcrypt hashes), so an
// account enrolled on either console signs in to the other.
type Operator struct {
	ID int64 `json:"id" db:"id"`
	// OrgID is the organisation the operator administers: nil for none, and then every
	// screen shows them nothing.
	OrgID           *string    `json:"org_id" db:"org_id"`
	Name            string     `json:"name" db:"name"`
	Email           string     `json:"email" db:"email"`
	EmailVerifiedAt *time.Time `json:"email_verified_at" db:"email_verified_at"`
	// Password is a bcrypt hash, $2y$ as PHP writes it.
	Password      string  `json:"-" db:"password"`
	RememberToken *string `json:"-" db:"remember_token"`
	// AppAuthenticationSecret is the TOTP secret, base32, encrypted; nil until enrolled.
	AppAuthenticationSecret *string `json:"-" db:"app_authentication_secret"`
	// AppAuthenticationRecoveryCodes is the unused recovery codes' bcrypt hashes, a JSON
	// list, encrypted.
	AppAuthenticationRecoveryCodes *string `json:"-" db:"app_authentication_recovery_codes"`
	// AppAuthenticationLastStep is the last time step a code was accepted for: a code at
	// or before it is refused, so a code seen once cannot be used again.
	AppAuthenticationLastStep *int64 `json:"-" db:"app_authentication_last_step"`
	// SignariUserID is the person in Signari a row made at a Signari sign-in stands for.
	SignariUserID *string    `json:"signari_user_id" db:"signari_user_id"`
	BreakGlass    bool       `json:"break_glass" db:"break_glass"`
	CreatedAt     *time.Time `json:"created_at" db:"created_at"`
	UpdatedAt     *time.Time `json:"updated_at" db:"updated_at"`
}

func (Operator) TableName() string { return "users" }

// AuthIdentifier is the account's id as text, as the session and the remember cookie hold
// it: the same text earlier releases read from ID, so sessions already open still match.
func (o Operator) AuthIdentifier() string { return strconv.FormatInt(o.ID, 10) }

// AuthPassword is the bcrypt hash sign-in checks, which the session also signs: changing the
// password ends every session signed in with the old one.
func (o Operator) AuthPassword() string { return o.Password }

// AuthRememberToken is the account's remember token, "" when it has none.
func (o Operator) AuthRememberToken() string {
	if o.RememberToken == nil {
		return ""
	}
	return *o.RememberToken
}

// Enrolled reports whether the operator has set up their authenticator app.
func (o Operator) Enrolled() bool {
	return o.AppAuthenticationSecret != nil && *o.AppAuthenticationSecret != ""
}
