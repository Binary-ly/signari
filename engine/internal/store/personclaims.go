package store

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"signari.dev/engine/internal/tokens"
)

// PersonClaims are what a person's standard claims (OIDC Core §5.1) are made from, read
// one way for the ID token and for userinfo, so the two cannot disagree on a value.
type PersonClaims struct {
	Email, Username, Name, Given, Family string
	EmailVerified                        bool
	Middle, Nickname, Profile, Picture   string
	Website, Gender, Birthdate, Zoneinfo string
	// Locale is the language the person's notices are written in, which is what the
	// locale claim says of them.
	Locale    string
	UpdatedAt time.Time
	Phone     string
	// PhoneVerified is whether phone_number_verified_at is set.
	PhoneVerified bool
	// Address is §5.1.1's object as stored, nil for none.
	Address []byte
}

// personClaimsColumns reads PersonClaims from core.users as u, in targets' order.
const personClaimsColumns = `COALESCE(u.email, ''), COALESCE(u.username, ''), u.email_verified_at IS NOT NULL,
	COALESCE(u.display_name, ''), COALESCE(u.given_name, ''), COALESCE(u.surname, ''),
	COALESCE(u.middle_name, ''), COALESCE(u.nickname, ''), COALESCE(u.profile_url, ''),
	COALESCE(u.picture_url, ''), COALESCE(u.website_url, ''), COALESCE(u.gender, ''),
	COALESCE(u.birthdate, ''), COALESCE(u.zoneinfo, ''), COALESCE(u.locale, ''), u.updated_at,
	COALESCE(u.phone_number, ''), u.phone_number_verified_at IS NOT NULL, u.address`

func (p *PersonClaims) targets() []any {
	return []any{&p.Email, &p.Username, &p.EmailVerified, &p.Name, &p.Given, &p.Family,
		&p.Middle, &p.Nickname, &p.Profile, &p.Picture, &p.Website, &p.Gender,
		&p.Birthdate, &p.Zoneinfo, &p.Locale, &p.UpdatedAt, &p.Phone, &p.PhoneVerified, &p.Address}
}

// PersonClaimsOf reads an active person's claims. A person who has gone or is no
// longer active is an error: minting a statement about them must not happen quietly.
func PersonClaimsOf(ctx context.Context, q rowQuerier, userID string) (PersonClaims, error) {
	var p PersonClaims
	if err := q.QueryRow(ctx, `SELECT `+personClaimsColumns+`
		FROM core.users u WHERE u.id = $1::uuid AND u.status = 'active'`, userID).Scan(p.targets()...); err != nil {
		return p, fmt.Errorf("loading identity claims for %s: %w", userID, err)
	}
	return p, nil
}

// Released is what the scopes granted release of p, OIDC Core §5.4: email and
// email_verified under email; the names, nickname, preferred_username, profile,
// picture, website, gender, birthdate, zoneinfo, locale and updated_at under profile;
// address under address; phone_number and phone_number_verified under phone. A claim
// whose value is not set is not released, except updated_at, which every person has.
func (p PersonClaims) Released(scopes []string) tokens.IdentityClaims {
	var c tokens.IdentityClaims
	if slices.Contains(scopes, "email") && p.Email != "" {
		verified := p.EmailVerified
		c.Email, c.EmailVerified = p.Email, &verified
	}
	if slices.Contains(scopes, "profile") {
		c.Name, c.GivenName, c.FamilyName, c.MiddleName = p.Name, p.Given, p.Family, p.Middle
		c.Nickname, c.Username, c.Profile, c.Picture = p.Nickname, p.Username, p.Profile, p.Picture
		c.Website, c.Gender, c.Birthdate, c.Zoneinfo, c.Locale = p.Website, p.Gender, p.Birthdate, p.Zoneinfo, p.Locale
		if !p.UpdatedAt.IsZero() {
			c.UpdatedAt = p.UpdatedAt.Unix()
		}
	}
	if slices.Contains(scopes, "address") && len(p.Address) > 0 {
		var a tokens.Address
		if json.Unmarshal(p.Address, &a) == nil && a != (tokens.Address{}) {
			c.Address = &a
		}
	}
	if slices.Contains(scopes, "phone") && p.Phone != "" {
		verified := p.PhoneVerified
		c.PhoneNumber, c.PhoneNumberVerified = p.Phone, &verified
	}
	return c
}

// ReleasedForScope is Released evaluated directly against a whitespace-separated
// scope string without allocating a slice of scope tokens.
func (p PersonClaims) ReleasedForScope(scope string) tokens.IdentityClaims {
	var c tokens.IdentityClaims
	if tokens.HasScope(scope, "email") && p.Email != "" {
		verified := p.EmailVerified
		c.Email, c.EmailVerified = p.Email, &verified
	}
	if tokens.HasScope(scope, "profile") {
		c.Name, c.GivenName, c.FamilyName, c.MiddleName = p.Name, p.Given, p.Family, p.Middle
		c.Nickname, c.Username, c.Profile, c.Picture = p.Nickname, p.Username, p.Profile, p.Picture
		c.Website, c.Gender, c.Birthdate, c.Zoneinfo, c.Locale = p.Website, p.Gender, p.Birthdate, p.Zoneinfo, p.Locale
		if !p.UpdatedAt.IsZero() {
			c.UpdatedAt = p.UpdatedAt.Unix()
		}
	}
	if tokens.HasScope(scope, "address") && len(p.Address) > 0 {
		var a tokens.Address
		if json.Unmarshal(p.Address, &a) == nil && a != (tokens.Address{}) {
			c.Address = &a
		}
	}
	if tokens.HasScope(scope, "phone") && p.Phone != "" {
		verified := p.PhoneVerified
		c.PhoneNumber, c.PhoneNumberVerified = p.Phone, &verified
	}
	return c
}
