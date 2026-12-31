package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"signari.dev/engine/internal/clients"
	"signari.dev/engine/internal/passwords"
)

// Dynamic client registration storage, RFC 7591 / RFC 7592.

var (
	// ErrRegistrationClosed covers every reason a caller may not register: the
	// organisation has it turned off, the token is unknown, revoked, expired or
	// spent. One error, because distinguishing them lets a caller map where
	// registration is open.
	ErrRegistrationClosed = errors.New("registration is not available")
	ErrRegistrationFull   = errors.New("dynamic registration ceiling reached")
)

// RegistrationPolicy is what an organisation allows.
type RegistrationPolicy struct {
	Enabled           bool
	Open              bool
	MaxClients        int
	AllowedScopes     []string
	AllowConfidential bool
}

// LoadRegistrationPolicy returns the policy, or a closed one when there is none.
//
// Absent means closed, never open. A deployment that has never thought about
// dynamic registration must not have it switched on by a missing row.
func LoadRegistrationPolicy(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, orgID string) (*RegistrationPolicy, error) {
	p := &RegistrationPolicy{}
	err := db.QueryRow(ctx, `
		SELECT enabled, open, max_clients, allowed_scopes, allow_confidential
		FROM core.registration_policies WHERE org_id = $1::uuid`, orgID).
		Scan(&p.Enabled, &p.Open, &p.MaxClients, &p.AllowedScopes, &p.AllowConfidential)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return &RegistrationPolicy{}, nil
		}
		return nil, err
	}
	return p, nil
}

// SingleOpenRegistrationOrg returns the one organisation with open registration.
//
// Exactly one, or nothing. With several, a request carrying no token names no
// organisation, and picking one would put a stranger's client in somebody's
// tenant on the strength of a guess. Among instanceID's organisations:
// another instance's open registration is that issuer's.
func SingleOpenRegistrationOrg(ctx context.Context, db Querier, instanceID string) (string, error) {
	// Counted whether or not each is in service, so suspending one of two does
	// not quietly send the strangers to the other; the one found must be in
	// service.
	rows, err := db.Query(ctx, `
		SELECT org_id::text, `+OrgInService("org_id")+` FROM core.registration_policies
		WHERE enabled AND open AND `+InInstance("org_id", "$1")+` LIMIT 2`, instanceID)
	if err != nil {
		return "", err
	}
	defer rows.Close()

	var found []string
	var serving bool
	for rows.Next() {
		var id string
		if err := rows.Scan(&id, &serving); err != nil {
			return "", err
		}
		found = append(found, id)
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	if len(found) != 1 || !serving {
		return "", ErrRegistrationClosed
	}
	return found[0], nil
}

// RegistrationTokenOrg is a read-only eligibility check before doing work on
// an applicant's behalf. It does not reserve a use or authorize the final write.
func RegistrationTokenOrg(ctx context.Context, db *pgxpool.Pool, hash []byte, instanceID string) (string, error) {
	var org string
	err := db.QueryRow(ctx, `
		SELECT t.org_id::text FROM core.registration_tokens t
		JOIN core.registration_policies p ON p.org_id = t.org_id
		WHERE t.token_hash = $1 AND t.revoked_at IS NULL AND p.enabled
		  AND (t.remaining IS NULL OR t.remaining > 0)
		  AND (t.expires_at IS NULL OR t.expires_at > clock_timestamp())
		  AND `+OrgInService("t.org_id")+`
		  AND `+InInstance("t.org_id", "$2"), hash, instanceID).Scan(&org)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrRegistrationClosed
	}
	return org, err
}

// RedeemRegistrationToken rechecks and spends one use inside the caller's
// transaction. Check the clock after any wait for a concurrent redemption
// or revocation. Unlimited tokens need a lock but no counter write.
func RedeemRegistrationToken(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, hash []byte, instanceID string) (orgID, tokenID string, err error) {
	err = db.QueryRow(ctx, `
		WITH locked AS MATERIALIZED (
			SELECT t.id, t.org_id, t.remaining, t.expires_at
			FROM core.registration_tokens t
			JOIN core.registration_policies p ON p.org_id = t.org_id
			WHERE t.token_hash = $1 AND t.revoked_at IS NULL AND p.enabled
			  AND (t.remaining IS NULL OR t.remaining > 0)
			  AND `+OrgInService("t.org_id")+`
			  AND `+InInstance("t.org_id", "$2")+`
			FOR UPDATE OF t
		), valid AS MATERIALIZED (
			SELECT * FROM locked WHERE expires_at IS NULL OR expires_at > clock_timestamp()
		), spent AS (
			UPDATE core.registration_tokens t SET remaining = v.remaining - 1
			FROM valid v WHERE t.id = v.id AND v.remaining IS NOT NULL
			RETURNING t.org_id, t.id
		)
		SELECT org_id::text, id::text FROM spent
		UNION ALL
		SELECT org_id::text, id::text FROM valid WHERE remaining IS NULL`, hash, instanceID).Scan(&orgID, &tokenID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", ErrRegistrationClosed
	}
	return orgID, tokenID, err
}

// Lock the organisation against suspension and serialize registrations only
// within its policy. Under READ COMMITTED the subsequent count sees the previous
// holder's insert even if this request started before the other one committed.
func lockRegistrationPolicy(ctx context.Context, tx pgx.Tx, orgID, instanceID string) (*RegistrationPolicy, error) {
	var p RegistrationPolicy
	err := tx.QueryRow(ctx, `
		SELECT p.enabled, p.open, p.max_clients, p.allowed_scopes, p.allow_confidential
		FROM core.organizations o JOIN core.registration_policies p ON p.org_id = o.id
		WHERE o.id = $1::uuid AND o.status = 'active' AND ($2::text = '' OR o.instance_id::text = $2)
		FOR SHARE OF o FOR NO KEY UPDATE OF p`, orgID, instanceID).
		Scan(&p.Enabled, &p.Open, &p.MaxClients, &p.AllowedScopes, &p.AllowConfidential)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrRegistrationClosed
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// Omission takes the organisation's default. An explicit request with
// no permitted scope must never turn into a grant of some different scope.
func registrationScopes(requested, allowed []string) ([]string, error) {
	if len(requested) == 0 {
		requested = allowed
	}
	permit := make(map[string]bool, len(allowed))
	for _, scope := range allowed {
		permit[scope] = true
	}
	var granted []string
	for _, scope := range requested {
		if permit[scope] {
			granted = append(granted, scope)
			delete(permit, scope)
		}
	}
	if len(granted) == 0 {
		return nil, fmt.Errorf("%w: no requested scope is permitted", ErrInvalidClientSetting)
	}
	return granted, nil
}

// CountDynamicClients is what the per-organisation ceiling is measured against.
func CountDynamicClients(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, orgID string) (int, error) {
	var n int
	err := db.QueryRow(ctx, `
		SELECT count(*) FROM core.clients
		WHERE org_id = $1::uuid AND dynamically_registered`, orgID).Scan(&n)
	return n, err
}

// NewClientRegistration is what the handler asks for.
type NewClientRegistration struct {
	InitiateLoginURI string
	OrgID            string
	DisplayName      string
	RedirectURIs     []string
	Scopes           []string
	Confidential     bool
	LogoutURI        string
	InstanceID       string
	// InitialTokenHash is nil only for a registration without credentials.
	InitialTokenHash []byte

	// DPoPBound is RFC 9449 §5.2's `dpop_bound_access_tokens`. A client may only
	// ever set this on itself, and setting it can only cause its own requests to
	// be refused, so it is safe to honour from open registration.
	DPoPBound bool

	// Logout is the sign-out registration, written in the same transaction by
	// SetClientLogout.
	Logout ClientLogout

	// Settings are what a registrant may set on itself and only itself: the
	// algorithm its tokens are signed with, and that it must push its
	// authorization requests. Written by SetClientSettings in the same
	// transaction. Never the lifetimes or first-party: how long a stranger's
	// tokens outlive their revocation, and whether it skips consent, are the
	// operator's decisions.
	Settings ClientSettings

	// JWKS is the registrant's public keys, nil for none: what it signs requests with
	// and has responses encrypted to. How it authenticates is another matter.
	JWKS []byte

	// LocalizedNames is RFC 7591 section 2.2's client_name#<tag> members, by tag as
	// sent. Written by SetClientNames in the same transaction.
	LocalizedNames map[string]string
}

// RegisteredClient is what came back.
type RegisteredClient struct {
	InitiateLoginURI    string
	ClientID            string
	OrgID               string
	DisplayName         string
	ClientSecret        string
	RegistrationToken   string
	RedirectURIs        []string
	Scopes              []string
	GrantTypes          []string
	ResponseTypes       []string
	AuthMethod          string
	RegisteredAt        *time.Time
	DPoPBound           bool
	Settings            ClientSettingsView
	LocalizedNames      map[string]string
	PostLogout          []string
	Frontchannel        string
	Backchannel         string
	FrontchannelSession bool
	BackchannelSession  bool
	PublicKeys          []byte

	instanceID     string
	managementHash []byte
}

// RegisterClient creates a self-registered client.
func RegisterClient(ctx context.Context, db *pgxpool.Pool, in NewClientRegistration) (*RegisteredClient, error) {
	clientID, err := randomToken(24)
	if err != nil {
		return nil, err
	}
	regToken, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	regHash := sha256.Sum256([]byte(regToken))

	clientID = "dyn_" + clientID
	var clientSecret string

	kind := "public"
	var secretHash *string
	if in.Confidential {
		secret, serr := randomToken(32)
		if serr != nil {
			return nil, serr
		}
		// 32 bytes from the system random source -- 256 bits. Hashed by its
		// entropy rather than as though it were a password; see
		// internal/clients. Without this a dynamically registered client pays
		// 33 ms per token request while a CLI-created one pays under one,
		// which is an inconsistency nobody would predict from the outside.
		hashed, ok := clients.HashSecret(secret)
		if !ok {
			h := passwords.Shared()
			var herr error
			hashed, herr = h.Hash(ctx, secret)
			if herr != nil {
				return nil, herr
			}
		}
		kind = "confidential"
		secretHash = &hashed
		clientSecret = secret
	}

	tx, err := db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	policy, err := lockRegistrationPolicy(ctx, tx, in.OrgID, in.InstanceID)
	if err != nil {
		return nil, err
	}
	if !policy.Enabled {
		return nil, ErrRegistrationClosed
	}
	if in.InitialTokenHash == nil {
		// A second open organisation may have appeared since preflight.
		org, err := SingleOpenRegistrationOrg(ctx, tx, in.InstanceID)
		if err != nil {
			return nil, err
		}
		if !policy.Open || org != in.OrgID {
			return nil, ErrRegistrationClosed
		}
	}
	count, err := CountDynamicClients(ctx, tx, in.OrgID)
	if err != nil {
		return nil, err
	}
	if count >= policy.MaxClients {
		return nil, fmt.Errorf("%w: this organisation has reached its limit of %d dynamically registered clients", ErrRegistrationFull, policy.MaxClients)
	}
	scopes, err := registrationScopes(in.Scopes, policy.AllowedScopes)
	if err != nil {
		return nil, err
	}
	if !policy.AllowConfidential {
		kind, secretHash, clientSecret = "public", nil, ""
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO core.clients
			(client_id, org_id, display_name, client_type, client_secret_hash,
			 scopes, backchannel_logout_uri, dynamically_registered,
			 registration_token_hash, registered_at, dpop_bound_access_tokens,
			 token_endpoint_auth_method, registered_initiate_login_uri)
		VALUES ($1, $2::uuid, $3, $4, $5, $6, NULLIF($7,''), true, $8, now(), $9,
		        -- What the registration response tells the registrant (register.go).
		        CASE WHEN $4 = 'public' THEN 'none' ELSE 'client_secret_basic' END, NULLIF($10,''))`,
		clientID, in.OrgID, in.DisplayName, kind, secretHash, scopes,
		in.LogoutURI, regHash[:], in.DPoPBound, in.InitiateLoginURI); err != nil {
		return nil, fmt.Errorf("creating the client: %w", err)
	}

	for _, u := range in.RedirectURIs {
		// Dynamic registration is open to anybody who holds a registration
		// token, which makes it the LAST place to skip validation -- and it was
		// the only registration path with none at all.
		if err := clients.ValidateRedirectURI(u); err != nil {
			return nil, fmt.Errorf("redirect_uri %q: %w", u, err)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO core.client_redirect_uris (client_id, redirect_uri)
			VALUES ($1, $2)`, clientID, u); err != nil {
			return nil, fmt.Errorf("registering redirect_uri %q: %w", u, err)
		}
	}
	if err := SetClientLogout(ctx, tx, clientID, in.Logout); err != nil {
		return nil, err
	}
	if in.Settings.AccessTokenTTL != nil || in.Settings.RefreshTokenTTL != nil || in.Settings.FirstParty != nil ||
		in.Settings.IssuerAlias != nil {
		return nil, fmt.Errorf("%w: token lifetimes, consent skipping and issuer aliases are not "+
			"dynamic registration metadata", ErrInvalidClientSetting)
	}
	if in.JWKS != nil {
		if _, err := SetClientMessageKeys(ctx, tx, clientID, in.JWKS); err != nil {
			return nil, err
		}
	}
	if err := SetClientSettings(ctx, tx, clientID, in.Settings); err != nil {
		return nil, err
	}
	if err := SetClientNames(ctx, tx, in.OrgID, clientID, in.LocalizedNames); err != nil {
		return nil, err
	}

	saved, err := registeredClient(ctx, tx, clientID, regHash[:], in.InstanceID)
	if err != nil {
		return nil, err
	}
	if in.InitialTokenHash != nil {
		org, _, err := RedeemRegistrationToken(ctx, tx, in.InitialTokenHash, in.InstanceID)
		if err != nil {
			return nil, err
		}
		if org != in.OrgID {
			return nil, ErrRegistrationClosed
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	saved.ClientSecret, saved.RegistrationToken = clientSecret, regToken
	return saved, nil
}

// LoadRegisteredClient finds a dynamically registered client by its management
// token.
//
// Both conditions matter: the token must match AND the client must be
// dynamically registered. Without the second, a leaked registration token could
// be pointed at an operator-created client id and read it back. And the client
// must be one of instanceID's.
func LoadRegisteredClient(ctx context.Context, db *pgxpool.Pool, clientID string, tokenHash []byte,
	instanceID string) (*RegisteredClient, error) {
	// The base row, translated names and client settings must all describe
	// the same revision even during a replacement.
	tx, err := db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	c, err := registeredClient(ctx, tx, clientID, tokenHash, instanceID)
	if err != nil {
		return nil, err
	}
	return c, tx.Commit(ctx)
}

func registeredClient(ctx context.Context, tx pgx.Tx, clientID string, tokenHash []byte, instanceID string) (*RegisteredClient, error) {
	c := &RegisteredClient{instanceID: instanceID, managementHash: tokenHash}
	err := tx.QueryRow(ctx, `
		SELECT c.client_id, c.org_id::text, c.display_name, c.scopes, c.grant_types, c.response_types,
		       c.token_endpoint_auth_method, c.registered_at, c.dpop_bound_access_tokens,
		       COALESCE(c.backchannel_logout_uri, ''), c.backchannel_logout_session_required, c.jwks, COALESCE(c.registered_initiate_login_uri, ''),
		       ARRAY(SELECT redirect_uri FROM core.client_redirect_uris
		             WHERE client_id = c.client_id ORDER BY redirect_uri)
		FROM core.clients c
		WHERE c.client_id = $1 AND c.dynamically_registered AND c.registration_token_hash = $2
		  AND `+InInstance("c.org_id", "$3"), clientID, tokenHash, instanceID).
		Scan(&c.ClientID, &c.OrgID, &c.DisplayName, &c.Scopes, &c.GrantTypes, &c.ResponseTypes, &c.AuthMethod,
			&c.RegisteredAt, &c.DPoPBound, &c.Backchannel, &c.BackchannelSession, &c.PublicKeys, &c.InitiateLoginURI, &c.RedirectURIs)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrRegistrationClosed
	}
	if err != nil {
		return nil, err
	}
	if c.Settings, err = ClientSettingsOf(ctx, tx, clientID); err != nil {
		return nil, err
	}
	if c.LocalizedNames, err = ClientNames(ctx, tx, clientID); err != nil {
		return nil, err
	}
	c.PostLogout, c.Frontchannel, c.FrontchannelSession, err = ClientLogoutOf(ctx, tx, clientID)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// RegisteredSubject is how a registrant's update names people. Type "" keeps the one
// the client has. Sector is the host of a sector_identifier_uri the new redirect URIs
// were found in, "" for none.
type RegisteredSubject struct{ Type, Sector string }

// UpdateRegisteredClient replaces what a registrant may change of their own client:
// its name, in each language it gives one in, where it may be redirected, what it may
// ask for and how it names people. In one transaction, since a client caught between
// the statements would have no redirect at all. RFC 7592 section 2.2's update replaces
// the metadata, so names and a login URI it leaves out are gone. The portal's
// launch address belongs to the administrator and stays untouched.
func UpdateRegisteredClient(ctx context.Context, db *pgxpool.Pool, c *RegisteredClient, name string, names map[string]string,
	redirectURIs, requested []string, subject RegisteredSubject, initiateLoginURI string) (*RegisteredClient, error) {
	tx, err := db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	policy, err := lockRegistrationPolicy(ctx, tx, c.OrgID, c.instanceID)
	if err != nil {
		return nil, err
	}
	scopes, err := registrationScopes(requested, policy.AllowedScopes)
	if err != nil {
		return nil, err
	}
	tag, err := tx.Exec(ctx, `UPDATE core.clients SET display_name = $2, scopes = $3, updated_at = now(),
		registered_initiate_login_uri = NULLIF($6,'')
		WHERE client_id = $1 AND dynamically_registered AND org_id = $4::uuid AND registration_token_hash = $5`,
		c.ClientID, name, scopes, c.OrgID, c.managementHash, initiateLoginURI)
	if err != nil {
		return nil, fmt.Errorf("updating a registered client: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return nil, ErrRegistrationClosed
	}
	if err := SetClientNames(ctx, tx, c.OrgID, c.ClientID, names); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM core.client_redirect_uris WHERE client_id = $1`, c.ClientID); err != nil {
		return nil, fmt.Errorf("replacing a registered client's redirects: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO core.client_redirect_uris (client_id, redirect_uri)
		SELECT $1, unnest($2::text[])`, c.ClientID, redirectURIs); err != nil {
		return nil, fmt.Errorf("replacing a registered client's redirects: %w", err)
	}
	if err := keepRegisteredSector(ctx, tx, c.ClientID, redirectURIs, subject); err != nil {
		return nil, err
	}
	updated, err := registeredClient(ctx, tx, c.ClientID, c.managementHash, c.instanceID)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return updated, nil
}

// keepRegisteredSector holds an update to the sector the client has. A pairwise
// client's redirect URIs are where its sector's subjects are sent, so new ones must be
// vouched for by that sector: by a sector_identifier_uri on it that lists them, or by
// having it as their one host (specs/oidc-core.txt:5229-5258). Left as it was beside
// redirects it does not cover, the sector's subjects would go to an address it never
// named; moved, it would change what the client calls everybody.
func keepRegisteredSector(ctx context.Context, tx pgx.Tx, clientID string, redirectURIs []string,
	subject RegisteredSubject) error {
	var kind, sector string
	if err := tx.QueryRow(ctx, `SELECT subject_type, sector FROM core.clients WHERE client_id = $1 FOR UPDATE`,
		clientID).Scan(&kind, &sector); err != nil {
		return err
	}
	if subject.Type != "" {
		kind = subject.Type
	}
	want := strings.ToLower(subject.Sector)
	if kind == "pairwise" && want == "" {
		var why string
		if want, why = RedirectSector(redirectURIs); why != "" {
			return fmt.Errorf("%w: %s; a pairwise client names it with a sector_identifier_uri",
				ErrInvalidClientSetting, why)
		}
	}
	switch {
	case want == "":
		want = sector
	case sector != "" && want != sector:
		return fmt.Errorf("%w: this client's subjects belong to the sector %s, not %s; a sector_identifier_uri on %s "+
			"that lists these redirect URIs keeps everybody's subject as it is",
			ErrInvalidClientSetting, sector, want, sector)
	case !sectorShape.MatchString(want):
		return fmt.Errorf("%w: a sector is a host name, not %q", ErrInvalidClientSetting, want)
	}
	_, err := tx.Exec(ctx, `UPDATE core.clients SET subject_type = $2, sector = $3, updated_at = now()
		WHERE client_id = $1`, clientID, kind, want)
	return err
}

// DeleteRegisteredClient removes a self-registered client.
func DeleteRegisteredClient(ctx context.Context, db *pgxpool.Pool, c *RegisteredClient) error {
	tag, err := db.Exec(ctx, `DELETE FROM core.clients
		WHERE client_id = $1 AND dynamically_registered AND org_id = $2::uuid
		  AND registration_token_hash = $3 AND `+InInstance("org_id", "$4"), c.ClientID, c.OrgID, c.managementHash, c.instanceID)
	if err == nil && tag.RowsAffected() != 1 {
		return ErrRegistrationClosed
	}
	return err
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", fmt.Errorf("generating a token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// AnyRegistrationEnabled reports whether dynamic registration is on anywhere
// in instanceID.
//
// Discovery uses it to decide whether to advertise registration_endpoint. A
// document naming an endpoint that answers 401 to every possible caller is
// worse than one that omits it: the client tries, fails, and blames itself.
func AnyRegistrationEnabled(ctx context.Context, db *pgxpool.Pool, instanceID string) (bool, error) {
	var on bool
	err := db.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM core.registration_policies
		  WHERE enabled AND `+InInstance("org_id", "$1")+`)`, instanceID).Scan(&on)
	return on, err
}
