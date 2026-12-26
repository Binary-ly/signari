package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/provider"
	"signari.dev/engine/internal/tokens"
)

// TokenStanding is what has become of a token since it was issued, read now
// (ADR-007). Each is a separate reason, because a caller says which.
type TokenStanding struct {
	// GrantRevoked: the family it was minted from is revoked or gone, a token naming
	// a grant this server cannot find being no token to honour. RFC 7009 §2.1's
	// cascade: revoking a refresh token SHOULD invalidate "all access tokens based
	// on the same authorization grant". Revocation is otherwise recorded per jti,
	// and an authorization with no refresh token has no grant to revoke.
	GrantRevoked bool
	// JTIRevoked: this token was revoked, or has no jti to be revoked by.
	JTIRevoked bool
	// SessionEnded: the session it was minted from has ended, and no offline grant
	// keeps it. A token from client credentials has no session.
	SessionEnded bool
	// HolderGone: its client is disabled or gone, or its subject is no longer an
	// active person or, for a token a client holds for itself, an enabled client.
	// A token with none of the above behind it has nothing else to end it.
	HolderGone bool
	// HeldToProfile: its client is held to a security profile. Every profile there is
	// is FAPI 2.0's, whose §5.4.1 binds resource servers as well as the token endpoint
	// (specs/fapi2.txt:2023-2027), so a resource holds the request to it too. It ends
	// nothing, and Live does not read it.
	HeldToProfile bool
}

// Live is whether the token may still be honoured.
func (t TokenStanding) Live() bool {
	return !t.GrantRevoked && !t.JTIRevoked && !t.SessionEnded && !t.HolderGone
}

// endedForAll is the answer when the question could not be asked. Fail CLOSED:
// the caller is asking "may I honour this credential", and the safe answer when
// nobody can tell is no. Answering yes would turn a database blip into a window
// where revoked tokens are accepted.
var endedForAll = TokenStanding{GrantRevoked: true, JTIRevoked: true, SessionEnded: true, HolderGone: true}

// tokenSessionLive is the SQL for whether a token minted under a session may still
// be used: the session is live, or the grant the token was minted from is an
// offline grant within its own lifetime, of somebody still active. Every
// check of a token's session asks this rather than SessionLive, or an offline
// grant would mint tokens that its own userinfo, introspection and token exchange
// refuse the moment the person signs out.
func tokenSessionLive(sid, grant string) string {
	return `(EXISTS (SELECT 1 FROM core.sessions s JOIN core.users u ON u.id = s.user_id
	                  WHERE s.sid = ` + sid + ` AND s.revoked_at IS NULL AND s.not_after > now()
	                    AND u.status = 'active' AND ` + OrgInService("u.org_id") + `)
	      OR EXISTS (SELECT 1 FROM core.refresh_token_families f JOIN core.users u ON u.id = f.user_id
	                  WHERE f.id = NULLIF(` + grant + `, '')::uuid AND f.sid = ` + sid + ` AND f.revoked_at IS NULL
	                    AND f.offline_not_after > now() AND u.status = 'active'
	                    AND ` + OrgInService("u.org_id") + `))`
}

// TokenStandingOf asks, in one statement, everything that can have ended a token
// since it was issued. These were four round trips, repeated at each of the eight
// places a token is accepted, and a place that asked three of them was how a
// disabled client's token stayed good.
//
// A subject shaped like a UUID that names a person is held to that person, so a
// client registered under somebody's id cannot stand in for them. The client's
// organisation must be in service too, which is the subject's as well.
func TokenStandingOf(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, c *tokens.AccessTokenClaims) (TokenStanding, error) {
	args, err := tokenStandingArgs(c)
	if err != nil {
		return endedForAll, err
	}
	return scanTokenStanding(q.QueryRow(ctx, tokenStandingStatement, args...))
}

// QueueTokenStandingOf is TokenStandingOf as one more statement in a batch the caller sends:
// what it asks depends on the token alone, so introspection asks it in the round trip that
// finds the client. The answer is read once the batch is closed, and is the same
// fail-closed answer TokenStandingOf gives when it could not be asked.
func QueueTokenStandingOf(b *pgx.Batch, c *tokens.AccessTokenClaims) func() (TokenStanding, error) {
	args, err := tokenStandingArgs(c)
	if err != nil {
		return func() (TokenStanding, error) { return endedForAll, err }
	}
	st, serr := endedForAll, errors.New("the batch holding a token's standing was not sent")
	b.Queue(tokenStandingStatement, args...).QueryRow(func(row pgx.Row) error {
		st, serr = scanTokenStanding(row)
		return nil
	})
	return func() (TokenStanding, error) { return st, serr }
}

func tokenStandingArgs(c *tokens.AccessTokenClaims) ([]any, error) {
	if c.JTI == "" {
		// A token with no jti cannot be individually revoked. Treated as revoked
		// rather than guessed at: every token minted here has one, so an absent
		// jti means it did not come from here in the shape expected.
		return nil, errors.New("access token has no jti")
	}
	var person *string
	if id, err := uuid.Parse(c.Subject); err == nil {
		s := id.String()
		person = &s
	}
	return []any{c.JTI, c.GrantID, c.SessionID, c.ClientID, person, c.Subject}, nil
}

func scanTokenStanding(row pgx.Row) (TokenStanding, error) {
	var st TokenStanding
	if err := row.Scan(&st.GrantRevoked, &st.JTIRevoked, &st.SessionEnded, &st.HolderGone, &st.HeldToProfile); err != nil {
		return endedForAll, fmt.Errorf("reading what has become of a token: %w", err)
	}
	return st, nil
}

// tokenStandingStatement is TokenStandingOf's one statement.
var tokenStandingStatement = `
		SELECT $2 <> '' AND NOT EXISTS (SELECT 1 FROM core.refresh_token_families
		                                 WHERE id = NULLIF($2, '')::uuid AND revoked_at IS NULL),
		       EXISTS (SELECT 1 FROM core.revoked_jtis WHERE jti = $1),
		       $3 <> '' AND NOT ` + tokenSessionLive("$3", "$2") + `,
		       NOT (EXISTS (SELECT 1 FROM core.clients c WHERE c.client_id = $4 AND c.enabled
		                     AND ` + OrgInService("c.org_id") + `)
		            AND CASE
		                  WHEN EXISTS (SELECT 1 FROM core.users WHERE id = $5::uuid)
		                    THEN EXISTS (SELECT 1 FROM core.users u WHERE u.id = $5::uuid AND u.status = 'active'
		                                  AND ` + OrgInService("u.org_id") + `)
		                  ELSE EXISTS (SELECT 1 FROM core.clients WHERE client_id = $6 AND enabled)
		                END),
		       EXISTS (SELECT 1 FROM core.clients WHERE client_id = $4 AND security_profile <> 'none')`

// UserinfoStandingAndPerson reads a token's live standing (ADR-007) and the
// active person's userinfo fields together in a single SQL statement and MVCC
// snapshot, probing core.users, core.clients, core.organizations, core.sessions,
// and core.refresh_token_families at most once each with zero caching.
func UserinfoStandingAndPerson(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, c *tokens.AccessTokenClaims) (TokenStanding, UserinfoPerson, bool, error) {
	args, err := userinfoStandingArgs(c)
	if err != nil {
		return endedForAll, UserinfoPerson{}, false, err
	}
	return scanUserinfoStandingAndPerson(q.QueryRow(ctx, userinfoStandingAndPersonStatement, args...))
}

// QueueUserinfoStandingAndPerson queues UserinfoStandingAndPerson onto b so
// /oauth2/userinfo executes its entire live authorization, revocation, and
// profile lookup in a single-statement batch round trip.
func QueueUserinfoStandingAndPerson(b *pgx.Batch, c *tokens.AccessTokenClaims) func() (TokenStanding, UserinfoPerson, bool, error) {
	args, err := userinfoStandingArgs(c)
	if err != nil {
		return func() (TokenStanding, UserinfoPerson, bool, error) {
			return endedForAll, UserinfoPerson{}, false, err
		}
	}
	st, person, found, serr := endedForAll, UserinfoPerson{}, false, errors.New("the batch holding a token's standing was not sent")
	b.Queue(userinfoStandingAndPersonStatement, args...).QueryRow(func(row pgx.Row) error {
		st, person, found, serr = scanUserinfoStandingAndPerson(row)
		return nil
	})
	return func() (TokenStanding, UserinfoPerson, bool, error) { return st, person, found, serr }
}

func userinfoStandingArgs(c *tokens.AccessTokenClaims) ([]any, error) {
	base, err := tokenStandingArgs(c)
	if err != nil {
		return nil, err
	}
	return append(base, string(ClaimInUserInfo), string(provider.HookUserinfo)), nil
}

func scanUserinfoStandingAndPerson(row pgx.Row) (TokenStanding, UserinfoPerson, bool, error) {
	var st TokenStanding
	var p UserinfoPerson
	var updatedAt *time.Time
	var personFound bool
	err := row.Scan(
		&p.Email, &p.Username, &p.EmailVerified, &p.Name, &p.Given, &p.Family,
		&p.Middle, &p.Nickname, &p.Profile, &p.Picture, &p.Website, &p.Gender,
		&p.Birthdate, &p.Zoneinfo, &p.Locale, &updatedAt, &p.Phone, &p.PhoneVerified, &p.Address,
		&p.OrgID, &p.ClientOfOrg, &p.RolesClaim, &p.HasMappers, &p.HasProvider, &p.AsJWT,
		&personFound,
		&st.GrantRevoked, &st.JTIRevoked, &st.SessionEnded, &st.HolderGone, &st.HeldToProfile,
	)
	if err != nil {
		return endedForAll, UserinfoPerson{}, false, fmt.Errorf("reading userinfo standing and person: %w", err)
	}
	if updatedAt != nil {
		p.UpdatedAt = *updatedAt
	}
	return st, p, personFound, nil
}

// userinfoStandingAndPersonStatement starts with SELECT + personClaimsColumns
// so round-trip tracers see the combined live read in the standing batch.
var userinfoStandingAndPersonStatement = `
		SELECT ` + personClaimsColumns + `,
		       COALESCE(u.org_id::text, ''),
		       COALESCE(u.id IS NOT NULL AND c.client_id IS NOT NULL AND c.org_id = u.org_id, false),
		       CASE WHEN u.id IS NOT NULL AND c.org_id = u.org_id THEN COALESCE(c.roles_claim, '') ELSE '' END,
		       COALESCE(u.id IS NOT NULL AND u.status = 'active'
		        AND EXISTS (SELECT 1 FROM core.claim_mappers m WHERE m.org_id = u.org_id AND m.destination = $7), false),
		       COALESCE(u.id IS NOT NULL AND u.status = 'active'
		        AND EXISTS (SELECT 1 FROM core.providers x WHERE x.org_id = u.org_id AND x.hook = $8), false),
		       CASE WHEN u.id IS NOT NULL AND c.org_id = u.org_id
		            THEN COALESCE(c.userinfo_signed_response_alg IS NOT NULL OR c.userinfo_encrypted_response_alg IS NOT NULL, false)
		            ELSE false END,
		       COALESCE(u.id IS NOT NULL AND u.status = 'active', false),
		       ($2 <> '' AND NOT COALESCE(f.id IS NOT NULL AND f.revoked_at IS NULL, false)),
		       EXISTS (SELECT 1 FROM core.revoked_jtis WHERE jti = $1),
		       ($3 <> '' AND NOT (
		           COALESCE(s.sid IS NOT NULL AND s.revoked_at IS NULL AND s.not_after > now()
		            AND CASE
		                  WHEN u.id IS NOT NULL AND s.user_id = u.id
		                    THEN (u.status = 'active' AND CASE
		                            WHEN u.org_id = c.org_id THEN COALESCE(co.status = 'active', false)
		                            ELSE ` + OrgInService("u.org_id") + `
		                          END)
		                  ELSE EXISTS (SELECT 1 FROM core.users su WHERE su.id = s.user_id AND su.status = 'active' AND ` + OrgInService("su.org_id") + `)
		                END, false)
		           OR
		           COALESCE(f.id IS NOT NULL AND f.sid = $3 AND f.revoked_at IS NULL
		            AND f.offline_not_after IS NOT NULL AND f.offline_not_after > now()
		            AND CASE
		                  WHEN u.id IS NOT NULL AND f.user_id = u.id
		                    THEN (u.status = 'active' AND CASE
		                            WHEN u.org_id = c.org_id THEN COALESCE(co.status = 'active', false)
		                            ELSE ` + OrgInService("u.org_id") + `
		                          END)
		                  ELSE EXISTS (SELECT 1 FROM core.users fu WHERE fu.id = f.user_id AND fu.status = 'active' AND ` + OrgInService("fu.org_id") + `)
		                END, false)
		       )),
		       NOT (COALESCE(c.enabled AND co.status = 'active', false)
		            AND COALESCE(CASE
		                  WHEN u.id IS NOT NULL THEN (u.status = 'active' AND CASE
		                        WHEN u.org_id = c.org_id THEN COALESCE(co.status = 'active', false)
		                        ELSE ` + OrgInService("u.org_id") + `
		                      END)
		                  WHEN $6 = $4 THEN COALESCE(c.enabled, false)
		                  ELSE EXISTS (SELECT 1 FROM core.clients sc WHERE sc.client_id = $6 AND sc.enabled)
		                END, false)),
		       COALESCE(c.security_profile <> 'none', false)
		  FROM (VALUES (1)) AS _one(v)
		  LEFT JOIN core.users u ON $5::uuid IS NOT NULL AND u.id = $5::uuid
		  LEFT JOIN core.clients c ON c.client_id = $4
		  LEFT JOIN core.organizations co ON co.id = c.org_id
		  LEFT JOIN core.sessions s ON $3 <> '' AND s.sid = $3
		  LEFT JOIN core.refresh_token_families f ON $2 <> '' AND f.id = NULLIF($2, '')::uuid`
