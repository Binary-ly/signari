package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/scim"
)

// LoadSCIMTargets returns the provisioning targets, secrets unsealed: every
// enabled one, or only those of orgID, or only the one named by slug.
//
// A slug is unique within an organisation, not across them, so asking for one
// by slug alone used to return every tenant's target of that name, and a sync
// of "slack" provisioned all of them. Without orgID a slug must now name one
// organisation's target, or the call refuses.
//
// A target that takes the authorization code grant is handed what keeps its
// refresh token, which needs conn to begin a transaction of its own: a pool or a
// connection outside one does, and anything else leaves the target unable to ask
// for a token, said when it tries.
func LoadSCIMTargets(ctx context.Context, conn Querier, root *keys.RootKey, orgID, only string) ([]scim.Target, error) {
	return loadSCIMTargets(ctx, conn, root, orgID, only, true)
}

// beginner is a connection that can begin a transaction.
type beginner interface {
	Begin(context.Context) (pgx.Tx, error)
}

func loadSCIMTargets(ctx context.Context, conn Querier, root *keys.RootKey, orgID, only string,
	enabledOnly bool) ([]scim.Target, error) {
	rows, err := conn.Query(ctx, `
		SELECT t.id::text, t.org_id::text, t.slug, t.display_name, t.base_url, t.token,
		       t.dry_run, t.on_deactivate, t.kind,
		       COALESCE(t.credentials_enc, ''::bytea),
		       COALESCE(t.impersonate, ''), COALESCE(t.target_domain, ''),
		       ARRAY(SELECT s.group_id::text FROM core.scim_target_scope_groups s WHERE s.target_id = t.id),
		       t.recreate_missing,
		       COALESCE(t.oauth_token_url, ''), COALESCE(t.oauth_client_id, ''), COALESCE(t.oauth_scope, ''),
		       t.compatibility, t.oauth_client_auth, COALESCE(t.oauth_authorize_url, '')
		FROM core.scim_targets t
		WHERE (t.enabled OR NOT $3) AND ($1 = '' OR t.slug = $1) AND ($2 = '' OR t.org_id = $2::uuid)
		ORDER BY t.slug`, only, orgID, enabledOnly)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []scim.Target
	for rows.Next() {
		var t scim.Target
		var sealed []byte
		var sealedCreds []byte
		if err := rows.Scan(&t.ID, &t.OrgID, &t.Slug, &t.DisplayName, &t.BaseURL,
			&sealed, &t.DryRun, &t.OnDeactivate, &t.Kind,
			&sealedCreds, &t.Impersonate, &t.TargetDomain, &t.ScopeGroupIDs, &t.RecreateMissing,
			&t.OAuthTokenURL, &t.OAuthClientID, &t.OAuthScope, &t.Compatibility, &t.OAuthClientAuth,
			&t.OAuthAuthorizeURL); err != nil {
			return nil, err
		}
		if b, ok := conn.(beginner); ok && t.OAuthAuthorizeURL != "" {
			t.Refresh = scimRefresh{db: b, root: root, targetID: t.ID}
		}
		// A SCIM target's secret is a bearer token; a native one's is a service
		// account or a client secret. Both are sealed, and only the one this
		// target actually uses is opened.
		if t.Kind == "" || t.Kind == "scim" {
			plain, err := root.Open(sealed, "scim_token")
			if err != nil {
				return nil, fmt.Errorf("unsealing the token for target %q: %w", t.Slug, err)
			}
			t.Token = string(plain)
		} else if len(sealedCreds) > 0 {
			plain, err := root.Open(sealedCreds, "provision_credentials")
			if err != nil {
				return nil, fmt.Errorf("unsealing credentials for target %q: %w", t.Slug, err)
			}
			t.Credentials = plain
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if only != "" && orgID == "" && len(out) > 1 {
		return nil, fmt.Errorf("%q names a SCIM target in more than one organisation; "+
			"give -org to say which", only)
	}
	return out, nil
}

// SCIMDesiredUser is what a target SHOULD hold for one of our users.
type SCIMDesiredUser struct {
	UserID      string
	UserName    string
	DisplayName string
	Email       string
	Active      bool
	// RemoteID is empty when this user has never been provisioned to the target.
	RemoteID string
	Synced   bool
	// PreviousIntent is what the last sync asked for. A failed suspension
	// is retried without counting it as another new removal on each pass.
	PreviousIntent bool
}

// SCIMDesiredState lists what a target should hold, from our side.
//
// # Why every user, not a queue of changes
//
// The obvious design is an event queue: user deactivated, enqueue a
// deprovision. It is also how deprovisioning silently fails -- an event dropped
// during a restart, exhausted after its last retry, or enqueued while the
// target was misconfigured leaves a live account for somebody who has left, and
// nothing will ever try again because the event is gone.
//
// Reconciling from desired state has no such hole. Whatever went wrong last
// time, the next pass sees the same disagreement and fixes it.
func SCIMDesiredState(ctx context.Context, conn Querier, target scim.Target) ([]SCIMDesiredUser, error) {
	scope := target.ScopeGroupIDs
	if scope == nil {
		scope = []string{}
	}
	rows, err := conn.Query(ctx, `
		SELECT u.id::text,
		       COALESCE(NULLIF(u.username,''), u.email, u.id::text),
		       COALESCE(u.email,''),
		       -- Active AT THIS TARGET, which is not the same as active here.
		       --
		       -- Somebody who leaves the scope's groups is still an active user of
		       -- this deployment and must become INACTIVE at the target, so the
		       -- reconciliation deactivates their remote account. Reporting the
		       -- account's own status instead would leave a live account for
		       -- somebody who lost access — the precise failure that
		       -- reconciling from desired state is supposed to make impossible.
		       --
		       -- In a scope group or a group inside one.
		       u.status = 'active' AND (cardinality($3::uuid[]) = 0 OR EXISTS (
		           SELECT 1 FROM core.groups_of(u.id) gm
		           WHERE gm.group_id = ANY($3::uuid[]))),
		       COALESCE(l.remote_id,''),
		       l.last_synced_at IS NOT NULL,
               COALESCE(l.should_be_active, false)
		FROM core.users u
		LEFT JOIN core.scim_links l
		       ON l.user_id = u.id AND l.target_id = $1::uuid
		WHERE u.org_id = $2::uuid
		  -- Users never provisioned AND already inactive are skipped: there is
		  -- nothing at the target to correct, and listing them would bury the
		  -- rows that need action.
		  AND (l.remote_id IS NOT NULL OR u.status = 'active')
		  -- The target's scope, when it has one.
		  --
		  -- Note what this does NOT do: it does not skip somebody who has left
		  -- the group and still has an account there. They fall out of the
		  -- "active" half and stay in through the remote_id test, so the
		  -- next pass deactivates them at the target. Filtering them out
		  -- entirely would leave a live account for somebody who lost access,
		  -- which is the exact failure reconciling-from-desired-state exists to
		  -- prevent.
		  AND (cardinality($3::uuid[]) = 0 OR l.remote_id IS NOT NULL OR EXISTS (
		        SELECT 1 FROM core.groups_of(u.id) gm
		        WHERE gm.group_id = ANY($3::uuid[])))
		ORDER BY u.created_at`, target.ID, target.OrgID, scope)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []SCIMDesiredUser
	for rows.Next() {
		var d SCIMDesiredUser
		if err := rows.Scan(&d.UserID, &d.UserName, &d.Email, &d.Active,
			&d.RemoteID, &d.Synced, &d.PreviousIntent); err != nil {
			return nil, err
		}
		d.DisplayName = d.UserName
		out = append(out, d)
	}
	return out, rows.Err()
}

// RecordSCIMLink stores the id a target assigned to one of our users.
func RecordSCIMLink(ctx context.Context, conn Execer, targetID, userID, orgID, remoteID string, active bool) error {
	_, err := conn.Exec(ctx, `
		INSERT INTO core.scim_links
			(target_id, user_id, org_id, remote_id, should_be_active, last_synced_at)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, now())
		ON CONFLICT (target_id, user_id) DO UPDATE
			SET remote_id = EXCLUDED.remote_id,
			    should_be_active = EXCLUDED.should_be_active,
			    last_synced_at = now()`,
		targetID, userID, orgID, remoteID, active)
	return err
}

// MarkSCIMIntent records what we want the remote account to be, WITHOUT
// claiming it has happened.
//
// last_synced_at is deliberately not touched. The intent and the confirmation
// are separate facts, and collapsing them is what makes a failed deprovision
// look like a completed one.
func MarkSCIMIntent(ctx context.Context, conn Execer, targetID, userID string, active bool) error {
	_, err := conn.Exec(ctx, `
		UPDATE core.scim_links SET should_be_active = $3
		WHERE target_id = $1::uuid AND user_id = $2::uuid`, targetID, userID, active)
	return err
}

// scimLinkEligible rechecks the user and the current target scope after
// network calls. The query must join the link sl to its user u.
const scimLinkEligible = `
	u.status = 'active' AND (
		NOT EXISTS (SELECT 1 FROM core.scim_target_scope_groups s WHERE s.target_id = sl.target_id)
		OR EXISTS (SELECT 1 FROM core.groups_of(u.id) m
			JOIN core.scim_target_scope_groups s ON s.group_id = m.group_id
			WHERE s.target_id = sl.target_id))`

// SCIMGroupMembers is everybody in the group at the target, through the groups inside
// it too, as people: a target is sent who is in the group, not a group inside
// another, which not every target can hold.
func SCIMGroupMembers(ctx context.Context, db Querier, targetID, groupID string, previewReturns map[string]bool) (map[string]bool, error) {
	rows, err := db.Query(ctx, `
		SELECT DISTINCT sl.remote_id, sl.should_be_active
		FROM core.groups_below($2::uuid) b
		JOIN core.group_members gm ON gm.group_id = b.group_id
		JOIN core.scim_links sl ON sl.user_id = gm.user_id AND sl.target_id = $1::uuid
		JOIN core.users u ON u.id = sl.user_id AND u.org_id = sl.org_id
		WHERE `+scimLinkEligible, targetID, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	want := map[string]bool{}
	for rows.Next() {
		var rid string
		var enabled bool
		if err := rows.Scan(&rid, &enabled); err != nil {
			return nil, err
		}
		if enabled || previewReturns[rid] {
			want[rid] = true
		}
	}
	return want, rows.Err()
}

// ConfirmSCIMReturn records an observed restoration only for the same link.
func ConfirmSCIMReturn(ctx context.Context, conn Execer, targetID, userID, remoteID string) error {
	tag, err := conn.Exec(ctx, `
		UPDATE core.scim_links sl SET should_be_active = true, last_synced_at = now()
		FROM core.users u
		WHERE sl.target_id = $1::uuid AND sl.user_id = $2::uuid AND sl.remote_id = $3
		  AND NOT sl.should_be_active
		  AND EXISTS (SELECT 1 FROM core.scim_targets t WHERE t.id = sl.target_id AND t.enabled AND NOT t.dry_run)
		  AND u.id = sl.user_id AND u.org_id = sl.org_id AND `+scimLinkEligible, targetID, userID, remoteID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("the account link or access changed during verification, run sync again")
	}
	return nil
}

// ConfirmSCIMSync records that the target now agrees.
func ConfirmSCIMSync(ctx context.Context, conn Execer, targetID, userID string) error {
	_, err := conn.Exec(ctx, `
		UPDATE core.scim_links SET last_synced_at = now()
		WHERE target_id = $1::uuid AND user_id = $2::uuid`, targetID, userID)
	return err
}

// DropSCIMLink forgets a remote account, used after a delete.
func DropSCIMLink(ctx context.Context, conn Execer, targetID, userID string) error {
	_, err := conn.Exec(ctx, `
		DELETE FROM core.scim_links WHERE target_id = $1::uuid AND user_id = $2::uuid`,
		targetID, userID)
	return err
}
