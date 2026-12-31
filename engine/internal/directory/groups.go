package directory

import (
	"context"
	"fmt"
	"sort"

	"signari.dev/engine/internal/audit"
)

// Synchronising group membership from a directory.
//
// # Nothing is joined that an operator did not map
//
// A group here decides which applications its members reach, which is why the
// admin API gives groups their own scope pair rather than letting `users:write`
// edit them. A sync that could create local groups from remote names would
// therefore be an external system granting application access by inventing a
// group.
//
// So the mapping is explicit and the direction is deny: remote group
// "Engineering" reaches local group X because somebody declared it, and a
// remote group with no mapping produces nothing at all — not a warning, not an
// auto-created group, nothing.
//
// # A removal ceiling, for the same reason as the deactivation ceiling
//
// `checkCeiling` refuses a plan that would deactivate too much of an
// organisation at once, because a cliff is almost always a bad fetch rather
// than that many people leaving. Membership removal has exactly the same
// failure: a filter matching too little, a truncated page, or an upstream
// outage returns a user with no groups, and applying it strips their access
// everywhere.
//
// The ceiling is on REMOVALS only. Additions are not bounded, because the
// failure mode they represent — a fetch returning too MUCH — is not something a
// percentage can distinguish from a genuine reorganisation, and refusing to add
// people to groups does not protect anybody from anything.

// GroupAction is one membership change.
type GroupAction struct {
	Kind    string // "join" | "leave"
	UserID  string
	GroupID string
	// GroupName and RemoteGroup are carried for the plan description, so an
	// operator reading it sees names rather than two uuids.
	GroupName   string
	RemoteGroup string
}

// GroupPlan is what a membership sync would do.
type GroupPlan struct {
	Actions []GroupAction
	// MembershipsBefore is what the ceiling is measured against.
	MembershipsBefore int
	Refused           string
}

// Safe reports whether the plan may be applied.
func (p *GroupPlan) Safe() bool { return p.Refused == "" }

// Counts returns joins and leaves.
func (p *GroupPlan) Counts() (join, leave int) {
	for _, a := range p.Actions {
		switch a.Kind {
		case "join":
			join++
		case "leave":
			leave++
		}
	}
	return join, leave
}

// GroupMapping is one declared remote-to-local mapping.
type GroupMapping struct {
	RemoteGroup string
	GroupID     string
	GroupName   string
}

// LoadGroupMappings reads what a source is allowed to grant.
func LoadGroupMappings(ctx context.Context, db syncDB, sourceID string) ([]GroupMapping, error) {
	rows, err := db.Query(ctx, `
		SELECT m.remote_group, m.group_id::text, g.name
		FROM core.directory_group_map m
		JOIN core.groups g ON g.id = m.group_id
		WHERE m.source_id = $1::uuid
		ORDER BY m.remote_group`, sourceID)
	if err != nil {
		return nil, fmt.Errorf("loading the directory's group mappings: %w", err)
	}
	defer rows.Close()

	out := []GroupMapping{}
	for rows.Next() {
		var m GroupMapping
		if err := rows.Scan(&m.RemoteGroup, &m.GroupID, &m.GroupName); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// BuildGroupPlan works out the membership changes a sync would make.
//
// `remoteGroups` is keyed by local user id and holds the remote group names the
// directory reported for that person. `current` is keyed the same way and holds
// the local group ids they are in TODAY, restricted to groups this source maps —
// a membership in a group the source does not map is none of its business and
// must never be removed by it.
func BuildGroupPlan(mappings []GroupMapping, remoteGroups map[string][]string,
	current map[string][]string, maxRemovalPercent int) *GroupPlan {

	// remote group name -> the local groups it grants.
	grants := map[string][]GroupMapping{}
	for _, m := range mappings {
		grants[m.RemoteGroup] = append(grants[m.RemoteGroup], m)
	}
	// The local groups this source governs at all. Anything outside it is left
	// alone, in both directions.
	governed := map[string]GroupMapping{}
	for _, m := range mappings {
		governed[m.GroupID] = m
	}

	p := &GroupPlan{}
	for _, ids := range current {
		p.MembershipsBefore += len(ids)
	}

	// Users the directory reported. A user absent from remoteGroups entirely is
	// NOT treated as "in no groups" -- absence from a fetch is not evidence of
	// removal, and treating it as such is how a partial page strips everybody.
	for userID, names := range remoteGroups {
		want := map[string]GroupMapping{}
		for _, name := range names {
			for _, m := range grants[name] {
				want[m.GroupID] = m
			}
		}

		have := map[string]bool{}
		for _, gid := range current[userID] {
			have[gid] = true
		}

		for gid, m := range want {
			if !have[gid] {
				p.Actions = append(p.Actions, GroupAction{
					Kind: "join", UserID: userID, GroupID: gid,
					GroupName: m.GroupName, RemoteGroup: m.RemoteGroup,
				})
			}
		}
		for gid := range have {
			if _, still := want[gid]; still {
				continue
			}
			m, isGoverned := governed[gid]
			if !isGoverned {
				// Not this source's group. Leaving it alone is the whole reason
				// `current` is restricted, and this is the second guard.
				continue
			}
			p.Actions = append(p.Actions, GroupAction{
				Kind: "leave", UserID: userID, GroupID: gid,
				GroupName: m.GroupName, RemoteGroup: m.RemoteGroup,
			})
		}
	}

	sort.Slice(p.Actions, func(i, j int) bool {
		if p.Actions[i].UserID != p.Actions[j].UserID {
			return p.Actions[i].UserID < p.Actions[j].UserID
		}
		return p.Actions[i].GroupID < p.Actions[j].GroupID
	})

	p.checkRemovalCeiling(maxRemovalPercent)
	return p
}

// checkRemovalCeiling refuses a plan that strips too much access at once.
func (p *GroupPlan) checkRemovalCeiling(maxPercent int) {
	_, leave := p.Counts()
	if !exceedsRemovalLimit(leave, p.MembershipsBefore, maxPercent) {
		return
	}
	p.Refused = fmt.Sprintf(
		"this sync would remove %d of %d memberships, over the %d%% ceiling. "+
			"Nothing has been applied. Group membership decides which applications "+
			"people reach, so a cliff like this takes access away from everybody at "+
			"once -- and it is almost always a bad fetch rather than a real "+
			"reorganisation. Check the plan, and raise the ceiling deliberately if "+
			"it is genuinely correct",
		leave, p.MembershipsBefore, maxPercent)
}

// Describe renders the plan for an operator to read before applying it.
func (p *GroupPlan) Describe() string {
	if !p.Safe() {
		return "REFUSED: " + p.Refused
	}
	join, leave := p.Counts()
	if join == 0 && leave == 0 {
		return "no membership changes"
	}
	return fmt.Sprintf("%d to join, %d to leave, of %d memberships",
		join, leave, p.MembershipsBefore)
}

// LoadGroupState reads what this source governs today.
//
// Returns the local group memberships that fall under this source's mappings,
// keyed by user id. RESTRICTED to governed groups on purpose: a membership in a
// group this source does not map is none of its business, and returning it
// would let a sync propose removing something a person was added to by hand.
func LoadGroupState(ctx context.Context, db syncDB, sourceID, orgID string) (map[string][]string, error) {
	rows, err := db.Query(ctx, `
		SELECT gm.user_id::text, gm.group_id::text
		FROM core.group_members gm
		WHERE gm.org_id = $1::uuid
		  AND gm.group_id IN (
		      SELECT group_id FROM core.directory_group_map WHERE source_id = $2::uuid)`,
		orgID, sourceID)
	if err != nil {
		return nil, fmt.Errorf("reading current group membership: %w", err)
	}
	defer rows.Close()

	out := map[string][]string{}
	for rows.Next() {
		var userID, groupID string
		if err := rows.Scan(&userID, &groupID); err != nil {
			return nil, err
		}
		out[userID] = append(out[userID], groupID)
	}
	return out, rows.Err()
}

// ApplyGroupPlan writes the membership changes.
//
// One transaction, so a partially applied plan cannot leave somebody in half
// the groups their directory says they should be in. The audit event names the
// counts rather than every membership: a sync of ten thousand people would
// otherwise write ten thousand rows into an append-only table on every run.
func ApplyGroupPlan(ctx context.Context, db syncDB, sourceID, orgID string, p *GroupPlan) error {
	if !p.Safe() {
		return fmt.Errorf("refusing to apply an unsafe plan: %s", p.Refused)
	}
	if len(p.Actions) == 0 {
		return nil
	}

	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	join, leave := p.Counts()
	// Preserve each (user, group) pair. Two independent ANY lists would
	// also match memberships that nobody asked to change.
	addUsers, addGroups := make([]string, 0, join), make([]string, 0, join)
	dropUsers, dropGroups := make([]string, 0, leave), make([]string, 0, leave)
	for _, a := range p.Actions {
		switch a.Kind {
		case "join":
			addUsers = append(addUsers, a.UserID)
			addGroups = append(addGroups, a.GroupID)
		case "leave":
			dropUsers = append(dropUsers, a.UserID)
			dropGroups = append(dropGroups, a.GroupID)
		}
	}
	if join != 0 {
		if _, err := tx.Exec(ctx, `
			INSERT INTO core.group_members (org_id, user_id, group_id)
			SELECT $1::uuid, m.user_id, m.group_id
			FROM unnest($2::uuid[], $3::uuid[]) AS m(user_id, group_id)
			ON CONFLICT DO NOTHING`, orgID, addUsers, addGroups); err != nil {
			return fmt.Errorf("adding directory memberships: %w", err)
		}
	}
	if leave != 0 {
		if _, err := tx.Exec(ctx, `
			DELETE FROM core.group_members AS gm
			USING unnest($2::uuid[], $3::uuid[]) AS m(user_id, group_id)
			WHERE gm.org_id=$1::uuid AND gm.user_id=m.user_id AND gm.group_id=m.group_id`,
			orgID, dropUsers, dropGroups); err != nil {
			return fmt.Errorf("removing directory memberships: %w", err)
		}
	}

	if err := audit.Write(ctx, tx, audit.Event{
		Type: "directory.groups_synced", OrgID: orgID,
		Detail: map[string]any{
			"source_id": sourceID, "joined": join, "left": leave,
		},
	}); err != nil {
		return fmt.Errorf("auditing the group sync: %w", err)
	}
	return tx.Commit(ctx)
}
