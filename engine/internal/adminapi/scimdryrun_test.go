package adminapi

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// A target put in dry-run mode after it was written to is previewed from then
// on, even when a sync is asked to apply: two people new since are counted and
// not created, a deactivated one is counted and not deleted, and the links say
// what the target holds, which is what it held before.
func TestADryRunTargetIsPreviewedEvenWhenASyncIsApplied(t *testing.T) {
	f := newRecreateFixture(t, "delete", false, 2)
	if got := f.sync(t, true); got["created"] != float64(2) || got["applied"] != true {
		t.Fatalf("the first sync: %v", got)
	}
	before := f.links(t)
	if len(before) != 2 {
		t.Fatalf("the first sync left %d links", len(before))
	}

	ctx := context.Background()
	if _, err := f.s.db.Exec(ctx, `UPDATE core.scim_targets SET dry_run = true
		WHERE org_id = $1::uuid AND slug = 'drift'`, f.org); err != nil {
		t.Fatal(err)
	}
	var gone string
	for gone = range before {
		break
	}
	if _, err := f.s.db.Exec(ctx, `UPDATE core.users SET status = 'deactivated' WHERE id = $1::uuid`, gone); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		f.person(t, fmt.Sprintf("later%d-%d", i, time.Now().UnixNano()))
	}

	got := f.sync(t, true)
	if got["applied"] != false {
		t.Errorf("a dry-run target's sync answered applied %v", got["applied"])
	}
	// A preview counts every removal as deactivated, whatever the policy.
	if got["created"] != float64(2) || got["deactivated"] != float64(1) || got["deleted"] != float64(0) ||
		got["failed"] != float64(0) {
		t.Errorf("the preview: %v", got)
	}

	f.fake.mu.Lock()
	held, deleted := len(f.fake.users), len(f.fake.deleted)
	f.fake.mu.Unlock()
	if held != 2 || deleted != 0 {
		t.Errorf("the target holds %d accounts and was asked to delete %d; it should hold 2 and none", held, deleted)
	}
	after := f.links(t)
	if len(after) != len(before) {
		t.Errorf("the links went from %d to %d: %v", len(before), len(after), after)
	}
	for user, remote := range before {
		if after[user] != remote {
			t.Errorf("the link of %s went from %q to %q", user, remote, after[user])
		}
	}
}
