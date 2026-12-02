package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/store/storetest"
)

// authzOrg makes an organisation in an instance of its own, both removed when the
// test ends, and returns the test database's DSN, a connection to it and the
// organisation's id.
func authzOrg(t *testing.T) (dsn string, db *pgx.Conn, org string) {
	t.Helper()
	dsn = os.Getenv("SIGNARI_TEST_DSN")
	if dsn == "" {
		t.Skip("SIGNARI_TEST_DSN not set")
	}
	ctx := context.Background()
	db, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close(context.Background()) })
	if err := db.QueryRow(ctx, `
		WITH i AS (INSERT INTO core.instances (issuer, display_name)
		           VALUES ('https://authz-cli-' || gen_random_uuid() || '.test', 'Authz CLI test') RETURNING id)
		INSERT INTO core.organizations (instance_id, slug, display_name)
		SELECT id, 'az' || substr(gen_random_uuid()::text, 1, 8), 'Authz' FROM i RETURNING id::text`).
		Scan(&org); err != nil {
		t.Fatal(err)
	}
	storetest.Forget(t, db, org)
	return dsn, db, org
}

// authzSiblingOrg makes a second organisation in the same instance as org,
// removed when the test ends.
func authzSiblingOrg(t *testing.T, db *pgx.Conn, org string) string {
	t.Helper()
	var sibling string
	if err := db.QueryRow(context.Background(), `
		INSERT INTO core.organizations (instance_id, slug, display_name)
		SELECT instance_id, 'az' || substr(gen_random_uuid()::text, 1, 8), 'Sibling'
		  FROM core.organizations WHERE id = $1::uuid RETURNING id::text`, org).Scan(&sibling); err != nil {
		t.Fatal(err)
	}
	storetest.Forget(t, db, sibling)
	return sibling
}

// authzCLI runs one command through the dispatch, as an operator types it, against
// the test database, and returns what it printed.
func authzCLI(t *testing.T, dsn string, args ...string) (string, error) {
	t.Helper()
	return captureStdout(t, func() error { return run(append(args, "-dsn", dsn)) })
}

// authzFile writes body to a file of its own and returns the path.
func authzFile(t *testing.T, name, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// authzRows reads what a listing printed with -o json.
func authzRows(t *testing.T, out string) []map[string]any {
	t.Helper()
	var rows []map[string]any
	if err := json.Unmarshal([]byte(out), &rows); err != nil {
		t.Fatalf("not a JSON array: %v\n%.400s", err, out)
	}
	return rows
}

// authzSays fails the test unless the command succeeded and printed each of want.
func authzSays(t *testing.T, what, out string, err error, want ...string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s was refused: %v\n%s", what, err, out)
	}
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("%s printed no %q:\n%s", what, w, out)
		}
	}
}

// authzRefused fails the test unless the command was refused with an error saying says.
func authzRefused(t *testing.T, what string, err error, says string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), says) {
		t.Errorf("%s answered %v, want a refusal saying %q", what, err, says)
	}
}

// authzModel is the documented model: a document's owner is its editor and its
// viewer, a viewer of its folder is a viewer of it, a banned person reads
// nothing, and deleting asks for a second factor.
const authzModel = `types:
  folder:
    relations:
      owner: []
      viewer: [owner]
  document:
    relations:
      parent: []
      owner: []
      editor: [owner]
      viewer: [editor, parent->viewer]
      banned: []
    permissions:
      read: [viewer]
      write: [editor]
      delete: [owner]
    except:
      read: [banned]
    require:
      delete: {mfa: true}
tests:
  - name: an owner may read, through editor and viewer
    subject: user:alice
    action: read
    resource: document:1
    relations: [owner]
    allow: true
`

// An operator installs an authorization model, grants and revokes relations,
// and asks why somebody may or may not do something: directly, through a folder,
// through a group, refused by an exception, and with a condition only a session
// can meet. A model whose own test fails is never stored, and nothing answers
// "allowed" before a model exists.
func TestAnAuthorizationModelIsInstalledAndAnswersWhoMayDoWhat(t *testing.T) {
	dsn, db, org := authzOrg(t)
	ctx := context.Background()
	stamp := time.Now().UnixNano()
	alice := fmt.Sprintf("user:alice-%d@example.test", stamp)
	model := authzFile(t, "model.yaml", authzModel)
	broken := authzFile(t, "broken.yaml", strings.Replace(authzModel, "allow: true", "allow: false", 1))

	out, err := authzCLI(t, dsn, "authz", "show-model", "-org", org)
	authzSays(t, "show-model before a model", out, err, "no authorization model; nothing is permitted")
	_, err = authzCLI(t, dsn, "authz", "check", "-org", org, "-principal", alice, "-action", "read", "-object", "document:1")
	authzRefused(t, "check before a model", err, "no authorization model")

	_, err = authzCLI(t, dsn, "authz", "set-model", "-org", org)
	authzRefused(t, "set-model with no file", err, "-model-file are both required")
	_, err = authzCLI(t, dsn, "authz", "set-model", "-org", org, "-model-file", filepath.Join(t.TempDir(), "absent.yaml"))
	authzRefused(t, "set-model with a file that is not there", err, "no such file")
	_, err = authzCLI(t, dsn, "authz", "set-model", "-org", org, "-model-file", broken)
	authzRefused(t, "set-model with a failing test", err, "an owner may read")
	out, _ = authzCLI(t, dsn, "authz", "show-model", "-org", org)
	if !strings.Contains(out, "no authorization model") {
		t.Fatalf("a model whose own test fails was stored:\n%s", out)
	}

	// The same file checked with no database says it will load.
	out, err = authzCLI(t, dsn, "authz", "test", "-model-file", model)
	authzSays(t, "authz test", out, err, "2 type(s), 3 action(s)", "ok   an owner may read", "This file will load")

	out, err = authzCLI(t, dsn, "authz", "set-model", "-org", org, "-model-file", model)
	authzSays(t, "set-model", out, err, "model stored: 2 type(s), 3 action(s), 1 test(s) passed")
	out, err = authzCLI(t, dsn, "authz", "show-model", "-org", org)
	if err != nil || out != authzModel {
		t.Errorf("show-model answered %v and printed a model other than the one stored:\n%s", err, out)
	}

	// Grants, and the refusals an operator can hit on the way.
	for _, c := range []struct {
		args []string
		says string
	}{
		{[]string{"-principal", alice, "-relation", "owner"}, "are all required"},
		{[]string{"-principal", "alice", "-relation", "owner", "-object", "document:1"}, "-principal must be type:id"},
		{[]string{"-principal", alice, "-relation", "owner", "-object", "document"}, "-object must be type:id"},
		{[]string{"-principal", alice, "-relation", "owner", "-object", "document:1", "-expires-in", "-1h"}, "must not be negative"},
	} {
		_, err := authzCLI(t, dsn, append([]string{"authz", "grant", "-org", org}, c.args...)...)
		authzRefused(t, "grant "+strings.Join(c.args, " "), err, c.says)
	}
	out, err = authzCLI(t, dsn, "authz", "grant", "-org", org, "-principal", alice, "-relation", "owner", "-object", "document:1")
	authzSays(t, "grant", out, err, alice+" is owner of document:1")
	var held int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM core.relations WHERE org_id = $1::uuid AND subject_type = 'user'
		AND subject_id = $2 AND relation = 'owner' AND object_type = 'document' AND object_id = '1'`,
		org, strings.TrimPrefix(alice, "user:")).Scan(&held); err != nil || held != 1 {
		t.Fatalf("the grant left %d rows (%v), want 1", held, err)
	}

	out, err = authzCLI(t, dsn, "authz", "check", "-org", org, "-principal", alice, "-action", "read", "-object", "document:1")
	authzSays(t, "check read", out, err, "ALLOWED "+alice+" may read document:1", "via relation: owner, held by "+alice)
	out, err = authzCLI(t, dsn, "authz", "check", "-org", org, "-principal", alice, "-action", "delete", "-object", "document:1")
	authzSays(t, "check delete", out, err, "ALLOWED", "NOTE: at runtime this also requires")
	out, err = authzCLI(t, dsn, "authz", "check", "-org", org, "-principal", "user:bob@example.test", "-action", "read",
		"-object", "document:1")
	authzSays(t, "check a stranger", out, err, "DENIED  user:bob@example.test may not read document:1",
		"document.read is granted to: editor, owner, viewer")
	_, err = authzCLI(t, dsn, "authz", "check", "-org", org, "-principal", alice, "-action", "share", "-object", "document:1")
	authzRefused(t, "check an action the model has not", err, `defines no action "share"`)
	_, err = authzCLI(t, dsn, "authz", "check", "-org", org, "-principal", alice, "-action", "read")
	authzRefused(t, "check with no object", err, "are all required")

	// An exception takes back what a relation gives.
	out, err = authzCLI(t, dsn, "authz", "grant", "-org", org, "-principal", alice, "-relation", "banned", "-object", "document:1")
	authzSays(t, "grant banned", out, err, "is banned of document:1")
	out, err = authzCLI(t, dsn, "authz", "check", "-org", org, "-principal", alice, "-action", "read", "-object", "document:1")
	authzSays(t, "check a banned owner", out, err, "DENIED", "holds owner, but the subject also holds banned")
	out, err = authzCLI(t, dsn, "authz", "revoke", "-org", org, "-principal", alice, "-relation", "banned", "-object", "document:1")
	authzSays(t, "revoke", out, err, alice+" is no longer banned of document:1")
	out, err = authzCLI(t, dsn, "authz", "revoke", "-org", org, "-principal", alice, "-relation", "banned", "-object", "document:1")
	authzSays(t, "revoke again", out, err, "was not banned of document:1; nothing was changed")
	_, err = authzCLI(t, dsn, "authz", "revoke", "-org", org, "-principal", "alice", "-relation", "banned", "-object", "document:1")
	authzRefused(t, "revoke a principal with no type", err, "-principal must be type:id")
	_, err = authzCLI(t, dsn, "authz", "revoke", "-org", org, "-principal", alice, "-relation", "banned", "-object", "doc")
	authzRefused(t, "revoke an object with no id", err, "-object must be type:id")
	_, err = authzCLI(t, dsn, "authz", "revoke", "-org", org, "-principal", alice)
	authzRefused(t, "revoke with no relation", err, "are all required")

	// Held through a folder: the answer says which way.
	carol := fmt.Sprintf("user:carol-%d@example.test", stamp)
	for _, g := range [][]string{
		{"-principal", "folder:reports", "-relation", "parent", "-object", "document:42"},
		{"-principal", carol, "-relation", "owner", "-object", "folder:reports"},
	} {
		if _, err := authzCLI(t, dsn, append([]string{"authz", "grant", "-org", org}, g...)...); err != nil {
			t.Fatal(err)
		}
	}
	out, err = authzCLI(t, dsn, "authz", "check", "-org", org, "-principal", carol, "-action", "read", "-object", "document:42")
	authzSays(t, "check through a folder", out, err, "ALLOWED "+carol+" may read document:42", "through:")

	// Held through a group of a person in the directory.
	dave := fmt.Sprintf("dave-%d@example.test", stamp)
	group := fmt.Sprintf("authz-eng-%d", stamp)
	for _, args := range [][]string{
		{"user", "create", "-org", org, "-email", dave, "-password", "a-long-enough-password-for-the-authz-test-2026"},
		{"group", "create", "-org", org, "-group", group},
		{"group", "member", "-org", org, "-group", group, "-email-member", dave},
	} {
		if _, err := authzCLI(t, dsn, args...); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	out, err = authzCLI(t, dsn, "authz", "check", "-org", org, "-principal", "user:"+dave, "-action", "read", "-object", "document:1")
	authzSays(t, "check a person in a group", out, err, "DENIED", "groups considered: "+group)
	if _, err := authzCLI(t, dsn, "authz", "grant", "-org", org, "-principal", "group:"+group, "-relation", "viewer",
		"-object", "document:1"); err != nil {
		t.Fatal(err)
	}
	out, err = authzCLI(t, dsn, "authz", "check", "-org", org, "-principal", "user:"+dave, "-action", "read", "-object", "document:1")
	authzSays(t, "check a person whose group was granted", out, err, "ALLOWED", "held by group:"+group)

	// A grant that ends, and the listings that show it.
	erin := fmt.Sprintf("user:erin-%d@example.test", stamp)
	out, err = authzCLI(t, dsn, "authz", "grant", "-org", org, "-principal", erin, "-relation", "editor",
		"-object", "document:1", "-expires-in", "1h")
	authzSays(t, "grant for an hour", out, err, erin+" is editor of document:1 until ")
	out, err = authzCLI(t, dsn, "authz", "list", "-org", org, "-principal", erin)
	authzSays(t, "list a principal", out, err, erin+" is editor of document:1 until ")
	out, err = authzCLI(t, dsn, "authz", "list", "-org", org, "-object", "document:1", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]any{}
	for _, r := range authzRows(t, out) {
		found[r["subject"].(string)+" "+r["relation"].(string)] = r["expires_at"]
	}
	if _, ok := found[alice+" owner"]; !ok {
		t.Errorf("list -o json leaves out %s's ownership: %v", alice, found)
	}
	if found[erin+" editor"] == nil {
		t.Errorf("list -o json gives no end to %s's grant: %v", erin, found)
	}
	if _, ok := found["group:"+group+" viewer"]; !ok {
		t.Errorf("list -o json leaves out the group's grant: %v", found)
	}
	out, err = authzCLI(t, dsn, "authz", "list", "-org", org, "-principal", "user:nobody@example.test", "-object", "document:1")
	authzSays(t, "list nothing", out, err, "no relations")
	_, err = authzCLI(t, dsn, "authz", "list", "-org", org)
	authzRefused(t, "list with neither filter", err, "give -principal, -object or both")
	_, err = authzCLI(t, dsn, "authz", "list", "-org", org, "-principal", "nobody")
	authzRefused(t, "list a principal with no type", err, "-principal must be type:id")
	_, err = authzCLI(t, dsn, "authz", "list", "-org", org, "-object", "nothing")
	authzRefused(t, "list an object with no id", err, "-object must be type:id")
	_, err = authzCLI(t, dsn, "authz", "list", "-org", org, "-object", "document:1", "-o", "yaml")
	authzRefused(t, "list -o yaml", err, "-o is text or json")

	// Who may read: the people, a group's members among them, and a subject
	// that is not a person.
	if _, err := authzCLI(t, dsn, "authz", "grant", "-org", org, "-principal", "service:ci", "-relation", "viewer",
		"-object", "document:1"); err != nil {
		t.Fatal(err)
	}
	var daveID string
	if err := db.QueryRow(ctx, `SELECT id::text FROM core.users WHERE org_id = $1::uuid AND email = $2`, org, dave).
		Scan(&daveID); err != nil {
		t.Fatal(err)
	}
	out, err = authzCLI(t, dsn, "authz", "expand", "-org", org, "-action", "read", "-object", "document:1")
	authzSays(t, "expand", out, err, "document:1 read is granted by: editor, owner, viewer", "  "+alice+"\n",
		"  user:"+daveID+"\n", "  service:ci\n")
	out, err = authzCLI(t, dsn, "authz", "expand", "-org", org, "-action", "delete", "-object", "document:1")
	authzSays(t, "expand delete", out, err, "NOTE: each also needs")
	out, err = authzCLI(t, dsn, "authz", "expand", "-org", org, "-action", "read", "-object", "document:1", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	subjects := map[string]bool{}
	for _, r := range authzRows(t, out) {
		subjects[r["subject"].(string)] = true
	}
	for _, want := range []string{alice, "user:" + daveID, "service:ci"} {
		if !subjects[want] {
			t.Errorf("expand -o json leaves out %s: %v", want, subjects)
		}
	}
	_, err = authzCLI(t, dsn, "authz", "expand", "-org", org, "-action", "share", "-object", "document:1")
	authzRefused(t, "expand an action the model has not", err, `defines no action "share"`)
	_, err = authzCLI(t, dsn, "authz", "expand", "-org", org, "-action", "read", "-object", "document")
	authzRefused(t, "expand an object with no id", err, "-object must be type:id")
	_, err = authzCLI(t, dsn, "authz", "expand", "-org", org, "-action", "read")
	authzRefused(t, "expand with no object", err, "are all required")
	_, err = authzCLI(t, dsn, "authz", "expand", "-org", org, "-action", "read", "-object", "document:1", "-o", "yaml")
	authzRefused(t, "expand -o yaml", err, "-o is text or json")
	_, err = authzCLI(t, dsn, "authz", "show-model")
	authzRefused(t, "show-model with no -org", err, "-org is required")

	// Another organisation has no model, so nothing is permitted there.
	other := authzSiblingOrg(t, db, org)
	_, err = authzCLI(t, dsn, "authz", "expand", "-org", other, "-action", "read", "-object", "document:1")
	authzRefused(t, "expand where there is no model", err, "no authorization model")
}

// One organisation lets another hand out relations on what it owns, both see
// the delegation, only the owner can take it back, and it is gone afterwards.
func TestADelegationIsMadeSeenAndTakenBackOnlyByTheOwner(t *testing.T) {
	dsn, db, owner := authzOrg(t)
	grantee := authzSiblingOrg(t, db, owner)
	ctx := context.Background()

	out, err := authzCLI(t, dsn, "authz", "delegations", "-org", owner)
	authzSays(t, "delegations before any", out, err, "no delegations")

	_, err = authzCLI(t, dsn, "authz", "delegate", "-org", owner, "-grantee-org", grantee, "-object", "document:1")
	authzRefused(t, "delegate with no relations", err, "are all required")
	_, err = authzCLI(t, dsn, "authz", "delegate", "-org", owner, "-grantee-org", owner, "-object", "document:1",
		"-relations", "viewer")
	authzRefused(t, "delegate to itself", err, "already holds what it owns")
	_, err = authzCLI(t, dsn, "authz", "delegate", "-org", owner, "-grantee-org", grantee, "-object", "document",
		"-relations", "viewer")
	authzRefused(t, "delegate an object with no id", err, "-object must be type:id")

	out, err = authzCLI(t, dsn, "authz", "delegate", "-org", owner, "-grantee-org", grantee, "-object", "document:1",
		"-relations", "viewer, editor")
	authzSays(t, "delegate", out, err, "delegation ")
	id := strings.TrimSpace(strings.TrimPrefix(out, "delegation "))
	var relations []string
	if err := db.QueryRow(ctx, `SELECT relations FROM core.relation_delegations WHERE id = $1::uuid
		AND org_id = $2::uuid AND grantee_org_id = $3::uuid`, id, owner, grantee).Scan(&relations); err != nil {
		t.Fatalf("the delegation printed as %q is not the one stored: %v", id, err)
	}
	if strings.Join(relations, ",") != "viewer,editor" {
		t.Errorf("the delegation hands out %v, want viewer and editor", relations)
	}

	for _, side := range []string{owner, grantee} {
		out, err := authzCLI(t, dsn, "authz", "delegations", "-org", side)
		authzSays(t, "delegations of "+side, out, err, id+"  document:1  viewer,editor  owned by "+owner+
			", handed out by "+grantee)
	}
	_, err = authzCLI(t, dsn, "authz", "delegations")
	authzRefused(t, "delegations with no -org", err, "-org is required")

	_, err = authzCLI(t, dsn, "authz", "undelegate", "-org", grantee, "-delegation", id)
	authzRefused(t, "undelegate by the grantee", err, "has no such delegation")
	_, err = authzCLI(t, dsn, "authz", "undelegate", "-org", owner)
	authzRefused(t, "undelegate with no -delegation", err, "-delegation are required")
	out, err = authzCLI(t, dsn, "authz", "undelegate", "-org", owner, "-delegation", id)
	authzSays(t, "undelegate", out, err, "removed, with everything handed out under it")
	_, err = authzCLI(t, dsn, "authz", "undelegate", "-org", owner, "-delegation", id)
	authzRefused(t, "undelegate again", err, "has no such delegation")
	out, err = authzCLI(t, dsn, "authz", "delegations", "-org", grantee)
	authzSays(t, "delegations after", out, err, "no delegations")
}

// A resource owner's decisions on UMA requests: intervention switched on and
// off, the waiting requests listed with the relations that would satisfy them,
// one approved (which grants the relation, so `authz check` then allows it),
// another denied, and each refusal an operator meets on the way.
func TestAResourceOwnerApprovesAndDeniesWaitingUMARequests(t *testing.T) {
	dsn, db, org := authzOrg(t)
	ctx := context.Background()
	stamp := time.Now().UnixNano()
	email := fmt.Sprintf("uma-party-%d@example.test", stamp)
	rs, other := fmt.Sprintf("uma-rs-%d", stamp), fmt.Sprintf("uma-app-%d", stamp)
	for _, args := range [][]string{
		{"authz", "set-model", "-org", org, "-model-file", authzFile(t, "model.yaml", authzModel)},
		{"user", "create", "-org", org, "-email", email, "-password", "a-long-enough-password-for-the-uma-test-2026"},
		{"client", "create", "-org", org, "-client-id", rs, "-redirect", "https://uma-rs.example.test/cb"},
		{"client", "create", "-org", org, "-client-id", other, "-redirect", "https://uma-app.example.test/cb"},
	} {
		if _, err := authzCLI(t, dsn, args...); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}

	// Intervention on, and off.
	_, err := authzCLI(t, dsn, "uma", "settings", "-org", org, "-owner-intervention", "-poll-interval", "1s")
	authzRefused(t, "settings polling every second", err, "-poll-interval must be between 5s and 1h")
	_, err = authzCLI(t, dsn, "uma", "settings", "-owner-intervention")
	authzRefused(t, "settings with no -org", err, "-org is required")
	out, err := authzCLI(t, dsn, "uma", "settings", "-org", org, "-owner-intervention", "-poll-interval", "45s")
	authzSays(t, "settings on", out, err, "resource-owner intervention is ON, polling every 45s")
	setting := func() (bool, int) {
		t.Helper()
		var on bool
		var poll int
		if err := db.QueryRow(ctx, `SELECT owner_intervention, poll_interval_seconds FROM core.uma_settings
			WHERE org_id = $1::uuid`, org).Scan(&on, &poll); err != nil {
			t.Fatal(err)
		}
		return on, poll
	}
	if on, poll := setting(); !on || poll != 45 {
		t.Errorf("the settings hold intervention %v every %ds, want on every 45s", on, poll)
	}
	out, err = authzCLI(t, dsn, "uma", "settings", "-org", org)
	authzSays(t, "settings off", out, err, "resource-owner intervention is OFF")
	if on, _ := setting(); on {
		t.Error("intervention is still on after it was switched off")
	}

	out, err = authzCLI(t, dsn, "uma", "requests", "-org", org)
	authzSays(t, "requests before any", out, err, "nothing is waiting for a decision")

	// Two refusals waiting: one the model can satisfy, one it cannot.
	var party string
	if err := db.QueryRow(ctx, `SELECT id::text FROM core.users WHERE org_id = $1::uuid AND email = $2`, org, email).
		Scan(&party); err != nil {
		t.Fatal(err)
	}
	wait := func(client, perms string) string {
		t.Helper()
		var id string
		if err := db.QueryRow(ctx, `
			INSERT INTO core.uma_pending_requests (org_id, resource_server, client_id, requesting_party, permissions, expires_at)
			VALUES ($1::uuid, $2, $2, $3::uuid, $4::jsonb, now() + interval '1 hour') RETURNING id::text`,
			org, client, party, perms).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	readable := wait(rs, `[{"resource_type":"document","resource_id":"42","resource_scopes":["read"]}]`)
	unshareable := wait(other, `[{"resource_type":"document","resource_id":"42","resource_scopes":["share"]}]`)

	out, err = authzCLI(t, dsn, "uma", "requests", "-org", org)
	authzSays(t, "requests", out, err, readable, unshareable, "who     "+email, "wants   read on document:42",
		"grant   signari uma approve -uma-request "+readable+" -relation editor | owner | viewer",
		"NO relation in this model grants every scope asked for")
	out, err = authzCLI(t, dsn, "uma", "requests", "-org", org, "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	candidates := map[string][]any{}
	for _, r := range authzRows(t, out) {
		if r["requesting_party_email"] != email {
			t.Errorf("a request names %v, not %s", r["requesting_party_email"], email)
		}
		c, _ := r["candidate_relations"].([]any)
		candidates[r["id"].(string)] = c
	}
	if len(candidates[readable]) != 3 || candidates[unshareable] == nil || len(candidates[unshareable]) != 0 {
		t.Errorf("requests -o json offers %v", candidates)
	}
	_, err = authzCLI(t, dsn, "uma", "requests")
	authzRefused(t, "requests with no -org", err, "-org is required")
	_, err = authzCLI(t, dsn, "uma", "requests", "-org", org, "-o", "yaml")
	authzRefused(t, "requests -o yaml", err, "-o is text or json")

	// Approving: what is refused, then the grant.
	_, err = authzCLI(t, dsn, "uma", "approve", "-relation", "viewer")
	authzRefused(t, "approve with no request", err, "-uma-request is required")
	_, err = authzCLI(t, dsn, "uma", "approve", "-uma-request", readable)
	authzRefused(t, "approve with no relation", err, "-relation is required. These would satisfy the whole request: "+
		"editor, owner, viewer")
	_, err = authzCLI(t, dsn, "uma", "approve", "-uma-request", readable, "-relation", "banned")
	authzRefused(t, "approve with a relation that does not satisfy it", err, `granting "banned" would not satisfy`)
	_, err = authzCLI(t, dsn, "uma", "approve", "-uma-request", readable, "-relation", "viewer", "-expires-in", "-1h")
	authzRefused(t, "approve ending in the past", err, "must not be negative")
	_, err = authzCLI(t, dsn, "uma", "approve", "-uma-request", "00000000-0000-4000-8000-000000000000", "-relation", "viewer")
	authzRefused(t, "approve a request that is not there", err, "no such pending request")

	out, err = authzCLI(t, dsn, "uma", "approve", "-uma-request", readable, "-relation", "viewer", "-expires-in", "1h")
	authzSays(t, "approve", out, err, "approved: "+email+" is now viewer of", "  document:42", "until ")
	out, err = authzCLI(t, dsn, "authz", "check", "-org", org, "-principal", "user:"+email, "-action", "read",
		"-object", "document:42")
	authzSays(t, "check after the approval", out, err, "ALLOWED", "via relation: viewer")
	var state, granted string
	if err := db.QueryRow(ctx, `SELECT state, granted_relation FROM core.uma_pending_requests WHERE id = $1::uuid`,
		readable).Scan(&state, &granted); err != nil || state != "approved" || granted != "viewer" {
		t.Errorf("the approved request is %q granting %q (%v)", state, granted, err)
	}
	_, err = authzCLI(t, dsn, "uma", "approve", "-uma-request", readable, "-relation", "viewer")
	authzRefused(t, "approve twice", err, "already decided")

	// Denying.
	_, err = authzCLI(t, dsn, "uma", "deny")
	authzRefused(t, "deny with no request", err, "-uma-request is required")
	out, err = authzCLI(t, dsn, "uma", "deny", "-uma-request", unshareable)
	authzSays(t, "deny", out, err, "denied", "as request_denied")
	_, err = authzCLI(t, dsn, "uma", "deny", "-uma-request", unshareable)
	authzRefused(t, "deny twice", err, "no such pending request, or it was already decided")
	if err := db.QueryRow(ctx, `SELECT state FROM core.uma_pending_requests WHERE id = $1::uuid`, unshareable).
		Scan(&state); err != nil || state != "denied" {
		t.Errorf("the denied request is %q (%v)", state, err)
	}
	out, err = authzCLI(t, dsn, "uma", "requests", "-org", org)
	authzSays(t, "requests after both decisions", out, err, "nothing is waiting for a decision")
}

// A request waiting in an organisation with no authorization model is listed,
// and says there is nothing to grant until one is installed.
func TestAUMARequestWaitingWithNoModelSaysNothingCanBeGranted(t *testing.T) {
	dsn, db, org := authzOrg(t)
	ctx := context.Background()
	stamp := time.Now().UnixNano()
	email := fmt.Sprintf("uma-nomodel-%d@example.test", stamp)
	rs := fmt.Sprintf("uma-nomodel-rs-%d", stamp)
	for _, args := range [][]string{
		{"user", "create", "-org", org, "-email", email, "-password", "a-long-enough-password-for-the-uma-test-2026"},
		{"client", "create", "-org", org, "-client-id", rs, "-redirect", "https://uma-rs.example.test/cb"},
	} {
		if _, err := authzCLI(t, dsn, args...); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	var id string
	if err := db.QueryRow(ctx, `
		INSERT INTO core.uma_pending_requests (org_id, resource_server, client_id, requesting_party, permissions, expires_at)
		SELECT $1::uuid, $2, $2, id, '[{"resource_type":"document","resource_id":"7","resource_scopes":["read"]}]'::jsonb,
		       now() + interval '1 hour'
		  FROM core.users WHERE org_id = $1::uuid AND email = $3
		RETURNING id::text`, org, rs, email).Scan(&id); err != nil {
		t.Fatal(err)
	}

	out, err := authzCLI(t, dsn, "uma", "requests", "-org", org)
	authzSays(t, "requests with no model", out, err, id, "wants   read on document:7",
		"the organisation has no authorization model, so there is no relation to grant")
	out, err = authzCLI(t, dsn, "uma", "requests", "-org", org, "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	rows := authzRows(t, out)
	if len(rows) != 1 || rows[0]["id"] != id {
		t.Fatalf("uma requests -o json: %s", out)
	}
	if cands, ok := rows[0]["candidate_relations"].([]any); !ok || len(cands) != 0 {
		t.Errorf("with no model the request offers %v", rows[0]["candidate_relations"])
	}
}
