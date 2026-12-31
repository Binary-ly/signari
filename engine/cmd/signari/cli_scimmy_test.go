package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"signari.dev/engine/internal/safedial"
	"signari.dev/engine/internal/scim"
)

// The child receives only synthetic SCIM messages, no engine or database environment.
func TestSCIMWithSCIMMY(t *testing.T) {
	e := fedoutSetup(t)
	const interop = "../../../interop"
	node, nodeErr := exec.LookPath("node")
	if _, err := os.Stat(filepath.Join(interop, "node_modules/scimmy")); err != nil || nodeErr != nil {
		if os.Getenv("SIGNARI_REQUIRE_INTEROP") != "" {
			t.Fatal("the SCIM check requires Node and npm ci in interop")
		}
		t.Skip("install Node and run npm ci in interop for SCIMMY")
	}
	ctx, cancel := context.WithTimeout(e.ctx, 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, filepath.Join(interop, "scimmy.mjs"))
	cmd.Env = []string{}
	cmd.Stderr = os.Stderr
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = input.Close()
		if err := cmd.Wait(); err != nil {
			t.Errorf("SCIMMY: %v", err)
		}
	}()
	var port uint16
	if _, err := fmt.Fscanln(output, &port); err != nil || port == 0 {
		t.Fatalf("starting SCIMMY: %v", err)
	}
	t.Cleanup(func() { _ = safedial.AllowPrivate(os.Getenv("SIGNARI_OUTBOUND_ALLOW_PRIVATE")) })
	t.Setenv("SIGNARI_OUTBOUND_ALLOW_PRIVATE", "127.0.0.1")
	t.Setenv("SIGNARI_SCIM_CA_BUNDLE", "../../../deploy/tls/ca.crt")
	base := fmt.Sprintf("https://127.0.0.1:%d", port)
	target := []string{"-org", e.org, "-slug", "independent"}
	e.must(t, "scim add", append(target, "-base-url", base, "-token", "synthetic")...)
	e.exec(t, `INSERT INTO core.groups (org_id,name,display_name) VALUES ($1::uuid,'team','Team')`, e.org)
	e.must(t, "scim provision-group", append(target, "-group", "team")...)
	var person string
	for i := 0; i < 3; i++ {
		person = e.user(t, e.org, fmt.Sprintf("member%d@example.test", i))
		e.exec(t, `INSERT INTO core.group_members (org_id, group_id, user_id)
            SELECT org_id,id,$2::uuid FROM core.groups WHERE org_id=$1::uuid AND name='team'`, e.org, person)
	}
	apply := func() string {
		t.Helper()
		out := e.must(t, "scim sync", append(target, "-apply")...)
		fedoutWant(t, "sync", out, "failed 0")
		return out
	}
	fedoutWant(t, "created", apply(), "did create 3", "3 to add")
	hc, err := scimHTTPClient()
	if err != nil {
		t.Fatal(err)
	}
	service := scim.NewClient(scim.Target{BaseURL: base, Token: "synthetic"}, hc)
	group := e.joined(t, `SELECT remote_id FROM core.scim_group_links WHERE org_id=$1::uuid`, e.org)
	account := e.joined(t, `SELECT remote_id FROM core.scim_links WHERE user_id=$1::uuid`, person)
	check := func(active bool, n int) {
		t.Helper()
		u, err := service.GetUser(ctx, account)
		if err != nil || u == nil || u.Active != active || u.ExternalID != person {
			t.Fatalf("account active=%t: %+v, %v", active, u, err)
		}
		g, err := service.GetGroup(ctx, group)
		if err != nil || len(g.Members) != n {
			t.Fatalf("want %d members: %+v, %v", n, g, err)
		}
		present := false
		for _, m := range g.Members {
			present = present || m.Value == account
		}
		if present != active {
			t.Fatalf("membership=%t for active=%t", present, active)
		}
		fedoutWant(t, "two pages", e.must(t, "scim verify", target...), "3 checked, no drift")
	}
	check(true, 3)
	e.exec(t, `UPDATE core.users SET status='deactivated' WHERE id=$1::uuid`, person)
	e.refused(t, "retain access", "scim verify", target...)
	fedoutWant(t, "suspend", apply(), "deactivate 1", "1 to remove")
	check(false, 2)
	e.exec(t, `UPDATE core.users SET status='active' WHERE id=$1::uuid`, person)
	fedoutWant(t, "hold", e.must(t, "scim verify", target...), "warning", "deactivated at the target")
	// The operator, independent of sync, has approved the account.
	if err := service.SetActive(ctx, account, true); err != nil {
		t.Fatal(err)
	}
	fedoutWant(t, "return", apply(), "did create 0", "1 to add")
	check(true, 3)
}
