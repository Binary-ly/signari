package doctor

import (
	"slices"
	"strings"
	"testing"
)

func TestDoctorChecksPrimaryGroupsWithinTheServedDirectory(t *testing.T) {
	db := inspectScratch(t)
	ctx := t.Context()
	inspectEnv(t, map[string]string{"SIGNARI_LDAP_ADDR": ":636", "SIGNARI_LDAP_POSIX": "1"})
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	const issuer = "https://posix.test"
	var org string
	if err := db.QueryRow(ctx, `WITH instance AS (
		INSERT INTO core.instances (issuer,display_name) VALUES ($1,'Test') RETURNING id)
		INSERT INTO core.organizations(instance_id,slug,display_name)
		SELECT id,'posix-lab','Directory' FROM instance RETURNING id::text`, issuer).Scan(&org); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO core.users (org_id,user_handle,username,posix_uid)
		VALUES ($1,sha256('person'::bytea),'private-username',42041)`, org)
	exec(`INSERT INTO core.groups (org_id,name,display_name,posix_gid)
		VALUES ($1,'private-group','Staff',42042)`, org)
	check := func(want Severity) {
		t.Helper()
		r := inspectNow(t, db, issuer)
		if !slices.Contains(r.Checked, "POSIX numbers") {
			t.Fatal("the deployment check missed POSIX numbering")
		}
		var found bool
		for _, f := range r.Findings {
			if f.Area != "POSIX numbers" {
				continue
			}
			if found || f.Severity != want || f.Fix == "" || !strings.Contains(f.Summary, "posix-lab") || !strings.Contains(f.Summary, "42041") || strings.Contains(f.Summary, "private-") {
				t.Errorf("wrong organisation, severity or detail: %+v", f)
			}
			found = true
		}
		if (want != Info) != found {
			t.Errorf("expected %s, found a collision: %t", want, found)
		}
	}
	check(Info)
	exec(`UPDATE core.groups SET posix_gid=42041 WHERE org_id=$1`, org)
	check(Critical) // A single organisation can omit the listener's ID.
	t.Setenv("SIGNARI_LDAP_POSIX", "0")
	check(Info)
	t.Setenv("SIGNARI_LDAP_POSIX", "1")
	t.Setenv("SIGNARI_LDAP_ORG_ID", org)
	check(Critical)
	var other string
	if err := db.QueryRow(ctx, `INSERT INTO core.organizations(instance_id,slug,display_name)
		SELECT id,'another-tenant','Elsewhere' FROM core.instances RETURNING id::text`).Scan(&other); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SIGNARI_LDAP_ORG_ID", other)
	exec(`INSERT INTO core.groups(org_id,name,display_name,posix_gid)
		VALUES ($1,'elsewhere','Elsewhere',42041)`, other)
	check(Info)
	exec(`INSERT INTO core.outposts(org_id,name,kind,token_hash)
		VALUES ($1,'remote-ldap','ldap',sha256('posix-lab'::bytea))`, org)
	check(Warning)
	exec(`UPDATE core.outposts SET enabled=false WHERE org_id=$1`, org)
	check(Info)
	t.Setenv("SIGNARI_LDAP_ORG_ID", org)
	exec(`UPDATE core.groups SET posix_gid=42042 WHERE org_id=$1`, org)
	check(Info)
}
