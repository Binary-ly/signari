package doctor

import (
	"strings"
	"testing"
)

func TestDoctorReportsIgnoredYAMLInStoredDocuments(t *testing.T) {
	db := inspectScratch(t)
	ctx := t.Context()
	const issuer = "https://yaml.test"
	var org string
	if err := db.QueryRow(ctx, `WITH i AS (INSERT INTO core.instances (issuer,display_name)
 VALUES ($1,'Test') RETURNING id) INSERT INTO core.organizations(instance_id,slug,display_name)
 SELECT id,'yaml-org','Test' FROM i RETURNING id::text`, issuer).Scan(&org); err != nil {
		t.Fatal(err)
	}
	exec := func(query, doc string) {
		t.Helper()
		if _, err := db.Exec(ctx, query, org, doc); err != nil {
			t.Fatal(err)
		}
	}
	for _, extra := range []string{"\n---\nprivate_setting: hidden-test-value\n", "\n# end\n"} {
		exec(`INSERT INTO core.sign_in_flows (org_id,document) VALUES ($1,$2)
    ON CONFLICT(org_id) DO UPDATE SET document=EXCLUDED.document`,
			"version: 1\nflows: [{name: signin, on: authentication, stages: [passkey, session], tests: [{name: key, given: {}, expect: [passkey, session]}]}]"+extra)
		exec(`INSERT INTO core.access_policies (org_id,document) VALUES ($1,$2)
    ON CONFLICT(org_id) DO UPDATE SET document=EXCLUDED.document`,
			"version: 1\ndefault: deny\ntests: [{name: deny, given: {}, expect: deny}]"+extra)
		exec(`INSERT INTO core.authorization_models (org_id,source,compiled) VALUES ($1,$2,'{}')
    ON CONFLICT(org_id) DO UPDATE SET source=EXCLUDED.source`, "types: {}"+extra)
		r := inspectNow(t, db, issuer)
		for _, area := range []string{"flows", "policy", "authorization"} {
			if got := inspectSaid(r, Critical, area, "yaml-org"); got != strings.Contains(extra, "---") {
				t.Errorf("unexpected %s finding for %q: %v", area, extra, r.Findings)
			}
		}
		for _, f := range r.Findings {
			if strings.Contains(f.Summary, "hidden-test-value") {
				t.Error("finding exposed document contents")
			}
		}
	}
}
