package main

import (
	"strings"
	"testing"

	"signari.dev/engine/internal/flow"
)

// All of these commands used to accept document one and silently lose
// the rest. Refuse the whole file before the first write.
func TestYAMLCommandsRefuseAdditionalDocuments(t *testing.T) {
	dsn, db, org, _ := brandtOrg(t)
	for _, tc := range []struct {
		command, flag, body string
	}{
		{"policy test", "-policy-file", brandtPolicy},
		{"policy apply", "-policy-file", brandtPolicy},
		{"flow test", "-flow-file", string(flow.DefaultDocument())},
		{"flow apply", "-flow-file", string(flow.DefaultDocument())},
		{"authz test", "-model-file", authzModel},
		{"authz set-model", "-model-file", authzModel},
		{"prompt set", "-prompt-file", brandtPrompt},
		{"plan", "-f", "version: 1\ngroups: [{name: release-team}]\n"},
		{"apply", "-f", "version: 1\ngroups: [{name: release-team}]\n"},
	} {
		t.Run(tc.command, func(t *testing.T) {
			path := brandtFile(t, "two.yaml", tc.body+"\n---\nignored: true\n")
			args := strings.Fields(tc.command)
			if !strings.HasSuffix(tc.command, " test") {
				args = append(args, "-org", org)
			}
			_, err := brandtCLI(t, dsn, append(args, tc.flag, path)...)
			brandtRefused(t, tc.command, err, "one YAML document")
		})
	}
	n := clientsValue[int](t, db, `SELECT
  (SELECT count(*) FROM core.access_policies WHERE org_id=$1) +
  (SELECT count(*) FROM core.sign_in_flows WHERE org_id=$1) +
  (SELECT count(*) FROM core.authorization_models WHERE org_id=$1) +
  (SELECT count(*) FROM core.prompts WHERE org_id=$1) +
  (SELECT count(*) FROM core.groups WHERE org_id=$1 AND name='release-team')`, org)
	if n != 0 {
		t.Errorf("refused inputs wrote %d rows", n)
	}
}
