package docsync

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"signari.dev/engine/internal/flow"
	"signari.dev/engine/internal/policy"
)

// The guides show parts of files as well as whole ones. Supply the missing
// context, never the rule being illustrated. Keep the cases in page order.
// A new or removed fragment must be accounted for, even in an indented list.
type fragment struct {
	where, body string
}

func guideFragments(t *testing.T, page string, want int) []fragment {
	t.Helper()
	text := readRaw(t, filepath.Join(repoRoot(t), "docs", page+".md"))
	var found []fragment
	for _, m := range exampleFence.FindAllStringSubmatchIndex(text, -1) {
		kind := text[m[2]:m[3]]
		if kind != "yaml" && kind != "yml" {
			continue
		}
		body := strings.TrimSpace(text[m[4]:m[5]])
		if strings.HasPrefix(body, "version: 1\n") || strings.HasPrefix(body, "types:\n") {
			continue // complete files checked with the CLI
		}
		if page == "forward-auth" && (strings.HasPrefix(body, "http:") || strings.HasPrefix(body, "- name: envoy.")) {
			continue // proxy settings
		}
		line := strings.Count(text[:m[4]], "\n") + 1
		found = append(found, fragment{fmt.Sprintf("%s.md:%d", page, line), body + "\n"})
	}
	if len(found) != want {
		t.Fatalf("%s.md has %d fragments, expected %d. Check each example against its intended outcome", page, len(found), want)
	}
	return found
}

// Parse runs each assertion in the same evaluator as policy test. Also check
// whether a stronger sign-in would help, since a denial alone cannot say.
func TestDocumentedPolicyDecisions(t *testing.T) {
	type decision struct{ given, want string }
	pages := map[string][][]decision{
		"app-portal": {{
			{"client: portal-payroll, groups: [finance]", "allow"},
			{"client: portal-payroll, groups: [sales]", "deny"},
		}},
		"authorization": {{
			{"client: web-app, application_roles: [admin]", "allow"},
			{"client: web-app, application_roles: [auditor]", "allow"},
			{"client: web-app, groups: [admin]", "deny"},
		}},
		"chrome-device-trust": {{
			{"client: payroll, device_compliant: true, device_managed: true", "allow"},
			{"client: payroll, device_managed: true", "deny"},
			{"client: payroll, device_compliant: true", "deny"},
		}},
		"device-posture": {{
			{"client: finance-app, device_managed: true", "allow"},
			{"client: finance-app, device_compliant: true", "deny"},
			{"client: admin-console, device_managed: true, device_compliant: true", "allow"},
			{"client: admin-console, device_compliant: true", "deny"},
			{"client: other", "allow"},
			{"client: admin-console, device_managed: true", "deny"},
		}},
		"forward-auth": {
			{
				{"client: proxy:payroll.example.com, groups: [finance], mfa: true", "allow"},
				{"client: proxy:payroll.example.com, groups: [finance]", "step-up"},
				{"client: proxy:payroll.example.com, mfa: true", "deny"},
			}, {
				{"client: proxy:grafana.example.com#console, groups: [ops], mfa: true", "allow"},
				{"client: proxy:grafana.example.com#console, groups: [ops]", "step-up"},
				{"client: proxy:grafana.example.com#console, mfa: true", "deny"},
			},
		},
		"impossible-travel": {{
			{"client: bank", "allow"},
			{"client: bank, impossible_travel: true", "deny"},
		}},
		"kerberos": {{
			{"client: admin-console, amr: [krb, hwk]", "allow"},
			{"client: admin-console, amr: [krb]", "step-up"},
		}},
		"policy": {
			{
				{"client: other", "deny"},
			}, {
				{"client: ledger, attributes: {cost_centre: '4100', employee_number: A}", "allow"},
				{"client: ledger, attributes: {cost_centre: '4200', employee_number: B}", "allow"},
				{"client: ledger, attributes: {cost_centre: '4100'}", "deny"},
				{"client: ledger, attributes: {cost_centre: '4300', employee_number: A}", "deny"},
			}, {
				{"client: payroll, country: GB, at: 2026-01-05T09:00:00Z, recent_failures: 20", "allow"},
				{"client: payroll, country: IE, at: 2026-01-05T10:00:00Z", "allow"},
				{"client: payroll, country: GB, at: 2026-01-05T17:00:00Z", "deny"},
				{"client: payroll, country: GB, at: 2026-01-04T12:00:00Z", "deny"},
				{"client: payroll, country: FR, at: 2026-01-05T12:00:00Z", "deny"},
				{"client: other, country: KP", "deny"},
				{"client: other, recent_failures: 21", "deny"},
			}, {
				{"client: payroll, asn: 64500", "allow"},
				{"client: payroll, asn: 64501", "allow"},
				{"client: payroll, asn: 64502", "deny"},
				{"client: other, asn: 64666", "deny"},
			}, {
				// The guide supplies the opposite, unobserved test.
				{"client: payroll, ip: 10.1.2.3", "allow"},
			},
		},
		"sms": {{
			{"client: finance, amr: [hwk]", "allow"},
			{"client: finance, amr: [sms]", "step-up"},
			{"client: admin, amr: [otp]", "allow"},
			{"client: admin, amr: [hwk]", "allow"},
			{"client: admin, amr: [sms]", "step-up"},
		}},
	}
	for page, cases := range pages {
		for i, part := range guideFragments(t, page, len(cases)) {
			t.Run(part.where, func(t *testing.T) {
				body := part.body
				if strings.HasPrefix(body, "- name:") {
					body = "policies:\n" + body
				}
				offset := 0
				if strings.HasPrefix(body, "tests:") {
					body = "policies:\n- name: office\n  when: {client: payroll}\n  require: {from_networks: [10.0.0.0/8]}\n" + body
					offset = 1
				} else {
					body += "tests:\n"
				}
				for j, tc := range cases[i] {
					want := tc.want
					if want == "step-up" {
						want = "deny"
					}
					body += fmt.Sprintf("  - {name: check%d, given: {%s}, expect: %s}\n", j, tc.given, want)
				}
				file, err := policy.Parse([]byte("version: 1\n" + body))
				if err != nil {
					t.Fatal(err)
				}
				if len(file.Tests) != offset+len(cases[i]) {
					t.Fatal("missing policy test")
				}
				for j, tc := range cases[i] {
					if file.Evaluate(file.Tests[offset+j].Given).StepUp != (tc.want == "step-up") {
						t.Errorf("%s: expected %s", tc.given, tc.want)
					}
				}
				t.Logf("%d decisions", len(file.Tests))
			})
		}
	}
}

// Add only the omitted designation, surrounding stages and tests. Rejection
// examples must fail safety analysis for the reason the guide describes.
func TestDocumentedFlowDecisions(t *testing.T) {
	type path struct{ given, expect string }
	cases := []struct {
		before, after              string
		reject, provider, redirect string
		paths                      []path
	}{
		{reject: "reach session without proving who the subject is"},
		{reject: "enrol_mfa, which changes the subject's credentials"},
		{redirect: "https://intranet.example.com/welcome", paths: []path{
			{"invited: true", "invitation, create_user, redirect"},
		}},
		{before: "on: enrolment\nstages:\n", after: "- create_user\n- done\n", paths: []path{
			{"invited: true", "create_user, done"}, {"", "captcha, create_user, done"},
		}},
		{before: "stages:\n", paths: []path{
			{"user_has_second_factor: true", "password, mfa, session"}, {"", "password, enrol_mfa, session"},
		}},
		{before: "stages:\n- password\n", after: "- session\n", paths: []path{
			{"email_verification_pending: true", "password, verify_email, session"}, {"", "password, session"},
		}},
		{paths: []path{{"", "passkey, session"}}},
		{paths: []path{
			{"proved_by_password: true", "password, mfa, session"},
			{"proved_by_federated: true", "federated, session"},
			{"proved_by_kerberos: true", "kerberos, session"},
			{"proved_by_passkey: true", "passkey, session"},
		}},
		{provider: "corp", paths: []path{{"", "federated, session"}}},
		{paths: []path{
			{"proved_by_email: true, user_has_second_factor: true", "email_otp, mfa, session"},
			{"proved_by_email: true", "email_otp, session"},
			{"user_has_second_factor: true", "password, mfa, session"},
			{"", "password, session"},
		}},
		{before: "stages:\n", after: "- session\n", paths: []path{
			{"user_has_passkey: true", "passkey, session"}, {"", "password, session"},
		}},
		{before: "stages:\n", after: "- session\n", reject: "Every stage here that proves anything is conditional"},
	}
	for i, part := range guideFragments(t, "flows", len(cases)) {
		t.Run(part.where, func(t *testing.T) {
			tc := cases[i]
			body := tc.before + part.body + tc.after
			if !strings.HasPrefix(body, "on:") {
				body = "on: authentication\n" + body
			}
			body += "tests:\n"
			if tc.reject != "" {
				body += "- {name: unsafe, given: {}, expect: [session]}\n"
			}
			for j, p := range tc.paths {
				body += fmt.Sprintf("- {name: path%d, given: {%s}, expect: [%s]}\n", j, p.given, p.expect)
			}
			input := "version: 1\nflows:\n- name: example\n  " + strings.ReplaceAll(body, "\n", "\n  ")
			file, err := flow.Parse([]byte(input))
			if tc.reject != "" {
				if err == nil || !strings.Contains(err.Error(), tc.reject) {
					t.Fatalf("expected refusal for %q, got %v", tc.reject, err)
				}
				t.Logf("refused: %s", tc.reject)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			f := &file.Flows[0]
			if len(file.Flows) != 1 || len(f.Tests) != len(tc.paths) || f.OnlyProvider() != tc.provider || f.RedirectTarget() != tc.redirect {
				t.Fatalf("unexpected paths, provider or destination: %+v", f)
			}
			t.Logf("%d paths", len(f.Tests))
		})
	}
}
