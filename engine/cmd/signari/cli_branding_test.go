package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"signari.dev/engine/internal/flow"
	"signari.dev/engine/internal/store/storetest"
)

// brandtOrg makes an organisation in an instance of its own, both removed when
// the test ends, and returns the test database's DSN, a connection, the
// organisation's id and its instance's issuer.
func brandtOrg(t *testing.T) (dsn string, db *pgx.Conn, org, issuer string) {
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
		           VALUES ('https://brandt-cli-' || gen_random_uuid() || '.test', 'Branding CLI test') RETURNING id)
		INSERT INTO core.organizations (instance_id, slug, display_name)
		SELECT id, 'bt' || substr(gen_random_uuid()::text, 1, 8), 'Branding' FROM i RETURNING id::text`).
		Scan(&org); err != nil {
		t.Fatal(err)
	}
	storetest.Forget(t, db, org)
	if err := db.QueryRow(ctx, `SELECT i.issuer FROM core.instances i
		JOIN core.organizations o ON o.instance_id = i.id WHERE o.id = $1::uuid`, org).Scan(&issuer); err != nil {
		t.Fatal(err)
	}
	return dsn, db, org, issuer
}

// brandtCLI runs one command through the dispatch, with the DSN when one is
// given, and returns what it printed.
func brandtCLI(t *testing.T, dsn string, args ...string) (string, error) {
	t.Helper()
	if dsn != "" {
		args = append(args, "-dsn", dsn)
	}
	return captureStdout(t, func() error { return run(args) })
}

// brandtFile writes body to name in a directory of its own and returns the path.
func brandtFile(t *testing.T, name, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// brandtSays fails the test unless the command succeeded and printed each of want.
func brandtSays(t *testing.T, what, out string, err error, want ...string) {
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

// brandtRefused fails the test unless the command was refused saying says.
func brandtRefused(t *testing.T, what string, err error, says string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), says) {
		t.Errorf("%s answered %v, want a refusal saying %q", what, err, says)
	}
}

// brandtPolicy is the documented policy with a rule that closes an application,
// and a test for each rule.
const brandtPolicy = `version: 1
policies:
  - name: admin-console-requires-mfa
    when:
      client: admin-console
    require:
      groups: [admins]
      mfa: true
    message: The admin console requires an admin account with multi-factor authentication.
  - name: retired-app-is-closed
    when:
      client: retired-app
    deny: true

tests:
  - name: an admin with MFA reaches the console
    given: {client: admin-console, groups: [admins], mfa: true}
    expect: allow
  - name: an admin without MFA does not
    given: {client: admin-console, groups: [admins], mfa: false}
    expect: deny
  - name: nobody reaches the retired app
    given: {client: retired-app, groups: [admins], mfa: true}
    expect: deny
`

// An operator checks an access policy in CI, draws it, applies it to an
// organisation and reads back what is in force. A file whose tests fail is
// refused at every step and changes nothing.
func TestAnAccessPolicyIsCheckedDrawnAppliedAndShown(t *testing.T) {
	dsn, db, org, _ := brandtOrg(t)
	good := brandtFile(t, "policy.yaml", brandtPolicy)
	broken := brandtFile(t, "broken.yaml", strings.Replace(brandtPolicy,
		"mfa: true}\n    expect: deny", "mfa: true}\n    expect: allow", 1))

	out, err := brandtCLI(t, "", "policy", "test", "-policy-file", good)
	brandtSays(t, "policy test", out, err, "2 rule(s), 3 test(s), all passing", "ok   nobody reaches the retired app",
		"This file will load")
	_, err = brandtCLI(t, "", "policy", "test", "-policy-file", broken)
	brandtRefused(t, "policy test of a failing file", err, "nobody reaches the retired app")
	_, err = brandtCLI(t, "", "policy", "test")
	brandtRefused(t, "policy test with no file", err, "give -policy-file")
	_, err = brandtCLI(t, "", "policy", "test", "-policy-file", filepath.Join(t.TempDir(), "absent.yaml"))
	brandtRefused(t, "policy test of a file that is not there", err, "reading ")

	out, err = brandtCLI(t, "", "policy", "graph", "-policy-file", good)
	brandtSays(t, "policy graph", out, err, "<svg", "retired-app")
	svg := filepath.Join(t.TempDir(), "policy.svg")
	out, err = brandtCLI(t, "", "policy", "graph", "-policy-file", good, "-out", svg)
	brandtSays(t, "policy graph -out", out, err, "wrote "+svg, "2 rule(s) -- 1 restricting, 1 denying",
		"3 test(s), all passing")
	if raw, err := os.ReadFile(svg); err != nil || !strings.Contains(string(raw), "<svg") {
		t.Errorf("the graph file holds no SVG (%v)", err)
	}
	_, err = brandtCLI(t, "", "policy", "graph", "-policy-file", broken)
	brandtRefused(t, "policy graph of a failing file", err, broken+":")
	_, err = brandtCLI(t, "", "policy", "graph")
	brandtRefused(t, "policy graph with no file", err, "give -policy-file")
	_, err = brandtCLI(t, "", "policy", "graph", "-policy-file", filepath.Join(t.TempDir(), "absent.yaml"))
	brandtRefused(t, "policy graph of a file that is not there", err, "no such file")

	out, err = brandtCLI(t, dsn, "policy", "show", "-org", org)
	brandtSays(t, "policy show before any", out, err, "no policy is in force for that organisation")
	_, err = brandtCLI(t, dsn, "policy", "apply", "-org", org, "-policy-file", broken)
	brandtRefused(t, "policy apply of a failing file", err, "nobody reaches the retired app")
	out, err = brandtCLI(t, dsn, "policy", "show", "-org", org)
	brandtSays(t, "policy show after a refused apply", out, err, "no policy is in force")
	_, err = brandtCLI(t, dsn, "policy", "apply", "-policy-file", good)
	brandtRefused(t, "policy apply with no org", err, "give -org and -policy-file")
	_, err = brandtCLI(t, dsn, "policy", "apply", "-org", org, "-policy-file", filepath.Join(t.TempDir(), "absent.yaml"))
	brandtRefused(t, "policy apply of a file that is not there", err, "reading ")

	out, err = brandtCLI(t, dsn, "policy", "apply", "-org", org, "-policy-file", good)
	brandtSays(t, "policy apply", out, err, "applied "+good+" (2 rule(s), 3 test(s), all passing)")
	var stored string
	if err := db.QueryRow(context.Background(), `SELECT document FROM core.access_policies WHERE org_id = $1::uuid`,
		org).Scan(&stored); err != nil || stored != brandtPolicy {
		t.Errorf("the policy in force is not the file applied (%v)", err)
	}
	out, err = brandtCLI(t, dsn, "policy", "show", "-org", org)
	brandtSays(t, "policy show", out, err, "# applied ", "\n"+brandtPolicy)
}

// An operator checks a sign-in flow file, walks every journey it allows,
// prints the built-in flows to start from, and applies them to an
// organisation; a file that will not load is refused before it is stored.
func TestASignInFlowIsCheckedWalkedAndApplied(t *testing.T) {
	dsn, db, org, _ := brandtOrg(t)
	doc := string(flow.DefaultDocument())
	file := brandtFile(t, "flows.yaml", doc)
	broken := brandtFile(t, "broken.yaml", "version: 1\nflows: [not, a, flow]\n")

	out, err := brandtCLI(t, "", "flow", "show")
	if err != nil || out != doc {
		t.Errorf("flow show answered %v and printed something other than the built-in flows", err)
	}

	out, err = brandtCLI(t, "", "flow", "test", "-flow-file", file)
	brandtSays(t, "flow test", out, err, file+": 4 flows (", "default-sign-in (authentication)",
		"ok   password only", "distinct journeys, every one of them proving the subject",
		"none of\n  them can issue a session without proving who the subject is")
	_, err = brandtCLI(t, "", "flow", "test")
	brandtRefused(t, "flow test with no file", err, "give -flow-file")
	_, err = brandtCLI(t, "", "flow", "test", "-flow-file", filepath.Join(t.TempDir(), "absent.yaml"))
	brandtRefused(t, "flow test of a file that is not there", err, "reading ")
	if _, err = brandtCLI(t, "", "flow", "test", "-flow-file", broken); err == nil {
		t.Error("flow test loaded a file whose flows are not flows")
	}

	out, err = brandtCLI(t, "", "flow", "paths")
	brandtSays(t, "flow paths of the built-in flows", out, err, "the built-in flows (no -flow-file given)",
		"default-sign-in (authentication)", "default-recovery (recovery)", " -> ")
	out, err = brandtCLI(t, "", "flow", "paths", "-flow-file", file, "-flow", "default-recovery")
	brandtSays(t, "flow paths of one flow", out, err, file, "default-recovery (recovery)")
	if strings.Contains(out, "default-sign-in") {
		t.Errorf("flow paths -flow default-recovery walked another flow too:\n%s", out)
	}
	_, err = brandtCLI(t, "", "flow", "paths", "-flow-file", file, "-flow", "no-such-flow")
	brandtRefused(t, "flow paths of a flow that is not there", err, `no flow named "no-such-flow" in that file`)
	_, err = brandtCLI(t, "", "flow", "paths", "-flow-file", filepath.Join(t.TempDir(), "absent.yaml"))
	brandtRefused(t, "flow paths of a file that is not there", err, "reading ")
	if _, err = brandtCLI(t, "", "flow", "paths", "-flow-file", broken); err == nil {
		t.Error("flow paths walked a file whose flows are not flows")
	}

	_, err = brandtCLI(t, dsn, "flow", "apply", "-flow-file", file)
	brandtRefused(t, "flow apply with no org", err, "give -org and -flow-file")
	_, err = brandtCLI(t, dsn, "flow", "apply", "-org", org, "-flow-file", filepath.Join(t.TempDir(), "absent.yaml"))
	brandtRefused(t, "flow apply of a file that is not there", err, "reading ")
	if _, err = brandtCLI(t, dsn, "flow", "apply", "-org", org, "-flow-file", broken); err == nil {
		t.Error("flow apply stored a file whose flows are not flows")
	}
	var held int
	if err := db.QueryRow(context.Background(), `SELECT count(*) FROM core.sign_in_flows WHERE org_id = $1::uuid`,
		org).Scan(&held); err != nil || held != 0 {
		t.Fatalf("a refused flow left %d stored (%v)", held, err)
	}
	out, err = brandtCLI(t, dsn, "flow", "apply", "-org", org, "-flow-file", file)
	brandtSays(t, "flow apply", out, err, "applied "+file+" (4 flows (", "default-sign-in (authentication) -- ",
		" journeys\n")
	var stored string
	if err := db.QueryRow(context.Background(), `SELECT document FROM core.sign_in_flows WHERE org_id = $1::uuid`,
		org).Scan(&stored); err != nil || stored != doc {
		t.Errorf("the flow stored is not the file applied (%v)", err)
	}
}

// brandtPrompt is the documented terms prompt.
const brandtPrompt = `slug: terms
title: Terms of service
body: We have updated our terms. Please read and accept them to continue.
once: true
fields:
  - type: notice
    label: "By continuing you agree to the acceptable use policy dated 2026-08-01."
  - name: accept
    type: checkbox
    label: I accept the terms of service
    required: true
  - name: department
    type: select
    label: Which team are you in?
    options: [engineering, finance, support]
    required: true
`

// An operator installs a sign-in prompt, changes it to be asked at every
// sign-in (a new version), lists it, and switches it off and on; a prompt that
// collects nothing, or names a field it cannot ask, is refused.
func TestASignInPromptIsDefinedChangedAndSwitchedOff(t *testing.T) {
	dsn, _, org, _ := brandtOrg(t)
	file := brandtFile(t, "terms.yaml", brandtPrompt)
	every := brandtFile(t, "every.yaml", strings.NewReplacer("once: true", "once: false",
		"title: Terms of service", "title: Terms of service, again").Replace(brandtPrompt))

	out, err := brandtCLI(t, dsn, "prompt", "list", "-org", org)
	brandtSays(t, "prompt list before any", out, err, "no prompts")

	out, err = brandtCLI(t, dsn, "prompt", "set", "-org", org, "-prompt-file", file)
	brandtSays(t, "prompt set", out, err, "prompt terms, version 1", "Terms of service",
		"checkbox   I accept the terms of service (required)", "select     Which team are you in? (required)",
		"asked until this version is answered")
	out, err = brandtCLI(t, dsn, "prompt", "set", "-org", org, "-prompt-file", every, "-slug", "terms")
	brandtSays(t, "prompt set with a new title", out, err, "prompt terms, version 2", "asked each time sign-in reaches the prompt stage")
	out, err = brandtCLI(t, dsn, "prompt", "set", "-org", org, "-prompt-file", every)
	brandtSays(t, "prompt set unchanged", out, err, "prompt terms, version 2")

	out, err = brandtCLI(t, dsn, "prompt", "list", "-org", org)
	brandtSays(t, "prompt list", out, err, "terms", "Terms of service, again (v2)", "every sign-in", "0 answered")
	listed := func() map[string]any {
		t.Helper()
		out, err := brandtCLI(t, dsn, "prompt", "list", "-org", org, "-o", "json")
		if err != nil {
			t.Fatal(err)
		}
		var rows []map[string]any
		if err := json.Unmarshal([]byte(out), &rows); err != nil || len(rows) != 1 {
			t.Fatalf("prompt list -o json printed %q (%v)", out, err)
		}
		return rows[0]
	}
	if r := listed(); r["slug"] != "terms" || r["version"] != float64(2) || r["once"] != false || r["enabled"] != true {
		t.Errorf("prompt list -o json shows %v", r)
	}

	out, err = brandtCLI(t, dsn, "prompt", "disable", "-org", org, "-slug", "terms")
	brandtSays(t, "prompt disable", out, err, "prompt terms is disabled")
	if listed()["enabled"] != false {
		t.Error("the prompt is still enabled")
	}
	out, err = brandtCLI(t, dsn, "prompt", "list", "-org", org)
	brandtSays(t, "prompt list of a disabled prompt", out, err, "disabled")
	out, err = brandtCLI(t, dsn, "prompt", "enable", "-org", org, "-slug", "terms")
	brandtSays(t, "prompt enable", out, err, "prompt terms is enabled")
	if listed()["enabled"] != true {
		t.Error("the prompt is still disabled")
	}

	for _, c := range []struct {
		args []string
		says string
	}{
		{[]string{"set", "-prompt-file", file}, "give -org"},
		{[]string{"set", "-org", org}, "give -prompt-file"},
		{[]string{"set", "-org", org, "-prompt-file", filepath.Join(t.TempDir(), "absent.yaml")}, "no such file"},
		{[]string{"set", "-org", org, "-prompt-file", brandtFile(t, "typo.yaml", brandtPrompt+"colour: blue\n")},
			"the prompt did not parse"},
		{[]string{"set", "-org", org, "-prompt-file", brandtFile(t, "notices.yaml",
			"slug: notice\ntitle: A notice\nfields:\n  - type: notice\n    label: Read this.\n")}, "contains only notices"},
		{[]string{"set", "-org", org, "-prompt-file", brandtFile(t, "select.yaml",
			"slug: team\ntitle: Team\nfields:\n  - name: team\n    type: select\n    label: Which team?\n")},
			"is a select with no options"},
		{[]string{"enable", "-org", org, "-slug", "no-such-prompt"}, `no prompt "no-such-prompt"`},
		{[]string{"disable", "-org", org}, "give -org and -slug"},
		{[]string{"list"}, "give -org"},
		{[]string{"list", "-org", org, "-o", "yaml"}, "-o is text or json"},
	} {
		_, err := brandtCLI(t, dsn, append([]string{"prompt"}, c.args...)...)
		brandtRefused(t, "prompt "+strings.Join(c.args, " "), err, c.says)
	}
}

// The four colours, as the brand guide gives them, readable on each other.
var brandtPalette = []string{"-brand-primary", "#1a56db", "-brand-on-primary", "#ffffff",
	"-brand-background", "#ffffff", "-brand-text", "#111827"}

// An operator checks a palette before using it, brands an organisation and
// then its instance, reads each brand back and removes it. A palette that
// would make a page unreadable is refused by the check and by the setting.
func TestABrandIsCheckedSetShownAndRemoved(t *testing.T) {
	out, err := brandtCLI(t, "", append([]string{"brand", "check"}, brandtPalette...)...)
	brandtSays(t, "brand check", out, err, "text on the background", "comfortable (AAA)",
		"button text on the button", "readable (AA)", "readable (WCAG 2.1 AA needs 4.5:1")
	_, err = brandtCLI(t, "", "brand", "check")
	brandtRefused(t, "brand check of no colours", err, "give the four colours")
	_, err = brandtCLI(t, "", "brand", "check", "-brand-primary", "#1a56db")
	brandtRefused(t, "brand check of one colour", err, "1 of 4 colours are set")
	_, err = brandtCLI(t, "", "brand", "check", "-brand-primary", "#1a56db", "-brand-on-primary", "#ffffff",
		"-brand-background", "#ffffff", "-brand-text", "#dddddd")
	brandtRefused(t, "brand check of pale text", err, "below the 4.5:1")
	_, err = brandtCLI(t, "", "brand", "check", "-brand-primary", "blue", "-brand-on-primary", "#ffffff",
		"-brand-background", "#ffffff", "-brand-text", "#111827")
	brandtRefused(t, "brand check of a named colour", err, "colours must be hex")
	// The check refuses a low contrast before it is printed, so the verdict
	// for one is only reachable here.
	if v := verdictFor(3); v != "TOO LOW" {
		t.Errorf("a ratio of 3:1 reads as %q", v)
	}

	dsn, db, org, issuer := brandtOrg(t)
	ctx := context.Background()

	out, err = brandtCLI(t, dsn, "brand", "show", "-org", org)
	brandtSays(t, "brand show before any", out, err, "organisation "+org+" has no brand set; its pages wear its instance's")
	out, err = brandtCLI(t, dsn, append([]string{"brand", "set", "-org", org, "-brand-name", "Acme Sign-in",
		"-brand-logo", "https://acme.example.test/logo.svg", "-brand-support", "https://acme.example.test/help"},
		brandtPalette...)...)
	brandtSays(t, "brand set for the organisation", out, err, "branded organisation "+org, "text contrast ",
		"(comfortable (AAA))", "takes effect on the next page render")
	var name, primary string
	if err := db.QueryRow(ctx, `SELECT product_name, colour_primary FROM core.org_brands WHERE org_id = $1::uuid`,
		org).Scan(&name, &primary); err != nil {
		t.Fatal(err)
	}
	if name != "Acme Sign-in" || primary != "#1a56db" {
		t.Errorf("the organisation's brand is %q in %q", name, primary)
	}
	out, err = brandtCLI(t, dsn, "brand", "show", "-org", org)
	brandtSays(t, "brand show", out, err, "organisation "+org+"\n", "Acme Sign-in", "https://acme.example.test/logo.svg",
		"https://acme.example.test/help", "#1a56db", "#111827")
	out, err = brandtCLI(t, dsn, "brand", "remove", "-org", org)
	brandtSays(t, "brand remove", out, err, "removed the brand of organisation "+org)
	out, err = brandtCLI(t, dsn, "brand", "remove", "-org", org)
	brandtSays(t, "brand remove again", out, err, "organisation "+org+" had no brand set")

	// The instance's own brand, named by its issuer.
	out, err = brandtCLI(t, dsn, "brand", "show", "-issuer", issuer)
	brandtSays(t, "brand show of the instance before any", out, err, issuer+" has no brand set; pages use the default")
	out, err = brandtCLI(t, dsn, "brand", "set", "-issuer", issuer, "-brand-name", "Acme")
	brandtSays(t, "brand set for the instance", out, err, "branded "+issuer)
	if strings.Contains(out, "contrast") {
		t.Errorf("a brand with no colours was given a contrast:\n%s", out)
	}
	out, err = brandtCLI(t, dsn, "brand", "show", "-issuer", issuer)
	brandtSays(t, "brand show of the instance", out, err, issuer+"\n", "Acme\n")
	out, err = brandtCLI(t, dsn, "brand", "remove", "-issuer", issuer)
	brandtSays(t, "brand remove of the instance", out, err, "removed the brand of "+issuer)

	for _, c := range []struct {
		args []string
		says string
	}{
		{[]string{"set", "-brand-name", "Acme"}, "give -org for one organisation, or -issuer"},
		{[]string{"show"}, "give -org for one organisation, or -issuer"},
		{[]string{"remove"}, "give -org for one organisation, or -issuer"},
		{[]string{"set", "-org", org, "-brand-logo", "http://acme.example.test/logo.svg"}, "must be https"},
		{[]string{"set", "-issuer", "https://nowhere.brandt.test", "-brand-name", "Acme"},
			`no instance is registered with issuer "https://nowhere.brandt.test"`},
		{[]string{"remove", "-issuer", "https://nowhere.brandt.test"}, "no instance is registered with issuer"},
	} {
		_, err := brandtCLI(t, dsn, append([]string{"brand"}, c.args...)...)
		brandtRefused(t, "brand "+strings.Join(c.args, " "), err, c.says)
	}
	out, err = brandtCLI(t, dsn, "brand", "show", "-issuer", "https://nowhere.brandt.test")
	brandtSays(t, "brand show of an unknown issuer", out, err, "has no brand set")
}

// An organisation rewords one message of the shipped catalogue, sees it
// listed, and takes it back; a key the server never renders, a language it has
// no catalogue for, and a placeholder the message is never given are refused.
func TestAnOrganisationRewordsAMessageAndTakesItBack(t *testing.T) {
	dsn, db, org, _ := brandtOrg(t)

	out, err := brandtCLI(t, dsn, "message", "list", "-org", org)
	brandtSays(t, "message list before any", out, err, "the organisation says what the catalogue says")
	out, err = brandtCLI(t, dsn, "message", "set", "-org", org, "-locale", "en", "-message-key", "account.add",
		"-message-text", "Add another")
	brandtSays(t, "message set", out, err, "reworded account.add in en")
	var body string
	if err := db.QueryRow(context.Background(), `SELECT body FROM core.org_messages WHERE org_id = $1::uuid
		AND locale = 'en' AND key = 'account.add'`, org).Scan(&body); err != nil || body != "Add another" {
		t.Errorf("the organisation's account.add says %q (%v)", body, err)
	}
	out, err = brandtCLI(t, dsn, "message", "list", "-org", org)
	brandtSays(t, "message list", out, err, "account.add", "Add another")

	for _, c := range []struct {
		args []string
		says string
	}{
		{[]string{"set", "-org", org, "-locale", "en", "-message-key", "no.such.key", "-message-text", "x"},
			"is not a message this server renders"},
		{[]string{"set", "-org", org, "-locale", "xx", "-message-key", "account.add", "-message-text", "x"},
			`no catalogue for "xx"`},
		{[]string{"set", "-org", org, "-locale", "en", "-message-key", "account.add", "-message-text", "Add {Nope}"},
			"is never given {Nope}"},
		{[]string{"set", "-org", org, "-locale", "en", "-message-key", "account.add"},
			"give -org, -locale, -message-key and -message-text"},
		{[]string{"remove", "-org", org, "-locale", "en"}, "give -org, -locale and -message-key"},
		{[]string{"list"}, "give -org"},
	} {
		_, err := brandtCLI(t, dsn, append([]string{"message"}, c.args...)...)
		brandtRefused(t, "message "+strings.Join(c.args, " "), err, c.says)
	}

	out, err = brandtCLI(t, dsn, "message", "remove", "-org", org, "-locale", "en", "-message-key", "account.add")
	brandtSays(t, "message remove", out, err, "account.add in en says what the catalogue says again")
	out, err = brandtCLI(t, dsn, "message", "remove", "-org", org, "-locale", "en", "-message-key", "account.add")
	brandtSays(t, "message remove again", out, err, "account.add in en was not reworded")
	out, err = brandtCLI(t, dsn, "message", "list", "-org", org)
	brandtSays(t, "message list after", out, err, "the organisation says what the catalogue says")
}
