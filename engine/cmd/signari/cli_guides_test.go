package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"signari.dev/engine/internal/prompts"
	"signari.dev/engine/internal/store"
)

// Read the published inputs as data. No guide text is ever a command, an
// argument, a path or a connection string.
func guideYAML(t *testing.T, page string, n int) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", page+".md"))
	if err != nil {
		t.Fatal(err)
	}
	blocks := regexp.MustCompile("(?ms)^```ya?ml\\n(.*?)^```").FindAllStringSubmatch(string(data), -1)
	if len(blocks) != n {
		t.Fatalf("%s: got %d YAML blocks, want %d", page, len(blocks), n)
	}
	var out []string
	for _, b := range blocks {
		out = append(out, b[1])
	}
	return out
}

func TestPromptGuideInstallsThePublishedFields(t *testing.T) {
	dsn, db, org, _ := brandtOrg(t)
	ctx := t.Context()
	files := guideYAML(t, "prompts", 2)
	set := func(body string) (string, error) {
		return brandtCLI(t, dsn, "prompt", "set", "-org", org, "-prompt-file", brandtFile(t, "terms.yaml", body))
	}
	out, err := set(files[0])
	brandtSays(t, "prompt set", out, err, "prompt terms, version 1", "Terms of service", "signari doctor")
	if strings.Contains(strings.Join(strings.Fields(out), " "), "every sign-in route") {
		t.Error("the operator was promised every route runs a prompt")
	}
	out, err = brandtCLI(t, dsn, "prompt", "list", "-org", org)
	brandtSays(t, "prompt list", out, err, "Terms of service (v1)", "0 answered")
	list, err := store.OrgPrompts(ctx, db, org)
	if err != nil || len(list) != 1 || !list[0].Enabled || !list[0].Once || len(list[0].Fields) != 3 {
		t.Fatalf("stored prompt: %+v, %v", list, err)
	}
	p := prompts.Prompt{Fields: list[0].Fields}
	for _, answer := range []prompts.Answers{
		{"department": "engineering"},
		{"accept": "false", "department": "engineering"},
		{"accept": "true", "department": "other"},
	} {
		if _, err := p.ValidateAnswers(answer); err == nil {
			t.Errorf("accepted invalid answer %v", answer)
		}
	}
	got, err := p.ValidateAnswers(prompts.Answers{"accept": "true", "department": "engineering"})
	encoded, _ := json.Marshal(got)
	if err != nil || string(encoded) != `{"accept":"true","department":"engineering"}` {
		t.Fatalf("stored answer would be %s, %v", encoded, err)
	}

	// Answer the first version, then replace just the team field.
	id := instPerson(t, db, org, "terms-"+org+"@example.test")
	pending, _, err := store.PendingPrompts(ctx, db, org, id)
	if err != nil || len(pending) != 1 || pending[0].Slug != "terms" || pending[0].Version != 1 {
		t.Fatalf("pending terms before the answer: %+v, %v", pending, err)
	}
	answer, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = answer.Rollback(ctx) }()
	if err := store.RecordAnswer(ctx, answer, pending[0].ID, 1, id, org, got); err != nil {
		t.Fatal(err)
	}
	if err := answer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if due, _, err := store.PendingPrompts(ctx, db, org, id); err != nil || len(due) != 0 {
		t.Fatalf("answered prompt still due: %+v, %v", due, err)
	}
	head, _, ok := strings.Cut(files[0], "  - name: department\n")
	if !ok {
		t.Fatal("terms fields missing")
	}
	_, err = set(head + files[1])
	brandtRefused(t, "undeclared attribute", err, "no such attribute is declared")
	list, err = store.OrgPrompts(ctx, db, org)
	if err != nil || len(list) != 1 || list[0].Version != 1 || len(list[0].Fields) != 3 {
		t.Fatalf("refusal changed the existing version: %+v, %v", list, err)
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = store.DeclareAttribute(ctx, tx, org, store.Attribute{Name: "department", ValueType: "string"}); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		out, err = set(head + files[1])
		brandtSays(t, "mapped prompt", out, err, "prompt terms, version 2", "-> attribute department")
	}
	list, err = store.OrgPrompts(ctx, db, org)
	if err != nil || len(list) != 1 || len(list[0].Fields) != 3 || list[0].Fields[2].Attribute != "department" || list[0].Fields[2].Name != "team" {
		t.Fatalf("missing mapping: %+v, %v", list, err)
	}
	due, _, err := store.PendingPrompts(ctx, db, org, id)
	if err != nil || len(due) != 1 || due[0].Version != 2 {
		t.Fatalf("expected updated terms: %+v, %v", due, err)
	}
	if _, err := due[0].ValidateAnswers(prompts.Answers{"team": "finance"}); err == nil {
		t.Error("the edit lost required acceptance")
	}
	if _, err := due[0].ValidateAnswers(prompts.Answers{"accept": "true", "team": "finance"}); err != nil {
		t.Fatal(err)
	}
}

// Preview once, apply once and confirm that a second preview is empty.
func applyGuide(t *testing.T, dsn, org, body string) {
	t.Helper()
	args := []string{"-org", org, "-f", brandtFile(t, "signari.yaml", body)}
	run := func(command string) (string, error) { return brandtCLI(t, dsn, append([]string{command}, args...)...) }
	if _, err := run("plan"); !errors.Is(err, errDrift) {
		t.Fatalf("expected pending changes: %v", err)
	}
	out, err := run("apply")
	brandtSays(t, "apply", out, err, "applied")
	if _, err := run("plan"); err != nil {
		t.Fatal("second preview:", err)
	}
}

func TestNestedGroupGuideChangesEffectiveMembership(t *testing.T) {
	dsn, db, org, _ := brandtOrg(t)
	ctx := t.Context()
	body := guideYAML(t, "groups", 1)[0]
	applyGuide(t, dsn, org, body)
	id := instPerson(t, db, org, "oncall-"+org+"@example.test")
	if err := store.AddGroupMember(ctx, db, org, "oncall", id, ""); err != nil {
		t.Fatal(err)
	}
	check := func(want ...string) {
		t.Helper()
		got, err := store.AllGroupsForUser(ctx, db, id)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("effective groups: %v, %v, want %v", got, err, want)
		}
	}
	check("engineering", "oncall")
	run := func(command, group string) error {
		cfg := brandtFile(t, "groups.yaml", "version: 1\ngroups:\n  - "+group+"\n")
		_, err := brandtCLI(t, dsn, command, "-org", org, "-f", cfg)
		return err
	}
	if err := run("plan", "name: oncall"); err != nil {
		t.Fatalf("omitting member_of changed the plan: %v", err)
	}
	for _, command := range []string{"plan", "apply"} {
		err := run(command, "name: engineering\n    member_of: [oncall]")
		brandtRefused(t, command+" closing a loop", err, "loop")
		check("engineering", "oncall")
	}
	if err := run("apply", "name: oncall\n    member_of: []"); err != nil {
		t.Fatal(err)
	}
	check("oncall")
}

func TestBrokerScopeGuideDeclaresOnePrivateScope(t *testing.T) {
	dsn, db, org, _ := brandtOrg(t)
	applyGuide(t, dsn, org, guideYAML(t, "social-login", 1)[0])
	declared, err := store.Scopes(t.Context(), db, org)
	want := store.Scope{Name: "broker.github", DisplayName: "Use your GitHub account", Advertise: false}
	if err != nil || !slices.Equal(declared, []store.Scope{want}) {
		t.Fatalf("declared scopes: %+v, %v", declared, err)
	}
	if slices.Contains(store.AdvertisedScopes(t.Context(), db, org), "broker.github") {
		t.Error("scope appeared in discovery")
	}
}
