package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

const commit = "0123456789abcdef0123456789abcdef01234567"

// The real claims file is valid, and offline nothing in it is already false: every
// workflow job and step it names exists, and every document matches its hash. Renaming
// a CI step a claim rests on fails here, not on release day.
func TestTheClaimsFileHoldsTogether(t *testing.T) {
	root := filepath.Join("..", "..")
	f, err := load(filepath.Join(root, "release", "v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	r := checker{root: root, sha: commit, offline: true}.run(context.Background(), f)
	for _, c := range r.Claims {
		for _, e := range c.Evidence {
			if e.Status == failed {
				t.Errorf("%s: %s", c.ID, e.Detail)
			}
		}
	}
}

// A fake GitHub API: one run at commit, with the jobs given.
func fakeGitHub(t *testing.T, runSHA, conclusion string, jobs any) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/repos/o/r/actions/workflows/ci.yml/runs"):
			if r.URL.Query().Get("head_sha") != commit {
				t.Errorf("runs asked for head_sha %q", r.URL.Query().Get("head_sha"))
			}
			runs := []map[string]any{}
			if runSHA != "" {
				runs = append(runs, map[string]any{"id": 7, "status": "completed", "conclusion": conclusion, "head_sha": runSHA, "html_url": "https://example.test/run/7"})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"workflow_runs": runs})
		case r.URL.Path == "/repos/o/r/actions/runs/7/jobs":
			_ = json.NewEncoder(w).Encode(map[string]any{"jobs": jobs})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	return srv
}

func job(name, conclusion string, steps ...[2]string) map[string]any {
	s := []map[string]any{}
	for _, st := range steps {
		s = append(s, map[string]any{"name": st[0], "conclusion": st[1]})
	}
	return map[string]any{"name": name, "conclusion": conclusion, "html_url": "https://example.test/job/" + name, "steps": s}
}

// A repository root whose ci.yml declares the job "console" with the step "Test".
func workflowRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, ".github", "workflows")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	yml := "name: ci\njobs:\n  console:\n    runs-on: ubuntu-24.04\n    steps:\n      - name: Test\n        run: true\n"
	if err := os.WriteFile(filepath.Join(dir, "ci.yml"), []byte(yml), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestAWorkflowProofPassesOnlyWhenItsJobAndStepSucceededAtTheCommit(t *testing.T) {
	ok := [2]string{"Test", "success"}
	for _, tc := range []struct {
		name   string
		runSHA string
		jobs   []map[string]any
		e      evidence
		want   string
	}{
		{"job and step succeeded", commit, []map[string]any{job("console", "success", ok)}, evidence{Kind: "workflow", Workflow: "ci.yml", Job: "console", Step: "Test"}, passed},
		{"job succeeded, no step named", commit, []map[string]any{job("console", "success")}, evidence{Kind: "workflow", Workflow: "ci.yml", Job: "console"}, passed},
		{"job failed", commit, []map[string]any{job("console", "failure", ok)}, evidence{Kind: "workflow", Workflow: "ci.yml", Job: "console", Step: "Test"}, failed},
		{"step failed", commit, []map[string]any{job("console", "success", [2]string{"Test", "failure"})}, evidence{Kind: "workflow", Workflow: "ci.yml", Job: "console", Step: "Test"}, failed},
		{"step skipped", commit, []map[string]any{job("console", "success", [2]string{"Test", "skipped"})}, evidence{Kind: "workflow", Workflow: "ci.yml", Job: "console", Step: "Test"}, failed},
		{"step absent from the run", commit, []map[string]any{job("console", "success")}, evidence{Kind: "workflow", Workflow: "ci.yml", Job: "console", Step: "Test"}, failed},
		{"job absent from the run", commit, []map[string]any{job("engine", "success")}, evidence{Kind: "workflow", Workflow: "ci.yml", Job: "console"}, failed},
		{"no run at the commit", "", nil, evidence{Kind: "workflow", Workflow: "ci.yml", Job: "console"}, missing},
		{"a run at another commit does not count", strings.Repeat("f", 40), []map[string]any{job("console", "success")}, evidence{Kind: "workflow", Workflow: "ci.yml", Job: "console"}, missing},
		{"a job the workflow file does not declare", commit, []map[string]any{job("ghost", "success")}, evidence{Kind: "workflow", Workflow: "ci.yml", Job: "ghost"}, failed},
		{"a step the workflow file does not declare", commit, []map[string]any{job("console", "success", [2]string{"Ghost", "success"})}, evidence{Kind: "workflow", Workflow: "ci.yml", Job: "console", Step: "Ghost"}, failed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := fakeGitHub(t, tc.runSHA, "success", tc.jobs)
			c := checker{root: workflowRoot(t), repo: "o/r", sha: commit, api: srv.URL, client: srv.Client()}
			if got := c.workflow(context.Background(), tc.e); got.Status != tc.want {
				t.Fatalf("status %s, want %s: %s", got.Status, tc.want, got.Detail)
			}
		})
	}
}

// A rerun can complete while a report is being assembled. Check each proof
// against the same job list, then fetch fresh evidence for the next report.
func TestOneRunPerWorkflowPerReport(t *testing.T) {
	root := workflowRoot(t)
	dir := filepath.Join(root, ".github", "workflows")
	fixture, err := os.ReadFile(filepath.Join(dir, "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "other.yml"), fixture, 0o644); err != nil {
		t.Fatal(err)
	}
	var runs, jobs atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/o/r/actions/workflows/ci.yml/runs", "/repos/o/r/actions/workflows/other.yml/runs":
			runs.Add(1)
			id := 7
			if strings.HasSuffix(r.URL.Path, "/other.yml/runs") {
				id = 8
			}
			fmt.Fprintf(w, `{"workflow_runs":[{"id":%d,"status":"completed","head_sha":"%s"}]}`, id, commit)
		case "/repos/o/r/actions/runs/7/jobs":
			jobs.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"jobs": []any{job("console", "success", [2]string{"Test", "failure"})}})
		case "/repos/o/r/actions/runs/8/jobs":
			jobs.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"jobs": []any{job("console", "success", [2]string{"Test", "success"})}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := checker{root: root, repo: "o/r", sha: commit, api: srv.URL, client: srv.Client()}
	whole := evidence{Kind: "workflow", Workflow: "ci.yml", Job: "console"}
	step := whole
	step.Step = "Test"
	other := step
	other.Workflow = "other.yml"
	f := claimsFile{Claims: []claim{
		{ID: "G1.1", Evidence: []evidence{whole, other}},
		{ID: "G1.2", Evidence: []evidence{step}},
	}}
	for n := int32(1); n <= 2; n++ {
		report := c.run(t.Context(), f)
		if report.Claims[0].Status != passed || report.Claims[1].Status != failed {
			t.Fatalf("report %d mixed workflow or step results: %+v", n, report.Claims)
		}
		if runs.Load() != 2*n || jobs.Load() != 2*n {
			t.Fatalf("after %d reports got %d run lists and %d job lists, want %d each", n, runs.Load(), jobs.Load(), 2*n)
		}
	}
}

func TestAPageProofNeedsA200AndTheText(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/gone" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `{"badge_level":"silver"}`)
	}))
	defer srv.Close()
	c := checker{client: srv.Client()}
	for _, tc := range []struct {
		path, contains, want string
	}{
		{"/p", `"badge_level":"silver"`, passed},
		{"/p", `"badge_level":"gold"`, failed},
		{"/gone", `"badge_level":"silver"`, failed},
	} {
		got := c.page(context.Background(), evidence{Kind: "page", URL: srv.URL + tc.path, Contains: tc.contains})
		if got.Status != tc.want {
			t.Errorf("%s containing %s: %s, want %s (%s)", tc.path, tc.contains, got.Status, tc.want, got.Detail)
		}
	}
}

func TestADocumentProofIsItsHash(t *testing.T) {
	root := t.TempDir()
	body := []byte("summary of the findings\n")
	if err := os.WriteFile(filepath.Join(root, "report.md"), body, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	right := hex.EncodeToString(sum[:])
	c := checker{root: root}
	for _, tc := range []struct {
		path, sha, want string
	}{
		{"report.md", right, passed},
		{"report.md", strings.Repeat("0", 64), failed},
		{"absent.md", right, failed},
	} {
		if got := c.document(evidence{Kind: "document", Path: tc.path, SHA256: tc.sha}); got.Status != tc.want {
			t.Errorf("%s: %s, want %s (%s)", tc.path, got.Status, tc.want, got.Detail)
		}
	}
}

func TestOfflineNothingFetchedPasses(t *testing.T) {
	c := checker{root: workflowRoot(t), offline: true}
	for _, e := range []evidence{
		{Kind: "workflow", Workflow: "ci.yml", Job: "console", Step: "Test"},
		{Kind: "page", URL: "https://example.test/", Contains: "x"},
	} {
		if got := c.check(context.Background(), e); got.Status != unverified {
			t.Errorf("%s offline: %s, want unverified", e.Kind, got.Status)
		}
	}
}

func TestAClaimsVerdict(t *testing.T) {
	p, f, m, u := result{Status: passed}, result{Status: failed}, result{Status: missing}, result{Status: unverified}
	for _, tc := range []struct {
		name     string
		evidence []result
		needs    []string
		want     string
	}{
		{"all passed", []result{p, p}, nil, passed},
		{"something still needed", []result{p}, []string{"a pentest"}, missing},
		{"nothing but needs", nil, []string{"a pentest"}, missing},
		{"no evidence at all", nil, nil, missing},
		{"one failure fails it", []result{p, f, m}, []string{"x"}, failed},
		{"missing beats unverified", []result{u, m}, nil, missing},
		{"unverified is not passed", []result{p, u}, nil, unverified},
	} {
		if got := verdict(tc.evidence, tc.needs); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestTheClaimsFileIsRefusedWhenWrong(t *testing.T) {
	good := `{"id":"G1.1","gate":"Stable","claim":"c","proof":"p","needs":["x"]}`
	for name, body := range map[string]string{
		"no claims":          `{"release":"1.0","claims":[]}`,
		"duplicate id":       `{"release":"1.0","claims":[` + good + `,` + good + `]}`,
		"bad id":             `{"release":"1.0","claims":[{"id":"1.1","gate":"g","claim":"c","proof":"p","needs":["x"]}]}`,
		"unknown field":      `{"release":"1.0","claims":[{"id":"G1.1","gate":"g","claim":"c","proof":"p","needs":["x"],"status":"passed"}]}`,
		"no evidence, needs": `{"release":"1.0","claims":[{"id":"G1.1","gate":"g","claim":"c","proof":"p"}]}`,
		"unknown kind":       `{"release":"1.0","claims":[{"id":"G1.1","gate":"g","claim":"c","proof":"p","evidence":[{"kind":"trust-me"}]}]}`,
		"http page":          `{"release":"1.0","claims":[{"id":"G1.1","gate":"g","claim":"c","proof":"p","evidence":[{"kind":"page","url":"http://x.test/","contains":"y"}]}]}`,
		"document outside":   `{"release":"1.0","claims":[{"id":"G1.1","gate":"g","claim":"c","proof":"p","evidence":[{"kind":"document","path":"../x","sha256":"` + strings.Repeat("a", 64) + `"}]}]}`,
		"mixed fields":       `{"release":"1.0","claims":[{"id":"G1.1","gate":"g","claim":"c","proof":"p","evidence":[{"kind":"workflow","workflow":"ci.yml","job":"j","url":"https://x.test/"}]}]}`,
	} {
		path := filepath.Join(t.TempDir(), "v1.json")
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := load(path); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The exit status is 0 only when every claim passed, so release.yml can rest on it.
func TestTheExitStatusIsCleanOnlyWhenEveryClaimPassed(t *testing.T) {
	root := t.TempDir()
	body := []byte("x")
	sum := sha256.Sum256(body)
	if err := os.WriteFile(filepath.Join(root, "doc.md"), body, 0o644); err != nil {
		t.Fatal(err)
	}
	write := func(claims string) {
		if err := os.MkdirAll(filepath.Join(root, "release"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "release", "v1.json"), []byte(`{"release":"1.0","claims":[`+claims+`]}`), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	doc := fmt.Sprintf(`{"id":"G1.1","gate":"g","claim":"c","proof":"p","evidence":[{"kind":"document","path":"doc.md","sha256":"%x"}]}`, sum)
	args := []string{"-root", root, "-sha", commit, "-offline"}

	write(doc)
	var out bytes.Buffer
	if code := run(args, &out, &out); code != 0 {
		t.Fatalf("every claim passed, exit %d:\n%s", code, out.String())
	}
	write(doc + `,{"id":"G1.2","gate":"g","claim":"c","proof":"p","needs":["x"]}`)
	if code := run(args, &out, &out); code != 1 {
		t.Fatalf("a claim is missing, exit %d", code)
	}
	if code := run(append(args, "-sha", "HEAD"), &out, &out); code != 2 {
		t.Fatalf("a commit that is not a full SHA, exit %d", code)
	}
}
