// Command v1check reports, for every claim Signari 1.0 makes, whether its proof passes.
//
// The claims, and the evidence that proves each, are in release/v1.json. No claim's
// status is written down anywhere: v1check works each one out from its evidence every
// time it runs, so a claim that stops being true stops passing without anyone editing a
// file. A claim passes only when every piece of its evidence passes and nothing it still
// needs is listed.
//
// Evidence is one of three kinds:
//
//   - workflow: a job (and, if named, one step of it) in one of the repository's GitHub
//     Actions workflows, which must have succeeded in the newest completed run of that
//     workflow at the commit being checked. The run is read from the GitHub API.
//   - page: a public page that must answer 200 and contain a given text, such as a
//     certification listing that names Signari.
//   - document: a file in the repository whose SHA-256 must match the one recorded, such
//     as a published penetration test summary.
//
// With -offline nothing is fetched: documents are still checked and workflows are
// checked to exist, but a workflow or page proof is reported as unverified, which is
// never a pass.
//
// Exit status: 0 when every claim passed, 1 when any did not, 2 when the claims file or
// the flags are wrong.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// The statuses a claim, or one piece of its evidence, can have. failed means the evidence
// was checked and is false; missing means there is nothing yet to check; unverified means
// it could not be checked from here (offline). Only passed is a pass.
const (
	passed     = "passed"
	failed     = "failed"
	missing    = "missing"
	unverified = "unverified"
)

type claimsFile struct {
	Release string  `json:"release"`
	Claims  []claim `json:"claims"`
}

type claim struct {
	ID       string     `json:"id"`
	Gate     string     `json:"gate"`
	Claim    string     `json:"claim"`
	Proof    string     `json:"proof"`
	Evidence []evidence `json:"evidence"`
	// Needs names evidence that does not exist yet. A claim with any is missing, however
	// well the rest of its evidence does.
	Needs []string `json:"needs"`
}

type evidence struct {
	Kind string `json:"kind"`

	// workflow
	Workflow string `json:"workflow,omitempty"`
	Job      string `json:"job,omitempty"`
	Step     string `json:"step,omitempty"`

	// page
	URL      string `json:"url,omitempty"`
	Contains string `json:"contains,omitempty"`

	// document
	Path   string `json:"path,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

var (
	claimID     = regexp.MustCompile(`^G[1-9][0-9]*\.[1-9][0-9]*$`)
	sha256Hex   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	workflowRef = regexp.MustCompile(`^[A-Za-z0-9_.-]+\.ya?ml$`)
	repoName    = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	commitSHA   = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// load reads and validates a claims file. Unknown fields are refused, so a misspelt
// field cannot quietly drop a piece of evidence.
func load(path string) (claimsFile, error) {
	var f claimsFile
	data, err := os.ReadFile(path)
	if err != nil {
		return f, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return f, fmt.Errorf("%s: %w", path, err)
	}
	if err := f.validate(); err != nil {
		return f, fmt.Errorf("%s: %w", path, err)
	}

	return f, nil
}

func (f claimsFile) validate() error {
	if strings.TrimSpace(f.Release) == "" {
		return errors.New("no release named")
	}
	if len(f.Claims) == 0 {
		return errors.New("no claims")
	}
	seen := map[string]bool{}
	for _, c := range f.Claims {
		if !claimID.MatchString(c.ID) {
			return fmt.Errorf("claim id %q is not of the form G1.1", c.ID)
		}
		if seen[c.ID] {
			return fmt.Errorf("claim %s is listed twice", c.ID)
		}
		seen[c.ID] = true
		if strings.TrimSpace(c.Gate) == "" || strings.TrimSpace(c.Claim) == "" || strings.TrimSpace(c.Proof) == "" {
			return fmt.Errorf("claim %s needs a gate, a claim and a proof", c.ID)
		}
		if len(c.Evidence) == 0 && len(c.Needs) == 0 {
			return fmt.Errorf("claim %s has neither evidence nor a list of what it needs", c.ID)
		}
		for _, n := range c.Needs {
			if strings.TrimSpace(n) == "" {
				return fmt.Errorf("claim %s needs an empty thing", c.ID)
			}
		}
		for i, e := range c.Evidence {
			if err := e.validate(); err != nil {
				return fmt.Errorf("claim %s, evidence %d: %w", c.ID, i+1, err)
			}
		}
	}

	return nil
}

func (e evidence) validate() error {
	switch e.Kind {
	case "workflow":
		if !workflowRef.MatchString(e.Workflow) || e.Job == "" {
			return errors.New("a workflow proof names a workflow file (ci.yml) and a job")
		}
		if e.URL != "" || e.Contains != "" || e.Path != "" || e.SHA256 != "" {
			return errors.New("a workflow proof takes only workflow, job and step")
		}
	case "page":
		u, err := url.Parse(e.URL)
		if err != nil || u.Scheme != "https" || u.Host == "" || e.Contains == "" {
			return errors.New("a page proof names an https URL and the text it must contain")
		}
		if e.Workflow != "" || e.Job != "" || e.Step != "" || e.Path != "" || e.SHA256 != "" {
			return errors.New("a page proof takes only url and contains")
		}
	case "document":
		if e.Path == "" || filepath.IsAbs(e.Path) || strings.Contains(filepath.ToSlash(e.Path), "..") || !sha256Hex.MatchString(e.SHA256) {
			return errors.New("a document proof names a path inside the repository and its lower-case SHA-256")
		}
		if e.Workflow != "" || e.Job != "" || e.Step != "" || e.URL != "" || e.Contains != "" {
			return errors.New("a document proof takes only path and sha256")
		}
	default:
		return fmt.Errorf("unknown kind %q (workflow, page or document)", e.Kind)
	}

	return nil
}

// result is what checking one piece of evidence found.
type result struct {
	Kind   string `json:"kind"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	Link   string `json:"link,omitempty"`
}

type claimResult struct {
	ID       string   `json:"id"`
	Gate     string   `json:"gate"`
	Claim    string   `json:"claim"`
	Proof    string   `json:"proof"`
	Status   string   `json:"status"`
	Evidence []result `json:"evidence"`
	Needs    []string `json:"needs,omitempty"`
}

type report struct {
	Release   string         `json:"release"`
	Commit    string         `json:"commit"`
	CheckedAt time.Time      `json:"checked_at"`
	Offline   bool           `json:"offline"`
	Claims    []claimResult  `json:"claims"`
	Counts    map[string]int `json:"counts"`
}

func (r report) clean() bool { return r.Counts[passed] == len(r.Claims) }

// checker holds what checking needs to know about where it runs.
type checker struct {
	root      string // the repository, for documents and workflow files
	repo      string // owner/name on GitHub
	sha       string // the commit the claims are checked at
	offline   bool
	api       string // the GitHub API's base URL
	token     string
	client    *http.Client
	workflows map[string]workflowRun
}

func (c checker) run(ctx context.Context, f claimsFile) report {
	// Each report checks one repository and commit. Keep the evidence for
	// each workflow consistent even if a rerun finishes halfway through.
	c.workflows = make(map[string]workflowRun)
	r := report{Release: f.Release, Commit: c.sha, CheckedAt: time.Now().UTC(), Offline: c.offline, Counts: map[string]int{}}
	for _, cl := range f.Claims {
		cr := claimResult{ID: cl.ID, Gate: cl.Gate, Claim: cl.Claim, Proof: cl.Proof, Needs: cl.Needs}
		for _, e := range cl.Evidence {
			cr.Evidence = append(cr.Evidence, c.check(ctx, e))
		}
		cr.Status = verdict(cr.Evidence, cl.Needs)
		r.Claims = append(r.Claims, cr)
		r.Counts[cr.Status]++
	}

	return r
}

// verdict is a claim's status from its evidence: any failure fails it; then anything
// needed, or no evidence at all, leaves it missing; then anything unchecked leaves it
// unverified. Only a claim with evidence, all of it passing, and nothing needed passes.
func verdict(evidence []result, needs []string) string {
	worst := passed
	for _, e := range evidence {
		switch {
		case e.Status == failed:
			return failed
		case e.Status == missing:
			worst = missing
		case e.Status == unverified && worst == passed:
			worst = unverified
		}
	}
	if len(needs) > 0 || len(evidence) == 0 {
		return missing
	}

	return worst
}

func (c checker) check(ctx context.Context, e evidence) result {
	switch e.Kind {
	case "workflow":
		return c.workflow(ctx, e)
	case "page":
		return c.page(ctx, e)
	default:
		return c.document(e)
	}
}

// document checks a file in the repository against the hash recorded for it.
func (c checker) document(e evidence) result {
	r := result{Kind: e.Kind}
	data, err := os.ReadFile(filepath.Join(c.root, filepath.FromSlash(e.Path)))
	if err != nil {
		r.Status, r.Detail = failed, fmt.Sprintf("%s cannot be read: %v", e.Path, err)
		return r
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != e.SHA256 {
		r.Status, r.Detail = failed, fmt.Sprintf("%s has SHA-256 %s, not the %s recorded", e.Path, got, e.SHA256)
		return r
	}
	r.Status, r.Detail = passed, fmt.Sprintf("%s matches its recorded SHA-256", e.Path)

	return r
}

type workflowRun struct {
	id   int64
	link string
	err  error
	Jobs []struct {
		Name       string `json:"name"`
		Conclusion string `json:"conclusion"`
		HTMLURL    string `json:"html_url"`
		Steps      []struct {
			Name       string `json:"name"`
			Conclusion string `json:"conclusion"`
		} `json:"steps"`
	} `json:"jobs"`
}

func (c checker) readWorkflow(ctx context.Context, workflow string) workflowRun {
	var snapshot workflowRun
	var runs struct {
		WorkflowRuns []struct {
			ID         int64  `json:"id"`
			Status     string `json:"status"`
			Conclusion string `json:"conclusion"`
			HeadSHA    string `json:"head_sha"`
			HTMLURL    string `json:"html_url"`
		} `json:"workflow_runs"`
	}
	q := url.Values{"head_sha": {c.sha}, "status": {"completed"}, "per_page": {"100"}}
	if err := c.getJSON(ctx, fmt.Sprintf("/repos/%s/actions/workflows/%s/runs?%s", c.repo, url.PathEscape(workflow), q.Encode()), &runs); err != nil {
		return workflowRun{err: fmt.Errorf("the runs could not be read: %w", err)}
	}
	// The API lists the newest run first. A run at another commit never counts, whatever
	// the query asked for.
	for _, run := range runs.WorkflowRuns {
		if run.Status == "completed" && run.HeadSHA == c.sha {
			snapshot.id, snapshot.link = run.ID, run.HTMLURL
			break
		}
	}

	if snapshot.id != 0 {
		if err := c.getJSON(ctx, fmt.Sprintf("/repos/%s/actions/runs/%d/jobs?per_page=100", c.repo, snapshot.id), &snapshot); err != nil {
			snapshot.err = fmt.Errorf("the run's jobs could not be read: %w", err)
		}
	}
	return snapshot
}

// workflow checks that the named job, and step, exist in the workflow file, then that
// they succeeded in the newest completed run of that workflow at the commit.
func (c checker) workflow(ctx context.Context, e evidence) result {
	r := result{Kind: e.Kind}
	what := fmt.Sprintf("workflow %s, job %s", e.Workflow, e.Job)
	if e.Step != "" {
		what += fmt.Sprintf(", step %q", e.Step)
	}
	if err := c.declared(e); err != nil {
		r.Status, r.Detail = failed, fmt.Sprintf("%s: %v", what, err)
		return r
	}
	if c.offline {
		r.Status, r.Detail = unverified, what+": declared; its runs were not read (offline)"
		return r
	}

	run, ok := c.workflows[e.Workflow]
	if !ok {
		run = c.readWorkflow(ctx, e.Workflow)
		if c.workflows != nil {
			c.workflows[e.Workflow] = run
		}
	}
	r.Link = run.link
	if run.err != nil {
		r.Status, r.Detail = failed, fmt.Sprintf("%s: %v", what, run.err)
		return r
	}
	if run.id == 0 {
		r.Status, r.Detail = missing, fmt.Sprintf("%s: no completed run at %s", what, short(c.sha))
		return r
	}
	for _, job := range run.Jobs {
		if job.Name != e.Job {
			continue
		}
		r.Link = job.HTMLURL
		if job.Conclusion != "success" {
			r.Status, r.Detail = failed, fmt.Sprintf("%s: the job concluded %q", what, job.Conclusion)
			return r
		}
		if e.Step == "" {
			r.Status, r.Detail = passed, what+": success"
			return r
		}
		for _, step := range job.Steps {
			if step.Name != e.Step {
				continue
			}
			if step.Conclusion != "success" {
				r.Status, r.Detail = failed, fmt.Sprintf("%s: the step concluded %q", what, step.Conclusion)
				return r
			}
			r.Status, r.Detail = passed, what+": success"
			return r
		}
		r.Status, r.Detail = failed, what+": the run's job has no such step"
		return r
	}
	r.Status, r.Detail = failed, what+": the run has no such job"

	return r
}

// declared reads the workflow file and checks it names the job, and the step, the proof
// rests on. It reads YAML by its layout, as GitHub's workflows in this repository are
// written: jobs indented by two spaces, step names on their own "- name:" line.
func (c checker) declared(e evidence) error {
	data, err := os.ReadFile(filepath.Join(c.root, ".github", "workflows", e.Workflow))
	if err != nil {
		return fmt.Errorf("the workflow file cannot be read: %v", err)
	}
	if !regexp.MustCompile(`(?m)^  ` + regexp.QuoteMeta(e.Job) + `:\s*$`).Match(data) {
		return errors.New("the workflow declares no such job")
	}
	if e.Step != "" && !regexp.MustCompile(`(?m)^\s+- name: `+regexp.QuoteMeta(e.Step)+`\s*$`).Match(data) {
		return errors.New("the workflow declares no such step")
	}

	return nil
}

// page fetches a public page and checks it answers 200 and contains the text.
func (c checker) page(ctx context.Context, e evidence) result {
	r := result{Kind: e.Kind, Link: e.URL}
	if c.offline {
		r.Status, r.Detail = unverified, e.URL+": not fetched (offline)"
		return r
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, e.URL, nil)
	if err != nil {
		r.Status, r.Detail = failed, err.Error()
		return r
	}
	req.Header.Set("User-Agent", "signari-v1check")
	resp, err := c.client.Do(req)
	if err != nil {
		r.Status, r.Detail = failed, fmt.Sprintf("%s: %v", e.URL, err)
		return r
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	switch {
	case err != nil:
		r.Status, r.Detail = failed, fmt.Sprintf("%s: %v", e.URL, err)
	case resp.StatusCode != http.StatusOK:
		r.Status, r.Detail = failed, fmt.Sprintf("%s answered %d", e.URL, resp.StatusCode)
	case !bytes.Contains(body, []byte(e.Contains)):
		r.Status, r.Detail = failed, fmt.Sprintf("%s does not contain %q", e.URL, e.Contains)
	default:
		r.Status, r.Detail = passed, fmt.Sprintf("%s contains %q", e.URL, e.Contains)
	}

	return r
}

func (c checker) getJSON(ctx context.Context, path string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.api, "/")+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "signari-v1check")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub answered %d", resp.StatusCode)
	}

	return json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(v)
}

func short(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

func (r report) write(w io.Writer, claimsPath string) {
	fmt.Fprintf(w, "Signari %s claims at %s (%s)", r.Release, short(r.Commit), claimsPath)
	if r.Offline {
		fmt.Fprint(w, ", offline")
	}
	fmt.Fprint(w, "\n\n")
	for _, c := range r.Claims {
		fmt.Fprintf(w, "%-6s %-11s %s\n", c.ID, c.Status, c.Claim)
		for _, e := range c.Evidence {
			fmt.Fprintf(w, "       %-11s %s", e.Status, e.Detail)
			if e.Link != "" && e.Kind != "page" {
				fmt.Fprintf(w, "  %s", e.Link)
			}
			fmt.Fprintln(w)
		}
		for _, n := range c.Needs {
			fmt.Fprintf(w, "       needs       %s\n", n)
		}
	}
	fmt.Fprintf(w, "\n%d claims: %d passed, %d failed, %d missing, %d unverified\n",
		len(r.Claims), r.Counts[passed], r.Counts[failed], r.Counts[missing], r.Counts[unverified])
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("v1check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", ".", "the repository's root directory")
	claimsPath := fs.String("claims", "release/v1.json", "the claims file, relative to -root")
	repo := fs.String("repo", envOr("GITHUB_REPOSITORY", "Binary-ly/signari"), "the repository on GitHub, owner/name")
	sha := fs.String("sha", "", "the commit to check the claims at (default: -root's HEAD)")
	offline := fs.Bool("offline", false, "fetch nothing; workflow and page proofs are reported unverified")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	api := fs.String("api", "https://api.github.com", "the GitHub API's base URL")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "v1check: unexpected argument %q\n", fs.Arg(0))
		return 2
	}

	f, err := load(filepath.Join(*root, filepath.FromSlash(*claimsPath)))
	if err != nil {
		fmt.Fprintf(stderr, "v1check: %v\n", err)
		return 2
	}
	commit := *sha
	if commit == "" {
		out, err := exec.Command("git", "-C", *root, "rev-parse", "HEAD").Output()
		if err != nil {
			fmt.Fprintf(stderr, "v1check: no -sha given and %s's HEAD cannot be read: %v\n", *root, err)
			return 2
		}
		commit = strings.TrimSpace(string(out))
	}
	if !commitSHA.MatchString(commit) {
		fmt.Fprintf(stderr, "v1check: %q is not a full commit SHA\n", commit)
		return 2
	}
	if !repoName.MatchString(*repo) {
		fmt.Fprintf(stderr, "v1check: %q is not owner/name\n", *repo)
		return 2
	}

	c := checker{
		root:    *root,
		repo:    *repo,
		sha:     commit,
		offline: *offline,
		api:     *api,
		token:   envOr("GH_TOKEN", os.Getenv("GITHUB_TOKEN")),
		client:  &http.Client{Timeout: 30 * time.Second},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	r := c.run(ctx, f)

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(r); err != nil {
			fmt.Fprintf(stderr, "v1check: %v\n", err)
			return 2
		}
	} else {
		r.write(stdout, *claimsPath)
	}
	if !r.clean() {
		return 1
	}

	return 0
}

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}
