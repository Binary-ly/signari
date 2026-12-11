// Command mutate measures how much of a package's logic its tests hold. It makes
// small changes to the code, one at a time ("mutants"), runs the package's tests
// against each, and counts the mutants the tests catch.
//
//	mutate -module ../../engine -baseline baseline.json
//
// checks every package baseline.json records; naming packages checks only those.
//
// A mutant turns one operator into another: a comparison into its opposite (== and
// !=, < and >=, > and <=), a bound into its neighbour (< and <=, > and >=), && and ||
// into each other, or drops a !. These are the changes that turn "refuse unless" into
// "allow unless", which is what a security package's tests exist to notice.
//
// Each mutant is compiled through `go test -overlay`, so the source tree is never
// written and an interrupted run leaves nothing behind. Before any mutant, the
// package's tests run once with coverage, and a mutant on a line no test reaches is
// counted as not covered rather than run: no test could catch it, and that is a
// different finding from a test that runs the line and does not notice the change.
//
// A mutant is killed when the tests fail, and lived when they pass. One that does not
// compile is left out. Two figures come of it: the kill rate, killed / (killed +
// lived), says how much of what the tests run they check, and coverage, (killed +
// lived) / (killed + lived + not covered), how much of the package they run at all.
// With -baseline, the command fails when either falls below the figure recorded for
// the package, and -write records this run's. Only the standard library is used.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

func main() {
	module := flag.String("module", ".", "the Go module the packages are in")
	baseline := flag.String("baseline", "", "a JSON file of the lowest kill rate and coverage each package may have")
	write := flag.Bool("write", false, "write this run's figures to -baseline instead of checking them")
	jobs := flag.Int("j", 4, "mutants run at once")
	timeout := flag.Duration("timeout", 2*time.Minute, "how long one mutant's tests may run")
	report := flag.String("report", "", "write every mutant and its outcome to this JSON file")
	flag.Parse()
	pkgs := flag.Args()
	if len(pkgs) == 0 && *baseline != "" && !*write {
		// The baseline is the list: every package it records is checked.
		var err error
		if pkgs, err = baselinePackages(*baseline); err != nil {
			fatal(err)
		}
	}
	if len(pkgs) == 0 {
		fmt.Fprintln(os.Stderr, "usage: mutate -module DIR [-baseline FILE [-write]] [./pkg ...]")
		os.Exit(2)
	}
	root, err := filepath.Abs(*module)
	if err != nil {
		fatal(err)
	}
	var results []Result
	for _, pkg := range pkgs {
		r, err := runPackage(context.Background(), root, pkg, *jobs, *timeout)
		if err != nil {
			fatal(fmt.Errorf("%s: %w", pkg, err))
		}
		results = append(results, r)
		printResult(r)
	}
	if *report != "" {
		b, _ := json.MarshalIndent(results, "", "  ")
		if err := os.WriteFile(*report, append(b, '\n'), 0o644); err != nil {
			fatal(err)
		}
	}
	if *baseline == "" {
		return
	}
	if *write {
		if err := writeBaseline(*baseline, results); err != nil {
			fatal(err)
		}
		fmt.Printf("recorded the figures in %s\n", *baseline)
		return
	}
	failures, err := checkBaseline(*baseline, results)
	if err != nil {
		fatal(err)
	}
	if len(failures) > 0 {
		for _, f := range failures {
			fmt.Println("FAIL", f)
		}
		os.Exit(1)
	}
	fmt.Println("every package's kill rate and coverage are at or above those recorded")
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "mutate:", err)
	os.Exit(1)
}

// Mutant is one change to one operator.
type Mutant struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Col     int    `json:"col"`
	From    string `json:"from"`
	To      string `json:"to"`
	Outcome string `json:"outcome"` // killed, lived, not covered, invalid
	offset  int
	// anchor is where its coverage is read, and always says it needs none: see mutantsOf.
	anchorLine, anchorCol int
	always                bool
}

// Result is one package's mutants and its figures.
type Result struct {
	Package    string   `json:"package"`
	Killed     int      `json:"killed"`
	Lived      int      `json:"lived"`
	NotCovered int      `json:"not_covered"`
	Invalid    int      `json:"invalid"`
	Score               // the kill rate and coverage
	Mutants    []Mutant `json:"mutants"`
}

// Score is a package's two figures, each a percentage rounded down to a tenth.
type Score struct {
	KillRate float64 `json:"kill_rate"`
	Coverage float64 `json:"coverage"`
}

// percent is part / whole as a percentage rounded down to a tenth, so a recorded
// figure is never one the same run would not reach; nothing of nothing is 100.
func percent(part, whole int) float64 {
	if whole == 0 {
		return 100
	}
	return math.Floor(float64(part)/float64(whole)*1000) / 10
}

// swaps are the operator changes made, each a change a test of a guard should see.
var swaps = map[token.Token][]token.Token{
	token.EQL:  {token.NEQ},
	token.NEQ:  {token.EQL},
	token.LSS:  {token.GEQ, token.LEQ},
	token.GEQ:  {token.LSS, token.GTR},
	token.GTR:  {token.LEQ, token.GEQ},
	token.LEQ:  {token.GTR, token.LSS},
	token.LAND: {token.LOR},
	token.LOR:  {token.LAND},
}

// mutantsOf lists the mutants of one file's source.
//
// A coverage profile has no block for two places an operator can be. A `case`
// expression lies between the switch's brace and the clause's colon, outside every
// block, so its mutant is anchored to the `switch` keyword: reached when the switch
// is, and then run, so that a case no test reaches is a mutant that lives rather than
// one left out. A package-level variable's initialiser runs before any test, so its
// mutants need no coverage at all.
func mutantsOf(name string, src []byte) ([]Mutant, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	type span struct{ from, to, anchor token.Pos }
	var cases, inits []span
	for _, d := range f.Decls {
		if g, ok := d.(*ast.GenDecl); ok && g.Tok == token.VAR {
			inits = append(inits, span{g.Pos(), g.End(), token.NoPos})
		}
	}
	within := func(spans []span, pos token.Pos) (span, bool) {
		var best span
		found := false
		for _, s := range spans {
			if s.from <= pos && pos < s.to && (!found || s.from > best.from) {
				best, found = s, true
			}
		}
		return best, found
	}
	var out []Mutant
	add := func(pos token.Pos, from, to string) {
		p := fset.Position(pos)
		m := Mutant{File: filepath.Base(name), Line: p.Line, Col: p.Column, From: from, To: to, offset: p.Offset,
			anchorLine: p.Line, anchorCol: p.Column}
		if c, ok := within(cases, pos); ok {
			a := fset.Position(c.anchor)
			m.anchorLine, m.anchorCol = a.Line, a.Column
		}
		_, m.always = within(inits, pos)
		out = append(out, m)
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.GenDecl:
			// A constant's expression is evaluated by the compiler, not run.
			return x.Tok != token.CONST
		case *ast.SwitchStmt:
			for _, s := range x.Body.List {
				if c, ok := s.(*ast.CaseClause); ok && len(c.List) > 0 {
					cases = append(cases, span{c.Case, c.Colon, x.Switch})
				}
			}
		case *ast.BinaryExpr:
			for _, to := range swaps[x.Op] {
				add(x.OpPos, x.Op.String(), to.String())
			}
		case *ast.UnaryExpr:
			if x.Op == token.NOT {
				add(x.OpPos, "!", "")
			}
		}
		return true
	})
	return out, nil
}

// apply is the source with the mutant's operator replaced.
func apply(src []byte, m Mutant) []byte {
	out := make([]byte, 0, len(src)+1)
	out = append(out, src[:m.offset]...)
	out = append(out, m.To...)
	return append(out, src[m.offset+len(m.From):]...)
}

// block is one coverage block of a file, and whether a test ran it.
type block struct {
	startLine, startCol, endLine, endCol int
	ran                                  bool
}

// covered reads a -coverprofile into blocks by file base name.
func coveredBlocks(profile []byte) map[string][]block {
	out := map[string][]block{}
	for _, line := range strings.Split(string(profile), "\n") {
		if line == "" || strings.HasPrefix(line, "mode:") {
			continue
		}
		// name.go:12.3,14.5 2 1
		colon := strings.LastIndex(line, ":")
		if colon < 0 {
			continue
		}
		fields := strings.Fields(line[colon+1:])
		if len(fields) != 3 {
			continue
		}
		var b block
		if _, err := fmt.Sscanf(fields[0], "%d.%d,%d.%d", &b.startLine, &b.startCol, &b.endLine, &b.endCol); err != nil {
			continue
		}
		count, _ := strconv.Atoi(fields[2])
		b.ran = count > 0
		name := filepath.Base(line[:colon])
		out[name] = append(out[name], b)
	}
	return out
}

// isCovered says whether a test ran the statement the position is in.
func isCovered(blocks []block, line, col int) bool {
	for _, b := range blocks {
		after := line > b.startLine || (line == b.startLine && col >= b.startCol)
		before := line < b.endLine || (line == b.endLine && col <= b.endCol)
		if after && before && b.ran {
			return true
		}
	}
	return false
}

func runPackage(ctx context.Context, root, pkg string, jobs int, timeout time.Duration) (Result, error) {
	res := Result{Package: pkg}
	dir := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(pkg, "./")))
	tmp, err := os.MkdirTemp("", "mutate-")
	if err != nil {
		return res, err
	}
	defer os.RemoveAll(tmp)

	// The tests must pass as the code stands, or no mutant means anything.
	profile := filepath.Join(tmp, "cover.out")
	cmd := exec.CommandContext(ctx, "go", "test", "-count=1", "-covermode=set", "-coverprofile="+profile, pkg)
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		return res, fmt.Errorf("the tests do not pass as the code stands:\n%s", out)
	}
	prof, err := os.ReadFile(profile)
	if err != nil {
		return res, err
	}
	cover := coveredBlocks(prof)

	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		return res, err
	}
	type job struct {
		i    int
		path string
		src  []byte
	}
	var todo []job
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return res, err
		}
		if bytes.Contains(src, []byte("// Code generated")) {
			continue
		}
		ms, err := mutantsOf(path, src)
		if err != nil {
			return res, err
		}
		for _, m := range ms {
			if !m.always && !isCovered(cover[m.File], m.anchorLine, m.anchorCol) {
				m.Outcome = "not covered"
			}
			res.Mutants = append(res.Mutants, m)
			if m.Outcome == "" {
				todo = append(todo, job{len(res.Mutants) - 1, path, src})
			}
		}
	}

	var wg sync.WaitGroup
	next := make(chan job)
	for w := 0; w < max(1, jobs); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range next {
				res.Mutants[j.i].Outcome = runMutant(ctx, root, pkg, tmp, j.path, j.src, res.Mutants[j.i], timeout)
			}
		}()
	}
	for _, j := range todo {
		next <- j
	}
	close(next)
	wg.Wait()

	for _, m := range res.Mutants {
		switch m.Outcome {
		case "killed":
			res.Killed++
		case "lived":
			res.Lived++
		case "not covered":
			res.NotCovered++
		default:
			res.Invalid++
		}
	}
	ran := res.Killed + res.Lived
	res.KillRate = percent(res.Killed, ran)
	res.Coverage = percent(ran, ran+res.NotCovered)
	sort.SliceStable(res.Mutants, func(i, j int) bool {
		a, b := res.Mutants[i], res.Mutants[j]
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line || (a.Line == b.Line && a.Col < b.Col)
	})
	return res, nil
}

// runMutant runs the package's tests with one file replaced by its mutant.
func runMutant(ctx context.Context, root, pkg, tmp, path string, src []byte, m Mutant, timeout time.Duration) string {
	d, err := os.MkdirTemp(tmp, "m")
	if err != nil {
		return "invalid"
	}
	defer os.RemoveAll(d)
	mutated := filepath.Join(d, filepath.Base(path))
	overlay := filepath.Join(d, "overlay.json")
	ov, _ := json.Marshal(map[string]map[string]string{"Replace": {path: mutated}})
	if os.WriteFile(mutated, apply(src, m), 0o644) != nil || os.WriteFile(overlay, ov, 0o644) != nil {
		return "invalid"
	}
	cctx, cancel := context.WithTimeout(ctx, timeout+30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "go", "test", "-count=1", "-failfast", "-overlay="+overlay,
		"-timeout="+timeout.String(), pkg)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err == nil {
		return "lived"
	}
	if bytes.Contains(out, []byte("[build failed]")) || bytes.Contains(out, []byte("[setup failed]")) {
		return "invalid"
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) || errors.Is(cctx.Err(), context.DeadlineExceeded) {
		return "killed"
	}
	return "invalid"
}

func printResult(r Result) {
	fmt.Printf("%s: %d mutants, %d killed, %d lived, %d not covered, %d not compiled: kill rate %.1f%%, coverage %.1f%%\n",
		r.Package, len(r.Mutants), r.Killed, r.Lived, r.NotCovered, r.Invalid, r.KillRate, r.Coverage)
	for _, m := range r.Mutants {
		if m.Outcome == "lived" {
			to := m.To
			if to == "" {
				to = "(nothing)"
			}
			fmt.Printf("  lived  %s:%d:%d  %s -> %s\n", m.File, m.Line, m.Col, m.From, to)
		}
	}
}

// Baseline is the lowest kill rate and coverage each package may have.
type Baseline map[string]Score

func writeBaseline(path string, results []Result) error {
	b := Baseline{}
	if old, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(old, &b); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	for _, r := range results {
		b[r.Package] = r.Score
	}
	out, _ := json.MarshalIndent(b, "", "  ")
	return os.WriteFile(path, append(out, '\n'), 0o644)
}

// baselinePackages are the packages a baseline records, in order.
func baselinePackages(path string) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var b Baseline
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var pkgs []string
	for p := range b {
		pkgs = append(pkgs, p)
	}
	sort.Strings(pkgs)
	return pkgs, nil
}

func checkBaseline(path string, results []Result) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var b Baseline
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var failures []string
	for _, r := range results {
		want, ok := b[r.Package]
		if !ok {
			failures = append(failures, fmt.Sprintf("%s has no recorded figures in %s", r.Package, path))
			continue
		}
		if r.KillRate < want.KillRate {
			failures = append(failures, fmt.Sprintf("%s: kill rate %.1f%%, below the %.1f%% recorded; "+
				"a test should notice each change listed as lived", r.Package, r.KillRate, want.KillRate))
		}
		if r.Coverage < want.Coverage {
			failures = append(failures, fmt.Sprintf("%s: coverage %.1f%%, below the %.1f%% recorded; "+
				"code was added that no test runs", r.Package, r.Coverage, want.Coverage))
		}
	}
	return failures, nil
}
