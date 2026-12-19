package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The fixture has guards its tests hold, one in a package variable and one in a case
// expression among them, one they hold half of, and one no test runs. A run of it must
// kill the first kind, see the second's live, leave the third uncovered, and touch no
// file.
func TestAFixturePackageIsScoredAsItsTestsDeserve(t *testing.T) {
	root, _ := filepath.Abs(filepath.Join("testdata", "fixture"))
	before, err := os.ReadFile(filepath.Join(root, "guard", "guard.go"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := runPackage(context.Background(), root, "./guard", 2, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	outcome := map[string]string{}
	for _, m := range r.Mutants {
		outcome[m.From+" -> "+m.To] = m.Outcome
	}
	want := map[string]string{
		"== -> !=": "killed",      // exact, a package variable
		">= -> <":  "killed",      // Adult
		">= -> >":  "killed",      // Adult's boundary
		"&& -> ||": "lived",       // Both
		"> -> <=":  "killed",      // Role's case
		"> -> >=":  "killed",      // Role's boundary
		"!= -> ==": "not covered", // Unused
	}
	for k, v := range want {
		if outcome[k] != v {
			t.Errorf("%s: %q, want %q (all: %v)", k, outcome[k], v, outcome)
		}
	}
	if len(r.Mutants) != len(want) {
		t.Errorf("%d mutants, want %d: the constant's << or the test file was mutated? %v", len(r.Mutants), len(want), outcome)
	}
	if r.Killed != 5 || r.Lived != 1 || r.NotCovered != 1 || r.KillRate != 83.3 || r.Coverage != 85.7 {
		t.Errorf("killed %d, lived %d, not covered %d, kill rate %v, coverage %v",
			r.Killed, r.Lived, r.NotCovered, r.KillRate, r.Coverage)
	}
	after, _ := os.ReadFile(filepath.Join(root, "guard", "guard.go"))
	if string(after) != string(before) {
		t.Error("the run changed the source it mutated")
	}
}

// A package whose tests fail as the code stands is refused: every mutant would be
// counted as killed.
func TestFailingTestsAreRefused(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module broken\n\ngo 1.26.0\n")
	write("b.go", "package broken\n\nfunc F(n int) bool { return n > 0 }\n")
	write("b_test.go", "package broken\n\nimport \"testing\"\n\nfunc TestF(t *testing.T) { t.Fatal(\"always\") }\n")
	if _, err := runPackage(context.Background(), dir, ".", 1, time.Minute); err == nil || !strings.Contains(err.Error(), "do not pass") {
		t.Fatalf("a failing package was scored: %v", err)
	}
}

func TestEachOperatorIsSwapped(t *testing.T) {
	src := []byte("package p\n\nfunc f(a, b int, c, d bool) bool { return a < b && !c || d }\n")
	ms, err := mutantsOf("p.go", src)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"< >=":  "return a >= b && !c || d",
		"< <=":  "return a <= b && !c || d",
		"&& ||": "return a < b || !c || d",
		"! ":    "return a < b && c || d",
		"|| &&": "return a < b && !c && d",
	}
	if len(ms) != len(want) {
		t.Fatalf("%d mutants of < && ! ||, want %d", len(ms), len(want))
	}
	for _, m := range ms {
		expr, ok := want[m.From+" "+m.To]
		if !ok {
			t.Errorf("unexpected mutant %s -> %s", m.From, m.To)
			continue
		}
		if out := string(apply(src, m)); !strings.Contains(out, expr) {
			t.Errorf("%s -> %s gave %q, want %q", m.From, m.To, out, expr)
		}
	}
}

func TestTheBaselineHoldsEachPackage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	result := func(pkg string, kill, cover float64) Result {
		return Result{Package: pkg, Score: Score{KillRate: kill, Coverage: cover}}
	}
	if err := writeBaseline(path, []Result{result("./a", 90.5, 80), result("./b", 80, 90)}); err != nil {
		t.Fatal(err)
	}
	fails, err := checkBaseline(path, []Result{result("./a", 90.5, 79.9), result("./b", 79.9, 95), result("./c", 100, 100)})
	if err != nil {
		t.Fatal(err)
	}
	if len(fails) != 3 || !strings.Contains(fails[0], "./a: coverage 79.9%, below the 80.0% recorded") ||
		!strings.Contains(fails[1], "./b: kill rate 79.9%, below the 80.0% recorded") ||
		!strings.Contains(fails[2], "./c has no recorded figures") {
		t.Errorf("failures: %q", fails)
	}
	// Writing again keeps the packages this run did not measure.
	if err := writeBaseline(path, []Result{result("./b", 85, 90)}); err != nil {
		t.Fatal(err)
	}
	if fails, _ := checkBaseline(path, []Result{result("./a", 90.5, 80), result("./b", 85, 90)}); len(fails) != 0 {
		t.Errorf("after a partial write: %q", fails)
	}
	// With no packages named, the baseline's are the ones checked.
	if pkgs, err := baselinePackages(path); err != nil || strings.Join(pkgs, " ") != "./a ./b" {
		t.Errorf("the baseline's packages: %q, %v", pkgs, err)
	}
}
