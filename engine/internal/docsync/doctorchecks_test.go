package docsync

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Every check `signari doctor` runs is named on docs/doctor.md, and the page
// names no check that does not run.
//
// A check is what doctor's `checked:` line prints, the name each one passes to
// r.ran in engine/internal/doctor. The page's "Every check" table names each in
// its first column. Until November 2026 nothing read that page, while the README
// said a test kept it complete, and it described fewer than half the checks.
func TestEveryDoctorCheckIsDocumented(t *testing.T) {
	root := repoRoot(t)
	dir := filepath.Join(root, "engine", "internal", "doctor")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	ran := regexp.MustCompile(`\br\.ran\("([^"]+)"\)`)
	inCode := map[string]bool{}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		for _, m := range ran.FindAllStringSubmatch(readRaw(t, filepath.Join(dir, name)), -1) {
			inCode[m[1]] = true
		}
	}
	if len(inCode) < 30 {
		t.Fatalf("only %d checks were found in internal/doctor, so the pattern has stopped "+
			"matching rather than doctor having shrunk", len(inCode))
	}

	page := readRaw(t, filepath.Join(root, "docs", "doctor.md"))
	const heading = "\n## Every check\n"
	start := strings.Index(page, heading)
	if start < 0 {
		t.Fatal(`docs/doctor.md has no "## Every check" section to compare with`)
	}
	section := page[start+len(heading):]
	if end := strings.Index(section, "\n## "); end >= 0 {
		section = section[:end]
	}
	row := regexp.MustCompile("(?m)^\\| `([^`]+)` \\|")
	onPage := map[string]bool{}
	for _, m := range row.FindAllStringSubmatch(section, -1) {
		onPage[m[1]] = true
	}

	var missing, stale []string
	for name := range inCode {
		if !onPage[name] {
			missing = append(missing, name)
		}
	}
	for name := range onPage {
		if !inCode[name] {
			stale = append(stale, name)
		}
	}
	sort.Strings(missing)
	sort.Strings(stale)
	for _, name := range missing {
		t.Errorf("doctor runs the check %q and docs/doctor.md's \"Every check\" table does not name it", name)
	}
	for _, name := range stale {
		t.Errorf("docs/doctor.md's \"Every check\" table names %q, which doctor does not run", name)
	}
}
