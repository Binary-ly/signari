package docsync

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Only the source table has verified rows. A performance claim needs
// independently checkable measurements, not merely a successful source check.
var pinnedSource = regexp.MustCompile(`^\[[^\]]+\]\(https://github\.com/[^/ ]+/[^/ ]+/blob/[a-f0-9]{40}/[^ )]+#L[1-9][0-9]*(-L[1-9][0-9]*)?\)$`)
var fixedVersion = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+$`)

func discoveryTable(page string) error {
	rows := map[string]bool{}
	inTable := false
	for _, line := range strings.Split(page, "\n") {
		if line == "| Software | Version | Discovery path | Evidence |" {
			inTable = true
			continue
		}
		if !inTable {
			continue
		}
		if !strings.HasPrefix(line, "|") {
			break
		}
		if strings.HasPrefix(line, "|---") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		if len(cells) != 4 {
			return fmt.Errorf("incomplete discovery row")
		}
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		if cells[0] == "" || rows[cells[0]] || !fixedVersion.MatchString(cells[1]) ||
			!strings.Contains(cells[2], "/.well-known/openid-configuration") || !pinnedSource.MatchString(cells[3]) {
			return fmt.Errorf("missing version, path or pinned source for %q", cells[0])
		}
		if cells[0] == "Signari" && (!strings.Contains(cells[3], "/Binary-ly/signari/blob/") || !strings.Contains(cells[3], "_test.go#L")) {
			return fmt.Errorf("Signari needs a test at a commit")
		}
		rows[cells[0]] = true
	}
	if len(rows) < 5 || !rows["Signari"] {
		return fmt.Errorf("expected at least five discovery rows including Signari")
	}
	return nil
}

func TestComparisonEvidence(t *testing.T) {
	page := readRaw(t, filepath.Join(repoRoot(t), "docs/comparison.md"))
	if err := discoveryTable(page); err != nil {
		t.Fatal(err)
	}
	for _, broken := range []string{
		strings.Replace(page, "_test.go#L", ".go#L", 1),
		strings.Replace(page, "/blob/", "/tree/", 1),
		fixedVersionInRow.ReplaceAllString(page, "| latest |"),
	} {
		if discoveryTable(broken) == nil {
			t.Error("accepted a comparison missing its proof")
		}
	}
}

var fixedVersionInRow = regexp.MustCompile(`\| v?[0-9]+\.[0-9]+\.[0-9]+ \|`)
