package docsync

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The discovery table pins one repository and revision per release. Every
// claim in a feature column must refer to that same release.
var pinnedSource = regexp.MustCompile(`^\[[^\]]+\]\((https://github\.com/[^/ ]+/[^/ ]+/blob/[a-f0-9]{40}/)([^ )]+)#L[1-9][0-9]*(-L[1-9][0-9]*)?\)$`)
var pinnedBuild = regexp.MustCompile(`^[0-9a-f]{12}$`)
var fixedVersion = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+$`)

func comparisonRows(page, header string) [][]string {
	_, body, ok := strings.Cut(page, "\n"+header)
	if !ok {
		return nil
	}
	lines := strings.Split(body, "\n")
	if len(lines) < 3 {
		return nil
	}
	var rows [][]string
	for i, line := range lines {
		if i == 0 {
			line = header + line
		}
		if i == 1 {
			continue
		}
		if !strings.HasPrefix(line, "|") {
			break
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		for j := range cells {
			cells[j] = strings.TrimSpace(cells[j])
		}
		rows = append(rows, cells)
	}
	return rows
}

func comparisonEvidence(page string) error {
	sources := comparisonRows(page, "| Software | Version | Discovery path | Evidence |")
	features := comparisonRows(page, "| Feature |")
	if len(sources) < 6 || len(features) < 2 || len(features[0]) != len(sources) {
		return fmt.Errorf("expected feature and discovery tables for at least five products")
	}
	pins := make(map[string]string)
	for _, row := range sources[1:] {
		if len(row) != 4 || row[0] == "" || !strings.Contains(row[2], "/.well-known/openid-configuration") {
			return fmt.Errorf("incomplete discovery row %q", row)
		}
		pin := pinnedSource.FindStringSubmatch(row[3])
		label := row[0] + " " + row[1]
		if pin == nil || pins[label] != "" {
			return fmt.Errorf("missing source or duplicate release for %q", label)
		}
		if row[0] == "Signari" && (!strings.HasPrefix(pin[1], "https://github.com/Binary-ly/signari/blob/") || !strings.HasSuffix(pin[2], "_test.go")) {
			return fmt.Errorf("Signari discovery needs a test at a commit")
		}
		if !fixedVersion.MatchString(row[1]) {
			// A development build must name the exact tested source revision.
			revision := strings.TrimPrefix(pin[1], "https://github.com/Binary-ly/signari/blob/")
			if row[0] != "Signari" || !pinnedBuild.MatchString(row[1]) || !strings.HasPrefix(revision, row[1]) {
				return fmt.Errorf("invalid or mismatched build for %q", label)
			}
		}
		pins[label] = pin[1]
	}
	headers := features[0]
	if !strings.HasPrefix(headers[1], "Signari ") {
		return fmt.Errorf("expected Signari first")
	}
	used := map[string]bool{}
	for _, label := range headers[1:] {
		if pins[label] == "" || used[label] {
			return fmt.Errorf("unknown or repeated column %q", label)
		}
		used[label] = true
	}
	seen := map[string]bool{}
	for _, row := range features[1:] {
		if len(row) != len(headers) || row[0] == "" || seen[row[0]] {
			return fmt.Errorf("incomplete or duplicate feature %q", row[0])
		}
		seen[row[0]] = true
		for j, cell := range row[1:] {
			pin := pinnedSource.FindStringSubmatch(cell)
			if pin == nil || pin[1] != pins[headers[j+1]] {
				return fmt.Errorf("%s needs a pinned source for %s", row[0], headers[j+1])
			}
			if j == 0 && !strings.HasSuffix(pin[2], "_test.go") && !(row[0] == "Core licence" && pin[2] == "LICENSE") {
				return fmt.Errorf("%s needs a Signari test", row[0])
			}
		}
	}
	return nil
}

func TestComparisonEvidence(t *testing.T) {
	page := readRaw(t, filepath.Join(repoRoot(t), "docs/comparison.md"))
	if err := comparisonEvidence(page); err != nil {
		t.Fatal(err)
	}
	row := comparisonRows(page, "| Feature |")[1]
	for name, broken := range map[string]string{
		"unrelated build":    strings.ReplaceAll(page, comparisonRows(page, "| Feature |")[0][1][len("Signari "):]+" |", "ffffffffffff |"),
		"unresolved feature": strings.Replace(page, row[2], "Unknown", 1),
		"missing test":       strings.Replace(page, "_test.go#L", ".go#L", 1),
		"wrong product":      strings.Replace(page, row[2], row[3], 1),
		"unsupported claim":  strings.Replace(page, row[2], "Yes", 1),
		"missing version":    regexp.MustCompile(`\| v?[0-9]+\.[0-9]+\.[0-9]+ \|`).ReplaceAllString(page, "| latest |"),
		"unpinned revision":  strings.Replace(page, "/blob/", "/tree/", 1),
	} {
		if comparisonEvidence(broken) == nil {
			t.Errorf("accepted %s", name)
		}
	}
}
