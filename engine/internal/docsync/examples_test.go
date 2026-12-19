package docsync

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

var exampleBinary = flag.String("example-binary", "", "absolute path to the CLI for the offline example tests")

// Parse examples as data. A pull request can put anything in a Markdown block,
// so never hand a block to a running shell. Only the two offline file readers
// below may execute, with a fixed argument list and a temporary input file.
func TestDocumentedExamples(t *testing.T) {
	root := repoRoot(t)
	pages, err := filepath.Glob(filepath.Join(root, "docs", "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	fence := regexp.MustCompile("(?ms)^```(sh|json|go|yaml|yml) *\\n(.*?)^```[ \\t]*$")
	bin := *exampleBinary
	for _, page := range pages {
		data, err := os.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range fence.FindAllSubmatchIndex(data, -1) {
			name := filepath.Base(page)
			kind, block := string(data[m[2]:m[3]]), string(data[m[4]:m[5]])
			where := fmt.Sprintf("%s:%d", name, 1+bytes.Count(data[:m[4]], []byte("\n")))
			counts[kind]++
			if err := checkExample(name, kind, block); err != nil {
				t.Errorf("%s: %v", where, err)
				continue
			}
			if bin == "" || (kind != "yaml" && kind != "yml") || !strings.HasPrefix(block, "version: 1\n") {
				continue
			}
			command, err := readDocFile([]byte(block))
			if err != nil {
				t.Errorf("%s: %v", where, err)
				continue
			}
			if command != "flow" && command != "policy" {
				continue
			}
			input := filepath.Join(t.TempDir(), "example.yaml")
			if err := os.WriteFile(input, []byte(block), 0600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(bin, command, "test", "-"+command+"-file", input)
			cmd.Env = []string{"HOME=" + t.TempDir()}
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("%s: %s test: %v\n%s", where, command, err, output)
			}
			counts[command]++
		}
	}
	minimum := map[string]int{"sh": 300, "go": 5, "json": 40, "yaml": 40}
	if bin != "" {
		minimum["policy"] = 1
		minimum["flow"] = 2
	}
	for kind, n := range minimum {
		if counts[kind] < n {
			t.Errorf("found %d %s examples, expected at least %d", counts[kind], kind, n)
		}
	}
	t.Logf("examples checked: %v", counts)
}

var docSlot = regexp.MustCompile(`<[a-zA-Z0-9_.-]+(?: [a-zA-Z0-9_.-]+)*>`)

func checkExample(page, kind, block string) error {
	switch kind {
	case "sh":
		cmd := exec.Command("bash", "--noprofile", "--norc", "-n")
		cmd.Env = []string{"LC_ALL=C"}
		cmd.Stdin = strings.NewReader(docSlot.ReplaceAllString(block, "placeholder"))
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
	case "yaml", "yml":
		dec := yaml.NewDecoder(strings.NewReader(block))
		for {
			var value any
			err := dec.Decode(&value)
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
		}
	case "go":
		if page == "emerging-standards.md" && strings.HasSuffix(block, "{\n") {
			block += "}\n"
		} // quoted loop header
		if !strings.HasPrefix(block, "func ") {
			block = "func example(){\n" + block + "\n}"
		}
		_, err := parser.ParseFile(token.NewFileSet(), page, "package example\n"+block, parser.AllErrors)
		return err
	case "json":
		return checkJSONExample(page, block)
	}
	return nil
}

// A few pages print a transcript or a field taken from a larger document.
// Keep the exceptions local to those pages and still parse the payloads.
func checkJSONExample(page, block string) error {
	switch page {
	case "extensibility.md":
		for _, part := range strings.Split(strings.TrimSpace(block), "\n\n") {
			part = strings.TrimSpace(strings.TrimLeft(part, "→←"))
			if !json.Valid([]byte(part)) {
				return fmt.Errorf("invalid JSON in exchange")
			}
		}
		return nil
	case "scim-source.md":
		if strings.Contains(block, "// Entra:") {
			for _, line := range strings.Split(strings.TrimSpace(block), "\n") {
				payload, _, _ := strings.Cut(line, "// Entra:")
				if !json.Valid([]byte(payload)) {
					return fmt.Errorf("invalid SCIM operation %q", line)
				}
			}
			return nil
		}
	case "shared-signals-receiver.md":
		if strings.HasPrefix(block, `"sub_id":`) {
			block = "{" + block + "}"
		}
	case "dpop.md":
		block = strings.TrimPrefix(block, "POST /oauth2/register\n")
	case "authorization.md":
		block = strings.ReplaceAll(block, "{...}", "{}")
	case "data-export.md":
		block = strings.NewReplacer("[ … ]", "[]", ", … }", " }").Replace(block)
	case "mcp-authorization.md":
		block = strings.ReplaceAll(block, ", ...,", ",")
	}
	var value any
	return json.Unmarshal([]byte(block), &value)
}

func TestBrokenExamplesAreRejected(t *testing.T) {
	for kind, block := range map[string]string{"sh": "signari version '", "json": "{} {}", "go": "if ok {", "yaml": "key: [foo"} {
		if checkExample("sample.md", kind, block) == nil {
			t.Errorf("accepted broken %s", kind)
		}
	}
}
