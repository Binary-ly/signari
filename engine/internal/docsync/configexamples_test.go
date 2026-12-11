package docsync

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"signari.dev/engine/internal/config"
	"signari.dev/engine/internal/flow"
	"signari.dev/engine/internal/policy"
)

// yamlBlock is a fenced YAML block in a page of the docs.
var yamlBlock = regexp.MustCompile("(?ms)^```ya?ml\n(.*?)^```")

// placeholder is a value the reader fills in, such as a key's `x: "..."` or `flows: [...]`.
var placeholder = regexp.MustCompile(`"\.\.\."|\[\.\.\.\]|:\s*\.\.\.\s*$|^\s*\.\.\.\s*$|https://\.\.\.|file: \.\.\.`)

// Every file the docs show is one this release reads, by the reader its page gives
// it to: a flow file to `signari flow test`, a policy file to `signari policy test`,
// and any other to `signari plan`. A reader copies these, so one that is refused is a
// promise the docs break. The reference in config-as-code.md leaves keys and
// certificates for the reader to fill in, so it is held to its keys and their types:
// each is one the configuration file has.
//
// SIGNARI_DOCS_DIR points it at another release's docs, which is how CI checks that
// this release reads every file the last one documented.
func TestEveryFileTheDocsShowIsRead(t *testing.T) {
	dir := os.Getenv("SIGNARI_DOCS_DIR")
	if dir == "" {
		dir = filepath.Join(repoRoot(t), "docs")
	}
	pages, err := filepath.Glob(filepath.Join(dir, "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	read := map[string]int{}
	for _, page := range pages {
		b, err := os.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range yamlBlock.FindAllSubmatchIndex(b, -1) {
			block := b[m[2]:m[3]]
			if !bytes.HasPrefix(block, []byte("version: 1\n")) {
				continue
			}
			kind, err := readDocFile(block)
			if err != nil {
				t.Errorf("%s:%d: %v", filepath.Base(page), 1+bytes.Count(b[:m[2]], []byte("\n")), err)
			}
			read[kind]++
		}
	}
	// The pages hold two flow files, a policy file, the reference and a configuration
	// file; fewer of a kind means the pattern stopped finding them.
	for kind, least := range map[string]int{"flow": 2, "policy": 1, "reference": 1, "configuration": 1} {
		if read[kind] < least {
			t.Errorf("%d %s files were found in the docs, fewer than %d", read[kind], kind, least)
		}
	}
}

// Each reader refuses what it should: a misspelt key in the reference, a flow whose
// stage is unknown, a policy with no tests and a configuration that does not validate.
func TestADocFileThatIsWrongIsRefused(t *testing.T) {
	for _, tc := range []struct{ kind, block string }{
		{"reference", "version: 1\nclients:\n  - client_id: x\n    redirect_urls: [\"...\"]\n"},
		{"flow", "version: 1\nflows:\n  - name: f\n    on: authentication\n    stages: [pasword, session]\n    tests: []\n"},
		{"policy", "version: 1\ndefault: deny\n"},
		{"configuration", "version: 1\ngroups:\n  - name: a\n  - name: a\n"},
	} {
		kind, err := readDocFile([]byte(tc.block))
		if kind != tc.kind || err == nil {
			t.Errorf("%q was read as a %s file and answered %v; want a refused %s file", tc.block, kind, err, tc.kind)
		}
	}
}

// readDocFile reads one file from the docs as the reader its kind goes to would, and
// says which kind it took it for.
func readDocFile(block []byte) (kind string, err error) {
	var top map[string]any
	if err := yaml.Unmarshal(block, &top); err != nil {
		return "", err
	}
	_, isFlow := top["flows"]
	_, isPolicy := top["policies"]
	_, hasDefault := top["default"]
	switch {
	case isFlow:
		_, err = flow.Parse(block)
		return "flow", err
	case isPolicy || hasDefault:
		_, err = policy.Parse(block)
		return "policy", err
	case hasPlaceholder(block):
		dec := yaml.NewDecoder(bytes.NewReader(block))
		dec.KnownFields(true)
		var f config.File
		return "reference", dec.Decode(&f)
	default:
		_, err = config.Parse(block)
		return "configuration", err
	}
}

func hasPlaceholder(block []byte) bool {
	for _, line := range strings.Split(string(block), "\n") {
		code, _, _ := strings.Cut(line, " #")
		if placeholder.MatchString(code) {
			return true
		}
	}
	return false
}
