package yamlfile

import (
	"strings"
	"testing"
)

func TestExactlyOneDocument(t *testing.T) {
	type input struct {
		Name string `yaml:"name"`
	}
	const first = "---\nname: |\n  literal\n  ---\n"
	for _, suffix := range []string{"", "# comment\n", "...\n# end\n"} {
		var got input
		b := []byte(first + suffix)
		if err := Decode(b, &got); err != nil || got.Name != "literal\n---\n" || HasTrailing(b) {
			t.Fatalf("suffix %q: %+v, %v", suffix, got, err)
		}
	}
	for _, suffix := range []string{"---\n", "---\nnull\n", "---\nname: second\n", "---\ninvalid: [", "...\ninvalid: [", "...\n---\n# empty\n"} {
		b := []byte(first + suffix)
		var got input
		if err := Decode(b, &got); err == nil || !strings.Contains(err.Error(), "one YAML document") || !HasTrailing(b) {
			t.Errorf("missed suffix %q: %v", suffix, err)
		}
		var old input
		if err := DecodeStored(b, &old); err != nil || old.Name != "literal\n---\n" {
			t.Errorf("stored suffix %q changed the first document: %+v, %v", suffix, old, err)
		}
	}
	for _, decode := range []func([]byte, any) error{Decode, DecodeStored} {
		for _, bad := range []string{"", "unknown: value\n", "name: [", "name: a\nname: b\n"} {
			if err := decode([]byte(bad), &input{}); err == nil {
				t.Errorf("accepted %q", bad)
			}
		}
	}
}
