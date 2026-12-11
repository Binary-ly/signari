package models_test

import (
	"slices"
	"testing"

	"signari.dev/console/models"
)

// A text[] column comes from the driver as its text, and Words reads it back as
// PostgreSQL wrote it: a word with a space, a comma or a brace in quotes, a backslash
// before a quote or a backslash inside them, and NULL bare for no word at all.
func TestWordsReadAnArrayAsPostgreSQLWritesIt(t *testing.T) {
	for text, want := range map[string][]string{
		`{}`:                           {},
		`{clients:read,users:read}`:    {"clients:read", "users:read"},
		`{"a b","c,d","{e}"}`:          {"a b", "c,d", "{e}"},
		`{"say \"hi\"","back\\slash"}`: {`say "hi"`, `back\slash`},
		`{a,NULL,"NULL",""}`:           {"a", "NULL", ""},
		`{"only one, quoted"}`:         {"only one, quoted"},
		`{x,"y \\ \"z\"",w}`:           {"x", `y \ "z"`, "w"},
		`{tokens:read,relations:read}`: {"tokens:read", "relations:read"},
		`{"ends with a backslash \\"}`: {`ends with a backslash \`},
		`{"",""}`:                      {"", ""},
	} {
		var w models.Words
		if err := w.Scan([]byte(text)); err != nil {
			t.Errorf("%s: %v", text, err)
			continue
		}
		if !slices.Equal([]string(w), want) {
			t.Errorf("%s read as %q, want %q", text, []string(w), want)
		}
	}
	for _, broken := range []string{`a,b`, `{"open}`, `{"a"b}`, `{`} {
		var w models.Words
		if err := w.Scan(broken); err == nil {
			t.Errorf("%s read as %q, want an error", broken, []string(w))
		}
	}

	// NULL is no words; a list the driver already made is taken as it is; anything else
	// is not an array.
	w := models.Words{"left over"}
	if err := w.Scan(nil); err != nil || w != nil {
		t.Errorf("NULL read as %q (%v)", []string(w), err)
	}
	if err := w.Scan([]string{"a", "b c"}); err != nil || !slices.Equal([]string(w), []string{"a", "b c"}) {
		t.Errorf("a list read as %q (%v)", []string(w), err)
	}
	if err := w.Scan(42); err == nil {
		t.Error("a number read as words")
	}
}
