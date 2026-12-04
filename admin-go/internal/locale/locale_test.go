package locale_test

// Spike S6: Arabic, right to left.
//
// It passes when a screen renders with lang="ar" dir="rtl" for a browser that prefers
// Arabic, every string any view uses has a translation in every language offered, and a
// string without one fails: in a test that names it, and in the render, never by
// showing English halfway down an Arabic page.

import (
	"bytes"
	"html/template"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"signari.dev/console/handlers/auth"
	"signari.dev/console/handlers/lists"
	"signari.dev/console/handlers/pages"
	"signari.dev/console/internal/engine"
	"signari.dev/console/internal/kit"
	"signari.dev/console/internal/locale"
	"signari.dev/console/internal/operator"
	"signari.dev/console/internal/spiketest"
	"signari.dev/console/resources"
)

// While the PHP console exists, the two consoles speak with one catalogue.
func TestTheArabicCatalogueIsThePHPConsoles(t *testing.T) {
	ours, err := os.ReadFile(filepath.Join("..", "..", "lang", "ar.json"))
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := os.ReadFile(filepath.Join("..", "..", "..", "admin", "lang", "ar.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ours, theirs) {
		t.Fatal("admin-go/lang/ar.json differs from admin/lang/ar.json: change both, or move the string to both")
	}
}

var translated = regexp.MustCompile(`\{\{-?\s*T\s+("(?:[^"\\]|\\.)*")`)

func TestEveryStringAViewUsesIsTranslated(t *testing.T) {
	used := 0
	err := fs.WalkDir(resources.Views, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		body, err := fs.ReadFile(resources.Views, path)
		if err != nil {
			return err
		}
		for _, m := range translated.FindAllSubmatch(body, -1) {
			key, err := strconv.Unquote(string(m[1]))
			if err != nil {
				t.Errorf("%s: %s is not a Go string", path, m[1])
				continue
			}
			used++
			for _, language := range locale.Languages() {
				if _, err := locale.Translate(language, key); err != nil {
					t.Errorf("%s: %v", path, err)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if used == 0 {
		t.Fatal("no view uses T: the pattern no longer matches how views translate")
	}
}

// What a handler says, and the labels a view translates from data rather than from a
// literal, are not in any view for the test above to find.
func TestEveryMessageIsTranslated(t *testing.T) {
	keys := slices.Concat(operator.Messages, engine.Messages, kit.Messages, pages.Messages, auth.Messages)
	for _, f := range pages.BrandFields {
		keys = append(keys, f.Label)
	}
	// What the lists and the menu show through T with a key from Go, not from a view.
	for _, screen := range lists.All {
		keys = append(keys, screen.Keys()...)
	}
	keys = append(keys, lists.Placeholders...)
	keys = append(keys, lists.Messages...)
	keys = append(keys, kit.MenuKeys(lists.Menu)...)
	for _, key := range keys {
		for _, language := range locale.Languages() {
			if _, err := locale.Translate(language, key); err != nil {
				t.Error(err)
			}
		}
	}
}

// A count's form, as Laravel's trans_choice picks it from the same catalogue text: the
// form whose counts hold it, else the language's plural rule. Arabic's catalogue names a
// form for one, two, three to ten and eleven up.
func TestAPluralTakesTheFormForItsCount(t *testing.T) {
	const key = "{1}:count line|[2,*]:count lines"
	for _, c := range []struct {
		language string
		count    int64
		want     string
	}{
		{"en", 1, "1 line"}, {"en", 2, "2 lines"}, {"en", 40, "40 lines"}, {"en", 0, "0 lines"},
		{"ar", 1, "سطر واحد"}, {"ar", 2, "سطران"}, {"ar", 3, "3 أسطر"}, {"ar", 10, "10 أسطر"}, {"ar", 11, "11 سطرًا"},
		{"ar", 250, "250 سطرًا"},
	} {
		got, err := locale.Choice(c.language, key, c.count)
		if err != nil {
			t.Fatal(err)
		}
		if got != c.want {
			t.Errorf("%s, %d: %q, want %q", c.language, c.count, got, c.want)
		}
	}
	if _, err := locale.Choice("ar", "a key no catalogue has", 1); err == nil {
		t.Error("a key with no translation gave a form")
	}
	// The rest of MessageSelector, on English text, which is its own key: either bracket
	// holds one count or a range, and a place with no form gets the first.
	for _, c := range []struct {
		key   string
		count int64
		want  string
	}{
		{"[0]none|{1,3}a few|[4,*]many", 0, "none"},
		{"[0]none|{1,3}a few|[4,*]many", 2, "a few"},
		{"[0]none|{1,3}a few|[4,*]many", 9, "many"},
		{"[*,0]none|[1,*]some", -2, "none"},
		{":count apple", 3, "3 apple"},
	} {
		if got, err := locale.Choice("en", c.key, c.count); err != nil || got != c.want {
			t.Errorf("%q, %d: %q (%v), want %q", c.key, c.count, got, err, c.want)
		}
	}
}

// A heading that names a row sets the name apart, so a Latin client id reads whole in a
// right-to-left sentence, and escapes it, and the sentence around it, as any text is
// escaped: what an operator typed into an id is shown, never run. Only the placeholder
// named is filled, once; a name that itself reads like a placeholder stays as it is.
func TestAHeadingSetsTheNameItGivesApart(t *testing.T) {
	for _, c := range []struct {
		language, key, name, value string
		want                       template.HTML
	}{
		{"en", "Disable :client", "client", "web-app", "Disable <bdi>web-app</bdi>"},
		{"en", "Disable :client", "client", `<script>"x" & 'y'</script>`,
			"Disable <bdi>&lt;script&gt;&#34;x&#34; &amp; &#39;y&#39;&lt;/script&gt;</bdi>"},
		{"en", "Disable :client", "client", ":client", "Disable <bdi>:client</bdi>"},
		{"en", `Disable :client's <b> & "x"`, "client", "web-app", "Disable <bdi>web-app</bdi>&#39;s &lt;b&gt; &amp; &#34;x&#34;"},
		{"en", "Rotate the secret for :client", "", "web-app", "Rotate the secret for :client"},
		{"en", "Fewer columns", "client", "web-app", "Fewer columns"},
	} {
		got, err := locale.Naming(c.language, c.key, c.name, c.value)
		if err != nil || got != c.want {
			t.Errorf("%q naming %q: %q (%v), want %q", c.key, c.value, got, err, c.want)
		}
	}
	arabic, err := locale.Translate("ar", "Disable :client")
	if err != nil || !strings.Contains(arabic, ":client") {
		t.Fatalf("the Arabic of Disable :client is %q (%v), with no :client to fill", arabic, err)
	}
	got, err := locale.Naming("ar", "Disable :client", "client", "web-app")
	if want := strings.ReplaceAll(template.HTMLEscapeString(arabic), ":client", "<bdi>web-app</bdi>"); err != nil || string(got) != want {
		t.Errorf("in Arabic: %q (%v), want %q", got, err, want)
	}
	if _, err := locale.Naming("ar", "A heading no catalogue has :client", "client", "web-app"); err == nil {
		t.Error("a heading with no translation was given one")
	}
}

// The check's own test: a string with no translation is an error, and the render fails.
func TestAStringWithoutATranslationFailsTheRender(t *testing.T) {
	const missing = "A string no catalogue has"
	if _, err := locale.Translate("ar", missing); err == nil {
		t.Fatal("an untranslated string was translated")
	}
	page := template.Must(template.New("p").Funcs(template.FuncMap{
		"T": func(key string) (string, error) { return locale.Translate("ar", key) },
	}).Parse(`<p>{{T "Users"}}</p><p>{{T "` + missing + `"}}</p>`))
	if err := page.Execute(&bytes.Buffer{}, nil); err == nil {
		t.Fatal("a page with an untranslated string rendered")
	}
}

func TestTheBrowsersPreferenceDecides(t *testing.T) {
	for header, want := range map[string]string{
		"":                       "en",
		"ar":                     "ar",
		"ar-EG":                  "ar",
		"fr-FR, ar;q=0.5":        "ar",
		"en-GB, ar;q=0.8":        "en",
		"ar;q=0.2, en;q=0.9":     "en",
		"ar;q=0":                 "en",
		"de, fr":                 "en",
		"AR-ly,en-US;q=0.7,en;q": "ar",
	} {
		if got := locale.Negotiate(header); got != want {
			t.Errorf("Accept-Language %q: %s, want %s", header, got, want)
		}
	}
}

// The sign-in page, which anyone may open. tests/users_test.go renders the signed-in Users
// screen in Arabic.
func TestAScreenRendersRightToLeftInArabic(t *testing.T) {
	client := spiketest.App(t, nil, nil)
	signIn, err := locale.Translate("ar", "Sign in")
	if err != nil {
		t.Fatal(err)
	}

	ar := client.WithHeader("Accept-Language", "ar-LY,ar;q=0.9,en;q=0.5").Get("/sign-in").AssertOK()
	if !strings.Contains(ar.Body, `<html lang="ar" dir="rtl">`) {
		t.Errorf("an Arabic page does not open with lang=ar dir=rtl:\n%s", ar.Body)
	}
	if !strings.Contains(ar.Body, "<h1>"+signIn+"</h1>") {
		t.Errorf("an Arabic page's heading is not %q:\n%s", signIn, ar.Body)
	}
	if got := ar.Header.Get("Content-Language"); got != "ar" {
		t.Errorf("Content-Language %q, want ar", got)
	}

	en := client.WithHeader("Accept-Language", "en-GB").Get("/sign-in").AssertOK()
	if !strings.Contains(en.Body, `<html lang="en" dir="ltr">`) || !strings.Contains(en.Body, "<h1>Sign in</h1>") {
		t.Errorf("an English page is not left to right in English:\n%s", en.Body)
	}
}
