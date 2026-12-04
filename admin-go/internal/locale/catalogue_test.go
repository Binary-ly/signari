package locale_test

// The twins of admin/tests/Feature/LocalisationTest.php the tests in locale_test.go do not
// already hold: the header end to end, the domain words, Latin joined to Arabic, and the
// catalogues read against the source, both ways.

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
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

const module = "signari.dev/console"

// The header is a stranger's input reaching the one page somebody opens when they are
// trying to find out what is broken: whatever it holds, the sign-in page answers, in a
// language it declares. With none, it is English, left to right; a region with no
// catalogue of its own is its base language's.
func TestAnyAcceptLanguageAnswersTheSignInPage(t *testing.T) {
	client := spiketest.App(t, nil, nil)
	declared := regexp.MustCompile(`<html lang="(en|ar)" dir="(ltr|rtl)">`)
	for _, header := range []string{"", "*", ";;;q=", "ar;q=notanumber", strings.Repeat("x", 500), "ar;q=1.5", "q=0.5;ar", ",,,", "ar-"} {
		res := client.WithHeader("Accept-Language", header).Get("/sign-in").AssertOK()
		if !declared.MatchString(res.Body) {
			t.Errorf("Accept-Language %q: the page declares no language it has", header)
		}
	}
	client.Get("/sign-in").AssertOK().AssertSee(`<html lang="en" dir="ltr">`)
	client.WithHeader("Accept-Language", "ar-EG,ar;q=0.9").Get("/sign-in").AssertOK().AssertSee(`<html lang="ar" dir="rtl">`)
}

// The domain's words are the console's own, not the framework's: a sidebar left in English
// among Arabic buttons is the failure. And a Latin letter joined to an Arabic one in a word
// is an English rule applied to an Arabic word, as the PHP console's "عميلs" was; a word of
// its own in Latin script, RADIUS or SAML, is how a protocol is written.
func TestTheMenuAndTheScreensAreInArabicWords(t *testing.T) {
	joined := regexp.MustCompile(`\p{Arabic}[A-Za-z]|[A-Za-z]\p{Arabic}`)
	arabic := regexp.MustCompile(`\p{Arabic}`)
	menu := kit.MenuKeys(lists.Menu)
	if len(menu) < 15 {
		t.Fatalf("the menu has %d labels: the registry is not the menu", len(menu))
	}
	for _, key := range menu {
		text, err := locale.Translate("ar", key)
		if err != nil {
			t.Error(err)
			continue
		}
		if !arabic.MatchString(text) {
			t.Errorf("the menu's %q is %q in Arabic: no Arabic in it", key, text)
		}
	}
	var keys []string
	for _, screen := range lists.All {
		keys = append(keys, screen.Keys()...)
	}
	for _, key := range slices.Concat(menu, keys) {
		if text, err := locale.Translate("ar", key); err == nil && joined.MatchString(text) {
			t.Errorf("%q is %q in Arabic, a Latin letter joined to an Arabic one", key, text)
		}
	}
}

// sourceStrings is every string the module's Go source writes: each literal, and each
// concatenation of literals as one, from every file that is not a test.
func sourceStrings(t *testing.T) map[string]bool {
	t.Helper()
	found := map[string]bool{}
	walkSource(t, func(_ string, file *ast.File) {
		ast.Inspect(file, func(n ast.Node) bool {
			if s, ok := constantString(n, nil); ok {
				found[s] = true
			}
			return true
		})
	})
	return found
}

// walkSource parses each Go file of the module that is not a test, with the directory it
// is in, relative to the module.
func walkSource(t *testing.T, each func(dir string, file *ast.File)) {
	t.Helper()
	root := filepath.Join("..", "..")
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && path != root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "vendor" || d.Name() == "testdata") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		dir, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		each(filepath.ToSlash(dir), file)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// constantString is n's value when n is a string literal, a concatenation of them, or a
// name consts gives a value to.
func constantString(n ast.Node, consts func(ast.Expr) (string, bool)) (string, bool) {
	switch e := n.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(e.Value)
		return s, err == nil
	case *ast.ParenExpr:
		return constantString(e.X, consts)
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		left, ok := constantString(e.X, consts)
		if !ok {
			return "", false
		}
		right, ok := constantString(e.Y, consts)
		return left + right, ok
	case *ast.Ident, *ast.SelectorExpr:
		if consts != nil {
			return consts(e.(ast.Expr))
		}
	}
	return "", false
}

// translatedInGo is each key the module's Go source passes to locale.Message, Choice,
// Naming or Translate that the source alone settles: a literal, or a constant of the
// package or of one it imports. A key from a variable is the registries' to name, and
// TestEveryMessageIsTranslated holds those.
func translatedInGo(t *testing.T) (resolved []string, unresolved int) {
	t.Helper()
	type file struct {
		dir    string
		syntax *ast.File
	}
	var files []file
	consts := map[string]map[string]ast.Expr{} // directory -> name -> value
	walkSource(t, func(dir string, f *ast.File) {
		files = append(files, file{dir, f})
		if consts[dir] == nil {
			consts[dir] = map[string]ast.Expr{}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if d, ok := n.(*ast.GenDecl); ok && d.Tok == token.CONST {
				for _, spec := range d.Specs {
					v := spec.(*ast.ValueSpec)
					for i, name := range v.Names {
						if i < len(v.Values) {
							consts[dir][name.Name] = v.Values[i]
						}
					}
				}
			}
			return true
		})
	})
	var resolve func(dir string, imports map[string]string) func(ast.Expr) (string, bool)
	resolve = func(dir string, imports map[string]string) func(ast.Expr) (string, bool) {
		return func(e ast.Expr) (string, bool) {
			switch e := e.(type) {
			case *ast.Ident:
				if v, ok := consts[dir][e.Name]; ok {
					return constantString(v, resolve(dir, imports))
				}
			case *ast.SelectorExpr:
				pkg, ok := e.X.(*ast.Ident)
				if !ok {
					return "", false
				}
				path, ok := imports[pkg.Name]
				if !ok || !strings.HasPrefix(path, module+"/") {
					return "", false
				}
				other := strings.TrimPrefix(path, module+"/")
				if v, ok := consts[other][e.Sel.Name]; ok {
					return constantString(v, resolve(other, importsOf(nil)))
				}
			}
			return "", false
		}
	}
	for _, f := range files {
		if f.dir == "internal/locale" {
			continue
		}
		imports := importsOf(f.syntax)
		ast.Inspect(f.syntax, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) < 2 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if pkg, ok := sel.X.(*ast.Ident); !ok || imports[pkg.Name] != module+"/internal/locale" {
				return true
			}
			switch sel.Sel.Name {
			case "Message", "Choice", "Naming", "Translate":
			default:
				return true
			}
			if key, ok := constantString(call.Args[1], resolve(f.dir, imports)); ok {
				resolved = append(resolved, key)
			} else {
				unresolved++
			}
			return true
		})
	}
	return resolved, unresolved
}

// importsOf maps each name a file imports a package by to the package's path.
func importsOf(f *ast.File) map[string]string {
	out := map[string]string{}
	if f == nil {
		return out
	}
	for _, spec := range f.Imports {
		path, _ := strconv.Unquote(spec.Path.Value)
		name := path[strings.LastIndex(path, "/")+1:]
		if spec.Name != nil {
			name = spec.Name.Name
		}
		out[name] = path
	}
	return out
}

// Read from the source rather than kept in a list, so the check cannot drift from what the
// console asks for: every key settled in the source has a translation in every language.
func TestEveryKeyTheSourcePassesIsTranslated(t *testing.T) {
	resolved, unresolved := translatedInGo(t)
	if len(resolved) < 20 {
		t.Fatalf("the scan settled %d keys (%d left to variables): it is broken, not the catalogue", len(resolved), unresolved)
	}
	for _, key := range resolved {
		for _, language := range locale.Languages() {
			if _, err := locale.Translate(language, key); err != nil {
				t.Error(err)
			}
		}
	}
}

// viewKeys is every literal a view passes to T.
func viewKeys(t *testing.T) []string {
	t.Helper()
	var keys []string
	err := fs.WalkDir(resources.Views, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		body, err := fs.ReadFile(resources.Views, path)
		if err != nil {
			return err
		}
		for _, m := range translated.FindAllSubmatch(body, -1) {
			if key, err := strconv.Unquote(string(m[1])); err == nil {
				keys = append(keys, key)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

// phpKeys is every literal the PHP console passes to __(), as its own orphan test reads
// them, or nil once it is gone.
func phpKeys(t *testing.T) map[string]bool {
	t.Helper()
	app := filepath.Join("..", "..", "..", "admin", "app")
	if _, err := os.Stat(app); err != nil {
		return nil
	}
	literal := regexp.MustCompile(`__\('((?:[^'\\]|\\.)*)'`)
	found := map[string]bool{}
	err := filepath.WalkDir(app, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".php") {
			return err
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range literal.FindAllSubmatch(src, -1) {
			found[strings.ReplaceAll(string(m[1]), `\'`, "'")] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// The twin of LocalisationTest.php's test_the_arabic_catalogue_has_no_entries_nothing_uses,
// for both catalogues. A key nothing uses is a label reworded with its translation left
// behind, or a typo. ar.kit.json is this console's alone, so each of its keys is used here;
// ar.json is shared with the PHP console until it is removed, so each of its keys is used by
// one console or the other. A plural's key carries its forms, and is exempt, as in PHP.
func TestNeitherCatalogueHasEntriesNothingUses(t *testing.T) {
	used := sourceStrings(t)
	registered := slices.Concat(viewKeys(t), operator.Messages, engine.Messages, kit.Messages, pages.Messages, auth.Messages,
		lists.Placeholders, lists.Messages, kit.MenuKeys(lists.Menu))
	for _, f := range pages.BrandFields {
		registered = append(registered, f.Label)
	}
	for _, screen := range lists.All {
		registered = append(registered, screen.Keys()...)
	}
	for _, key := range registered {
		used[key] = true
	}
	if len(used) < 100 {
		t.Fatalf("only %d strings were found: the scan is broken, not the catalogue", len(used))
	}
	php := phpKeys(t)
	if php != nil && len(php) < 100 {
		t.Fatalf("only %d strings were found in the PHP console: the scan is broken", len(php))
	}

	for _, c := range []struct {
		file   string
		shared bool
	}{{"ar.kit.json", false}, {"ar.json", true}} {
		data, err := os.ReadFile(filepath.Join("..", "..", "lang", c.file))
		if err != nil {
			t.Fatal(err)
		}
		var catalogue map[string]string
		if err := json.Unmarshal(data, &catalogue); err != nil {
			t.Fatal(err)
		}
		var orphans []string
		for key := range catalogue {
			if strings.Contains(key, "|") || used[key] || (c.shared && php[key]) {
				continue
			}
			orphans = append(orphans, key)
		}
		slices.Sort(orphans)
		if len(orphans) != 0 {
			t.Errorf("%s carries %d strings nothing renders:\n%s", c.file, len(orphans), strings.Join(orphans, "\n"))
		}
	}
}
