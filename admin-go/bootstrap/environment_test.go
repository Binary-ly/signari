package bootstrap_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Settings are read from the environment in bootstrap/ and services/ and nowhere else, as
// the PHP console reads them in config/ only (NoEnvOutsideConfigTest.php): a setting read
// deep in a handler is one an operator cannot find in the README's list, and one no test
// sets in one place. The ways in are os's and syscall's reads and a *config.Env, which
// Laravel Go hands to Configure and to a provider's Registrar, and which config's readers
// make; a file outside the two that names any of them fails. internal/spiketest reads the
// test database's addresses and is in no binary: only tests import it.
func TestNothingOutsideBootstrapAndServicesReadsTheEnvironment(t *testing.T) {
	const root = ".."
	allowed := []string{"bootstrap", "services"}
	reads := map[string][]string{
		"os":                    {"Getenv", "LookupEnv", "Environ", "ExpandEnv"},
		"syscall":               {"Getenv", "Environ"},
		"go.laravel.com/config": {"Env", "NewEnv", "ReadEnv", "ReadTestingEnv"},
	}
	fset := token.NewFileSet()
	files := 0
	found := map[string]bool{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "vendor" || d.Name() == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(rel, "internal/spiketest/") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		files++
		imported := map[string]string{} // the name each import is used by, and its path
		for _, imp := range file.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				return err
			}
			name := p[strings.LastIndex(p, "/")+1:]
			if imp.Name != nil {
				name = imp.Name.Name
			}
			imported[name] = p
		}
		top, _, _ := strings.Cut(rel, "/")
		ast.Inspect(file, func(n ast.Node) bool {
			what := ""
			switch n := n.(type) {
			case *ast.SelectorExpr:
				if x, ok := n.X.(*ast.Ident); ok && slices.Contains(reads[imported[x.Name]], n.Sel.Name) {
					what = x.Name + "." + n.Sel.Name
				}
			case *ast.CallExpr:
				if s, ok := n.Fun.(*ast.SelectorExpr); ok && s.Sel.Name == "Env" && len(n.Args) == 0 {
					what = "Env()"
				}
			}
			switch {
			case what == "":
			case slices.Contains(allowed, top):
				found[top] = true
			default:
				t.Errorf("%s reads the environment with %s: settings are read in bootstrap/ and services/", fset.Position(n.Pos()), what)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 30 {
		t.Fatalf("only %d files were read: the walk missed the source", files)
	}
	for _, dir := range allowed {
		if !found[dir] {
			t.Errorf("no read of the environment was found in %s/, which has some: the scan sees nothing", dir)
		}
	}
}
