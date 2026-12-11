package qr

// This package is engine/internal/qr, copied: the console is a module of its own and
// cannot import the engine's internal packages. The engine's tests test the code there;
// this one holds the copy to it byte for byte, so a fix made to one is made to both.

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestThisIsTheEnginesCode(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	compared := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		ours, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		theirs, err := os.ReadFile(filepath.Join("..", "..", "..", "engine", "internal", "qr", f))
		if err != nil {
			t.Fatalf("%s has no twin in engine/internal/qr: %v", f, err)
		}
		if !bytes.Equal(ours, theirs) {
			t.Errorf("admin-go/internal/qr/%s differs from engine/internal/qr/%s: change both", f, f)
		}
		compared++
	}
	if compared == 0 {
		t.Fatal("no file was compared")
	}
}
