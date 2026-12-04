package mfa

// totp.go is engine/internal/mfa/totp.go, copied: the console is a module of its own and
// cannot import the engine's internal packages, and needs only the time-based codes. The
// engine's tests test the code there; this one holds the copy to it byte for byte, so a
// fix made to one is made to both.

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
		theirs, err := os.ReadFile(filepath.Join("..", "..", "..", "engine", "internal", "mfa", f))
		if err != nil {
			t.Fatalf("%s has no twin in engine/internal/mfa: %v", f, err)
		}
		if !bytes.Equal(ours, theirs) {
			t.Errorf("admin-go/internal/mfa/%s differs from engine/internal/mfa/%s: change both", f, f)
		}
		compared++
	}
	if compared == 0 {
		t.Fatal("no file was compared")
	}
}
