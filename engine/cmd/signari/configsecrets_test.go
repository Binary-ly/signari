package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"signari.dev/engine/internal/config"
)

// The command line reads a secret a configuration file names: from the
// environment, or a file beside the configuration with its last newline
// dropped, and never from a file the engine reads a setting from, under
// whatever name the reference gives it.
func TestALocalSecretIsReadButNeverFromTheEnginesOwnFiles(t *testing.T) {
	dir := t.TempDir()
	read := localSecret(filepath.Join(dir, "signari.yaml"))

	t.Setenv("PROBE_SECRET", "from-the-environment")
	if v, err := read(config.SecretRef{Env: "PROBE_SECRET"}); err != nil || v != "from-the-environment" {
		t.Errorf("the environment gave %q, %v", v, err)
	}
	if _, err := read(config.SecretRef{Env: "PROBE_SECRET_NEVER_SET"}); err == nil ||
		!strings.Contains(err.Error(), "not set") {
		t.Errorf("an unset variable gave %v", err)
	}

	if err := os.WriteFile(filepath.Join(dir, "pdp.secret"), []byte("from-a-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if v, err := read(config.SecretRef{File: "pdp.secret"}); err != nil || v != "from-a-file" {
		t.Errorf("a file beside the configuration gave %q, %v", v, err)
	}

	root := filepath.Join(dir, "root.key")
	if err := os.WriteFile(root, []byte("the root key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(root, filepath.Join(dir, "innocent.secret")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SIGNARI_ROOT_KEY_FILE", root)
	for _, name := range []string{"root.key", "innocent.secret", root} {
		if v, err := read(config.SecretRef{File: name}); err == nil || !strings.Contains(err.Error(), "SIGNARI_ROOT_KEY_FILE") {
			t.Errorf("the root key's file named %s gave %q, %v", name, v, err)
		}
	}
}

func TestLocalSecretRequiresARegularFile(t *testing.T) {
	dir := t.TempDir()
	read := localSecret(filepath.Join(dir, "signari.yaml"))
	for _, path := range []string{dir, os.DevNull} {
		if value, err := read(config.SecretRef{File: path}); err == nil || value != "" || !strings.Contains(err.Error(), "regular file") {
			t.Errorf("expected a non-regular file refusal for %s", path)
		}
	}
	// Configuration files can name multi-line keys, unlike password flags.
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, []byte("first\nsecond\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(key, filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	if value, err := read(config.SecretRef{File: "alias"}); err != nil || value != "first\nsecond" {
		t.Fatal("expected a multi-line key without its final line ending")
	}
	t.Setenv("SIGNARI_ROOT_KEY_FILE", key)
	if value, err := read(config.SecretRef{File: "alias"}); err == nil || value != "" || !strings.Contains(err.Error(), "SIGNARI_ROOT_KEY_FILE") {
		t.Fatal("expected a hard link to an engine setting to be refused")
	}
}

func TestLDAPPasswordFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bind")
	checkRefused := func(p string) {
		t.Helper()
		v, err := readPrivateLine(p, "-ldap-password-file")
		if err == nil || v != "" || strings.Contains(err.Error(), "private-value") {
			t.Error("expected refusal without disclosing the credential")
		}
	}
	checkRefused(dir)
	checkRefused(path)
	for _, suffix := range []string{"", "\n", "\r\n"} {
		if err := os.WriteFile(path, []byte(" private-value "+suffix), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := readPrivateLine(path, "-ldap-password-file"); err != nil || got != " private-value " {
			t.Error("the reader must preserve spaces and remove one line ending")
		}
	}
	for _, invalid := range []string{"", "\n", "private-value\n\n", "private-value\nextra", strings.Repeat("x", 65537)} {
		if err := os.WriteFile(path, []byte(invalid), 0o600); err != nil {
			t.Fatal(err)
		}
		checkRefused(path)
	}
	if err := os.WriteFile(path, []byte("private-value"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0o640, 0o604, 0o700} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		checkRefused(path)
	}
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := readPrivateLine(path, "-ldap-password-file"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SIGNARI_ROOT_KEY_FILE", path)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	checkRefused(path)
	checkRefused(link)
}
