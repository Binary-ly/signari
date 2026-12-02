package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"signari.dev/engine/internal/ech"
)

// The commands here read and write files and need no database.

// brandtLocales makes a theme directory whose locales/ holds the given
// catalogue files, and returns the theme directory.
func brandtLocales(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "locales"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, "locales", name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// An operator lists the pages a theme can override, with none set, then with
// one page ejected and edited, then with a file that matches no page, which is
// refused and named.
func TestThemeListSaysWhichPagesAreOverriddenAndWhichAreRefused(t *testing.T) {
	t.Setenv("SIGNARI_THEME_DIR", "")
	out, err := brandtCLI(t, "", "theme", "list")
	brandtSays(t, "theme list with no theme", out, err, "login", "built-in", "page(s), 0 overridden.",
		"SIGNARI_THEME_DIR is not set, so nothing can be overridden.")

	dir := t.TempDir()
	if _, err := brandtCLI(t, "", "theme", "eject", "-theme-dir", dir, "-theme-page", "login"); err != nil {
		t.Fatal(err)
	}
	out, err = brandtCLI(t, "", "theme", "list", "-theme-dir", dir)
	brandtSays(t, "theme list with a page ejected", out, err, filepath.Join(dir, "login.html"), "page(s), 1 overridden.")
	if strings.Contains(out, "SIGNARI_THEME_DIR is not set") {
		t.Errorf("theme list with a directory said none was set:\n%s", out)
	}

	if err := os.WriteFile(filepath.Join(dir, "no-such-page.html"), []byte("<p>hello</p>"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SIGNARI_THEME_DIR", dir)
	out, err = brandtCLI(t, "", "theme", "list")
	brandtRefused(t, "theme list with an override that matches no page", err, "1 override(s) were refused")
	if !strings.Contains(out, "REFUSED: ") || !strings.Contains(out, "no-such-page.html") {
		t.Errorf("theme list does not name the refused file:\n%s", out)
	}
}

// A translator adds a language beside the shipped ones: the commands say which
// languages are complete, which messages a partial one falls back on, which
// lose a substitution, and refuse a file that is not named for a language or
// that translates a key the server never renders.
func TestTheCatalogueCommandsReportAPartialTranslation(t *testing.T) {
	t.Setenv("SIGNARI_THEME_DIR", "")
	out, err := brandtCLI(t, "", "i18n", "status")
	brandtSays(t, "i18n status of the shipped catalogues", out, err, "OK       ar")
	out, err = brandtCLI(t, "", "i18n", "list")
	brandtSays(t, "i18n list of the shipped catalogues", out, err, "en       the reference", "ar       complete")
	out, err = brandtCLI(t, "", "i18n", "keys")
	brandtSays(t, "i18n keys", out, err, "account.add\n", "\naccountdelete.type\n")

	partial := brandtLocales(t, map[string]string{"fr.json": `{
  "account.add": "Ajouter",
  "accountdelete.type": "Pour confirmer, tapez le mot",
  "no.such.key": "rien"
}`})
	out, err = brandtCLI(t, "", "i18n", "status", "-theme-dir", partial)
	brandtRefused(t, "i18n status of a partial translation", err, "1 language(s) are incomplete")
	for _, want := range []string{"OK       ar", "PARTIAL  fr -- ", "message(s) fall back to en:",
		"SUBST    fr -- 1 message(s) do not carry the same substitutions", "accountdelete.type drops "} {
		if !strings.Contains(out, want) {
			t.Errorf("i18n status printed no %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "           account.add\n") {
		t.Errorf("i18n status lists a translated message as falling back:\n%s", out)
	}
	out, err = brandtCLI(t, "", "i18n", "list", "-theme-dir", partial)
	brandtSays(t, "i18n list of a partial translation", out, err, "message(s) missing")
	if !regexp.MustCompile(`(?m)^fr +\d+ message\(s\) missing$`).MatchString(out) {
		t.Errorf("i18n list does not count what fr is missing:\n%s", out)
	}
	out, err = brandtCLI(t, "", "i18n", "keys", "-theme-dir", partial)
	brandtSays(t, "i18n keys with a translation", out, err, "account.add\n")
	if strings.Contains(out, "no.such.key") {
		t.Errorf("i18n keys lists a key the server does not render:\n%s", out)
	}

	misnamed := brandtLocales(t, map[string]string{"bad!.json": `{"account.add": "Add"}`})
	_, err = brandtCLI(t, "", "i18n", "status", "-theme-dir", misnamed)
	brandtRefused(t, "i18n status of a file not named for a language", err, "1 catalogue file(s) were refused")
}

var brandtECHWritten = regexp.MustCompile(`ECH key \S+ written: config id (\d+), public name (\S+)\.`)

// An operator makes an ECH key for the name people sign in at: it is written
// once, readable only by its owner, and loads with the configuration id and
// public name it was made with. A second key is never written over the first.
func TestAnECHKeyIsWrittenOnceAndLoadsAsMade(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ech.pem")
	out, err := brandtCLI(t, "", "ech", "new", "-public-name", "auth.example.test", "-out", path, "-config-id", "7")
	brandtSays(t, "ech new", out, err, "ECH key "+path+" written: config id 7, public name auth.example.test.",
		"SIGNARI_TLS_ECH_KEYS="+path, `ech="`)
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the key file is %v (%v), want 0600", info.Mode().Perm(), err)
	}
	keys, configs, err := ech.Load([]string{path})
	if err != nil || len(keys) != 1 || len(configs) != 1 {
		t.Fatalf("the key written does not load: %d keys, %d configs, %v", len(keys), len(configs), err)
	}
	if configs[0].ID != 7 || configs[0].PublicName != "auth.example.test" {
		t.Errorf("the key loads as config id %d for %q", configs[0].ID, configs[0].PublicName)
	}
	before, _ := os.ReadFile(path)

	_, err = brandtCLI(t, "", "ech", "new", "-public-name", "auth.example.test", "-out", path, "-config-id", "8")
	brandtRefused(t, "ech new over an existing key", err, "writing the key")
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Error("a refused ech new changed the key file")
	}

	other := filepath.Join(dir, "random.pem")
	out, err = brandtCLI(t, "", "ech", "new", "-public-name", "auth.example.test", "-out", other)
	brandtSays(t, "ech new with no config id", out, err, "written: config id ")
	m := brandtECHWritten.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("ech new printed no config id:\n%s", out)
	}
	if id, err := strconv.Atoi(m[1]); err != nil || id < 0 || id > 255 {
		t.Errorf("a random config id came out as %q", m[1])
	}

	for _, c := range []struct {
		args []string
		says string
	}{
		{[]string{"-public-name", "auth.example.test"}, "give -out"},
		{[]string{"-public-name", "auth.example.test", "-out", filepath.Join(dir, "a.pem"), "-config-id", "256"},
			"-config-id is 0 to 255"},
		{[]string{"-public-name", "auth.example.test", "-out", filepath.Join(dir, "b.pem"), "-config-id", "-2"},
			"-config-id is 0 to 255"},
		{[]string{"-public-name", "192.0.2.1", "-out", filepath.Join(dir, "c.pem")}, "is an address"},
	} {
		_, err := brandtCLI(t, "", append([]string{"ech", "new"}, c.args...)...)
		brandtRefused(t, "ech new "+strings.Join(c.args, " "), err, c.says)
	}
	for _, name := range []string{"a.pem", "b.pem", "c.pem"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			t.Errorf("a refused ech new wrote %s", name)
		}
	}
}

// An operator times Argon2id on this host against a short target and is told
// either the settings to use or that the defaults stand; a target outside the
// range the engine accepts is refused before anything is measured.
func TestPasswordsCalibrateTimesThisHost(t *testing.T) {
	out, err := brandtCLI(t, "", "passwords", "calibrate", "-target", "10ms")
	brandtSays(t, "passwords calibrate", out, err, "Argon2id on this host, aiming at 10ms a hash:", "MiB")
	if !strings.Contains(out, "SIGNARI_ARGON2_MEMORY_MIB=") && !strings.Contains(out, "No size reached 10ms") {
		t.Errorf("passwords calibrate neither recommended nor said the defaults stand:\n%s", out)
	}
	for _, target := range []string{"1ms", "6s"} {
		_, err := brandtCLI(t, "", "passwords", "calibrate", "-target", target)
		brandtRefused(t, "passwords calibrate -target "+target, err, "-target from 10ms to 5s")
	}
}

// The help an operator reads: a group's commands, one command's flags with
// their defaults, the refusals for a command that does not exist, and the
// completion scripts for the two shells there are.
func TestHelpAndCompletionDescribeTheCommands(t *testing.T) {
	out, err := brandtCLI(t, "", "help", "authz")
	brandtSays(t, "help authz", out, err, "signari authz takes:", "  authz check", "  authz undelegate")
	out, err = brandtCLI(t, "", "authz", "-h")
	brandtSays(t, "authz -h", out, err, "signari authz takes:")
	out, err = brandtCLI(t, "", "help", "provider", "add")
	brandtSays(t, "help provider add", out, err, "usage: signari provider add [flags]", "-provider-timeout duration",
		"(default 2s)", "-dsn")
	out, err = brandtCLI(t, "", "help", "outpost", "run")
	brandtSays(t, "help outpost run", out, err, "usage: signari outpost run [flags]", `(default ":8080")`)
	out, err = brandtCLI(t, "", "provider", "add", "-h")
	brandtSays(t, "provider add -h", out, err, "usage: signari provider add [flags]")
	out, err = brandtCLI(t, "", "help")
	if err != nil || !strings.Contains(out, "passwords calibrate") {
		t.Errorf("help answered %v and does not list passwords calibrate", err)
	}

	_, err = brandtCLI(t, "", "help", "authz", "nonsense")
	brandtRefused(t, "help authz nonsense", err, "is not a command; `signari authz` takes")
	_, err = brandtCLI(t, "", "help", "nonsense")
	brandtRefused(t, "help nonsense", err, "`signari help` lists them")
	_, err = brandtCLI(t, "", "authz", "nonsense")
	brandtRefused(t, "authz nonsense", err, `"authz nonsense" is not a command`)
	_, err = brandtCLI(t, "", "authz")
	brandtRefused(t, "authz with no verb", err, "no command given")

	out, err = brandtCLI(t, "", "completion", "zsh")
	brandtSays(t, "completion zsh", out, err, "autoload -U +X bashcompinit && bashcompinit", "_signari()",
		"authz", "trust-mark")
	bash, err := brandtCLI(t, "", "completion", "bash")
	if err != nil || strings.Contains(bash, "autoload") || !strings.Contains(bash, "_signari()") {
		t.Errorf("completion bash answered %v:\n%.200s", err, bash)
	}
	for _, args := range [][]string{{"completion", "fish"}, {"completion"}, {"completion", "bash", "zsh"}} {
		_, err := brandtCLI(t, "", args...)
		brandtRefused(t, strings.Join(args, " "), err, "give the shell")
	}
}
