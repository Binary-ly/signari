package doctor

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// envFindings runs one environment check with exactly the variables given set
// and every other one the check reads cleared.
func envFindings(t *testing.T, vars []string, set map[string]string, check func(*Report)) *Report {
	t.Helper()
	for _, k := range vars {
		t.Setenv(k, set[k])
	}
	r := &Report{}
	check(r)
	return r
}

// An operator who names an SMS gateway hears what serve would make of it: a
// limit or prefix list it would refuse to start on is critical, a gateway open
// to every country is a warning that names the daily caps, and a verification
// service that sends its own codes is noted with what it does not send. With no
// gateway the check does not run, and says nothing.
func TestAnSMSGatewayIsReportedAsServeWouldTakeIt(t *testing.T) {
	vars := []string{"SIGNARI_SMS_GATEWAY", "SIGNARI_SMS_ALLOWED_PREFIXES", "SIGNARI_SMS_NUMBER_DAILY_LIMIT",
		"SIGNARI_SMS_ORG_DAILY_LIMIT", "SIGNARI_SMS_VERIFY_URL", "SIGNARI_SMS_VERIFY_AUTH"}
	if r := envFindings(t, vars, nil, checkSMS); len(r.Findings) != 0 || slices.Contains(r.Checked, "text messages") {
		t.Errorf("with no gateway: findings %+v, checked %v", r.Findings, r.Checked)
	}

	open := envFindings(t, vars, map[string]string{"SIGNARI_SMS_GATEWAY": "webhook",
		"SIGNARI_SMS_NUMBER_DAILY_LIMIT": "5", "SIGNARI_SMS_ORG_DAILY_LIMIT": "50"}, checkSMS)
	if len(open.Findings) != 1 || open.Findings[0].Severity != Warning ||
		!strings.Contains(open.Findings[0].Summary, "every country") ||
		!strings.Contains(open.Findings[0].Fix, "capped only by 5 a day per number and 50 per organisation") {
		t.Errorf("a gateway open to every country: %+v", open.Findings)
	}
	if !slices.Contains(open.Checked, "text messages") {
		t.Errorf("the check did not say it ran: %v", open.Checked)
	}

	for _, c := range []struct {
		why  string
		set  map[string]string
		says string
	}{
		{"a daily limit of nothing", map[string]string{"SIGNARI_SMS_GATEWAY": "webhook",
			"SIGNARI_SMS_NUMBER_DAILY_LIMIT": "0"}, "SIGNARI_SMS_NUMBER_DAILY_LIMIT"},
		{"a prefix that is not E.164", map[string]string{"SIGNARI_SMS_GATEWAY": "webhook",
			"SIGNARI_SMS_ALLOWED_PREFIXES": "44"}, "is not an E.164 prefix"},
		{"a verification service with no address", map[string]string{"SIGNARI_SMS_GATEWAY": "verify-webhook"},
			"SIGNARI_SMS_VERIFY_URL is required"},
		{"a verification service in clear", map[string]string{"SIGNARI_SMS_GATEWAY": "verify-webhook",
			"SIGNARI_SMS_VERIFY_URL": "http://verify.example.test/check"}, "must be https"},
	} {
		r := envFindings(t, vars, c.set, checkSMS)
		if len(r.Findings) != 1 || r.Findings[0].Severity != Critical || r.Findings[0].Area != "sms" ||
			!strings.Contains(r.Findings[0].Summary, c.says) || !strings.Contains(r.Findings[0].Fix, "will not start") {
			t.Errorf("%s: %+v", c.why, r.Findings)
		}
	}

	delegated := envFindings(t, vars, map[string]string{"SIGNARI_SMS_GATEWAY": "verify-webhook",
		"SIGNARI_SMS_VERIFY_URL": "https://verify.example.test/check", "SIGNARI_SMS_ALLOWED_PREFIXES": "+44"}, checkSMS)
	if len(delegated.Findings) != 1 || delegated.Findings[0].Severity != Info ||
		!strings.Contains(delegated.Findings[0].Summary, "made, sent and checked by verify-webhook") ||
		!strings.Contains(delegated.Findings[0].Summary, "account notices go by email only") {
		t.Errorf("a verification service limited to one country: %+v", delegated.Findings)
	}
}

// A FIDO catalogue named and missing leaves passkeys named by their nickname
// with nothing to say why; doctor says why. One that is there says nothing.
func TestAnAuthenticatorCatalogueThatCannotBeReadIsReported(t *testing.T) {
	vars := []string{"SIGNARI_FIDO_MDS_PATH"}
	dir := t.TempDir()
	missing := filepath.Join(dir, "blob.jwt")
	r := envFindings(t, vars, map[string]string{"SIGNARI_FIDO_MDS_PATH": missing}, checkAuthenticatorModels)
	if len(r.Findings) != 1 || r.Findings[0].Severity != Warning || !strings.Contains(r.Findings[0].Summary, missing) ||
		!strings.Contains(r.Findings[0].Fix, "SIGNARI_FIDO_MDS_FETCH=1") {
		t.Errorf("a catalogue that is not there: %+v", r.Findings)
	}
	if err := os.WriteFile(missing, []byte("eyJ"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := envFindings(t, vars, map[string]string{"SIGNARI_FIDO_MDS_PATH": missing}, checkAuthenticatorModels); len(r.Findings) != 0 {
		t.Errorf("a catalogue that is there: %+v", r.Findings)
	}
}

// A root key serve would refuse is critical in doctor too, with what is wrong
// with it: both a key and a key file set, or a key that is not base64.
func TestARootKeyServeWouldRefuseIsCritical(t *testing.T) {
	vars := []string{"SIGNARI_ROOT_KEY", "SIGNARI_ROOT_KEY_FILE", "SIGNARI_ROOT_KEY_REF", "SIGNARI_ACCEPTED_ROOT_KEY",
		"SIGNARI_ACCEPTED_ROOT_KEY_FILE", "SIGNARI_PKCS11_MODULE", "SIGNARI_VAULT_ADDR"}
	file := filepath.Join(t.TempDir(), "root-key")
	if err := os.WriteFile(file, []byte(inspectRootKey), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		why  string
		set  map[string]string
		says string
	}{
		{"a key and a key file", map[string]string{"SIGNARI_ROOT_KEY": inspectRootKey, "SIGNARI_ROOT_KEY_FILE": file},
			"both set"},
		{"a key that is not base64", map[string]string{"SIGNARI_ROOT_KEY": "not base64 at all!"}, "cannot be loaded"},
	} {
		r := envFindings(t, vars, c.set, checkRootKey)
		if r.Count(Critical) != 1 || !strings.Contains(r.Findings[0].Summary, c.says) ||
			!strings.Contains(r.Findings[0].Fix, "refuses to start") {
			t.Errorf("%s: %+v", c.why, r.Findings)
		}
	}
	if r := envFindings(t, vars, map[string]string{"SIGNARI_ROOT_KEY_FILE": file}, checkRootKey); len(r.Findings) != 0 {
		t.Errorf("a key file only its owner reads: %+v", r.Findings)
	}
}

// A theme is reported as the server would serve it. A directory that cannot be
// read is critical, because every page comes from the binary; one that
// overrides nothing says so; a page named for nothing the server renders is
// named, and does not also read as a theme that overrides nothing; and a
// directory holding only a catalogue is a theme, whose half-translated language
// is reported with how much falls back to English.
func TestAThemeIsReportedAsTheServerWouldServeIt(t *testing.T) {
	vars := []string{"SIGNARI_THEME_DIR"}
	if r := envFindings(t, vars, nil, checkTheme); len(r.Findings) != 0 || !slices.Contains(r.Checked, "page theme") {
		t.Errorf("no theme: findings %+v, checked %v", r.Findings, r.Checked)
	}

	root := t.TempDir()
	missing := filepath.Join(root, "missing")
	r := envFindings(t, vars, map[string]string{"SIGNARI_THEME_DIR": missing}, checkTheme)
	if len(r.Findings) != 1 || r.Findings[0].Severity != Critical || !strings.Contains(r.Findings[0].Summary, "cannot be read") ||
		!strings.Contains(r.Findings[0].Fix, "coming from the binary") {
		t.Errorf("a theme directory that is not there: %+v", r.Findings)
	}

	empty := filepath.Join(root, "empty")
	if err := os.Mkdir(empty, 0o700); err != nil {
		t.Fatal(err)
	}
	r = envFindings(t, vars, map[string]string{"SIGNARI_THEME_DIR": empty}, checkTheme)
	if !inspectSaid(r, Warning, "theme", "no page there overrides anything") {
		t.Errorf("a theme directory with nothing in it: %+v", r.Findings)
	}

	typo := filepath.Join(root, "typo")
	if err := os.Mkdir(typo, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(typo, "logn.html"), []byte("<p>sign in</p>"), 0o600); err != nil {
		t.Fatal(err)
	}
	r = envFindings(t, vars, map[string]string{"SIGNARI_THEME_DIR": typo}, checkTheme)
	if !inspectSaid(r, Warning, "theme", "logn.html") || inspectSaid(r, Warning, "theme", "no page there overrides anything") {
		t.Errorf("a page named for nothing the server renders: %+v", r.Findings)
	}
	for _, f := range r.Findings {
		if strings.Contains(f.Summary, "logn.html") && !strings.Contains(f.Fix, "theme check -theme-dir "+typo) {
			t.Errorf("the fix does not name the command that checks this theme: %q", f.Fix)
		}
	}

	words := filepath.Join(root, "words")
	if err := os.MkdirAll(filepath.Join(words, "locales"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(words, "locales", "fr.json"), []byte(`{"common.continue": "Continuer"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r = envFindings(t, vars, map[string]string{"SIGNARI_THEME_DIR": words}, checkTheme)
	if inspectSaid(r, Warning, "theme", "no page there overrides anything") {
		t.Errorf("a theme of words alone was reported as overriding nothing: %+v", r.Findings)
	}
	if !inspectSaid(r, Warning, "theme", "the fr pages are missing") || !inspectSaid(r, Warning, "theme", "fall back to English") {
		t.Errorf("a language with one message translated: %+v", r.Findings)
	}
	if !hasLocaleOverrides(words) || hasLocaleOverrides(empty) {
		t.Error("a catalogue is told from its absence wrongly")
	}

	// No bundle, nothing to say.
	r = &Report{}
	checkLanguages(r, nil)
	if len(r.Findings) != 0 {
		t.Errorf("no catalogue: %+v", r.Findings)
	}
	for sev, name := range map[Severity]string{Critical: "CRITICAL", Warning: "warning", Info: "info"} {
		if sev.String() != name {
			t.Errorf("severity %d reads %q, want %q", sev, sev.String(), name)
		}
	}
}
