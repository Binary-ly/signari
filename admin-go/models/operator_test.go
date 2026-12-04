package models_test

import (
	"encoding/json"
	"strings"
	"testing"

	"signari.dev/console/models"
)

// The serialising half of admin/tests/Feature/ConsoleHardeningTest.php's
// test_the_second_factor_is_stored_encrypted_and_never_serialised: an account turned into
// JSON, for a log line or a page's data, carries none of what signs it in. The stored half,
// encrypted under APP_KEY, is held by TestAnAccountSetsUpItsAuthenticatorAppBeforeItIsSignedIn.
func TestAnAccountIsNeverSerialisedWithWhatSignsItIn(t *testing.T) {
	secret, codes, remember, step := "JBSWY3DPEHPK3PXP", `["$2y$04$recovery"]`, "remember-me-token", int64(59000000)
	op := models.Operator{
		ID: 7, Name: "Grace", Email: "grace@example.test",
		Password: "$2y$04$password", RememberToken: &remember,
		AppAuthenticationSecret: &secret, AppAuthenticationRecoveryCodes: &codes, AppAuthenticationLastStep: &step,
	}
	out, err := json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	for _, kept := range []string{secret, codes, "$2y$04$", remember, "59000000"} {
		if strings.Contains(string(out), kept) {
			t.Errorf("the account serialises with %q: %s", kept, out)
		}
	}
	var keys map[string]any
	if err := json.Unmarshal(out, &keys); err != nil {
		t.Fatal(err)
	}
	for _, column := range []string{"password", "remember_token", "app_authentication_secret",
		"app_authentication_recovery_codes", "app_authentication_last_step"} {
		if _, ok := keys[column]; ok {
			t.Errorf("the account serialises its %s", column)
		}
	}
	if keys["email"] != "grace@example.test" {
		t.Errorf("the account serialises as %s: the test would pass on an empty object", out)
	}
}
