package tokens

import (
	"encoding/json"
	"strings"
	"testing"
)

// OIDC Core §5.1 on `email_verified`:
//
//	"True if the End-User's e-mail address has been verified; otherwise false."
//
// Otherwise FALSE — not "otherwise absent". The distinction is the whole value
// of the claim: a relying party deciding whether to trust an address needs
// "asserted, and it is not verified" to look different from "not asserted".
// Several relying parties treat an absent `email_verified` as unknown and a few
// treat it as true, so an unverified address that silently loses its claim is an
// account-linking hazard at the receiving end.
//
// `IDTokenClaims.EmailVerified` is a *bool for exactly this reason, and
// `flow.go` always assigns it when the email scope is granted. Neither fact was
// pinned. Changing the field to a plain `bool` keeps every existing test green —
// it is the same one-word class as AuthZEN's `decision` — and makes every
// unverified address indistinguishable from an unasserted one.
func TestAnUnverifiedEmailSaysSoRatherThanGoingQuiet(t *testing.T) {
	no, yes := false, true

	b, err := json.Marshal(IDTokenClaims{
		Issuer: "https://idp.example", Subject: "u-1", Audience: "c-1",
		IdentityClaims: IdentityClaims{Email: "alice@example.com", EmailVerified: &no},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"email_verified":false`) {
		t.Fatalf("an unverified address serialised as %s. OIDC Core §5.1 says "+
			"\"otherwise false\", and a relying party cannot distinguish an "+
			"unverified address from an unasserted one if the claim disappears. "+
			"The usual cause is the field losing its pointer type", b)
	}

	b, err = json.Marshal(IDTokenClaims{
		Issuer: "https://idp.example", Subject: "u-1", Audience: "c-1",
		IdentityClaims: IdentityClaims{Email: "alice@example.com", EmailVerified: &yes},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"email_verified":true`) {
		t.Fatalf("a verified address serialised as %s", b)
	}

	// And when the email scope was not granted there is nothing to assert, so
	// the claim is genuinely absent rather than false. Omitting it and asserting
	// false are different statements and both are needed.
	b, err = json.Marshal(IDTokenClaims{
		Issuer: "https://idp.example", Subject: "u-1", Audience: "c-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "email_verified") {
		t.Errorf("a token with no email scope still carried an email_verified "+
			"claim: %s", b)
	}
}

// phone_number_verified is §5.1's "otherwise false" for a phone number, so it
// is a pointer for the same reason, and the identity claims sit at the top of
// the ID token, as the specification names them, not under a member of their own.
func TestTheIdentityClaimsAreTopLevelAndSayFalse(t *testing.T) {
	no := false
	b, err := json.Marshal(IDTokenClaims{
		Issuer: "https://idp.example", Subject: "u-1", Audience: "c-1",
		IdentityClaims: IdentityClaims{PhoneNumber: "+15555550100", PhoneNumberVerified: &no,
			Address: &Address{Country: "LY"}, UpdatedAt: 1795992601},
	})
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got["phone_number_verified"] != false || got["phone_number"] != "+15555550100" ||
		got["updated_at"] != float64(1795992601) {
		t.Errorf("the phone claims or updated_at did not serialise as claims of their own: %s", b)
	}
	if address, _ := got["address"].(map[string]any); address["country"] != "LY" || len(address) != 1 {
		t.Errorf("the address serialised as %v, not an object with the members set", got["address"])
	}
	if _, nested := got["IdentityClaims"]; nested {
		t.Errorf("the identity claims were nested under a member of their own: %s", b)
	}
}

// Only keeps the claims named and nothing else, and Into adds without
// overwriting a claim already in the answer.
func TestOnlyAndIntoKeepToWhatTheyAreGiven(t *testing.T) {
	yes := true
	c := IdentityClaims{Email: "a@example.com", EmailVerified: &yes, Name: "Ada", Birthdate: "1815-12-10",
		Address: &Address{Locality: "London"}}
	only := c.Only([]string{"name", "address", "not_a_claim"})
	if only.Name != "Ada" || only.Address == nil || only.Email != "" || only.EmailVerified != nil || only.Birthdate != "" {
		t.Errorf("Only kept %+v", only)
	}
	out := map[string]any{"name": "already"}
	if err := c.Into(out); err != nil {
		t.Fatal(err)
	}
	if out["name"] != "already" {
		t.Errorf("Into overwrote a claim the answer held: %v", out["name"])
	}
	if raw, ok := out["birthdate"].(json.RawMessage); !ok || string(raw) != `"1815-12-10"` {
		t.Errorf("birthdate went in as %v", out["birthdate"])
	}
	if _, ok := out["middle_name"]; ok {
		t.Error("Into added a claim that was not set")
	}
}
