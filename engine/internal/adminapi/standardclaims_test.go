package adminapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Each switch the client PATCH takes is applied when it is the only field sent. The
// check for settings in a request listed some of them by hand and had lost
// require_state, require_signed_request_object and every response algorithm, so a
// request setting only one of those was refused as having nothing to change.
func TestAClientPATCHAppliesASwitchSentAlone(t *testing.T) {
	s, _ := newTestServer(t)
	id := fmt.Sprintf("switch-alone-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = s.db.Exec(context.Background(), `DELETE FROM core.clients WHERE client_id = $1`, id)
	})
	if rec := call(t, s, http.MethodPost, "/admin/clients", testToken, map[string]any{
		"client_id": id, "org_id": anyOrgID(t, s), "redirect_uris": []string{"https://app.example.test/cb"},
	}); rec.Code != http.StatusCreated {
		t.Fatalf("create gave %d %s", rec.Code, rec.Body.String())
	}
	read := func() map[string]any {
		t.Helper()
		rec := call(t, s, http.MethodGet, "/admin/clients/"+id, testToken, nil)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	if got := read()["scope_claims_in_id_token"]; got != true {
		t.Fatalf("a new client's scope_claims_in_id_token is %v, want true", got)
	}
	for _, c := range []struct {
		field string
		value any
	}{
		{"require_state", true},
		{"require_signed_request_object", true},
		{"scope_claims_in_id_token", false},
		{"userinfo_signed_response_alg", "ES256"},
	} {
		rec := call(t, s, http.MethodPatch, "/admin/clients/"+id, testToken, map[string]any{c.field: c.value})
		if rec.Code != http.StatusOK {
			t.Errorf("PATCH {%q: %v} alone gave %d %s", c.field, c.value, rec.Code, rec.Body.String())
			continue
		}
		if got := read()[c.field]; got != c.value {
			t.Errorf("after PATCH {%q: %v} the client reads %v", c.field, c.value, got)
		}
	}
	rec := call(t, s, http.MethodPatch, "/admin/clients/"+id, testToken, map[string]any{})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "nothing_to_change") {
		t.Errorf("an empty PATCH gave %d %s", rec.Code, rec.Body.String())
	}
}

// The standard claims the profile, address and phone scopes release are set, read back,
// cleared and refused through PATCH /admin/users/{id}, and every change is audited by
// name and never by value.
func TestTheStandardClaimsAreSetReadAndClearedThroughTheAPI(t *testing.T) {
	s, _ := newTestServer(t)
	ctx := context.Background()
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	rec := call(t, s, http.MethodPost, "/admin/users", testToken, map[string]any{
		"org_id": anyOrgID(t, s), "email": fmt.Sprintf("claims-%d@example.test", time.Now().UnixNano()),
		"password": "sc-" + hex.EncodeToString(raw)})
	if rec.Code != http.StatusCreated {
		t.Fatalf("creating the user: %d %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	t.Cleanup(func() { _, _ = s.db.Exec(ctx, `DELETE FROM core.users WHERE id = $1::uuid`, created.ID) })
	path := "/admin/users/" + created.ID
	read := func() userDetail {
		t.Helper()
		rec := call(t, s, http.MethodGet, path, testToken, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("reading the user: %d %s", rec.Code, rec.Body.String())
		}
		var u userDetail
		if err := json.Unmarshal(rec.Body.Bytes(), &u); err != nil {
			t.Fatal(err)
		}
		return u
	}
	patch := func(body map[string]any) int {
		t.Helper()
		rec := call(t, s, http.MethodPatch, path, testToken, body)
		return rec.Code
	}

	if u := read(); u.Nickname != "" || string(u.Address) != "null" || u.PhoneNumberVerified {
		t.Errorf("a new user read %+v", u)
	}

	if code := patch(map[string]any{"middle_name": " Augusta ", "nickname": "Countess",
		"profile": "https://ada.example/", "picture": "https://ada.example/ada.png", "website": "http://ada.example/notes",
		"gender": "female", "birthdate": "1815-12-10", "zoneinfo": "Europe/London", "phone_number": "+15555550100",
		"phone_number_verified": true, "address": map[string]any{"locality": " London ", "country": "GB", "region": ""}}); code != http.StatusOK {
		t.Fatalf("setting the claims: %d", code)
	}
	u := read()
	if u.MiddleName != "Augusta" || u.Nickname != "Countess" || u.Profile != "https://ada.example/" ||
		u.Picture != "https://ada.example/ada.png" || u.Website != "http://ada.example/notes" || u.Gender != "female" ||
		u.Birthdate != "1815-12-10" || u.Zoneinfo != "Europe/London" || u.PhoneNumber != "+15555550100" ||
		!u.PhoneNumberVerified {
		t.Errorf("after setting the claims the read was %+v", u)
	}
	var address map[string]string
	if err := json.Unmarshal(u.Address, &address); err != nil || len(address) != 2 ||
		address["locality"] != "London" || address["country"] != "GB" {
		t.Errorf("the address read back as %s; empty members are left out and the rest trimmed", u.Address)
	}

	// A number that moves loses the mark; one sent back as it is keeps it; the
	// administrator's word in the same request gives it.
	if code := patch(map[string]any{"phone_number": "+15555550100"}); code != http.StatusOK || !read().PhoneNumberVerified {
		t.Errorf("the same number sent back lost its verified mark (%d)", code)
	}
	if code := patch(map[string]any{"phone_number": "+15555550199"}); code != http.StatusOK || read().PhoneNumberVerified {
		t.Errorf("a changed number kept the old number's verified mark (%d)", code)
	}
	if code := patch(map[string]any{"phone_number": "+15555550123", "phone_number_verified": true}); code != http.StatusOK ||
		!read().PhoneNumberVerified {
		t.Errorf("a changed number given the administrator's word is not verified (%d)", code)
	}
	if code := patch(map[string]any{"phone_number_verified": false}); code != http.StatusOK || read().PhoneNumberVerified {
		t.Errorf("phone_number_verified false left the mark (%d)", code)
	}

	for body, want := range map[string]string{
		`{"profile": "ftp://ada.example/"}`:   "invalid_profile",
		`{"picture": "not a url"}`:            "invalid_picture",
		`{"website": "https://"}`:             "invalid_website",
		`{"birthdate": "10/12/1815"}`:         "invalid_birthdate",
		`{"birthdate": "1815-02-30"}`:         "invalid_birthdate",
		`{"zoneinfo": "Europe/London; DROP"}`: "invalid_zoneinfo",
		`{"phone_number": "555-0100"}`:        "invalid_phone_number",
		`{"address": {"city": "London"}}`:     "invalid_address",
		`{"address": "London"}`:               "invalid_address",
		`{"address": {"locality": 7}}`:        "invalid_address",
	} {
		var b map[string]any
		if err := json.Unmarshal([]byte(body), &b); err != nil {
			t.Fatal(err)
		}
		rec := call(t, s, http.MethodPatch, path, testToken, b)
		var got struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &got)
		if rec.Code != http.StatusBadRequest || got.Error != want {
			t.Errorf("%s gave %d %q, want 400 %q", body, rec.Code, got.Error, want)
		}
	}
	for _, ok := range []string{"1815", "0000-12-10", "2000-02-29"} {
		if code := patch(map[string]any{"birthdate": ok}); code != http.StatusOK || read().Birthdate != ok {
			t.Errorf("the birthdate %s was refused or not stored (%d)", ok, code)
		}
	}
	if u := read(); u.Nickname != "Countess" {
		t.Errorf("a refused request changed the person: %+v", u)
	}

	if code := patch(map[string]any{"nickname": "", "birthdate": " ", "address": nil, "phone_number": ""}); code != http.StatusOK {
		t.Fatalf("clearing: %d", code)
	}
	if u := read(); u.Nickname != "" || u.Birthdate != "" || string(u.Address) != "null" || u.PhoneNumber != "" {
		t.Errorf("after clearing the read was %+v", u)
	}
	var stored []any
	if err := s.db.QueryRow(ctx, `SELECT ARRAY[nickname, birthdate, address::text, phone_number]
		FROM core.users WHERE id = $1::uuid`, created.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	for i, v := range stored {
		if v != nil {
			t.Errorf("cleared field %d is stored as %v, not NULL", i, v)
		}
	}
	if code := patch(map[string]any{"address": map[string]any{}}); code != http.StatusOK || string(read().Address) != "null" {
		t.Errorf("an empty address object was not taken as clearing it (%d)", code)
	}

	// Audited by which fields moved, never by their values.
	var detail string
	if err := s.db.QueryRow(ctx, `SELECT detail::text FROM core.audit_events WHERE event_type = 'admin.user_updated'
		AND subject_id = $1::uuid AND (detail->>'birthdate_set')::boolean ORDER BY id LIMIT 1`,
		created.ID).Scan(&detail); err != nil {
		t.Fatalf("no audit record of the claims being set: %v", err)
	}
	if !strings.Contains(detail, `"address_set": true`) || !strings.Contains(detail, `"phone_number_set": true`) {
		t.Errorf("the audit record does not say which claims were set: %s", detail)
	}
	for _, value := range []string{"1815", "London", "555", "Countess", "ada.example"} {
		if strings.Contains(detail, value) {
			t.Errorf("the audit record holds the value %q: %s", value, detail)
		}
	}
}
