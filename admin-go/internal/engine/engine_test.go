package engine_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"signari.dev/console/internal/engine"
)

// The twin of admin/tests/Feature/ConditionalWriteTest.php's
// test_the_precondition_scope_is_recorded: the scope of the guarantee is stated, not
// implied. It catches a change made while a form was open, and cannot say which change.
func TestThePreconditionScopeIsRecorded(t *testing.T) {
	for _, said := range []string{"while a form was open", "does NOT say which change", "one counter for the whole instance"} {
		if !strings.Contains(engine.PreconditionScope, said) {
			t.Errorf("PreconditionScope does not say %q", said)
		}
	}
}

// A write goes to the Admin API as the operator: their token, their reference in
// Signari-Operator, and the version the page was rendered from as a quoted If-Match.
func TestAWriteIsHeldToThePagesVersionAndNamesTheOperator(t *testing.T) {
	var seen *http.Request
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Clone(context.Background())
		w.Header().Set("ETag", `"43"`)
		_ = json.NewEncoder(w).Encode(map[string]any{"config_version": 43, "sid": "s-1", "sessions_ended": 1})
	}))
	defer api.Close()

	got, err := engine.New(api.URL, nil, "the-token", "signari-user:p-1").AsOf(42).EndSession(context.Background(), "s/1")
	if err != nil || got != 43 {
		t.Fatalf("ending a session answered %d, %v; want 43", got, err)
	}
	for header, want := range map[string]string{
		"Authorization":       "Bearer the-token",
		"If-Match":            `"42"`,
		engine.OperatorHeader: "signari-user:p-1",
	} {
		if v := seen.Header.Get(header); v != want {
			t.Errorf("%s is %q, want %q", header, v, want)
		}
	}
	if seen.Method != http.MethodDelete || seen.URL.EscapedPath() != "/admin/sessions/s%2F1" {
		t.Errorf("the write was %s %s", seen.Method, seen.URL.EscapedPath())
	}
}

// A write with no version to hold it to is not sent at all.
func TestAWriteWithNoVersionIsNotMade(t *testing.T) {
	var calls atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer api.Close()

	client := engine.New(api.URL, nil, "the-token", "")
	for _, c := range []*engine.Client{client, client.AsOf(0), client.AsOf(-3)} {
		_, err := c.EndSession(context.Background(), "s-1")
		var refused *engine.Refusal
		if !errors.As(err, &refused) || refused.Key != engine.MsgNoVersion {
			t.Errorf("a write with no version answered %v, want %q", err, engine.MsgNoVersion)
		}
	}
	if calls.Load() != 0 {
		t.Errorf("the engine was called %d times", calls.Load())
	}
}

// Each refusal reads as the PHP console says it, with the engine's own reason where it
// gives one, under a heading that says nothing was changed. A 5xx, which may come after
// the engine committed, is only said not to be confirmed.
func TestEachRefusalSaysWhatTheOperatorCanDo(t *testing.T) {
	const refused, unconfirmed = engine.MsgNothingChanged, engine.MsgUnconfirmed
	for _, c := range []struct {
		status int
		body   string
		key    string
		detail string
		text   string
		title  string
	}{
		{401, `{"error":"unauthorized"}`, engine.MsgSignedOut, "", engine.MsgSignedOut, refused},
		{403, `{"error":"forbidden","detail":"needs users:write"}`, engine.MsgForbidden, "needs users:write", "needs users:write", refused},
		{403, `{}`, engine.MsgForbidden, "", engine.MsgForbidden, refused},
		{404, `{"error":"not_found"}`, engine.MsgUnknown, "", engine.MsgUnknown, refused},
		{409, `{"error":"conflict","detail":"that group exists"}`, engine.MsgExists, "that group exists", "that group exists", refused},
		{409, `{}`, engine.MsgExists, "", engine.MsgExists, refused},
		{412, `{"error":"precondition_failed","expected_version":42,"current_version":45}`, engine.MsgMoved, "",
			"Somebody else changed the configuration while you were working (it moved from version 42 to 45). Nothing was written. Reload and try again.", refused},
		{412, `{}`, engine.MsgMoved, "", "(it moved from version ? to ?)", refused},
		{400, `{"error":"invalid_request","detail":"sid is empty"}`, engine.MsgRejected, "sid is empty", "sid is empty", refused},
		{400, `{"error":"invalid_request"}`, engine.MsgRejected, "invalid_request", "invalid_request", refused},
		{400, ``, engine.MsgRejected, "", engine.MsgRejected, refused},
		{500, `{"error":"internal"}`, engine.MsgFailed, "", "The engine Admin API answered 500 (internal).", unconfirmed},
		{502, ``, engine.MsgFailed, "", "The engine Admin API answered 502 (Bad Gateway).", unconfirmed},
	} {
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(c.status)
			_, _ = w.Write([]byte(c.body))
		}))
		_, err := engine.New(api.URL, nil, "t", "").AsOf(42).EndSession(context.Background(), "s-1")
		api.Close()
		var refused *engine.Refusal
		if !errors.As(err, &refused) {
			t.Errorf("%d %s answered %v, want a refusal", c.status, c.body, err)
			continue
		}
		if refused.Key != c.key || refused.Detail != c.detail {
			t.Errorf("%d %s is %q / %q, want %q / %q", c.status, c.body, refused.Key, refused.Detail, c.key, c.detail)
		}
		if text := refused.Message(context.Background()); !strings.Contains(text, c.text) {
			t.Errorf("%d %s reads %q, want it to say %q", c.status, c.body, text, c.text)
		}
		if refused.Title() != c.title {
			t.Errorf("%d %s is headed %q, want %q", c.status, c.body, refused.Title(), c.title)
		}
	}
}

// The twin of admin/tests/Feature/AdminTokenRefusalTest.php: a write made with the
// deployment's admin token, as the break-glass account's are, is refused in the PHP
// console's words for a token. A rejected one points at the token list, since a revoked
// token reads exactly like a wrong one; a 403 says the engine's reason, the missing scope
// or the organisation boundary, or that the token may not do it. A person's own sign-in is
// not what failed, so it is not said to have ended.
func TestARefusedAdminTokenIsSaidInWords(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
		key    string
		text   string
	}{
		{401, `{"error":"unauthorized"}`, engine.MsgTokenRejected, "admin-token list"},
		{403, `{"error":"forbidden","detail":"this token lacks users:write"}`, engine.MsgTokenForbidden, "this token lacks users:write"},
		{403, `{"error":"outside_token_organisation","detail":"this token can only act on organisation 1f0c"}`,
			engine.MsgTokenForbidden, "only act on organisation"},
		{403, `{}`, engine.MsgTokenForbidden, "This admin token is not permitted to do that."},
	} {
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(c.status)
			_, _ = w.Write([]byte(c.body))
		}))
		_, err := engine.New(api.URL, nil, "t", "console-user:1").WithDeploymentToken().AsOf(42).EndSession(context.Background(), "s-1")
		api.Close()
		var refused *engine.Refusal
		if !errors.As(err, &refused) {
			t.Errorf("%d %s answered %v, want a refusal", c.status, c.body, err)
			continue
		}
		text := refused.Message(context.Background())
		if refused.Key != c.key || !strings.Contains(text, c.text) {
			t.Errorf("%d %s is %q and reads %q, want %q saying %q", c.status, c.body, refused.Key, text, c.key, c.text)
		}
		if strings.Contains(text, "403") || strings.Contains(text, "sign-in") {
			t.Errorf("%d %s reads %q, a status code or a sign-in, not what the operator can do", c.status, c.body, text)
		}
		if refused.Title() != engine.MsgNothingChanged {
			t.Errorf("%d %s is headed %q", c.status, c.body, refused.Title())
		}
	}
}

// An engine nobody can reach is said to be unreachable. The write is not said to be
// refused: a timeout may come after the engine committed it.
func TestAnUnreachableEngineIsSaidToBe(t *testing.T) {
	api := httptest.NewServer(http.NotFoundHandler())
	address := api.URL
	api.Close()

	_, err := engine.New(address, nil, "t", "").AsOf(42).EndSession(context.Background(), "s-1")
	var refused *engine.Refusal
	if !errors.As(err, &refused) || refused.Key != engine.MsgUnreachable || refused.Err == nil {
		t.Fatalf("an unreachable engine answered %v", err)
	}
	if refused.Title() != engine.MsgUnconfirmed {
		t.Errorf("an unreachable engine is headed %q, want %q", refused.Title(), engine.MsgUnconfirmed)
	}
}
