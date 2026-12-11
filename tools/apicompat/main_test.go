package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// doc builds a one-operation document: POST /admin/things with the given operation.
func doc(t *testing.T, op string) map[string]any {
	t.Helper()
	var d map[string]any
	src := `{"openapi":"3.1.0","paths":{"/admin/things/{id}":{"post":` + op + `}},
	  "components":{"schemas":{"Error":{"type":"object","properties":{"error":{"type":"string"}},"required":["error"]}}}}`
	if err := json.Unmarshal([]byte(src), &d); err != nil {
		t.Fatalf("bad test document: %v\n%s", err, src)
	}
	return d
}

// base is the operation every case starts from.
const base = `{
  "security":[{"bearerAuth":["things:write"]}],
  "parameters":[
    {"in":"path","name":"id","required":true,"schema":{"type":"string","format":"uuid"}},
    {"in":"query","name":"dry_run","schema":{"type":"boolean"}},
    {"in":"header","name":"If-Match","required":false,"schema":{"type":"string"}}],
  "requestBody":{"required":false,"content":{"application/json":{"schema":{
    "type":"object","additionalProperties":false,
    "properties":{"name":{"type":"string"},"size":{"type":["integer","null"]},
      "mode":{"type":"string","enum":["a","b"]},
      "tags":{"type":"array","items":{"type":"string"}}},
    "required":["name"]}}}},
  "responses":{
    "200":{"content":{"application/json":{"schema":{
      "type":"object","additionalProperties":false,
      "properties":{"id":{"type":"string","format":"uuid"},"count":{"type":"integer"},
        "note":{"type":["string","null"]},"state":{"type":"string","enum":["on","off"]},
        "items":{"type":"array","items":{"type":"object","properties":{"k":{"type":"string"}},"required":["k"]}},
        "labels":{"type":"object","additionalProperties":{"type":"string"}}},
      "required":["id","count"]}}}},
    "400":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Error"}}}}}
}`

func TestEachBreakIsFoundAndNamed(t *testing.T) {
	cases := []struct {
		name, from, to, want string
	}{
		{"scope added", `["things:write"]`, `["things:write","things:admin"]`, "now requires the scope things:admin"},
		{"privileged scope added", `"security":[`, `"x-privileged-scope":"privileged-users:write","security":[`, "now requires the privileged scope privileged-users:write"},
		{"query parameter removed", `{"in":"query","name":"dry_run","schema":{"type":"boolean"}},`, ``, "no longer takes the query parameter dry_run"},
		{"query parameter now required", `"name":"dry_run",`, `"name":"dry_run","required":true,`, "now requires the query parameter dry_run"},
		{"header parameter now required", `"name":"If-Match","required":false`, `"name":"if-match","required":true`, "now requires the header parameter if-match"},
		{"new required parameter", `"parameters":[`, `"parameters":[{"in":"query","name":"why","required":true,"schema":{"type":"string"}},`, "now requires the query parameter why"},
		{"path parameter narrowed by format", `{"type":"string","format":"uuid"}},`, `{"type":"string","format":"date"}},`, "the path parameter id now accepts only the format date"},
		{"body now required", `"requestBody":{"required":false`, `"requestBody":{"required":true`, "now requires a body"},
		{"body field removed", `"name":{"type":"string"},"size"`, `"size"`, "the body no longer accepts the field name"},
		{"body field now required", `"required":["name"]}}}}`, `"required":["name","size"]}}}}`, "the body now requires the field size"},
		{"body field loses null", `"size":{"type":["integer","null"]}`, `"size":{"type":"integer"}`, "the body's size no longer accepts null"},
		{"body field changes type", `"size":{"type":["integer","null"]}`, `"size":{"type":["string","null"]}`, "the body's size no longer accepts integer"},
		{"body enum loses a value", `"enum":["a","b"]`, `"enum":["a"]`, `the body's mode no longer accepts "b"`},
		{"body field gains an enum", `"name":{"type":"string"}`, `"name":{"type":"string","enum":["x"]}`, `the body's name now accepts only "x"`},
		{"array items narrowed", `"tags":{"type":"array","items":{"type":"string"}}`, `"tags":{"type":"array","items":{"type":"integer"}}`, "the body's tags's items no longer accepts string"},
		{"body takes fields it does not name", `"type":"object","additionalProperties":false,
    "properties":{"name"`, `"type":"object","additionalProperties":true,
    "properties":{"name"`, ""},
		{"success code removed", `"200":{"content"`, `"201":{"content"`, "no longer answers 200"},
		{"answer field removed", `"count":{"type":"integer"},`, ``, "the 200 answer no longer has the field count"},
		{"answer field made optional", `"required":["id","count"]`, `"required":["id"]`, "the 200 answer may now leave out the field count"},
		{"answer field made nullable", `"count":{"type":"integer"}`, `"count":{"type":["integer","null"]}`, "the 200 answer's count may now be null"},
		{"answer format dropped", `"id":{"type":"string","format":"uuid"},"count"`, `"id":{"type":"string"},"count"`, "the 200 answer's id is no longer always the format uuid"},
		{"answer enum gains a value", `"enum":["on","off"]`, `"enum":["on","off","paused"]`, `the 200 answer's state may now be "paused"`},
		{"answer enum dropped", `"state":{"type":"string","enum":["on","off"]}`, `"state":{"type":"string"}`, `the 200 answer's state is no longer one of "off", "on"`},
		{"nested answer field made optional", `"required":["k"]`, `"required":[]`, "the 200 answer's items's items may now leave out the field k"},
		{"map values change type", `"additionalProperties":{"type":"string"}`, `"additionalProperties":{"type":"integer"}`, "the 200 answer's labels's values may now be integer"},
		{"error schema loses its required field", `"400":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Error"}}}}`, `"400":{"content":{"application/json":{"schema":{"type":"object","properties":{"error":{"type":"string"}}}}}}`, "the 400 answer may now leave out the field error"},
		{"answer type undeclared", `"count":{"type":"integer"}`, `"count":{}`, "the 200 answer's count no longer declares its type"},
		{"body gains an optional field", `"tags":{"type":"array","items":{"type":"string"}}`, `"tags":{"type":"array","items":{"type":"string"}},"extra":{"type":"string"}`, ""},
		{"answer gains a field of any type", `"labels":{"type":"object","additionalProperties":{"type":"string"}}`, `"labels":{"type":"object","additionalProperties":{"type":"string"}},"any":{}`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(base, tc.from) {
				t.Fatalf("the base operation has no %q to change", tc.from)
			}
			got, _ := Compare(doc(t, base), doc(t, strings.Replace(base, tc.from, tc.to, 1)))
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("a compatible change was called breaking: %q", got)
				}
				return
			}
			want := "POST /admin/things/{id}: " + tc.want
			for _, g := range got {
				if g == want {
					return
				}
			}
			t.Fatalf("want %q among %q", want, got)
		})
	}
}

func TestAdditionsThatBreakNothingPass(t *testing.T) {
	changes := []struct{ from, to string }{
		// A new optional body field.
		{`"name":{"type":"string"},"size"`, `"name":{"type":"string"},"colour":{"type":"string"},"size"`},
		// The body accepts more types, and another value.
		{`"size":{"type":["integer","null"]}`, `"size":{"type":["integer","null","string"]}`},
		{`"enum":["a","b"]`, `"enum":["a","b","c"]`},
		// The answer has a new field, promises more, drops null, narrows its values.
		{`"count":{"type":"integer"},`, `"count":{"type":"integer"},"extra":{"type":"string"},`},
		{`"required":["id","count"]`, `"required":["id","count","note"]`},
		{`"note":{"type":["string","null"]}`, `"note":{"type":"string"}`},
		{`"enum":["on","off"]`, `"enum":["on"]`},
		// A header named in another case is the same header (RFC 9110 §5.1).
		{`"name":"If-Match"`, `"name":"if-match"`},
		// A new answer code, fewer scopes, a described body.
		{`"200":{"content"`, `"201":{"content":{}},"200":{"content"`},
		{`["things:write"]`, `[]`},
		{`"requestBody":{"required":false`, `"requestBody":{"required":false,"description":"x"`},
	}
	for _, ch := range changes {
		if !strings.Contains(base, ch.from) {
			t.Fatalf("the base operation has no %q to change", ch.from)
		}
		got, _ := Compare(doc(t, base), doc(t, strings.Replace(base, ch.from, ch.to, 1)))
		if len(got) != 0 {
			t.Errorf("%q → %q was called breaking: %q", ch.from, ch.to, got)
		}
	}
}

// A body that took fields it did not name and now refuses them breaks a client that sent one.
func TestABodyThatStartsRefusingUnnamedFieldsIsABreak(t *testing.T) {
	open := strings.Replace(base, `"type":"object","additionalProperties":false,
    "properties":{"name"`, `"type":"object",
    "properties":{"name"`, 1)
	if open == base {
		t.Fatal("the base operation's body did not change")
	}
	got, _ := Compare(doc(t, open), doc(t, base))
	if !containsLine(got, "POST /admin/things/{id}: the body now refuses fields it does not name") {
		t.Fatalf("got %q", got)
	}
}

func TestARemovedOperationIsABreak(t *testing.T) {
	newDoc := doc(t, base)
	newDoc["paths"] = map[string]any{"/admin/things/{id}": map[string]any{"get": map[string]any{}}}
	got, n := Compare(doc(t, base), newDoc)
	if n != 1 || len(got) != 1 || got[0] != "POST /admin/things/{id}: the operation is gone" {
		t.Fatalf("got %q over %d operations", got, n)
	}
}

// The published document compared with itself has nothing to report, and every
// response field taken out of it is reported: the checker reads the real document's
// shape, not only the hand-made one above.
func TestThePublishedDocumentIsReadWhole(t *testing.T) {
	path := filepath.Join("..", "..", "docs", "admin-openapi.json")
	d, err := load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	got, n := Compare(d, d)
	if len(got) != 0 || n < 200 {
		t.Fatalf("the document against itself: %d operations, %q", n, got)
	}
	raw, _ := os.ReadFile(path)
	fields := 0
	for _, path := range keys(obj(d["paths"])) {
		for _, m := range methods {
			op, ok := obj(obj(d["paths"])[path])[m].(map[string]any)
			if !ok {
				continue
			}
			for code, r := range obj(op["responses"]) {
				props := dig(obj(r), "content", "application/json", "schema", "properties")
				for _, f := range keys(props) {
					var mutated map[string]any
					if err := json.Unmarshal(raw, &mutated); err != nil {
						t.Fatal(err)
					}
					delete(dig(mutated, "paths", path, m, "responses", code, "content", "application/json", "schema", "properties"), f)
					got, _ := Compare(d, mutated)
					want := strings.ToUpper(m) + " " + path + ": the " + code + " answer no longer has the field " + f
					if len(got) == 0 || !containsLine(got, want) {
						t.Fatalf("removing %s from %s %s's %s answer was not reported as %q: %q", f, m, path, code, want, got)
					}
					fields++
					if fields >= 400 {
						return
					}
				}
			}
		}
	}
	if fields < 100 {
		t.Fatalf("only %d response fields were tried", fields)
	}
}

// The configuration file's published schema compared with itself has nothing to report,
// and every field taken out of one of its types is reported as no longer accepted.
func TestTheConfigurationSchemaIsReadWhole(t *testing.T) {
	path := filepath.Join("..", "..", "docs", "config.schema.json")
	d, err := load(path, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := CompareInput(d, d); len(got) != 0 {
		t.Fatalf("the schema against itself: %q", got)
	}
	raw, _ := os.ReadFile(path)
	tried := 0
	defs := obj(d["$defs"])
	for _, name := range keys(defs) {
		for _, f := range keys(obj(obj(defs[name])["properties"])) {
			var mutated map[string]any
			if err := json.Unmarshal(raw, &mutated); err != nil {
				t.Fatal(err)
			}
			delete(dig(mutated, "$defs", name, "properties"), f)
			got := CompareInput(d, mutated)
			found := false
			for _, g := range got {
				if strings.HasSuffix(g, "no longer accepts the field "+f) {
					found = true
				}
			}
			if !found {
				t.Fatalf("removing %s from %s was not reported: %q", f, name, got)
			}
			tried++
		}
	}
	if tried < 100 {
		t.Fatalf("only %d fields were tried", tried)
	}
}

func TestAnInputSchemaThatNarrowsIsABreak(t *testing.T) {
	parse := func(s string) map[string]any {
		var m map[string]any
		if err := json.Unmarshal([]byte(s), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	// A type that holds itself, as a nested group does: compared once, not forever.
	old := `{"type":"object","properties":{"version":{"const":1},"slug":{"type":"string"},
	  "node":{"$ref":"#/$defs/Node"}},"additionalProperties":false,
	  "$defs":{"Node":{"type":"object","properties":{"name":{"type":"string"},"child":{"$ref":"#/$defs/Node"}}}}}`
	cases := []struct{ from, to, want string }{
		{`"slug":{"type":"string"}`, `"slug":{"type":"string","pattern":"^[a-z]+$"}`, "the input: the document's slug now accepts only values matching ^[a-z]+$"},
		{`"version":{"const":1}`, `"version":{"const":2}`, "the input: the document's version no longer accepts 1"},
		{`"name":{"type":"string"},`, ``, "the input: the document's node no longer accepts the field name"},
		{`"child":{"$ref":"#/$defs/Node"}`, `"child":{"type":"string"}`, "the input: the document's node's child no longer accepts object"},
		{`"slug":{"type":"string"}`, `"slug":{"type":"string"},"name":{"type":"string"}`, ""},
	}
	for _, tc := range cases {
		got := CompareInput(parse(old), parse(strings.Replace(old, tc.from, tc.to, 1)))
		if tc.want == "" {
			if len(got) != 0 {
				t.Errorf("%q → %q was called breaking: %q", tc.from, tc.to, got)
			}
			continue
		}
		if !containsLine(got, tc.want) {
			t.Errorf("%q → %q: want %q among %q", tc.from, tc.to, tc.want, got)
		}
	}
}

// dig walks nested objects by key; a missing step gives an empty object.
func dig(m map[string]any, path ...string) map[string]any {
	for _, k := range path {
		m = obj(m[k])
	}
	return m
}

func containsLine(lines []string, want string) bool {
	for _, l := range lines {
		if l == want {
			return true
		}
	}
	return false
}

func TestTheExitStatusSaysWhatHappened(t *testing.T) {
	dir := t.TempDir()
	write := func(name, op string) string {
		p := filepath.Join(dir, name)
		b, _ := json.Marshal(doc(t, op))
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	old := write("old.json", base)
	same := write("same.json", base)
	broken := write("broken.json", strings.Replace(base, `"count":{"type":"integer"},`, ``, 1))
	var out, errOut bytes.Buffer
	if code := run([]string{"-base", old, "-head", same}, &out, &errOut); code != 0 {
		t.Fatalf("same document: exit %d, %s%s", code, out.String(), errOut.String())
	}
	out.Reset()
	if code := run([]string{"-base", old, "-head", broken}, &out, &errOut); code != 1 || !strings.Contains(out.String(), "no longer has the field count") {
		t.Fatalf("broken document: exit %d, %s", code, out.String())
	}
	if code := run([]string{"-base", old}, &out, &errOut); code != 2 {
		t.Fatalf("a missing flag: exit %d", code)
	}
	if code := run([]string{"-base", filepath.Join(dir, "absent.json"), "-head", same}, &out, &errOut); code != 2 {
		t.Fatalf("an absent file: exit %d", code)
	}
}
