// Command apicompat compares two versions of the Admin API's OpenAPI document and
// prints every change that would break a client written against the older one.
//
//	apicompat -base old.json -head new.json
//	apicompat -input -base old.schema.json -head new.schema.json
//
// With -input the two documents are JSON Schemas of something Signari reads, such as
// config.schema.json, and a break is anything the older one accepted that the newer one
// refuses.
//
// Exit status 0 means nothing breaks, 1 means something does (each change on its own
// line), and 2 means a document could not be read.
//
// A request is broken when the server stops accepting something it accepted: an
// operation, a parameter, a field, a type, a format or a value. A response is broken
// when the server stops promising something it promised: an answer code, a field, a
// required field, a type or a format. Adding is never a break, except adding a
// requirement: a parameter, a field, a body or a scope a client must now send.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("apicompat", flag.ContinueOnError)
	fs.SetOutput(stderr)
	base := fs.String("base", "", "the older document, as the last release shipped it")
	head := fs.String("head", "", "the newer document")
	input := fs.Bool("input", false, "the documents are JSON Schemas of an input, not OpenAPI documents")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *base == "" || *head == "" || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: apicompat [-input] -base old.json -head new.json")
		return 2
	}
	oldDoc, err := load(*base, !*input)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	newDoc, err := load(*head, !*input)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	var breaks []string
	if *input {
		breaks = CompareInput(oldDoc, newDoc)
		for _, b := range breaks {
			fmt.Fprintln(stdout, b)
		}
		fmt.Fprintf(stdout, "input schema compared, %d breaking changes\n", len(breaks))
	} else {
		var compared int
		breaks, compared = Compare(oldDoc, newDoc)
		for _, b := range breaks {
			fmt.Fprintln(stdout, b)
		}
		fmt.Fprintf(stdout, "%d operations compared, %d breaking changes\n", compared, len(breaks))
	}
	if len(breaks) > 0 {
		return 1
	}
	return 0
}

func load(path string, openAPI bool) (map[string]any, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if _, ok := doc["paths"].(map[string]any); openAPI && !ok {
		return nil, fmt.Errorf("%s: no paths object", path)
	}
	if _, ok := doc["type"]; !openAPI && !ok {
		return nil, fmt.Errorf("%s: no type at the top, so not a schema", path)
	}
	return doc, nil
}

// CompareInput returns every way newSchema refuses something oldSchema accepted, sorted.
func CompareInput(oldSchema, newSchema map[string]any) []string {
	c := &checker{oldDoc: oldSchema, newDoc: newSchema, op: "the input"}
	c.schema("the document", oldSchema, newSchema, request)
	sort.Strings(c.breaks)
	return c.breaks
}

var methods = []string{"get", "put", "post", "patch", "delete", "head", "options", "trace"}

// Compare returns every breaking change from oldDoc to newDoc, sorted, and the number of
// operations the older document has.
func Compare(oldDoc, newDoc map[string]any) ([]string, int) {
	c := &checker{oldDoc: oldDoc, newDoc: newDoc}
	oldPaths := obj(oldDoc["paths"])
	newPaths := obj(newDoc["paths"])
	compared := 0
	for _, path := range keys(oldPaths) {
		oldItem := obj(oldPaths[path])
		newItem := obj(newPaths[path])
		for _, m := range methods {
			oldOp, ok := oldItem[m].(map[string]any)
			if !ok {
				continue
			}
			compared++
			c.op = strings.ToUpper(m) + " " + path
			newOp, ok := newItem[m].(map[string]any)
			if !ok {
				c.add("the operation is gone")
				continue
			}
			c.operation(oldItem, newItem, oldOp, newOp)
		}
	}
	sort.Strings(c.breaks)
	return c.breaks, compared
}

type checker struct {
	oldDoc, newDoc map[string]any
	op             string
	breaks         []string
	// seen holds the pairs of references already compared, so a type that contains
	// itself is compared once instead of forever.
	seen map[string]bool
}

func (c *checker) add(format string, a ...any) {
	c.breaks = append(c.breaks, c.op+": "+fmt.Sprintf(format, a...))
}

type direction int

const (
	request direction = iota
	response
)

func (c *checker) operation(oldItem, newItem, oldOp, newOp map[string]any) {
	c.security(oldOp, newOp)
	c.parameters(params(oldItem, oldOp), params(newItem, newOp))
	c.requestBody(obj(oldOp["requestBody"]), obj(newOp["requestBody"]))
	c.responses(obj(oldOp["responses"]), obj(newOp["responses"]))
}

// security: a token that was enough must stay enough.
func (c *checker) security(oldOp, newOp map[string]any) {
	oldReq := requirements(oldOp["security"])
	newReq := requirements(newOp["security"])
	for scheme, newScopes := range newReq {
		oldScopes, ok := oldReq[scheme]
		if !ok {
			c.add("now requires authentication by %s", scheme)
			continue
		}
		for _, s := range newScopes {
			if !contains(oldScopes, s) {
				c.add("now requires the scope %s", s)
			}
		}
	}
	oldPriv, _ := oldOp["x-privileged-scope"].(string)
	newPriv, _ := newOp["x-privileged-scope"].(string)
	if newPriv != "" && newPriv != oldPriv {
		c.add("now requires the privileged scope %s", newPriv)
	}
}

func requirements(v any) map[string][]string {
	out := map[string][]string{}
	for _, r := range arr(v) {
		for scheme, scopes := range obj(r) {
			for _, s := range arr(scopes) {
				if str, ok := s.(string); ok {
					out[scheme] = append(out[scheme], str)
				}
			}
			if _, ok := out[scheme]; !ok {
				out[scheme] = []string{}
			}
		}
	}
	return out
}

type param struct {
	required bool
	schema   map[string]any
}

// params gathers the path item's parameters and the operation's, the operation's
// winning, keyed by location and name (header names compared without case).
func params(item, op map[string]any) map[string]param {
	out := map[string]param{}
	for _, list := range []any{item["parameters"], op["parameters"]} {
		for _, p := range arr(list) {
			pm := obj(p)
			in, _ := pm["in"].(string)
			name, _ := pm["name"].(string)
			if in == "header" {
				name = strings.ToLower(name)
			}
			req, _ := pm["required"].(bool)
			out[in+" parameter "+name] = param{required: req || in == "path", schema: obj(pm["schema"])}
		}
	}
	return out
}

func (c *checker) parameters(oldP, newP map[string]param) {
	for _, k := range keys(oldP) {
		np, ok := newP[k]
		if !ok {
			c.add("no longer takes the %s", k)
			continue
		}
		if np.required && !oldP[k].required {
			c.add("now requires the %s", k)
		}
		c.schema("the "+k, oldP[k].schema, np.schema, request)
	}
	for _, k := range keys(newP) {
		if _, ok := oldP[k]; !ok && newP[k].required {
			c.add("now requires the %s", k)
		}
	}
}

func (c *checker) requestBody(oldB, newB map[string]any) {
	newRequired, _ := newB["required"].(bool)
	oldRequired, _ := oldB["required"].(bool)
	if len(oldB) == 0 {
		if len(newB) > 0 && newRequired {
			c.add("now requires a body")
		}
		return
	}
	if len(newB) == 0 {
		c.add("no longer takes a body")
		return
	}
	if newRequired && !oldRequired {
		c.add("now requires a body")
	}
	oldContent, newContent := obj(oldB["content"]), obj(newB["content"])
	for _, mt := range keys(oldContent) {
		nc, ok := newContent[mt]
		if !ok {
			c.add("no longer takes a %s body", mt)
			continue
		}
		c.schema("the body", obj(obj(oldContent[mt])["schema"]), obj(obj(nc)["schema"]), request)
	}
}

func (c *checker) responses(oldR, newR map[string]any) {
	for _, code := range keys(oldR) {
		nr, ok := newR[code]
		if !ok {
			if strings.HasPrefix(code, "2") {
				c.add("no longer answers %s", code)
			}
			continue
		}
		oldContent, newContent := obj(obj(oldR[code])["content"]), obj(obj(nr)["content"])
		for _, mt := range keys(oldContent) {
			nc, ok := newContent[mt]
			if !ok {
				c.add("its %s answer is no longer %s", code, mt)
				continue
			}
			c.schema("the "+code+" answer", obj(obj(oldContent[mt])["schema"]), obj(obj(nc)["schema"]), response)
		}
	}
}

// schema compares one schema with its successor. In a request the new one must accept
// everything the old one accepted; in a response it must promise everything the old
// one promised.
func (c *checker) schema(where string, oldS, newS map[string]any, d direction) {
	oldRef, _ := oldS["$ref"].(string)
	newRef, _ := newS["$ref"].(string)
	if oldRef != "" && newRef != "" {
		key := fmt.Sprintf("%d %s %s", d, oldRef, newRef)
		if c.seen[key] {
			return
		}
		if c.seen == nil {
			c.seen = map[string]bool{}
		}
		c.seen[key] = true
	}
	oldS = c.resolve(oldS, c.oldDoc)
	newS = c.resolve(newS, c.newDoc)

	oldT, newT := types(oldS), types(newS)
	switch d {
	case request:
		if oldT == nil && newT != nil {
			c.add("%s now accepts only %s", where, strings.Join(newT, " or "))
		} else if oldT != nil && newT != nil {
			for _, t := range oldT {
				if !contains(newT, t) {
					c.add("%s no longer accepts %s", where, t)
				}
			}
		}
	case response:
		if oldT != nil && newT == nil {
			c.add("%s no longer declares its type", where)
		} else if oldT != nil && newT != nil {
			for _, t := range newT {
				if !contains(oldT, t) {
					c.add("%s may now be %s", where, t)
				}
			}
		}
	}

	oldF, _ := oldS["format"].(string)
	newF, _ := newS["format"].(string)
	switch {
	case d == request && newF != "" && newF != oldF:
		c.add("%s now accepts only the format %s", where, newF)
	case d == response && oldF != "" && newF != oldF:
		c.add("%s is no longer always the format %s", where, oldF)
	}

	oldP, _ := oldS["pattern"].(string)
	newP, _ := newS["pattern"].(string)
	switch {
	case d == request && newP != "" && newP != oldP:
		c.add("%s now accepts only values matching %s", where, newP)
	case d == response && oldP != "" && newP != oldP:
		c.add("%s no longer always matches %s", where, oldP)
	}

	oldE, oldHasE := enum(oldS)
	newE, newHasE := enum(newS)
	switch {
	case d == request && newHasE && !oldHasE:
		c.add("%s now accepts only %s", where, strings.Join(newE, ", "))
	case d == request && newHasE:
		for _, v := range oldE {
			if !contains(newE, v) {
				c.add("%s no longer accepts %s", where, v)
			}
		}
	case d == response && oldHasE && !newHasE:
		c.add("%s is no longer one of %s", where, strings.Join(oldE, ", "))
	case d == response && oldHasE:
		for _, v := range newE {
			if !contains(oldE, v) {
				c.add("%s may now be %s", where, v)
			}
		}
	}

	oldProps, newProps := obj(oldS["properties"]), obj(newS["properties"])
	for _, p := range keys(oldProps) {
		np, ok := newProps[p]
		if !ok {
			if d == request {
				c.add("%s no longer accepts the field %s", where, p)
			} else {
				c.add("%s no longer has the field %s", where, p)
			}
			continue
		}
		c.schema(where+"'s "+p, obj(oldProps[p]), obj(np), d)
	}
	oldReq, newReq := strs(oldS["required"]), strs(newS["required"])
	if d == request {
		for _, r := range newReq {
			if !contains(oldReq, r) {
				c.add("%s now requires the field %s", where, r)
			}
		}
	} else {
		for _, r := range oldReq {
			if !contains(newReq, r) {
				c.add("%s may now leave out the field %s", where, r)
			}
		}
	}
	oldAP, newAP := oldS["additionalProperties"], newS["additionalProperties"]
	if d == request && oldAP != false && newAP == false && (len(oldProps) > 0 || contains(oldT, "object")) {
		c.add("%s now refuses fields it does not name", where)
	}
	if oa, ok := oldAP.(map[string]any); ok {
		if na, ok := newAP.(map[string]any); ok {
			c.schema(where+"'s values", oa, na, d)
		}
	}

	if oi, ok := oldS["items"].(map[string]any); ok {
		if ni, ok := newS["items"].(map[string]any); ok {
			c.schema(where+"'s items", oi, ni, d)
		}
	}
}

// resolve follows a local $ref ("#/components/schemas/Name") in the schema's own document.
func (c *checker) resolve(s map[string]any, doc map[string]any) map[string]any {
	for i := 0; i < 16; i++ {
		ref, ok := s["$ref"].(string)
		if !ok {
			return s
		}
		var cur any = doc
		for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
			cur = obj(cur)[part]
		}
		s = obj(cur)
	}
	return s
}

// types is the schema's type as a sorted list, nil when it names none (any value).
func types(s map[string]any) []string {
	switch t := s["type"].(type) {
	case string:
		return []string{t}
	case []any:
		out := strs(t)
		sort.Strings(out)
		return out
	}
	return nil
}

// enum is the values the schema allows, as JSON, when it lists them; a const is a list of one.
func enum(s map[string]any) ([]string, bool) {
	vals, ok := s["enum"].([]any)
	if c, isConst := s["const"]; isConst {
		vals, ok = []any{c}, true
	}
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		b, _ := json.Marshal(v)
		out = append(out, string(b))
	}
	sort.Strings(out)
	return out, true
}

func obj(v any) map[string]any {
	m, _ := v.(map[string]any)
	if m == nil {
		return map[string]any{}
	}
	return m
}

func arr(v any) []any {
	a, _ := v.([]any)
	return a
}

func strs(v any) []string {
	var out []string
	for _, x := range arr(v) {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
