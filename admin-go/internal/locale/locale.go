// Package locale picks the operator's language and translates the console's strings.
//
// A language is offered when lang/ holds its file; English always is. The operator's
// browser decides, through Accept-Language, as admin/app/Http/Middleware/NegotiateLocale.php
// does: a region subtag resolves to its base language, so ar-EG gets Arabic.
//
// A string with no translation is an error, never the English shown in its place: an
// Arabic page that switches to English halfway through is a page nobody tested. The
// views test renders every view in every language, so a missing string fails there.
package locale

import (
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"

	"go.laravel.com/web"

	"signari.dev/console/lang"
)

// English is the language the console's strings are written in.
const English = "en"

// Catalogue maps each English string to its translation in one language.
type Catalogue map[string]string

var catalogues = mustLoad(lang.Files)

func mustLoad(files fs.FS) map[string]Catalogue {
	all, err := Load(files)
	if err != nil {
		panic(err)
	}
	return all
}

// Load reads every <language>.json in files, and every <language>.<part>.json into the
// same language. ar.json is the PHP console's own file, kept byte for byte; ar.kit.json
// holds what Filament used to translate for it, such as "Search" and "Sign out". A string
// two files of one language both translate is an error, so neither silently wins.
//
// ar.kit.json takes Filament's own Arabic where Filament had the string (logout, login,
// search, filters, pagination, yes and no, the dashboard's "Console", the actions column,
// and the modal's question, Cancel, Confirm and Submit, in
// admin/vendor/filament/*/resources/lang/ar). The rest of it was written for this console
// and wants a native speaker's review: "Sign-in through Signari is not set up for this
// console.", "Skip to content", the five error-page titles, the column toggles, what the
// console says when the engine does not make a write (internal/engine's messages, which
// the PHP console shows in English only, and kit.MsgGone), and the required, email and
// length messages (kit.MsgRequired, kit.MsgEmail, kit.MsgMax), which the PHP console has no
// Arabic for.
func Load(files fs.FS) (map[string]Catalogue, error) {
	names, err := fs.Glob(files, "*.json")
	if err != nil {
		return nil, err
	}
	all := map[string]Catalogue{}
	from := map[string]string{}
	for _, name := range names {
		data, err := fs.ReadFile(files, name)
		if err != nil {
			return nil, err
		}
		var c Catalogue
		if err := json.Unmarshal(data, &c); err != nil {
			return nil, fmt.Errorf("locale: %s: %w", name, err)
		}
		language, _, _ := strings.Cut(strings.TrimSuffix(path.Base(name), ".json"), ".")
		if all[language] == nil {
			all[language] = Catalogue{}
		}
		for key, value := range c {
			if strings.TrimSpace(value) == "" {
				return nil, fmt.Errorf("locale: %s translates %q as nothing", name, key)
			}
			if other, ok := from[language+"\x00"+key]; ok {
				return nil, fmt.Errorf("locale: %s and %s both translate %q", other, name, key)
			}
			from[language+"\x00"+key] = name
			all[language][key] = value
		}
	}

	return all, nil
}

// Message is key in ctx's language with each :name in it replaced, for what a handler
// says, such as a flashed error. A key with no translation reads in English rather than
// failing the request; TestEveryMessageIsTranslated keeps that from happening.
func Message(ctx context.Context, key string, replace map[string]string) string {
	text, err := Translate(From(ctx), key)
	if err != nil {
		text = key
	}
	for name, value := range replace {
		text = strings.ReplaceAll(text, ":"+name, value)
	}
	return text
}

// Naming is key in language as HTML, with each :name in it standing for value, escaped and
// set apart in <bdi>, so a name in another script keeps its own order inside the sentence:
// "Disable :client" names a client whose id is Latin in an Arabic heading.
func Naming(language, key, name, value string) (template.HTML, error) {
	text, err := Translate(language, key)
	if err != nil {
		return "", err
	}
	text = template.HTMLEscapeString(text)
	if name != "" {
		text = strings.ReplaceAll(text, ":"+name, "<bdi>"+template.HTMLEscapeString(value)+"</bdi>")
	}
	return template.HTML(text), nil
}

// Languages are the languages offered, English first.
func Languages() []string {
	out := []string{English}
	for language := range catalogues {
		out = append(out, language)
	}
	sort.Strings(out[1:])

	return out
}

// Translate is key in language, or an error when language has no translation of it.
func Translate(language, key string) (string, error) {
	if language == English {
		return key, nil
	}
	c, ok := catalogues[language]
	if !ok {
		return "", fmt.Errorf("locale: no %s catalogue", language)
	}
	value, ok := c[key]
	if !ok {
		return "", fmt.Errorf("locale: %q has no %s translation", key, language)
	}

	return value, nil
}

// Choice is key in language for count: the text holds a form for each count, separated by
// |, as Laravel's trans_choice reads them (Illuminate\Translation\MessageSelector). A form
// may open with the counts it is for, {n} or [a,b] (either bracket, * for no bound); the
// first form whose counts hold count is it. When none does, the language's plural rule
// picks a form by its place, and the first form stands in for a place there is no form
// for. :count in the form is count.
func Choice(language, key string, count int64) (string, error) {
	text, err := Translate(language, key)
	if err != nil {
		return "", err
	}
	forms := strings.Split(text, "|")
	n := strconv.FormatInt(count, 10)
	for _, form := range forms {
		if counts, rest, ok := explicit(form); ok && counts(count) {
			return strings.ReplaceAll(strings.TrimSpace(rest), ":count", n), nil
		}
	}
	i := plural(language, count)
	if i >= len(forms) {
		i = 0
	}
	_, rest, ok := explicit(forms[i])
	if !ok {
		rest = forms[i]
	}
	return strings.ReplaceAll(strings.TrimSpace(rest), ":count", n), nil
}

// explicit reads the counts a form opens with, {n} or [a,b] in either bracket, and the
// rest of the form.
func explicit(form string) (holds func(int64) bool, rest string, ok bool) {
	form = strings.TrimSpace(form)
	if !strings.HasPrefix(form, "{") && !strings.HasPrefix(form, "[") {
		return nil, form, false
	}
	end := strings.IndexAny(form, "}]")
	if end < 0 || strings.ContainsAny(form[1:end], "{[") {
		return nil, form, false
	}
	bound := func(s string) (int64, bool, error) {
		if s = strings.TrimSpace(s); s == "*" {
			return 0, false, nil
		}
		v, err := strconv.ParseInt(s, 10, 64)
		return v, true, err
	}
	low, high, isRange := strings.Cut(form[1:end], ",")
	if !isRange {
		v, err := strconv.ParseInt(strings.TrimSpace(low), 10, 64)
		if err != nil {
			return nil, form, false
		}
		return func(c int64) bool { return c == v }, form[end+1:], true
	}
	lo, hasLo, err1 := bound(low)
	hi, hasHi, err2 := bound(high)
	if err1 != nil || err2 != nil {
		return nil, form, false
	}
	return func(c int64) bool { return (!hasLo || c >= lo) && (!hasHi || c <= hi) }, form[end+1:], true
}

// plural is which form a count takes in language, by Laravel's rules: Arabic has six,
// English and the rest it knows two.
func plural(language string, count int64) int {
	if language == "ar" {
		switch m := count % 100; {
		case count == 0:
			return 0
		case count == 1:
			return 1
		case count == 2:
			return 2
		case m >= 3 && m <= 10:
			return 3
		case m >= 11 && m <= 99:
			return 4
		}
		return 5
	}
	if count == 1 {
		return 0
	}
	return 1
}

// Direction is "rtl" for a language written right to left, and "ltr" otherwise.
func Direction(language string) string {
	switch language {
	case "ar", "fa", "he", "ur":
		return "rtl"
	}
	return "ltr"
}

// Negotiate is the offered language the Accept-Language header prefers most, or English.
func Negotiate(acceptLanguage string) string {
	type choice struct {
		tag string
		q   float64
		at  int
	}
	var choices []choice
	for i, part := range strings.Split(acceptLanguage, ",") {
		fields := strings.Split(strings.TrimSpace(part), ";")
		tag := strings.ToLower(strings.TrimSpace(fields[0]))
		if tag == "" {
			continue
		}
		q := 1.0
		for _, f := range fields[1:] {
			if v, ok := strings.CutPrefix(strings.TrimSpace(f), "q="); ok {
				if parsed, err := strconv.ParseFloat(v, 64); err == nil {
					q = parsed
				}
			}
		}
		if q > 0 {
			choices = append(choices, choice{tag, q, i})
		}
	}
	sort.SliceStable(choices, func(a, b int) bool { return choices[a].q > choices[b].q })
	for _, c := range choices {
		base, _, _ := strings.Cut(c.tag, "-")
		for _, candidate := range []string{c.tag, base} {
			if candidate == English {
				return English
			}
			if _, ok := catalogues[candidate]; ok {
				return candidate
			}
		}
	}

	return English
}

type key struct{}

// Middleware puts the request's language in its context, where the views read it.
type Middleware struct{}

// Handle negotiates the language and passes the request on.
func (Middleware) Handle(r *web.Request, next web.Next) *web.Response {
	language := Negotiate(r.Header.Get("Accept-Language"))

	return next(r.WithContext(context.WithValue(r.Context(), key{}, language))).
		WithHeader("Content-Language", language).
		WithHeader("Vary", "Accept-Language")
}

// From is the language ctx carries, or English.
func From(ctx context.Context) string {
	if language, ok := ctx.Value(key{}).(string); ok {
		return language
	}
	return English
}

// Funcs are the views' functions: T translates a string into the request's language, Tr
// one in which :name stands for value, locale names the language and dir its direction,
// for <html lang dir>.
func Funcs(ctx context.Context) template.FuncMap {
	return template.FuncMap{
		"T":      func(key string) (string, error) { return Translate(From(ctx), key) },
		"Tr":     func(key, name, value string) (template.HTML, error) { return Naming(From(ctx), key, name, value) },
		"choice": func(key string, count int64) (string, error) { return Choice(From(ctx), key, count) },
		"locale": func() string { return From(ctx) },
		"dir":    func() string { return Direction(From(ctx)) },
	}
}
