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
// search, filters, pagination, yes and no, the dashboard's "Console", in
// admin/vendor/filament/*/resources/lang/ar). The rest of it was written for this console
// and wants a native speaker's review: "Sign-in through Signari is not set up for this
// console.", "Skip to content", and the five error-page titles.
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

// Funcs are the views' functions: T translates a string into the request's language,
// locale names the language and dir its direction, for <html lang dir>.
func Funcs(ctx context.Context) template.FuncMap {
	return template.FuncMap{
		"T":      func(key string) (string, error) { return Translate(From(ctx), key) },
		"locale": func() string { return From(ctx) },
		"dir":    func() string { return Direction(From(ctx)) },
	}
}
