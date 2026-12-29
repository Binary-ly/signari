package docsync

import (
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The running checks use fixed local inputs. Compare parsed YAML so an
// indentation change that moves a setting to another scope also fails.
func TestForwardAuthRelayRecipes(t *testing.T) {
	root := repoRoot(t)
	page := readRaw(t, filepath.Join(root, "docs/forward-auth.md"))
	for _, recipe := range []struct{ section, kind, file string }{
		{"Traefik", "yaml", "traefik.yaml"},
		{"Caddy", "caddyfile", "Caddyfile"},
		{"Envoy", "yaml", "envoy.yaml"},
	} {
		example := proxyExample(t, page, recipe.section, recipe.kind)
		fixed := readRaw(t, filepath.Join(root, "engine/internal/httpapi/testdata", recipe.file))
		parse := func(s string) any {
			if recipe.kind == "yaml" {
				var value any
				if err := yaml.Unmarshal([]byte(s), &value); err != nil {
					t.Fatal(err)
				}
				return value
			}
			var lines []string
			for _, line := range strings.Split(s, "\n") {
				line = strings.TrimSpace(line)
				if line != "" && !strings.HasPrefix(line, "#") {
					lines = append(lines, line)
				}
			}
			return lines
		}
		if !reflect.DeepEqual(parse(example), parse(fixed)) {
			t.Errorf("%s example differs from %s used by TestForwardAuthRelays", recipe.section, recipe.file)
		}
	}
}

func proxyExample(t *testing.T, page, header, language string) string {
	t.Helper()
	_, after, found := strings.Cut(page, "### "+header+"\n")
	section, _, _ := strings.Cut(after, "\n##")
	_, block, ok := strings.Cut(section, "```"+language+"\n")
	text, _, closed := strings.Cut(block, "\n```")
	if !found || !ok || !closed {
		t.Fatalf("missing %s example", header)
	}
	return text
}

// A list of headers to copy from Signari does not remove arbitrary fields
// in the original request. Include the optional fields even when empty.
func TestForwardAuthIdentityHeaders(t *testing.T) {
	page := readRaw(t, filepath.Join(repoRoot(t), "docs/forward-auth.md"))
	want := []string{"x-forwarded-email", "x-forwarded-groups", "x-forwarded-jwt", "x-forwarded-sub", "x-forwarded-user"}
	check := func(proxy string, fields []string) {
		t.Helper()
		for i := range fields {
			fields[i] = strings.ToLower(fields[i])
		}
		slices.Sort(fields)
		if !slices.Equal(fields, want) {
			t.Errorf("%s copies %v, want all five identity headers", proxy, fields)
		}
	}
	// Follow the actual YAML keys, so an example in a comment or a
	// different part of the config cannot satisfy the check.
	extract := func(header, language string) string { return proxyExample(t, page, header, language) }
	var traefik struct {
		HTTP struct {
			Middlewares map[string]struct {
				Auth struct {
					Fields []string `yaml:"authResponseHeaders"`
				} `yaml:"forwardAuth"`
			}
		}
	}
	if err := yaml.Unmarshal([]byte(extract("Traefik", "yaml")), &traefik); err != nil {
		t.Fatal(err)
	}
	check("Traefik", traefik.HTTP.Middlewares["signari"].Auth.Fields)
	caddy := regexp.MustCompile(`(?m)^[ \t]*copy_headers[ \t]+([^#\n]+)`).FindAllStringSubmatch(extract("Caddy", "caddyfile"), -1)
	if len(caddy) != 1 {
		t.Fatal("expected one copy_headers directive")
	}
	check("Caddy", strings.Fields(caddy[0][1]))
	var envoy []struct {
		Config struct {
			Filters []struct {
				Name   string
				Config struct {
					Service struct {
						Response struct {
							Allowed struct {
								Patterns []struct{ Exact string }
							} `yaml:"allowed_upstream_headers"`
						} `yaml:"authorization_response"`
					} `yaml:"http_service"`
				} `yaml:"typed_config"`
			} `yaml:"http_filters"`
		} `yaml:"typed_config"`
	}
	if err := yaml.Unmarshal([]byte(extract("Envoy", "yaml")), &envoy); err != nil {
		t.Fatal(err)
	}
	var copied []string
	for _, listener := range envoy {
		for _, filter := range listener.Config.Filters {
			if filter.Name == "envoy.filters.http.ext_authz" {
				for _, p := range filter.Config.Service.Response.Allowed.Patterns {
					copied = append(copied, p.Exact)
				}
			}
		}
	}
	check("Envoy", copied)
}
