package tests

// What the browser is asked to load and run, on pages as they are served: the twin of
// admin/tests/Feature/NoThirdPartyAssetsTest.php, and the rendered half of the views test
// in internal/headers, which reads the templates. A template can be clean and its page not:
// a value put into an attribute, or a partial that renders only for one role.

import (
	"net/url"
	"regexp"
	"strings"
	"testing"

	"signari.dev/console/handlers/lists"
	"signari.dev/console/handlers/pages"
	"signari.dev/console/handlers/users"
	"signari.dev/console/internal/spiketest"
)

// fetched finds what makes the browser fetch something: a script's or image's src, a
// link's href, a CSS @import or url(), with the value in double quotes, single quotes or
// none. A page may show an absolute URL as text; that is content, and not looked at.
var fetched = regexp.MustCompile(`(?i)(?:<script[^>]*\ssrc|<link[^>]*\shref|<img[^>]*\ssrc|<source[^>]*\ssrcset|<iframe[^>]*\ssrc)\s*=\s*["']?([^"'\s>]+)|@import\s+(?:url\(\s*)?["']?([^"'\s;)]+)|url\(\s*["']?([^"')\s]+)`)

// foreign is what of html would be fetched from an origin other than the console's own: an
// absolute URL to any host, or one that names only the scheme's //.
func foreign(html string) []string {
	var out []string
	for _, m := range fetched.FindAllStringSubmatch(html, -1) {
		target := m[1] + m[2] + m[3]
		if strings.HasPrefix(target, "data:") {
			continue
		}
		if u, err := url.Parse(target); err != nil || u.Host != "" || u.Scheme != "" || strings.HasPrefix(target, "//") {
			out = append(out, target)
		}
	}
	return out
}

// What a policy with no 'unsafe-inline' and no nonce blocks, as it was rendered.
var inline = map[string]*regexp.Regexp{
	"an inline script":  regexp.MustCompile(`(?is)<script\b[^>]*>\s*[^<\s]`),
	"a style element":   regexp.MustCompile(`(?i)<style\b`),
	"a style attribute": regexp.MustCompile(`(?i)<[a-z][^>]*\sstyle\s*=`),
	"an event handler":  regexp.MustCompile(`(?i)<[a-z][^>]*\son[a-z]+\s*=`),
	"a javascript: URL": regexp.MustCompile(`(?i)(href|src|action|formaction)\s*=\s*["']?\s*javascript:`),
}

// The guard itself: each pattern finds what it is for, so a scan that finds nothing means
// the page has none, not that the pattern never matches.
func TestTheScanFindsWhatItLooksFor(t *testing.T) {
	for html, want := range map[string]int{
		`<script src="https://cdn.example/x.js"></script>`:                      1,
		`<link rel=stylesheet href=//fonts.example/css>`:                        1,
		`<img src='http://avatars.example/a.png'>`:                              1,
		`<style>@import "https://x.example/a.css";</style>`:                     1,
		`<div class="x" data-u="https://example.test">https://x.test</div>`:     0,
		`.a { background: url( 'https://x.example/b.png' ) }`:                   1,
		`.a { src: url("fonts/f.woff2") } <img src="data:image/png;base64,AA">`: 0,
		`<link href="/assets/console.css?v=1" rel="stylesheet">`:                0,
	} {
		if got := len(foreign(html)); got != want {
			t.Errorf("foreign(%s) found %d, want %d", html, got, want)
		}
	}
	for name, re := range inline {
		for _, html := range map[string][]string{
			"an inline script":  {`<script>alert(1)</script>`},
			"a style element":   {`<style>p{}</style>`},
			"a style attribute": {`<p style="color:red">`},
			"an event handler":  {`<button type=button onclick='x()'>`},
			"a javascript: URL": {`<a href="javascript:void(0)">`},
		}[name] {
			if !re.MatchString(html) {
				t.Errorf("%s is not found in %s", name, html)
			}
		}
	}
}

func TestNoPageLoadsAnythingFromAnotherOriginOrRunsInline(t *testing.T) {
	m := spiketest.Maintenance(t)
	org := spiketest.PlantOrganisation(t, m)
	person, _ := spiketest.PlantPerson(t, m, org, "active")
	spiketest.PlantSession(t, m, org, person, "", "pwd")
	spiketest.PlantGroup(t, m, org, person)
	spiketest.PlantClient(t, m, org, spiketest.Client{Name: "Egress", RedirectURIs: []string{"https://app.example.test/cb"}})
	// A row on every screen, so each row's cells and actions render too.
	suffix := spiketest.NewID()[:8]
	spiketest.PlantConfiguration(t, m, org, suffix)
	spiketest.PlantAuthorization(t, m, org, suffix)
	spiketest.PlantConnections(t, m, org, suffix)
	engine := spiketest.NewEngine(t)
	client := console(t, engine, nil)

	scan := func(path string, html string) {
		t.Helper()
		if hosts := foreign(html); len(hosts) != 0 {
			t.Errorf("%s fetches from another origin: %v", path, hosts)
		}
		for name, re := range inline {
			if found := re.FindString(html); found != "" {
				t.Errorf("%s has %s, which the policy blocks: %s", path, name, found)
			}
		}
	}

	// The guest's pages: the front door is the sign-in page, the one page served to
	// somebody not yet signed in.
	for _, path := range []string{"/", "/sign-in", "/no-such-page"} {
		scan(path, client.Get(path).Body)
	}

	// Signed in with every role, reads and writes, so every partial a role adds renders.
	op := admit(engine, org, lists.ConfigRead, lists.AuditRead, users.Scope, lists.UsersWrite, lists.TokensRead,
		lists.RelationsRead, lists.GroupsRead, lists.GroupsWrite, lists.ClientsRead, lists.ClientsWrite,
		lists.OrganizationsWrite)
	signIn(t, client, engine, op.ID).AssertOK()
	paths := []string{"/", "/users", "/" + pages.BrandKey, "/" + pages.JourneysKey, "/no-such-page"}
	for _, screen := range lists.All {
		paths = append(paths, screen.Path(), screen.Path()+"?columns=all")
	}
	for _, path := range paths {
		res := client.Get(path)
		if path != "/no-such-page" {
			res.AssertOK()
		}
		scan(path, res.Body)
	}

	// The stylesheet's own fetches, and the fonts it names, served from here.
	css := client.Get("/assets/console.css").AssertOK()
	scan("/assets/console.css", css.Body)
	fonts := regexp.MustCompile(`url\("(fonts/[^"]+)"\)`).FindAllStringSubmatch(css.Body, -1)
	if len(fonts) == 0 {
		t.Fatal("the stylesheet names no font, so this checked nothing of them")
	}
	for _, font := range fonts {
		res := client.Get("/assets/" + font[1]).AssertOK()
		if len(res.Body) < 1000 {
			t.Errorf("/assets/%s is %d bytes: not the font", font[1], len(res.Body))
		}
	}
	client.Get("/assets/fonts/LICENSE-instrument-sans.txt").AssertOK().AssertSee("SIL OPEN FONT LICENSE")
}
