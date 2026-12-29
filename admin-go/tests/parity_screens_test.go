//go:build parity

package tests

// Phase 5's second exit check: both consoles against one database, every screen's rows
// compared. The PHP console runs under `php -S` from PARITY_PHP_DIR, its vendor/ installed;
// this console runs in the test, as every other test runs it. Both sign the same operator
// in at the same fake engine, which holds every read scope in one organisation; a second
// organisation's rows are planted too, and neither console may show them.
//
// For each screen in the PHP console's menu, paired with this console's by its label, the
// rows are read from every page of both, as a browser shows them, and compared cell by
// cell under each column both show: the default order, a search, each column both sort by
// in both directions, and each filter option. Rows that share the value a list is ordered
// by may come in either order, so the rows are matched within each run of this console's
// order, and the runs, and so the order, must agree.
//
// What is normalised is counted in the report, never hidden: Filament's dates written as
// this console writes them, a relative time held to the absolute one it rounds at the
// moment its page was read, an empty cell against a dash, an icon read by its shape (its
// screen-reader text is the column's tooltip when it has one), three dots against an
// ellipsis, an interval to the second, and the deliberate differences the README lists.
// A column only this console shows must be one the PHP console hides until it is toggled
// on, which its Livewire snapshot says. Any other difference fails, and the pages of both
// are written to PARITY_OUT when it is set.
//
//	PARITY_PHP_DIR=../admin go test -tags parity -run TestBothConsolesShowTheSameRows ./tests
//
// scripts/parity-screens.sh sets the database up and runs it on the pod.

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/html"

	"go.laravel.com/laraveltest"

	"signari.dev/console/handlers/lists"
	"signari.dev/console/handlers/users"
	"signari.dev/console/internal/spiketest"
)

func TestBothConsolesShowTheSameRows(t *testing.T) {
	phpDir := os.Getenv("PARITY_PHP_DIR")
	if phpDir == "" {
		t.Fatal("PARITY_PHP_DIR is not set: the comparison needs the PHP console to compare with")
	}
	m := spiketest.Maintenance(t)
	org, other := spiketest.PlantOrganisation(t, m), spiketest.PlantOrganisation(t, m)
	// Lower-case letters and digits only: an attribute's name may hold nothing else.
	suffix := "parity" + spiketest.NewID()[:6]
	plantEveryScreen(t, m, org, suffix, 30)
	plantEveryScreen(t, m, other, suffix, 3)

	engine := spiketest.NewEngine(t)
	op := admit(engine, org, users.Scope, lists.ConfigRead, lists.AuditRead, lists.TokensRead, lists.RelationsRead,
		lists.GroupsRead, lists.ClientsRead)
	gc := console(t, engine, nil)
	gc.Command("migrate").AssertSuccessful()
	goRedirect := engine.RedirectURI
	signIn(t, gc, engine, op.ID).AssertOK()

	php := startPHP(t, phpDir, engine)
	engine.RedirectURI = php.base + "/signari/callback"
	php.signIn(t, engine, op.ID)
	engine.RedirectURI = goRedirect

	r := &report{t: t, out: os.Getenv("PARITY_OUT")}
	goMenu := goSidebar(t, gc.Get("/").AssertOK().Body)
	phpMenu := phpSidebar(t, php.get(t, "/admin"))
	r.menus(goMenu, phpMenu)

	for _, item := range phpMenu {
		if item.label == "Dashboard" || item.href == "" {
			continue
		}
		mine := slices.IndexFunc(goMenu, func(g menuItem) bool { return g.label == item.label })
		if mine < 0 {
			continue // said by menus
		}
		path, err := url.Parse(item.href)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(goMenu[mine].href, "/") || goMenu[mine].href == "/brand" || goMenu[mine].href == "/sign-in-journeys" {
			continue // a page, not a list
		}
		r.screen(gc, php, item.label, goMenu[mine].href, path.Path, suffix)
	}
	r.done()
}

// plantEveryScreen puts rows on every list the menu offers: many people, each with a
// session, in every status, more than a page of the PHP console's ten and of this
// console's twenty-five, so paging and the order across pages are compared too; a third as
// many of each configuration row, clients and audit events; and one of each connection.
func plantEveryScreen(t *testing.T, m *sql.DB, org, suffix string, many int) {
	t.Helper()
	statuses := []string{"active", "active", "active", "pending", "locked", "deactivated"}
	var people []string
	for i := range many {
		person, _ := spiketest.PlantPerson(t, m, org, statuses[i%len(statuses)])
		people = append(people, person)
		amr := []string{"pwd"}
		if i%2 == 0 {
			amr = append(amr, "otp")
		}
		spiketest.PlantSession(t, m, org, person, "Mozilla/5.0 (X11; Linux x86_64) Firefox/"+strconv.Itoa(100+i), amr...)
	}
	some := max(many/3, 1)
	for i := range some {
		spiketest.PlantConfiguration(t, m, org, fmt.Sprintf("%s%02d", suffix, i))
		spiketest.PlantGroup(t, m, org, people[:1+i%len(people)]...)
		spiketest.PlantClient(t, m, org, spiketest.Client{Name: fmt.Sprintf("App %02d%s", i, suffix), Public: i%3 == 1,
			Disabled: i%4 == 3, RedirectURIs: []string{fmt.Sprintf("https://app%02d.example.test/cb", i)}})
		// The trail is append-only, so this goes in as the engine's writers put it in, on
		// the comparison's own database, which nothing keeps.
		if _, err := m.Exec(`select core.audit_append(7340041::bigint, $1::uuid, $2::text, $3::uuid, null::uuid, null::text, null::uuid,
				$4::text, '{"by":"parity"}'::jsonb, null::uuid, now() - make_interval(mins => $5::int), 1::smallint, $6::bytea, null::bytea)`,
			org, []string{"user.created", "session.revoked", "client.updated"}[i%3], people[i%len(people)],
			[]string{"security", "operational", "profile"}[i%3], i*7+1, []byte("parity "+strconv.Itoa(i))); err != nil {
			t.Fatalf("appending an audit event: %v", err)
		}
	}
	spiketest.PlantAuthorization(t, m, org, suffix)
	spiketest.PlantConnections(t, m, org, suffix)
	spiketest.PlantMessage(t, m, org, "en", "common.continue", "Carry on"+suffix)
	spiketest.PlantMessage(t, m, org, "ar", "common.continue", "تابع"+suffix)
}

// ---- the PHP console ----

type phpConsole struct {
	base   string
	client *http.Client
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// startPHP serves the PHP console from dir on a port of its own, pointed at engine and at
// the suite's database as the console's role, until the test ends.
func startPHP(t *testing.T, dir string, engine *spiketest.Engine) *phpConsole {
	t.Helper()
	port := freePort(t)
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"APP_ENV": "local", "APP_DEBUG": "true", "APP_URL": base, "APP_KEY": "base64:" + base64.StdEncoding.EncodeToString(key),
		"DB_CONNECTION": "pgsql", "DB_URL": os.Getenv("DATABASE_URL"),
		"SESSION_DRIVER": "database", "SESSION_SECURE_COOKIE": "false", "CACHE_STORE": "array", "QUEUE_CONNECTION": "sync",
		"LOG_CHANNEL":                  "stderr",
		"SIGNARI_CONSOLE_REDIRECT_URI": base + "/signari/callback",
	}
	for k, v := range engine.Env() {
		if k != "SIGNARI_CONSOLE_REDIRECT_URI" {
			env[k] = v
		}
	}
	// Pass only this fixture's settings. In particular the PHP process has
	// no need for the superuser URL used by the test to create tenants.
	vars := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir()}
	for k, v := range env {
		vars = append(vars, k+"="+v)
	}
	run := func(args ...string) {
		cmd := exec.Command("php", append([]string{"artisan"}, args...)...)
		cmd.Dir, cmd.Env = dir, vars
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("php artisan %v: %v\n%s", args, err, out)
		}
	}
	run("config:clear")
	run("migrate", "--force", "--no-interaction")

	logs, err := os.CreateTemp(t.TempDir(), "php-*.log")
	if err != nil {
		t.Fatal(err)
	}
	// As `php artisan serve` runs it: from public/, whose index.php the router requires
	// from the working directory.
	router, err := filepath.Abs(filepath.Join(dir, "vendor", "laravel", "framework", "src", "Illuminate", "Foundation", "resources", "server.php"))
	if err != nil {
		t.Fatal(err)
	}
	server := exec.Command("php", "-S", fmt.Sprintf("127.0.0.1:%d", port), router)
	server.Dir, server.Env, server.Stdout, server.Stderr = filepath.Join(dir, "public"), vars, logs, logs
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = server.Process.Kill()
		_ = server.Wait()
		if t.Failed() {
			if b, err := os.ReadFile(logs.Name()); err == nil && len(b) > 0 {
				t.Logf("the PHP console's log, its last 4000 bytes:\n%s", tail(string(b), 4000))
			}
		}
	})
	jar, _ := cookiejar.New(nil)
	p := &phpConsole{base: base, client: &http.Client{Jar: jar, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	for start := time.Now(); ; time.Sleep(100 * time.Millisecond) {
		if res, err := p.client.Get(base + "/up"); err == nil {
			res.Body.Close()
			break
		}
		if time.Since(start) > 20*time.Second {
			t.Fatal("the PHP console did not start in 20 seconds")
		}
	}
	return p
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

// get answers path's body, failing the test on anything but a 200.
func (p *phpConsole) get(t *testing.T, path string) string {
	t.Helper()
	res, err := p.client.Get(p.base + path)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 200 {
		t.Fatalf("the PHP console answered %s with %d:\n%s", path, res.StatusCode, tail(string(body), 3000))
	}
	return string(body)
}

// signIn walks the operator through the PHP console's Signari sign-in, as signIn does this
// console's.
func (p *phpConsole) signIn(t *testing.T, engine *spiketest.Engine, person string) {
	t.Helper()
	res, err := p.client.Get(p.base + "/signari/login")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 302 {
		t.Fatalf("the PHP console's sign-in answered %d, want a redirect to Signari", res.StatusCode)
	}
	back := engine.Authorize(t, res.Header.Get("Location"), person)
	res, err = p.client.Get(p.base + back)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 302 || !strings.HasSuffix(res.Header.Get("Location"), "/admin") {
		t.Fatalf("the PHP console's callback answered %d to %q, want a redirect to /admin", res.StatusCode, res.Header.Get("Location"))
	}
}

// ---- reading pages ----

func parseHTML(t *testing.T, body string) *html.Node {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func attrOf(n *html.Node, key string) (string, bool) {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val, true
		}
	}
	return "", false
}

func classes(n *html.Node) []string {
	v, _ := attrOf(n, "class")
	return strings.Fields(v)
}

func hasClass(n *html.Node, c string) bool { return slices.Contains(classes(n), c) }

// all is every element under n, n included, for which match holds, in document order.
func all(n *html.Node, match func(*html.Node) bool) []*html.Node {
	var out []*html.Node
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && match(n) {
			out = append(out, n)
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return out
}

func tagged(tag string, class ...string) func(*html.Node) bool {
	return func(n *html.Node) bool {
		if tag != "" && n.Data != tag {
			return false
		}
		for _, c := range class {
			if !hasClass(n, c) {
				return false
			}
		}
		return true
	}
}

var spaces = regexp.MustCompile(`\s+`)

// textOf is what a reader sees of n, its whitespace collapsed, with what skip names left
// out, and nothing a script, a style or a template holds.
func textOf(n *html.Node, skip func(*html.Node) bool) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		switch n.Type {
		case html.TextNode:
			b.WriteString(n.Data)
			b.WriteByte(' ')
			return
		case html.ElementNode:
			if n.Data == "script" || n.Data == "style" || n.Data == "template" || (skip != nil && skip(n)) {
				return
			}
			if v, ok := attrOf(n, "aria-hidden"); ok && v == "true" {
				return
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return strings.TrimSpace(spaces.ReplaceAllString(b.String(), " "))
}

type menuItem struct{ group, label, badge, href string }

func goSidebar(t *testing.T, body string) []menuItem {
	t.Helper()
	var items []menuItem
	for _, nav := range all(parseHTML(t, body), tagged("nav", "side")) {
		for _, group := range all(nav, tagged("", "side-group")) {
			label := ""
			if h := all(group, tagged("h2")); len(h) > 0 {
				label = textOf(h[0], nil)
			}
			for _, a := range all(group, tagged("a")) {
				href, _ := attrOf(a, "href")
				badge := ""
				if c := all(a, tagged("span", "count")); len(c) > 0 {
					badge = textOf(c[0], nil)
				}
				items = append(items, menuItem{label, textOf(a, func(n *html.Node) bool { return hasClass(n, "count") }), badge, href})
			}
		}
	}
	if len(items) == 0 {
		t.Fatal("this console's page has no menu to read")
	}
	return items
}

func phpSidebar(t *testing.T, body string) []menuItem {
	t.Helper()
	var items []menuItem
	for _, group := range all(parseHTML(t, body), tagged("", "fi-sidebar-group")) {
		label := ""
		if l := all(group, tagged("", "fi-sidebar-group-label")); len(l) > 0 {
			label = textOf(l[0], nil)
		}
		for _, item := range all(group, tagged("li", "fi-sidebar-item")) {
			a := all(item, tagged("a"))
			if len(a) == 0 {
				continue
			}
			href, _ := attrOf(a[0], "href")
			text, badge := "", ""
			if l := all(item, tagged("", "fi-sidebar-item-label")); len(l) > 0 {
				text = textOf(l[0], nil)
			}
			if c := all(item, tagged("", "fi-sidebar-item-badge-ctn")); len(c) > 0 {
				badge = textOf(c[0], nil)
			}
			items = append(items, menuItem{label, text, badge, href})
		}
	}
	if len(items) == 0 {
		t.Fatal("the PHP console's page has no menu to read")
	}
	return items
}

// listed is one page of a list as it reads: its columns, and the cells of each row.
type listed struct {
	labels   []string
	names    []string // the PHP console's column names, by position
	sortable []bool
	sorted   int // the column the order is on, or -1
	rows     [][]string
	next     string // this console's next page
	total    int    // the PHP console's count of rows, or -1
	search   bool
	filters  []filter
	empty    string
	// The PHP console's: the columns it hides until they are toggled on, by label; how
	// many icons were read by their shape; and when each row's page was read.
	hidden []string
	icons  int
	at     []time.Time
}

type filter struct {
	key     string
	options []string // a select's values; none for a checkbox
}

func goList(t *testing.T, body string) listed {
	t.Helper()
	doc := parseHTML(t, body)
	page := listed{sorted: -1, total: -1}
	for _, form := range all(doc, tagged("form", "toolbar")) {
		for _, in := range all(form, tagged("input")) {
			name, _ := attrOf(in, "name")
			kind, _ := attrOf(in, "type")
			switch {
			case name == "q":
				page.search = true
			case kind == "checkbox" && name != "" && name != "columns":
				page.filters = append(page.filters, filter{key: name})
			}
		}
		for _, sel := range all(form, tagged("select")) {
			name, _ := attrOf(sel, "name")
			f := filter{key: name}
			for _, o := range all(sel, tagged("option")) {
				if v, _ := attrOf(o, "value"); v != "" {
					f.options = append(f.options, v)
				}
			}
			page.filters = append(page.filters, f)
		}
	}
	tables := all(doc, tagged("table", "list"))
	if len(tables) == 0 {
		if e := all(doc, tagged("div", "empty")); len(e) > 0 {
			if h := all(e[0], tagged("h2")); len(h) > 0 {
				page.empty = textOf(h[0], nil)
			}
		}
		return page
	}
	for _, th := range all(tables[0], tagged("th")) {
		label := textOf(th, func(n *html.Node) bool { return hasClass(n, "sr") })
		if label == "" {
			continue // the actions
		}
		page.labels = append(page.labels, label)
		page.sortable = append(page.sortable, len(all(th, tagged("a", "sort"))) > 0)
		if _, ok := attrOf(th, "aria-sort"); ok {
			page.sorted = len(page.labels) - 1
		}
	}
	for _, body := range all(tables[0], tagged("tbody")) {
		for _, tr := range all(body, tagged("tr")) {
			var row []string
			for _, td := range all(tr, tagged("td")) {
				if hasClass(td, "acts") {
					continue
				}
				// A list's "Show N more" is a control, not a value; the values it opens are.
				row = append(row, textOf(td, func(n *html.Node) bool { return n.Data == "summary" }))
			}
			page.rows = append(page.rows, row)
		}
	}
	if a := all(doc, func(n *html.Node) bool { v, _ := attrOf(n, "rel"); return n.Data == "a" && v == "next" }); len(a) > 0 {
		page.next, _ = attrOf(a[0], "href")
	}
	return page
}

var overview = regexp.MustCompile(`Showing (?:1 result|\d+ to \d+ of ([\d,]+) results)`)

func columnName(n *html.Node, prefix string) string {
	for _, c := range classes(n) {
		if name, ok := strings.CutPrefix(c, prefix); ok && name != "sorted" && name != "sort-btn" && name != "label" && name != "content" {
			return name
		}
	}
	return ""
}

var sortTable = regexp.MustCompile(`sortTable\('([^']+)'\)`)

func phpList(t *testing.T, body string) listed {
	t.Helper()
	doc := parseHTML(t, body)
	page := listed{sorted: -1, total: -1}
	headers := all(doc, tagged("th", "fi-ta-header-cell"))
	byName := map[string]int{}
	for _, th := range headers {
		name := columnName(th, "fi-ta-header-cell-")
		page.labels = append(page.labels, textOf(th, func(n *html.Node) bool { return hasClass(n, "fi-sr-only") }))
		page.names = append(page.names, name)
		sortable := false
		for _, n := range all(th, func(*html.Node) bool { return true }) {
			if v, ok := attrOf(n, "wire:click"); ok && sortTable.MatchString(v) {
				sortable = true
				if m := sortTable.FindStringSubmatch(v); m != nil {
					page.names[len(page.names)-1] = m[1]
				}
			}
		}
		page.sortable = append(page.sortable, sortable)
		if v, _ := attrOf(th, "aria-sort"); v == "ascending" || v == "descending" {
			page.sorted = len(page.labels) - 1
		}
		byName[name] = len(page.labels) - 1
	}
	for _, tr := range all(doc, tagged("tr", "fi-ta-row")) {
		row := make([]string, len(page.labels))
		for _, td := range all(tr, tagged("td", "fi-ta-cell")) {
			name := columnName(td, "fi-ta-cell-")
			i, ok := byName[name]
			if !ok || name == "" {
				continue
			}
			row[i] = textOf(td, func(n *html.Node) bool { return hasClass(n, "fi-ta-cell-label") })
			if state, ok := iconState(td); ok {
				row[i] = state
				page.icons++
			}
		}
		page.rows = append(page.rows, row)
	}
	page.hidden = toggledOff(t, doc)
	if o := all(doc, tagged("", "fi-pagination-overview")); len(o) > 0 {
		if m := overview.FindStringSubmatch(textOf(o[0], nil)); m != nil {
			page.total = 1
			if m[1] != "" {
				page.total, _ = strconv.Atoi(strings.ReplaceAll(m[1], ",", ""))
			}
		}
	}
	if len(page.rows) == 0 {
		if e := all(doc, tagged("", "fi-ta-empty-state-heading")); len(e) > 0 {
			page.empty = textOf(e[0], nil)
		}
	}
	return page
}

// iconState reads a Filament boolean icon by its shape, a tick in a circle or a cross in
// one, as this console writes it: Yes or No. Its screen-reader text is the column's
// tooltip when it has one, and some tooltips do not depend on the value.
func iconState(td *html.Node) (string, bool) {
	for _, icon := range all(td, tagged("", "fi-ta-icon")) {
		for _, p := range all(icon, tagged("path")) {
			d, _ := attrOf(p, "d")
			switch {
			case strings.HasPrefix(d, "M9 12.75 11.25 15 15 9.75"):
				return "Yes", true
			case strings.HasPrefix(d, "m9.75 9.75 4.5 4.5m0-4.5-4.5 4.5"):
				return "No", true
			}
		}
	}
	return "", false
}

// toggledOff are the columns the PHP console has and hides until they are toggled on, by
// label, as the table's Livewire snapshot lists them. Livewire writes an array as a pair,
// its items and {"s":"arr"}, and each item the same way.
func toggledOff(t *testing.T, doc *html.Node) []string {
	t.Helper()
	unpair := func(raw json.RawMessage) json.RawMessage {
		var pair []json.RawMessage
		if err := json.Unmarshal(raw, &pair); err != nil || len(pair) != 2 {
			t.Fatalf("a Livewire snapshot's array is not a pair: %.200s", raw)
		}
		return pair[0]
	}
	var off []string
	for _, n := range all(doc, func(n *html.Node) bool { _, ok := attrOf(n, "wire:snapshot"); return ok }) {
		raw, _ := attrOf(n, "wire:snapshot")
		var snap struct {
			Data map[string]json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal([]byte(raw), &snap); err != nil {
			t.Fatalf("a Livewire snapshot: %v", err)
		}
		columns, ok := snap.Data["tableColumns"]
		if !ok {
			continue
		}
		var items []json.RawMessage
		if err := json.Unmarshal(unpair(columns), &items); err != nil {
			t.Fatalf("a table's columns: %v", err)
		}
		for _, item := range items {
			var c struct {
				Type, Label             string
				IsToggled, IsToggleable bool
			}
			if err := json.Unmarshal(unpair(item), &c); err != nil {
				t.Fatalf("a table's column: %v", err)
			}
			if c.Type == "column" && c.IsToggleable && !c.IsToggled {
				off = append(off, c.Label)
			}
		}
	}
	return off
}

// ---- comparing ----

type report struct {
	t          *testing.T
	out        string
	screens    int
	compared   int // variants
	rows       int
	normalised map[string]int
	failures   int
}

func (r *report) note(kind string) {
	if r.normalised == nil {
		r.normalised = map[string]int{}
	}
	r.normalised[kind]++
}

func (r *report) fail(format string, args ...any) {
	r.t.Helper()
	r.failures++
	r.t.Errorf(format, args...)
}

func (r *report) menus(mine, theirs []menuItem) {
	r.t.Helper()
	key := func(items []menuItem) []string {
		var out []string
		for _, i := range items {
			out = append(out, i.group+" / "+i.label+" ["+i.badge+"]")
		}
		return out
	}
	if a, b := key(mine), key(theirs); !slices.Equal(a, b) {
		r.fail("the menus differ:\nthis console's:\n  %s\nthe PHP console's:\n  %s", strings.Join(a, "\n  "), strings.Join(b, "\n  "))
	}
}

func (r *report) done() {
	r.t.Helper()
	r.t.Logf("compared %d screens, %d views of them, %d rows; normalised: %v; %d differences", r.screens, r.compared, r.rows, r.normalised, r.failures)
	if r.screens < 20 || r.compared < 140 || r.rows == 0 {
		r.t.Errorf("incomplete comparison: %d screens, %d views and %d rows", r.screens, r.compared, r.rows)
	}
}

// read reads every page of a list from both consoles: this console's by its next link, the
// PHP console's by page number up to its count.
func (r *report) read(gc *laraveltest.Client, php *phpConsole, goURL, phpURL string) (mine, theirs listed, goBodies, phpBodies []string) {
	r.t.Helper()
	for next := goURL; next != ""; {
		body := gc.Get(next).AssertOK().Body
		goBodies = append(goBodies, body)
		page := goList(r.t, body)
		if len(goBodies) == 1 {
			mine = page
		} else {
			mine.rows = append(mine.rows, page.rows...)
		}
		next = page.next
		if len(goBodies) > 50 {
			r.t.Fatalf("%s pages on past 50", goURL)
		}
	}
	for n := 1; ; n++ {
		at := phpURL
		if n > 1 {
			sep := "?"
			if strings.Contains(at, "?") {
				sep = "&"
			}
			at += sep + "page=" + strconv.Itoa(n)
		}
		fetched := time.Now()
		body := php.get(r.t, at)
		phpBodies = append(phpBodies, body)
		page := phpList(r.t, body)
		page.at = slices.Repeat([]time.Time{fetched}, len(page.rows))
		for range page.icons {
			r.note("an icon read by its shape")
		}
		if n == 1 {
			theirs = page
		} else {
			theirs.rows = append(theirs.rows, page.rows...)
			theirs.at = append(theirs.at, page.at...)
		}
		if page.total < 0 || len(theirs.rows) >= page.total || len(page.rows) == 0 || n > 50 {
			break
		}
	}
	return mine, theirs, goBodies, phpBodies
}

// screen compares one list in every way both consoles offer to look at it.
func (r *report) screen(gc *laraveltest.Client, php *phpConsole, label, goPath, phpPath, suffix string) {
	r.t.Helper()
	r.screens++
	with := func(path string, q url.Values) string {
		if len(q) == 0 {
			return path
		}
		return path + "?" + q.Encode()
	}
	every := url.Values{"columns": {"all"}}
	first, theirs, _, _ := r.read(gc, php, with(goPath, every), phpPath)
	r.compare(label+": as it opens", gc, php, with(goPath, every), phpPath)

	if first.search {
		for _, term := range []string{suffix, "no-such-thing-anywhere"} {
			r.compare(label+": searched for "+term, gc, php,
				with(goPath, url.Values{"columns": {"all"}, "q": {term}}), with(phpPath, url.Values{"search": {term}}))
		}
	}

	for i, l := range first.labels {
		if !first.sortable[i] {
			continue
		}
		j := slices.Index(theirs.labels, l)
		if j < 0 && slices.Contains(theirs.hidden, l) {
			r.note("a column the PHP console hides until it is toggled on, not sorted there")
			continue
		}
		if j < 0 || !theirs.sortable[j] {
			r.fail("%s: this console sorts by %s, the PHP console does not", label, l)
			continue
		}
		for _, dir := range []string{"asc", "desc"} {
			q := url.Values{"columns": {"all"}, "direction": {dir}}
			if i != first.sorted {
				q.Set("sort", strconv.Itoa(i))
			}
			r.compare(fmt.Sprintf("%s: by %s, %s", label, l, dir), gc, php, with(goPath, q),
				with(phpPath, url.Values{"sort": {theirs.names[j] + ":" + dir}}))
		}
	}
	for j, l := range theirs.labels {
		if theirs.sortable[j] && !slices.Contains(first.labels, l) {
			r.fail("%s: the PHP console sorts by %s, which this console does not show", label, l)
		}
	}

	for _, f := range first.filters {
		key := f.key
		if goPath == "/saml-providers" && key == "state" {
			key = "config_state"
		}
		if len(f.options) == 0 {
			r.compare(label+": "+f.key+" on", gc, php, with(goPath, url.Values{"columns": {"all"}, f.key: {"1"}}),
				with(phpPath, url.Values{"filters[" + key + "][isActive]": {"1"}}))
			continue
		}
		for _, option := range f.options {
			r.compare(label+": "+f.key+" = "+option, gc, php, with(goPath, url.Values{"columns": {"all"}, f.key: {option}}),
				with(phpPath, url.Values{"filters[" + key + "][value]": {option}}))
		}
	}
}

// compare reads one view of a list from both consoles and says how they differ.
func (r *report) compare(view string, gc *laraveltest.Client, php *phpConsole, goURL, phpURL string) {
	r.t.Helper()
	r.compared++
	mine, theirs, goBodies, phpBodies := r.read(gc, php, goURL, phpURL)
	before := r.failures
	defer func() {
		if r.failures > before && r.out != "" {
			name := regexp.MustCompile(`[^A-Za-z0-9]+`).ReplaceAllString(view, "-")
			for i, b := range goBodies {
				_ = os.WriteFile(filepath.Join(r.out, fmt.Sprintf("%s.go.%d.html", name, i+1)), []byte(b), 0o644)
			}
			for i, b := range phpBodies {
				_ = os.WriteFile(filepath.Join(r.out, fmt.Sprintf("%s.php.%d.html", name, i+1)), []byte(b), 0o644)
			}
		}
	}()

	if len(mine.rows) != len(theirs.rows) {
		r.fail("%s: this console shows %d rows (%s), the PHP console %d (%s)", view, len(mine.rows), goURL, len(theirs.rows), phpURL)
	}
	if theirs.total >= 0 && theirs.total != len(theirs.rows) {
		r.fail("%s: the PHP console counts %d rows and shows %d", view, theirs.total, len(theirs.rows))
	}
	if len(mine.rows) == 0 && len(theirs.rows) == 0 {
		if mine.empty != theirs.empty {
			r.fail("%s: empty, this console says %q, the PHP console %q", view, mine.empty, theirs.empty)
		}
		return
	}
	var common []string
	for _, l := range theirs.labels {
		if slices.Contains(mine.labels, l) {
			common = append(common, l)
		}
	}
	if strings.HasSuffix(view, "as it opens") {
		for _, l := range theirs.labels {
			if !slices.Contains(mine.labels, l) {
				r.fail("%s: the PHP console shows a column %q this console does not", view, l)
			}
		}
		for _, l := range mine.labels {
			if slices.Contains(theirs.labels, l) {
				continue
			}
			if slices.Contains(theirs.hidden, l) {
				r.note("a column the PHP console hides until it is toggled on")
			} else {
				r.fail("%s: this console shows a column %q the PHP console does not have", view, l)
			}
		}
	}

	screen, _, _ := strings.Cut(view, ": ")
	mineAt, theirsAt := make([]int, len(common)), make([]int, len(common))
	for k, l := range common {
		mineAt[k], theirsAt[k] = slices.Index(mine.labels, l), slices.Index(theirs.labels, l)
	}
	// sameRow is whether row i of this console's says what row j of the PHP console's does,
	// and the normalisations it took.
	sameRow := func(i, j int) ([]string, bool) {
		var hows []string
		for k, l := range common {
			ok, how, _ := sameCell(screen, l, mine.rows[i][mineAt[k]], theirs.rows[j][theirsAt[k]], theirs.at[j])
			if !ok {
				return nil, false
			}
			if how != "" {
				hows = append(hows, how)
			}
		}
		return hows, true
	}
	for _, run := range runs(mine.rows, mine.sorted) {
		from, to := run[0], min(run[1], len(theirs.rows))
		used := make([]bool, len(theirs.rows))
		var left []int
		for i := run[0]; i < run[1]; i++ {
			match := -1
			var hows []string
			for j := from; j < to && match < 0; j++ {
				if used[j] {
					continue
				}
				if h, ok := sameRow(i, j); ok {
					match, hows = j, h
				}
			}
			if match < 0 {
				left = append(left, i)
				continue
			}
			used[match] = true
			r.rows++
			for _, h := range hows {
				r.note(h)
			}
		}
		// A row with no match is said cell by cell against the closest row left in the PHP
		// console's run.
		for _, i := range left {
			best, most := -1, -1
			for j := from; j < to; j++ {
				if used[j] {
					continue
				}
				n := 0
				for k, l := range common {
					if ok, _, _ := sameCell(screen, l, mine.rows[i][mineAt[k]], theirs.rows[j][theirsAt[k]], theirs.at[j]); ok {
						n++
					}
				}
				if n > most {
					best, most = j, n
				}
			}
			if best < 0 {
				continue // the counts differ, as said above
			}
			used[best] = true
			for k, l := range common {
				a, b := mine.rows[i][mineAt[k]], theirs.rows[best][theirsAt[k]]
				if ok, _, why := sameCell(screen, l, a, b, theirs.at[best]); !ok {
					r.fail("%s: row %d (the PHP console's %d), %s: this console %q, the PHP console %q%s",
						view, i+1, best+1, l, a, b, why)
				}
			}
		}
	}
}

// The comparison takes out what it says it does and nothing near it. It needs no PHP:
//
//	go test -tags parity -run TestTheComparisonTakesOutOnlyWhatItSays ./tests
func TestTheComparisonTakesOutOnlyWhatItSays(t *testing.T) {
	read := time.Date(2026, 12, 4, 22, 33, 11, 500_000_000, time.UTC)
	for _, c := range []struct {
		screen, column, mine, theirs string
		same                         bool
	}{
		{"Users", "Status", "Active", "active", true},
		{"Users", "Status", "Active", "locked", false},
		{"Clients", "Client type", "Public", "public", false},
		{"Scopes", "Description", "Reads the rows…", "Reads the rows...", true},
		{"Scopes", "Description", "Reads the rows…", "Reads the row...", false},
		{"Scopes", "Description", "Reads the rows", "Reads the rows...", false},
		{"Logout delivery", "Wrong for", "00:00:03", "00:00:03.372288", true},
		{"Logout delivery", "Wrong for", "00:00:03", "00:00:59.9", true},
		{"Logout delivery", "Wrong for", "00:00:03", "00:01:05", false},
		{"Logout delivery", "Wrong for", "00:00:05", "00:00:03.2", false},
		{"Logout delivery", "Wrong for", "00:00:03.1", "00:00:03.372288", false},
		{"Admin tokens", "Expires", "2026-12-07 22:32:44 UTC", "Dec 7, 2026 22:32:44", true},
		{"Admin tokens", "Expires", "2026-12-07 22:32:44 UTC", "Dec 7, 2026 22:32:45", false},
		{"Admin tokens", "Last used", "—", "", true},
		{"Provisioning", "Last sync", "2026-12-04 22:32:44 UTC", "27 seconds ago", true},
		{"Provisioning", "Last sync", "2026-12-04 22:32:44 UTC", "20 seconds ago", false},
		{"Provisioning", "Last sync", "2026-12-04 22:30:44 UTC", "2 minutes ago", true},
		{"Provisioning", "Last sync", "2026-12-04 22:20:44 UTC", "2 minutes ago", false},
		{"Provisioning", "Last sync", "never", "27 seconds ago", false},
	} {
		if same, how, _ := sameCell(c.screen, c.column, c.mine, c.theirs, read); same != c.same {
			t.Errorf("%s, %s: %q against %q came out same=%v (%s), want %v", c.screen, c.column, c.mine, c.theirs, same, how, c.same)
		}
	}

	rows := [][]string{{"a", "1"}, {"a", "2"}, {"b", "3"}, {"a", "4"}}
	if got, want := runs(rows, 0), [][2]int{{0, 2}, {2, 3}, {3, 4}}; !slices.Equal(got, want) {
		t.Errorf("runs by the first column are %v, want %v", got, want)
	}
	if got, want := runs(rows, -1), [][2]int{{0, 4}}; !slices.Equal(got, want) {
		t.Errorf("an unordered list's runs are %v, want %v", got, want)
	}

	cell := func(path, sr string) *html.Node {
		return parseHTML(t, `<table><tr><td><div class="fi-ta-icon"><svg><path d="`+path+`"/></svg><span class="fi-sr-only">`+sr+`</span></div></td></tr></table>`)
	}
	for _, c := range []struct{ path, want string }{
		{"M9 12.75 11.25 15 15 9.75M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0Z", "Yes"},
		{"m9.75 9.75 4.5 4.5m0-4.5-4.5 4.5M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0Z", "No"},
	} {
		if got, ok := iconState(cell(c.path, "Assertions are encrypted")); !ok || got != c.want {
			t.Errorf("an icon drawn %.12q reads %q, %v; want %q", c.path, got, ok, c.want)
		}
	}
	if got, ok := iconState(cell("M12 4.5v15m7.5-7.5h-15", "Add")); ok {
		t.Errorf("a plus reads %q, want no state", got)
	}

	snapshot := `{"data":{"tableColumns":[[` +
		`[{"type":"column","name":"client_id","label":"Client id","isToggled":true,"isToggleable":false},{"s":"arr"}],` +
		`[{"type":"column","name":"access_token_ttl_s","label":"AT TTL","isToggled":false,"isToggleable":true},{"s":"arr"}],` +
		`[{"type":"column","name":"last_error","label":"Last error","isToggled":true,"isToggleable":true},{"s":"arr"}]` +
		`],{"s":"arr"}]}}`
	doc := parseHTML(t, `<div wire:snapshot="`+html.EscapeString(snapshot)+`"></div><div wire:snapshot="{&quot;data&quot;:{}}"></div>`)
	if got := toggledOff(t, doc); !slices.Equal(got, []string{"AT TTL"}) {
		t.Errorf("the columns hidden until toggled on are %q, want [AT TTL]", got)
	}
}

// runs are the stretches of a list's rows that share the value in column col, each as
// its first row and the one after its last, in order. A list ordered by nothing is one
// run.
func runs(rows [][]string, col int) [][2]int {
	var out [][2]int
	for i := range rows {
		if n := len(out); n > 0 && (col < 0 || rows[i][col] == rows[i-1][col]) {
			out[n-1][1] = i + 1
			continue
		}
		out = append(out, [2]int{i, i + 1})
	}
	return out
}

var (
	phpDateTime = regexp.MustCompile(`\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) (\d{1,2}), (\d{4}) (\d{2}:\d{2}:\d{2})\b`)
	phpDate     = regexp.MustCompile(`\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) (\d{1,2}), (\d{4})\b`)
	relative    = regexp.MustCompile(`^(\d+|an?) (second|minute|hour|day|week|month|year)s? (ago|from now)$`)
	goTime      = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) UTC$`)
	more        = regexp.MustCompile(`\s*Show \d+ (?:more|less)\s*`)
	interval    = regexp.MustCompile(`^(\d{2,}):(\d{2}):(\d{2})(\.\d+)?$`)
)

// byLabel are the README's deliberate differences where this console shows a stored value
// by the label its filter gives it and the PHP console shows the value itself, with why.
var byLabel = map[[2]string]string{
	// The PHP console shows active, locked and deactivated as stored, and its Arabic has no
	// word for the last two.
	{"Users", "Status"}: "a person's status by its label, as the filter names it",
}

// seconds is an interval's length, from interval's match.
func seconds(m []string) float64 {
	h, _ := strconv.Atoi(m[1])
	mi, _ := strconv.Atoi(m[2])
	s, _ := strconv.ParseFloat(m[3]+m[4], 64)
	return float64(h*3600+mi*60) + s
}

var months = map[string]int{"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6, "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}

// sameCell reports whether this console's cell a, in the screen's column, says what the
// PHP console's b says, its page read at when, once the differences the README lists are
// taken out. how names the one taken out, and why says more when they differ.
func sameCell(screen, column, a, b string, when time.Time) (same bool, how, why string) {
	if a == b {
		return true, "", ""
	}
	if reason, ok := byLabel[[2]string{screen, column}]; ok && strings.EqualFold(a, b) {
		return true, reason, ""
	}
	b2 := more.ReplaceAllString(b, " ")
	b2 = phpDateTime.ReplaceAllStringFunc(b2, func(s string) string {
		m := phpDateTime.FindStringSubmatch(s)
		d, _ := strconv.Atoi(m[2])
		return fmt.Sprintf("%s-%02d-%02d %s UTC", m[3], months[m[1]], d, m[4])
	})
	b2 = phpDate.ReplaceAllStringFunc(b2, func(s string) string {
		m := phpDate.FindStringSubmatch(s)
		d, _ := strconv.Atoi(m[2])
		return fmt.Sprintf("%s-%02d-%02d", m[3], months[m[1]], d)
	})
	b2 = strings.TrimSpace(spaces.ReplaceAllString(b2, " "))
	if a == b2 {
		return true, "Filament's date written in digits, UTC", ""
	}
	if (a == "—" && b2 == "") || (a == "" && b2 == "—") {
		return true, "a dash against an empty cell", ""
	}
	// Str::limit ends what it cuts with three dots, this console with an ellipsis.
	if cut, ok := strings.CutSuffix(b2, "..."); ok && a == cut+"…" {
		return true, "three dots against an ellipsis", ""
	}
	if ga, pb := interval.FindStringSubmatch(a), interval.FindStringSubmatch(b2); ga != nil && pb != nil && ga[4] == "" {
		// The PHP console's page is read after this console's, and the age of a notice
		// still owed grows in between.
		if d := seconds(pb) - seconds(ga); d >= -1 && d <= 60 {
			return true, "an interval to the second, not PostgreSQL's microseconds", ""
		}
		return false, "", " (the intervals are more than a minute apart)"
	}
	if m := relative.FindStringSubmatch(b2); m != nil {
		g := goTime.FindStringSubmatch(a)
		if g == nil {
			return false, "", " (a relative time against no time)"
		}
		at, err := time.Parse("2006-01-02 15:04:05", g[1])
		if err != nil {
			return false, "", " (" + err.Error() + ")"
		}
		n := 1.0
		if m[1] != "a" && m[1] != "an" {
			n, _ = strconv.ParseFloat(m[1], 64)
		}
		unit := map[string]time.Duration{"second": time.Second, "minute": time.Minute, "hour": time.Hour, "day": 24 * time.Hour,
			"week": 7 * 24 * time.Hour, "month": 30 * 24 * time.Hour, "year": 365 * 24 * time.Hour}[m[2]]
		off := when.Sub(at)
		if m[3] == "from now" {
			off = -off
		}
		// Carbon rounds down, and this console's time is to the second: a few seconds
		// either way, or a unit and a half.
		if math.Abs(off.Seconds()-n*unit.Seconds()) <= max(3, 1.5*unit.Seconds()) {
			return true, "a relative time held to the absolute one when its page was read", ""
		}
		return false, "", fmt.Sprintf(" (%s had passed since this console's time when the PHP console's page was read at %s)",
			off.Round(time.Second), when.UTC().Format(time.TimeOnly))
	}
	return false, "", ""
}
