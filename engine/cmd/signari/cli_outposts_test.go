package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"signari.dev/engine/internal/store/storetest"
)

// outpOrg makes an organisation in an instance of its own, both removed when the
// test ends, and returns the test database's DSN, a connection and the
// organisation's id. Commands that seal a secret find a root key.
func outpOrg(t *testing.T) (dsn string, db *pgx.Conn, org string) {
	t.Helper()
	dsn = os.Getenv("SIGNARI_TEST_DSN")
	if dsn == "" {
		t.Skip("SIGNARI_TEST_DSN not set")
	}
	if os.Getenv("SIGNARI_ROOT_KEY") == "" {
		t.Setenv("SIGNARI_ROOT_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	}
	ctx := context.Background()
	db, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close(context.Background()) })
	if err := db.QueryRow(ctx, `
		WITH i AS (INSERT INTO core.instances (issuer, display_name)
		           VALUES ('https://outp-cli-' || gen_random_uuid() || '.test', 'Outpost CLI test') RETURNING id)
		INSERT INTO core.organizations (instance_id, slug, display_name)
		SELECT id, 'op' || substr(gen_random_uuid()::text, 1, 8), 'Outposts' FROM i RETURNING id::text, slug`).
		Scan(&org, new(string)); err != nil {
		t.Fatal(err)
	}
	storetest.Forget(t, db, org)
	return dsn, db, org
}

// outpSlug is the slug of an organisation, as the deployment-wide listings name it.
func outpSlug(t *testing.T, db *pgx.Conn, org string) string {
	t.Helper()
	var slug string
	if err := db.QueryRow(context.Background(), `SELECT slug FROM core.organizations WHERE id = $1::uuid`, org).
		Scan(&slug); err != nil {
		t.Fatal(err)
	}
	return slug
}

// outpCLI runs one command through the dispatch against the test database and
// returns what it printed.
func outpCLI(t *testing.T, dsn string, args ...string) (string, error) {
	t.Helper()
	return captureStdout(t, func() error { return run(append(args, "-dsn", dsn)) })
}

// outpSays fails the test unless the command succeeded and printed each of want.
func outpSays(t *testing.T, what, out string, err error, want ...string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s was refused: %v\n%s", what, err, out)
	}
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("%s printed no %q:\n%s", what, w, out)
		}
	}
}

// outpRefused fails the test unless the command was refused saying says.
func outpRefused(t *testing.T, what string, err error, says string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), says) {
		t.Errorf("%s answered %v, want a refusal saying %q", what, err, says)
	}
}

// outpRows reads what a listing printed with -o json.
func outpRows(t *testing.T, out string) []map[string]any {
	t.Helper()
	var rows []map[string]any
	if err := json.Unmarshal([]byte(out), &rows); err != nil {
		t.Fatalf("not a JSON array: %v\n%.400s", err, out)
	}
	return rows
}

var outpToken = regexp.MustCompile(`SIGNARI_OUTPOST_TOKEN=(\S+)`)

// An operator registers outposts of each kind, sees the token once, and the
// core holds only its hash; lists them, changes an LDAP outpost's search
// group, takes one out of service and back, rotates a token so the old one no
// longer matches, and removes it. The refusals along the way name the flag or
// the outpost.
func TestAnOutpostIsRegisteredRotatedAndRemoved(t *testing.T) {
	dsn, db, org := outpOrg(t)
	ctx := context.Background()
	stamp := time.Now().UnixNano()
	group := fmt.Sprintf("outp-searchers-%d", stamp)
	if _, err := outpCLI(t, dsn, "group", "create", "-org", org, "-group", group); err != nil {
		t.Fatal(err)
	}
	holds := func(name, token string) bool {
		t.Helper()
		var same bool
		if err := db.QueryRow(ctx, `SELECT token_hash = sha256(convert_to($3, 'UTF8')) FROM core.outposts
			WHERE org_id = $1::uuid AND name = $2`, org, name, token).Scan(&same); err != nil {
			t.Fatal(err)
		}
		return same
	}

	_, err := outpCLI(t, dsn, "outpost", "create", "-org", org, "-kind-outpost", "ldap")
	outpRefused(t, "create with no name", err, "give -name")
	_, err = outpCLI(t, dsn, "outpost", "create", "-name", "dmz", "-kind-outpost", "ldap")
	outpRefused(t, "create with no org", err, "give -org")
	_, err = outpCLI(t, dsn, "outpost", "create", "-org", org, "-name", "dmz", "-kind-outpost", "smtp")
	outpRefused(t, "create of a kind there is none of", err, "give -kind-outpost")
	_, err = outpCLI(t, dsn, "outpost", "create", "-org", org, "-name", "dmz", "-kind-outpost", "ldap",
		"-search-group", "no-such-group")
	outpRefused(t, "create searching a group that is not there", err, `no group named "no-such-group"`)
	_, err = outpCLI(t, dsn, "outpost", "create", "-org", org, "-name", "dmz", "-kind-outpost", "radius",
		"-search-group", group)
	outpRefused(t, "create a RADIUS outpost with a search group", err, "-search-group:")

	out, err := outpCLI(t, dsn, "outpost", "create", "-org", org, "-name", "dmz", "-kind-outpost", "ldap",
		"-search-group", group)
	outpSays(t, "create ldap", out, err, "outpost dmz (ldap)", "-ldap-base-dn", "The token is shown once")
	m := outpToken.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no token printed:\n%s", out)
	}
	first := m[1]
	if !holds("dmz", first) {
		t.Error("the core does not hold the hash of the token it printed")
	}
	_, err = outpCLI(t, dsn, "outpost", "create", "-org", org, "-name", "dmz", "-kind-outpost", "ldap")
	outpRefused(t, "create the same name twice", err, `an outpost called "dmz" already exists`)
	for kind, says := range map[string]string{
		"radius":  "-radius-clients devices.conf",
		"desktop": "credential provider or PAM module",
		"pdp":     "evaluation API",
		"proxy":   "/proxy/verify itself",
	} {
		out, err := outpCLI(t, dsn, "outpost", "create", "-org", org, "-name", "branch-"+kind, "-kind-outpost", kind)
		outpSays(t, "create "+kind, out, err, "outpost branch-"+kind+" ("+kind+")", says)
	}

	out, err = outpCLI(t, dsn, "outpost", "list", "-org", org)
	outpSays(t, "list", out, err, "search: members of "+group, "never called", "branch-radius")
	out, err = outpCLI(t, dsn, "outpost", "list", "-org", org, "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]string{}
	for _, r := range outpRows(t, out) {
		kinds[r["name"].(string)] = r["kind"].(string)
		if r["name"] == "dmz" && r["search_group"] != group {
			t.Errorf("list -o json gives dmz the search group %v", r["search_group"])
		}
	}
	if len(kinds) != 5 || kinds["dmz"] != "ldap" || kinds["branch-pdp"] != "pdp" {
		t.Errorf("list -o json shows %v", kinds)
	}
	_, err = outpCLI(t, dsn, "outpost", "list")
	outpRefused(t, "list with no org", err, "give -org")

	// The search group, cleared and set back.
	out, err = outpCLI(t, dsn, "outpost", "search-group", "-org", org, "-name", "dmz")
	outpSays(t, "search-group cleared", out, err, "outpost dmz: each person sees only their own entry")
	out, err = outpCLI(t, dsn, "outpost", "list", "-org", org)
	outpSays(t, "list after clearing", out, err, "search: own entry only")
	out, err = outpCLI(t, dsn, "outpost", "search-group", "-org", org, "-name", "dmz", "-search-group", group)
	outpSays(t, "search-group set", out, err, "members of "+group+" may search the whole directory")
	_, err = outpCLI(t, dsn, "outpost", "search-group", "-org", org, "-name", "nowhere", "-search-group", group)
	outpRefused(t, "search-group of an outpost that is not there", err, `no outpost called "nowhere"`)
	_, err = outpCLI(t, dsn, "outpost", "search-group", "-org", org)
	outpRefused(t, "search-group with no name", err, "give -org and -name")

	// Out of service and back.
	enabled := func() bool {
		t.Helper()
		var on bool
		if err := db.QueryRow(ctx, `SELECT enabled FROM core.outposts WHERE org_id = $1::uuid AND name = 'dmz'`, org).
			Scan(&on); err != nil {
			t.Fatal(err)
		}
		return on
	}
	out, err = outpCLI(t, dsn, "outpost", "disable", "-org", org, "-name", "dmz")
	outpSays(t, "disable", out, err, "outpost dmz is disabled")
	if enabled() {
		t.Error("the outpost is still enabled")
	}
	out, err = outpCLI(t, dsn, "outpost", "list", "-org", org)
	outpSays(t, "list a disabled outpost", out, err, "DISABLED")
	out, err = outpCLI(t, dsn, "outpost", "enable", "-org", org, "-name", "dmz")
	outpSays(t, "enable", out, err, "outpost dmz is enabled")
	if !enabled() {
		t.Error("the outpost is still disabled")
	}
	_, err = outpCLI(t, dsn, "outpost", "disable", "-org", org, "-name", "nowhere")
	outpRefused(t, "disable an outpost that is not there", err, `no outpost called "nowhere"`)
	_, err = outpCLI(t, dsn, "outpost", "enable", "-org", org)
	outpRefused(t, "enable with no name", err, "give -org and -name")

	// A new token: the old one stops matching.
	out, err = outpCLI(t, dsn, "outpost", "rotate", "-org", org, "-name", "dmz")
	outpSays(t, "rotate", out, err, "The token is shown once. The old one has stopped")
	m = outpToken.FindStringSubmatch(out)
	if m == nil || m[1] == first {
		t.Fatalf("rotate printed no new token:\n%s", out)
	}
	if !holds("dmz", m[1]) || holds("dmz", first) {
		t.Error("after rotation the core does not hold the new token alone")
	}
	_, err = outpCLI(t, dsn, "outpost", "rotate", "-org", org, "-name", "nowhere")
	outpRefused(t, "rotate an outpost that is not there", err, `no outpost called "nowhere"`)
	_, err = outpCLI(t, dsn, "outpost", "rotate", "-org", org)
	outpRefused(t, "rotate with no name", err, "give -org and -name")

	out, err = outpCLI(t, dsn, "outpost", "remove", "-org", org, "-name", "dmz")
	outpSays(t, "remove", out, err, "outpost dmz and its token are gone")
	var left int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM core.outposts WHERE org_id = $1::uuid AND name = 'dmz'`, org).
		Scan(&left); err != nil || left != 0 {
		t.Errorf("%d outposts called dmz are left (%v)", left, err)
	}
	_, err = outpCLI(t, dsn, "outpost", "remove", "-org", org, "-name", "dmz")
	outpRefused(t, "remove twice", err, `no outpost called "dmz"`)
	_, err = outpCLI(t, dsn, "outpost", "remove", "-org", org)
	outpRefused(t, "remove with no name", err, "give -org and -name")
}

// `outpost run` stops at each thing it cannot do before it serves: no kind, an
// LDAP outpost with no base DN or no TLS, a RADIUS device file that holds a
// secret too short or is readable by others, and an address something else
// already holds. Nothing here serves; each answer comes back.
func TestAnOutpostRunStopsAtWhatItCannotServe(t *testing.T) {
	t.Setenv("SIGNARI_DSN", "")
	t.Setenv("SIGNARI_OUTPOST_TOKEN", "from-the-environment")
	t.Setenv("SIGNARI_LDAP_SEARCH_GROUP", "not-the-registration's")
	// The kind the core says the token was issued for. Atomic: a heartbeat from
	// the run before may still be in flight as the next case changes it.
	var kind atomic.Value
	kind.Store("ldap")
	core := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "no token", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"name":"dmz","kind":"` + kind.Load().(string) + `","search_group":"searchers"}`))
	}))
	t.Cleanup(core.Close)
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = held.Close() })
	heldUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = heldUDP.Close() })
	dir := t.TempDir()
	devices := func(name, body string, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	good := devices("devices.conf", "# switches\nswitch-1 10.0.0.0/24 a-long-enough-shared-secret\n", 0o600)
	short := devices("short.conf", "switch-1 10.0.0.0/24 short\n", 0o600)
	open := devices("open.conf", "switch-1 10.0.0.0/24 a-long-enough-shared-secret\n", 0o644)

	runOutpost := func(args ...string) error {
		return run(append([]string{"outpost", "run", "-core", core.URL}, args...))
	}
	if err := runOutpost("-kind-outpost", ""); err == nil || !strings.Contains(err.Error(), "give -kind-outpost") {
		t.Errorf("no kind answered %v", err)
	}
	for _, c := range []struct {
		kind string
		args []string
		says string
	}{
		{"ldap", []string{"-kind-outpost", "ldap"}, "give -ldap-base-dn"},
		{"ldap", []string{"-kind-outpost", "ldap", "-ldap-base-dn", "dc=example,dc=test", "-addr", held.Addr().String()},
			"needs -tls-cert and -tls-key"},
		{"ldap", []string{"-kind-outpost", "ldap", "-ldap-base-dn", "dc=example,dc=test", "-ldap-insecure",
			"-addr", held.Addr().String()}, "address already in use"},
		{"radius", []string{"-kind-outpost", "radius", "-radius-clients", filepath.Join(dir, "absent.conf")},
			"no such file"},
		{"radius", []string{"-kind-outpost", "radius", "-radius-clients", open}, "chmod 600"},
		{"radius", []string{"-kind-outpost", "radius", "-radius-clients", short}, "line 1"},
		{"radius", []string{"-kind-outpost", "radius", "-radius-clients", good, "-addr", heldUDP.LocalAddr().String()},
			"address already in use"},
	} {
		kind.Store(c.kind)
		err := runOutpost(c.args...)
		if err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("outpost run %v answered %v, want %q", c.args, err, c.says)
		}
	}
}

func TestRADIUSClientSecretFile(t *testing.T) {
	dsn, db, org := outpOrg(t)
	const secret = " secret-with-significant-spaces "
	path := filepath.Join(t.TempDir(), "radius")
	args := []string{"radius", "add-client", "-org", org, "-name", "example", "-network", "192.0.2.12/32"}
	check := func(want string, extra ...string) {
		t.Helper()
		out, err := outpCLI(t, dsn, append(args, extra...)...)
		if strings.Contains(out+fmt.Sprint(err), strings.TrimSpace(secret)) {
			t.Fatal("secret in CLI output")
		}
		if want != "" {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("wanted %q, got %v", want, err)
			}
			return
		}
		if err != nil || !strings.Contains(out, "registered example") {
			t.Fatalf("file registration: %v", err)
		}
	}
	check("choose either", "-secret", secret, "-secret-file", path)
	check("choose either", "-secret=", "-secret-file", path)
	check("choose either", "-secret", secret, "-secret-file=")
	check("-secret-file", "-secret-file=")
	for _, value := range []string{"", secret + "\nextra", strings.Repeat("x", 65537)} {
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		check("one nonempty line", "-secret-file", path)
	}
	if err := os.WriteFile(path, []byte("short\n"), 0600); err != nil {
		t.Fatal(err)
	}
	check("at least", "-secret-file", path)
	if err := os.WriteFile(path, []byte(secret+"\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	check("private file", "-secret-file", path)
	if err := os.Chmod(path, 0400); err != nil {
		t.Fatal(err)
	}
	t.Run("engine setting", func(t *testing.T) {
		t.Setenv("SIGNARI_ROOT_KEY_FILE", path)
		out, err := outpCLI(t, dsn, append(args, "-secret-file", path)...)
		if err == nil || !strings.Contains(err.Error(), "SIGNARI_ROOT_KEY_FILE") || strings.Contains(out+err.Error(), secret) {
			t.Fatal("did not refuse engine setting safely")
		}
	})
	var rows int
	if err := db.QueryRow(t.Context(), "SELECT count(*) FROM core.radius_clients WHERE org_id=$1", org).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("failed attempt wrote a row: %d (%v)", rows, err)
	}
	check("", "-secret-file", path)
	pool, err := pgxpool.New(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	root, err := rootKey()
	if err != nil {
		t.Fatal(err)
	}
	clients, err := loadRADIUSClients(t.Context(), pool, org, root)
	if err != nil || len(clients) != 1 || clients[0].Secret != secret {
		t.Fatal("listener did not recover the exact value")
	}
}

// A network device is registered with a secret the listener unseals, listed
// across the deployment, taken out of service so the listener no longer loads
// it and put back; a group is given a VLAN and a filter and has them taken away.
func TestARADIUSDeviceIsRegisteredDisabledAndAGroupAuthorised(t *testing.T) {
	dsn, db, org := outpOrg(t)
	ctx := context.Background()
	stamp := time.Now().UnixNano()
	name := fmt.Sprintf("outp-switch-%d", stamp)
	const secret = "a-long-enough-shared-secret-for-radius"

	for _, c := range []struct {
		args []string
		says string
	}{
		{[]string{"-name", name, "-network", "10.20.0.0/24", "-secret", secret}, "give -org"},
		{[]string{"-org", org, "-network", "10.20.0.0/24", "-secret", secret}, "give -name"},
		{[]string{"-org", org, "-name", name, "-secret", secret}, "give -network"},
		{[]string{"-org", org, "-name", name, "-network", "10.20.0.0/24"}, "give -secret"},
		{[]string{"-org", org, "-name", name, "-network", "10.20.0.0/24", "-secret", "short"}, "at least"},
	} {
		_, err := outpCLI(t, dsn, append([]string{"radius", "add-client"}, c.args...)...)
		outpRefused(t, "add-client "+strings.Join(c.args, " "), err, c.says)
	}
	out, err := outpCLI(t, dsn, "radius", "add-client", "-org", org, "-name", name, "-network", "10.20.0.0/24",
		"-secret", secret)
	outpSays(t, "add-client", out, err, "registered "+name, "network : 10.20.0.0/24")
	_, err = outpCLI(t, dsn, "radius", "add-client", "-org", org, "-name", name+"-again", "-network", "10.20.0.0/24",
		"-secret", secret)
	outpRefused(t, "add-client for a range already registered", err, "already registered")

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	root, err := rootKey()
	if err != nil {
		t.Fatal(err)
	}
	loaded := func() (found bool) {
		t.Helper()
		clients, err := loadRADIUSClients(ctx, pool, org, root)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range clients {
			if c.Name == name {
				if c.Secret != secret {
					t.Errorf("the listener unsealed %q, not the secret registered", c.Secret)
				}
				found = true
			}
		}
		return found
	}
	if !loaded() {
		t.Fatal("the listener does not load the device just registered")
	}

	slug := outpSlug(t, db, org)
	out, err = outpCLI(t, dsn, "radius", "list")
	outpSays(t, "list", out, err, "10.20.0.0/24", slug)
	listed := func() map[string]any {
		t.Helper()
		out, err := outpCLI(t, dsn, "radius", "list", "-o", "json")
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range outpRows(t, out) {
			if r["name"] == name {
				return r
			}
		}
		t.Fatalf("radius list -o json leaves out %s", name)
		return nil
	}
	if r := listed(); r["network"] != "10.20.0.0/24" || r["org"] != slug || r["enabled"] != true {
		t.Errorf("list -o json shows the device as %v", r)
	}

	out, err = outpCLI(t, dsn, "radius", "disable-client", "-org", org, "-name", name)
	outpSays(t, "disable-client", out, err, "disabled "+name, "does NOT end sessions")
	if loaded() {
		t.Error("the listener still loads a disabled device")
	}
	if listed()["enabled"] != false {
		t.Error("radius list shows a disabled device as enabled")
	}
	out, err = outpCLI(t, dsn, "radius", "enable-client", "-org", org, "-name", name)
	outpSays(t, "enable-client", out, err, "enabled "+name)
	if !loaded() {
		t.Error("the listener does not load a device put back in service")
	}
	_, err = outpCLI(t, dsn, "radius", "disable-client", "-org", org)
	outpRefused(t, "disable-client with no name", err, "give -name")
	_, err = outpCLI(t, dsn, "radius", "enable-client", "-org", org, "-name", "no-such-device")
	outpRefused(t, "enable-client of a device that is not there", err, `no RADIUS client "no-such-device"`)

	// A group's network access.
	group := fmt.Sprintf("outp-staff-%d", stamp)
	if _, err := outpCLI(t, dsn, "group", "create", "-org", org, "-group", group); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		says string
	}{
		{[]string{"-org", org, "-vlan", "20"}, "give -org and -group"},
		{[]string{"-org", org, "-group", "no-such-group", "-vlan", "20"}, `no group named "no-such-group"`},
		{[]string{"-org", org, "-group", group}, "give at least one of -vlan"},
		{[]string{"-org", org, "-group", group, "-vlan", "5000"}, "1 to 4094"},
		{[]string{"-org", org, "-group", group, "-vendor-attributes", "nonsense"}, "is not vendor:type=value"},
		{[]string{"-org", org, "-group", group, "-remove"}, "carries no RADIUS authorisation"},
	} {
		_, err := outpCLI(t, dsn, append([]string{"radius", "authorize"}, c.args...)...)
		outpRefused(t, "authorize "+strings.Join(c.args, " "), err, c.says)
	}
	out, err = outpCLI(t, dsn, "radius", "authorize", "-org", org, "-group", group, "-vlan", "20", "-filter-id", "staff",
		"-session-timeout", "3600", "-radius-class", "staff-class", "-vendor-attributes", "9:1=shell:priv-lvl=15",
		"-priority", "5")
	outpSays(t, "authorize", out, err, "VLAN      : 20", "Filter-Id : staff", "timeout   : 3600 seconds",
		"Class     : staff-class", "vendor    : 9:1=shell:priv-lvl=15", "priority  : 5")
	var vlan, priority int
	if err := db.QueryRow(ctx, `SELECT a.vlan_id, a.priority FROM core.radius_group_authorization a
		JOIN core.groups g ON g.id = a.group_id WHERE a.org_id = $1::uuid AND g.name = $2`, org, group).
		Scan(&vlan, &priority); err != nil || vlan != 20 || priority != 5 {
		t.Errorf("the group is authorised on VLAN %d at priority %d (%v)", vlan, priority, err)
	}
	out, err = outpCLI(t, dsn, "radius", "authorize", "-org", org, "-group", group, "-remove")
	outpSays(t, "authorize -remove", out, err, "no longer carries a VLAN or filter")
	var rows int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM core.radius_group_authorization WHERE org_id = $1::uuid`, org).
		Scan(&rows); err != nil || rows != 0 {
		t.Errorf("%d authorisations left after -remove (%v)", rows, err)
	}
}

// A remote-access connection is registered, listed, taken out of service and
// back, given guacd parameters and limits, with each refusal an operator meets.
func TestARemoteAccessConnectionIsListedLimitedAndSwitchedOff(t *testing.T) {
	dsn, db, org := outpOrg(t)
	ctx := context.Background()
	stamp := time.Now().UnixNano()
	slug := fmt.Sprintf("outp-desk-%d", stamp)
	group := fmt.Sprintf("outp-admins-%d", stamp)
	if _, err := outpCLI(t, dsn, "group", "create", "-org", org, "-group", group); err != nil {
		t.Fatal(err)
	}

	_, err := outpCLI(t, dsn, "rac", "add", "-org", org, "-host", "desk.internal")
	outpRefused(t, "add with no slug", err, "give -slug")
	_, err = outpCLI(t, dsn, "rac", "add", "-org", org, "-slug", slug)
	outpRefused(t, "add with no host", err, "give -host")
	_, err = outpCLI(t, dsn, "rac", "add", "-org", org, "-slug", slug, "-host", "desk.internal", "-protocol", "telnet")
	outpRefused(t, "add over telnet", err, "-protocol must be rdp, vnc or ssh")
	out, err := outpCLI(t, dsn, "rac", "add", "-org", org, "-slug", slug, "-name", "Front desk", "-host", "desk.internal",
		"-protocol", "vnc", "-group", group, "-recording-path", "/var/lib/signari/recordings")
	outpSays(t, "add", out, err, "registered Front desk (vnc to desk.internal)", "restricted to group: "+group,
		"the viewer asks the person opening it")
	_, err = outpCLI(t, dsn, "rac", "add", "-org", org, "-slug", slug, "-host", "desk.internal", "-protocol", "vnc")
	outpRefused(t, "add the same slug twice", err, "already exists")
	out, err = outpCLI(t, dsn, "rac", "add", "-org", org, "-slug", slug+"-open", "-host", "open.internal", "-protocol", "ssh")
	outpSays(t, "add with no group", out, err, "WARNING: no -group was given", "sessions are not recorded")

	out, err = outpCLI(t, dsn, "rac", "list")
	outpSays(t, "list", out, err, slug, "desk.internal:")
	listed := func() map[string]any {
		t.Helper()
		out, err := outpCLI(t, dsn, "rac", "list", "-o", "json")
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range outpRows(t, out) {
			if r["slug"] == slug {
				return r
			}
		}
		t.Fatalf("rac list -o json leaves out %s", slug)
		return nil
	}
	if r := listed(); r["group"] != group || r["recorded"] != true || r["enabled"] != true || r["protocol"] != "vnc" {
		t.Errorf("rac list -o json shows %v", r)
	}

	out, err = outpCLI(t, dsn, "rac", "disable", "-org", org, "-slug", slug)
	outpSays(t, "disable", out, err, slug+" is disabled")
	if listed()["enabled"] != false {
		t.Error("the connection is still enabled")
	}
	out, err = outpCLI(t, dsn, "rac", "enable", "-org", org, "-slug", slug)
	outpSays(t, "enable", out, err, slug+" is enabled")
	if listed()["enabled"] != true {
		t.Error("the connection is still disabled")
	}
	_, err = outpCLI(t, dsn, "rac", "disable", "-org", org)
	outpRefused(t, "disable with no slug", err, "give -slug")
	_, err = outpCLI(t, dsn, "rac", "enable", "-org", org, "-slug", "no-such-desk")
	outpRefused(t, "enable a connection that is not there", err, `no remote-access connection "no-such-desk"`)
	_, err = outpCLI(t, dsn, "rac", "enable", "-slug", slug)
	outpRefused(t, "enable with no org among several", err, "give -org")

	// guacd parameters.
	out, err = outpCLI(t, dsn, "rac", "set-parameters", "-org", org, "-slug", slug, "-rac-params",
		"security=nla, ignore-cert=true")
	outpSays(t, "set-parameters", out, err, slug+": ignore-cert, security, from the next connection")
	var params map[string]string
	if err := db.QueryRow(ctx, `SELECT parameters FROM core.rac_connections WHERE org_id = $1::uuid AND slug = $2`,
		org, slug).Scan(&params); err != nil {
		t.Fatal(err)
	}
	if params["security"] != "nla" || params["ignore-cert"] != "true" || len(params) != 2 {
		t.Errorf("the connection holds the parameters %v", params)
	}
	for _, c := range []struct{ params, says string }{
		{"hostname=elsewhere", "hostname is not a parameter: it is set with -host"},
		{"security=nla,security=rdp", "names security twice"},
		{"security", "takes name=value pairs"},
	} {
		_, err := outpCLI(t, dsn, "rac", "set-parameters", "-org", org, "-slug", slug, "-rac-params", c.params)
		outpRefused(t, "set-parameters "+c.params, err, c.says)
	}
	_, err = outpCLI(t, dsn, "rac", "set-parameters", "-org", org, "-slug", "no-such-desk", "-rac-params", "security=nla")
	outpRefused(t, "set-parameters of a connection that is not there", err, "no remote-access connection")
	_, err = outpCLI(t, dsn, "rac", "set-parameters", "-org", org)
	outpRefused(t, "set-parameters with no slug", err, "give -slug")
	out, err = outpCLI(t, dsn, "rac", "set-parameters", "-org", org, "-slug", slug)
	outpSays(t, "set-parameters to none", out, err, "no parameters; guacd's defaults apply")

	// Limits: what is not given is kept.
	out, err = outpCLI(t, dsn, "rac", "limits", "-org", org, "-slug", slug, "-max-connections", "2", "-max-duration", "1h")
	outpSays(t, "limits", out, err, slug+": limits set")
	out, err = outpCLI(t, dsn, "rac", "limits", "-org", org, "-slug", slug, "-max-connections", "3")
	outpSays(t, "limits again", out, err, slug+": limits set")
	if r := listed(); r["max_connections"] != float64(3) || r["max_duration_seconds"] != float64(3600) {
		t.Errorf("the connection's limits are %v and %v, want 3 and 3600", r["max_connections"], r["max_duration_seconds"])
	}
	_, err = outpCLI(t, dsn, "rac", "limits", "-org", org, "-slug", slug)
	outpRefused(t, "limits with neither", err, "give -max-connections, -max-duration or both")
	_, err = outpCLI(t, dsn, "rac", "limits", "-org", org, "-max-connections", "1")
	outpRefused(t, "limits with no slug", err, "give -slug")
	_, err = outpCLI(t, dsn, "rac", "limits", "-org", org, "-slug", "no-such-desk", "-max-connections", "1")
	outpRefused(t, "limits of a connection that is not there", err, `no connection "no-such-desk"`)
}
