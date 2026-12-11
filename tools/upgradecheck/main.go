// Command upgradecheck upgrades a deployment of every earlier release to the binary
// built from this checkout, and reads back what the earlier release wrote.
//
//	upgradecheck -head ./signari -pg postgres://postgres@localhost:5432
//
// For each release tag reachable from HEAD, apart from one on HEAD itself, it downloads
// that release's linux-amd64 binary, checks it against the release's SHA256SUMS, and on
// a database of its own:
//
//  1. the release bootstraps the database, an instance and an organisation, a person with
//     a password in a group, a confidential first-party application allowed the
//     authorization-code, refresh-token and client-credentials grants, and an admin token;
//  2. the release serves it: the person signs in through the authorization-code flow, and
//     their refresh token and the published signing keys are kept;
//  3. the head binary migrates the database up, verifies it and checks the audit chain;
//  4. the head binary serves it, and the release's signing keys are still published, the
//     refresh token from before the upgrade still refreshes, the person signs in again with
//     the same password, their ID token is signed with a published key, the application's
//     secret still gets a client-credentials token, and the admin token still reads the
//     person and their group through the Admin API.
//
// Exit status 0 means every release upgraded, 1 means one did not (its step and what it
// saw are printed), and 2 means the run could not start.
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	repo        = "Binary-ly/signari"
	email       = "alice@example.com"
	password    = "Upgrade-check-7Rq2-long-passphrase"
	clientID    = "upgrade-web"
	redirectURI = "http://127.0.0.1:9/callback"
	groupName   = "upgrade-staff"
	addr        = "127.0.0.1:18480"
	adminAddr   = "127.0.0.1:18481"
	issuer      = "http://" + addr
)

func main() {
	os.Exit(run())
}

func run() int {
	head := flag.String("head", "", "the binary built from this checkout")
	pg := flag.String("pg", "", "a superuser connection to a PostgreSQL server, without a database name: postgres://postgres@localhost:5432")
	root := flag.String("root", "../..", "the repository's root, for its release tags")
	only := flag.String("releases", "", "comma-separated release tags to check instead of every one before HEAD")
	cache := flag.String("cache", filepath.Join(os.TempDir(), "signari-releases"), "where downloaded releases are kept")
	flag.Parse()
	if *head == "" || *pg == "" {
		fmt.Fprintln(os.Stderr, "usage: upgradecheck -head <binary> -pg postgres://user@host:port")
		return 2
	}
	headBin, err := filepath.Abs(*head)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	tags, err := releaseTags(*root, *only)
	if err != nil || len(tags) == 0 {
		fmt.Fprintln(os.Stderr, "no releases to check:", err)
		return 2
	}
	if err := os.MkdirAll(*cache, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	work, err := os.MkdirTemp("", "upgradecheck-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	defer os.RemoveAll(work)
	rootKey := filepath.Join(work, "root-key")
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if err := os.WriteFile(rootKey, []byte(base64.StdEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}

	failed := 0
	for _, tag := range tags {
		bin, err := download(*cache, tag)
		if err != nil {
			fmt.Printf("%s: FAIL download: %v\n", tag, err)
			failed++
			continue
		}
		c := &check{tag: tag, old: bin, head: headBin, pg: strings.TrimSuffix(*pg, "/"), rootKey: rootKey, work: work}
		if err := c.run(); err != nil {
			fmt.Printf("%s: FAIL %v\n", tag, err)
			failed++
			continue
		}
		fmt.Printf("%s: upgraded and read back\n", tag)
	}
	fmt.Printf("%d releases checked, %d failed\n", len(tags), failed)
	if failed > 0 {
		return 1
	}
	return 0
}

// releaseTags lists the release tags reachable from HEAD that do not point at it,
// oldest first.
func releaseTags(root, only string) ([]string, error) {
	if only != "" {
		return strings.Split(only, ","), nil
	}
	out, err := exec.Command("git", "-C", root, "tag", "--merged", "HEAD", "--no-contains", "HEAD", "--sort=v:refname", "v*").Output()
	if err != nil {
		return nil, fmt.Errorf("git tag: %w", err)
	}
	var tags []string
	for _, t := range strings.Fields(string(out)) {
		if regexp.MustCompile(`^v\d+\.\d+\.\d+$`).MatchString(t) {
			tags = append(tags, t)
		}
	}
	return tags, nil
}

// download fetches a release's binary once and checks it against the release's SHA256SUMS.
func download(cache, tag string) (string, error) {
	name := "signari-" + tag + "-linux-amd64"
	path := filepath.Join(cache, name)
	base := "https://github.com/" + repo + "/releases/download/" + tag + "/"
	sums, err := fetch(base + "SHA256SUMS")
	if err != nil {
		return "", err
	}
	want := ""
	for _, line := range strings.Split(string(sums), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
			want = f[0]
		}
	}
	if want == "" {
		return "", fmt.Errorf("SHA256SUMS names no %s", name)
	}
	if b, err := os.ReadFile(path); err == nil && sha(b) == want {
		return path, nil
	}
	b, err := fetch(base + name)
	if err != nil {
		return "", err
	}
	if got := sha(b); got != want {
		return "", fmt.Errorf("%s has SHA-256 %s, SHA256SUMS says %s", name, got, want)
	}
	return path, os.WriteFile(path, b, 0o755)
}

func fetch(u string) ([]byte, error) {
	resp, err := http.Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s: %s", u, resp.Status)
	}
	return io.ReadAll(resp.Body)
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

type check struct {
	tag, old, head, pg, rootKey, work string

	db, orgID, userID, secret, adminToken string
	oldKids                               []string
	refresh                               string
}

func (c *check) run() error {
	c.db = "upgrade_" + strings.NewReplacer(".", "_", "-", "_").Replace(strings.TrimPrefix(c.tag, "v"))
	if _, err := c.psql("DROP DATABASE IF EXISTS " + c.db); err != nil {
		return err
	}
	if _, err := c.psql("CREATE DATABASE " + c.db); err != nil {
		return err
	}
	defer c.psql("DROP DATABASE IF EXISTS " + c.db + " WITH (FORCE)")

	if err := c.seed(); err != nil {
		return fmt.Errorf("seeding with %s: %w", c.tag, err)
	}
	if err := c.beforeUpgrade(); err != nil {
		return fmt.Errorf("serving with %s: %w", c.tag, err)
	}
	for _, args := range [][]string{{"migrate", "up"}, {"verify"}, {"audit", "verify"}} {
		if out, err := c.cmd(c.head, args...); err != nil {
			return fmt.Errorf("head %s: %w\n%s", strings.Join(args, " "), err, out)
		}
	}
	if err := c.afterUpgrade(); err != nil {
		return fmt.Errorf("serving with head: %w", err)
	}
	return nil
}

func (c *check) psql(sql string) (string, error) {
	out, err := exec.Command("psql", "-v", "ON_ERROR_STOP=1", "-qAt", c.pg+"/postgres", "-c", sql).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("psql %q: %w\n%s", sql, err, out)
	}
	return string(out), nil
}

// engineDSN is the database as signari_engine, the role every command but the bootstrap uses.
func (c *check) engineDSN() string {
	u, _ := url.Parse(c.pg)
	u.User = url.User("signari_engine")
	u.Path = "/" + c.db
	return u.String()
}

// env is the process environment with the database, the root key and the plain-HTTP
// issuer set. os/exec keeps the last of two settings of one name, so a caller may append
// another value to replace one of these.
func (c *check) env(extra ...string) []string {
	env := append(os.Environ(),
		"SIGNARI_DSN="+c.engineDSN(),
		"SIGNARI_ROOT_KEY_FILE="+c.rootKey,
		"SIGNARI_INSECURE_ISSUER=1",
	)
	return append(env, extra...)
}

func (c *check) cmd(bin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = c.env()
	out, err := cmd.CombinedOutput()
	return string(out), err
}

var (
	orgLine    = regexp.MustCompile(`(?m)^organisation ([0-9a-f-]{36})`)
	userLine   = regexp.MustCompile(`(?m)^user ([0-9a-f-]{36})`)
	secretLine = regexp.MustCompile(`(?m)^\s*client_secret (\S+)`)
	adminLine  = regexp.MustCompile(`(?m)^\s*(sgnadm_\S+)`)
)

func (c *check) seed() error {
	super, _ := url.Parse(c.pg)
	super.Path = "/" + c.db
	boot := exec.Command(c.old, "migrate", "bootstrap")
	boot.Env = append(c.env(), "SIGNARI_DSN="+super.String())
	if out, err := boot.CombinedOutput(); err != nil {
		return fmt.Errorf("migrate bootstrap: %w\n%s", err, out)
	}
	steps := []struct {
		args []string
		keep func(string) error
	}{
		{[]string{"migrate", "up"}, nil},
		{[]string{"bootstrap", "-issuer", issuer, "-email", "first@example.com"}, func(out string) error {
			return pick(orgLine, out, &c.orgID)
		}},
		{[]string{"user", "create", "-org", "{org}", "-email", email, "-password", password}, func(out string) error {
			return pick(userLine, out, &c.userID)
		}},
		{[]string{"client", "create", "-org", "{org}", "-client-id", clientID, "-name", "Upgrade check", "-redirect", redirectURI}, func(out string) error {
			return pick(secretLine, out, &c.secret)
		}},
		{[]string{"client", "set-first-party", "-client-id", clientID}, nil},
		{[]string{"client", "set-grants", "-client-id", clientID, "-grant-types", "authorization_code,refresh_token,client_credentials"}, nil},
		{[]string{"group", "create", "-org", "{org}", "-group", groupName, "-name", "Upgrade staff"}, nil},
		{[]string{"group", "member", "-org", "{org}", "-group", groupName, "-email-member", email}, nil},
		{[]string{"admin-token", "create", "-name", "upgrade-check", "-scopes", "users:read,groups:read"}, func(out string) error {
			return pick(adminLine, out, &c.adminToken)
		}},
	}
	for _, s := range steps {
		args := make([]string, len(s.args))
		for i, a := range s.args {
			args[i] = strings.ReplaceAll(a, "{org}", c.orgID)
		}
		out, err := c.cmd(c.old, args...)
		if err != nil {
			return fmt.Errorf("%s: %w\n%s", strings.Join(args, " "), err, out)
		}
		if s.keep != nil {
			if err := s.keep(out); err != nil {
				return fmt.Errorf("%s: %w\n%s", strings.Join(args, " "), err, out)
			}
		}
	}
	return nil
}

func pick(re *regexp.Regexp, out string, into *string) error {
	m := re.FindStringSubmatch(out)
	if m == nil {
		return fmt.Errorf("its output has no %s", re)
	}
	*into = m[1]
	return nil
}

// server runs a binary's serve until stopped.
type server struct {
	cmd *exec.Cmd
	log string
}

func (c *check) serve(bin, name string, extra ...string) (*server, error) {
	log := filepath.Join(c.work, c.db+"-"+name+".log")
	f, err := os.Create(log)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(bin, "serve", "-addr", addr)
	cmd.Env = append(c.env(), extra...)
	cmd.Stdout, cmd.Stderr = f, f
	if err := cmd.Start(); err != nil {
		f.Close()
		return nil, err
	}
	s := &server{cmd: cmd, log: log}
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(issuer + "/.well-known/openid-configuration")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return s, nil
			}
		}
		if cmd.ProcessState != nil {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	s.stop()
	return nil, fmt.Errorf("discovery never answered 200\n%s", tail(log))
}

func (s *server) stop() {
	_ = s.cmd.Process.Signal(os.Interrupt)
	done := make(chan struct{})
	go func() { _ = s.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		_ = s.cmd.Process.Kill()
		<-done
	}
}

func tail(path string) string {
	b, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > 15 {
		lines = lines[len(lines)-15:]
	}
	return strings.Join(lines, "\n")
}

func (c *check) beforeUpgrade() error {
	s, err := c.serve(c.old, "old")
	if err != nil {
		return err
	}
	defer s.stop()
	keys, err := jwks()
	if err != nil {
		return err
	}
	for kid := range keys {
		c.oldKids = append(c.oldKids, kid)
	}
	sort.Strings(c.oldKids)
	tok, err := c.signIn(keys)
	if err != nil {
		return fmt.Errorf("signing in: %w\n%s", err, tail(s.log))
	}
	if tok.RefreshToken == "" {
		return errors.New("the sign-in returned no refresh token")
	}
	c.refresh = tok.RefreshToken
	return nil
}

func (c *check) afterUpgrade() error {
	s, err := c.serve(c.head, "head", "SIGNARI_ADMIN_ADDR="+adminAddr, "SIGNARI_ADMIN_INSECURE=1")
	if err != nil {
		return err
	}
	defer s.stop()
	keys, err := jwks()
	if err != nil {
		return err
	}
	for _, kid := range c.oldKids {
		if _, ok := keys[kid]; !ok {
			return fmt.Errorf("the signing key %s the release published is gone", kid)
		}
	}
	disc, err := discovery()
	if err != nil {
		return err
	}
	// The refresh token issued before the upgrade.
	tok, err := c.token(disc.TokenEndpoint, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {c.refresh}})
	if err != nil {
		return fmt.Errorf("refreshing a token issued before the upgrade: %w", err)
	}
	if tok.AccessToken == "" {
		return errors.New("the refresh returned no access token")
	}
	// The same person, the same password.
	if _, err := c.signIn(keys); err != nil {
		return fmt.Errorf("signing in again: %w\n%s", err, tail(s.log))
	}
	// The application's secret. A scope is named because the client's registered ones,
	// the default, include openid, which this grant refuses: it has no person to sign in.
	cc, err := c.token(disc.TokenEndpoint, url.Values{"grant_type": {"client_credentials"}, "scope": {"email"}})
	if err != nil || cc.AccessToken == "" {
		return fmt.Errorf("client credentials with the secret from before the upgrade: %v", err)
	}
	// The admin token: the person, and the group with them in it.
	var person struct {
		Email string `json:"email"`
	}
	if err := c.admin("/admin/users/"+c.userID, &person); err != nil {
		return err
	}
	if person.Email != email {
		return fmt.Errorf("the Admin API's person has email %q", person.Email)
	}
	var groups struct {
		Groups []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"groups"`
	}
	if err := c.admin("/admin/groups", &groups); err != nil {
		return err
	}
	groupID := ""
	for _, g := range groups.Groups {
		if g.Name == groupName {
			groupID = g.ID
		}
	}
	if groupID == "" {
		return fmt.Errorf("the Admin API lists no group %s: %+v", groupName, groups)
	}
	var members json.RawMessage
	if err := c.admin("/admin/groups/"+groupID+"/members", &members); err != nil {
		return err
	}
	if !bytes.Contains(members, []byte(c.userID)) {
		return fmt.Errorf("the group's members do not include the person: %s", members)
	}
	return nil
}

func (c *check) admin(path string, into any) error {
	req, _ := http.NewRequest("GET", "http://"+adminAddr+path, nil)
	req.Header.Set("Authorization", "Bearer "+c.adminToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return fmt.Errorf("GET %s with the admin token from before the upgrade: %s %s", path, resp.Status, body)
	}
	return json.Unmarshal(body, into)
}

type disco struct {
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

func discovery() (disco, error) {
	var d disco
	b, err := fetch(issuer + "/.well-known/openid-configuration")
	if err != nil {
		return d, err
	}
	return d, json.Unmarshal(b, &d)
}

func jwks() (map[string]crypto.PublicKey, error) {
	d, err := discovery()
	if err != nil {
		return nil, err
	}
	b, err := fetch(d.JWKSURI)
	if err != nil {
		return nil, err
	}
	var set struct {
		Keys []struct {
			Kid, Kty, Crv, X, Y, N, E string
		} `json:"keys"`
	}
	if err := json.Unmarshal(b, &set); err != nil {
		return nil, err
	}
	out := map[string]crypto.PublicKey{}
	for _, k := range set.Keys {
		switch k.Kty {
		case "EC":
			if k.Crv != "P-256" {
				continue
			}
			x, y := b64int(k.X), b64int(k.Y)
			out[k.Kid] = &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
		case "RSA":
			out[k.Kid] = &rsa.PublicKey{N: b64int(k.N), E: int(b64int(k.E).Int64())}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("the JWKS has no ES256 or RSA key: %s", b)
	}
	return out, nil
}

func b64int(s string) *big.Int {
	b, _ := base64.RawURLEncoding.DecodeString(s)
	return new(big.Int).SetBytes(b)
}

type tokens struct {
	AccessToken  string `json:"access_token"`
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
}

func (c *check) token(endpoint string, form url.Values) (tokens, error) {
	var t tokens
	req, _ := http.NewRequest("POST", endpoint, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(c.secret))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return t, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return t, fmt.Errorf("%s: %s %s", form.Get("grant_type"), resp.Status, body)
	}
	return t, json.Unmarshal(body, &t)
}

var (
	formRe   = regexp.MustCompile(`(?is)<form\b[^>]*>.*?</form>`)
	actionRe = regexp.MustCompile(`(?i)\baction="([^"]*)"`)
	inputRe  = regexp.MustCompile(`(?i)<input\b[^>]*>`)
	attrRe   = regexp.MustCompile(`(?i)\b(name|value|type)="([^"]*)"`)
	titleRe  = regexp.MustCompile(`(?is)<title>(.*?)</title>`)
)

// signIn runs the authorization-code flow with PKCE as the person, and checks the ID
// token's signature and email.
func (c *check) signIn(keys map[string]crypto.PublicKey) (tokens, error) {
	var none tokens
	d, err := discovery()
	if err != nil {
		return none, err
	}
	jar, _ := cookiejar.New(nil)
	hc := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	verifier := randText()
	sum := sha256.Sum256([]byte(verifier))
	state, nonce := randText(), randText()
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {"openid email offline_access"},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
	}
	next := d.AuthorizationEndpoint + "?" + q.Encode()
	method, body := "GET", url.Values(nil)
	posted := false
	for i := 0; i < 12; i++ {
		var req *http.Request
		if method == "POST" {
			req, _ = http.NewRequest("POST", next, strings.NewReader(body.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		} else {
			req, _ = http.NewRequest("GET", next, nil)
		}
		resp, err := hc.Do(req)
		if err != nil {
			return none, err
		}
		page, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if loc := resp.Header.Get("Location"); resp.StatusCode/100 == 3 && loc != "" {
			if strings.HasPrefix(loc, redirectURI) {
				back, _ := url.Parse(loc)
				if e := back.Query().Get("error"); e != "" {
					return none, fmt.Errorf("the sign-in ended with %s: %s", e, back.Query().Get("error_description"))
				}
				if back.Query().Get("state") != state {
					return none, errors.New("the sign-in returned another state")
				}
				return c.redeem(d.TokenEndpoint, back.Query().Get("code"), verifier, nonce, keys)
			}
			next, method = resolve(next, loc), "GET"
			continue
		}
		if resp.StatusCode != 200 {
			return none, fmt.Errorf("%s %s: %s %s", method, next, resp.Status, title(page))
		}
		if posted {
			return none, fmt.Errorf("after the password, a page instead of the application: %s", title(page))
		}
		form, action, ok := passwordForm(page)
		if !ok {
			return none, fmt.Errorf("a page with no password form: %s", title(page))
		}
		form.Set("username", email)
		form.Set("password", password)
		next, method, body, posted = resolve(next, action), "POST", form, true
	}
	return none, errors.New("the sign-in went round too many times")
}

func passwordForm(page []byte) (url.Values, string, bool) {
	for _, f := range formRe.FindAll(page, -1) {
		if !bytes.Contains(bytes.ToLower(f), []byte(`type="password"`)) {
			continue
		}
		m := actionRe.FindSubmatch(f)
		if m == nil {
			continue
		}
		vals := url.Values{}
		for _, in := range inputRe.FindAll(f, -1) {
			attrs := map[string]string{}
			for _, a := range attrRe.FindAllSubmatch(in, -1) {
				attrs[strings.ToLower(string(a[1]))] = unescape(string(a[2]))
			}
			if attrs["name"] == "" || attrs["type"] == "checkbox" || attrs["type"] == "submit" {
				continue
			}
			vals.Set(attrs["name"], attrs["value"])
		}
		return vals, unescape(string(m[1])), true
	}
	return nil, "", false
}

func unescape(s string) string {
	return strings.NewReplacer("&amp;", "&", "&#43;", "+", "&#34;", `"`, "&#39;", "'", "&lt;", "<", "&gt;", ">", "&quot;", `"`).Replace(s)
}

func title(page []byte) string {
	if m := titleRe.FindSubmatch(page); m != nil {
		return strings.TrimSpace(string(m[1]))
	}
	if len(page) > 200 {
		page = page[:200]
	}
	return strings.TrimSpace(string(page))
}

func resolve(base, ref string) string {
	b, err := url.Parse(base)
	if err != nil {
		return ref
	}
	r, err := url.Parse(ref)
	if err != nil {
		return ref
	}
	return b.ResolveReference(r).String()
}

func (c *check) redeem(endpoint, code, verifier, nonce string, keys map[string]crypto.PublicKey) (tokens, error) {
	tok, err := c.token(endpoint, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	})
	if err != nil {
		return tok, err
	}
	claims, err := verifyJWT(tok.IDToken, keys)
	if err != nil {
		return tok, fmt.Errorf("the ID token: %w", err)
	}
	if claims["iss"] != issuer || claims["nonce"] != nonce || claims["email"] != email {
		return tok, fmt.Errorf("the ID token says iss %v, nonce %v, email %v", claims["iss"], claims["nonce"], claims["email"])
	}
	if aud, ok := claims["aud"].(string); ok && aud != clientID {
		return tok, fmt.Errorf("the ID token is for %s", aud)
	}
	return tok, nil
}

// verifyJWT checks an ES256 or RS256 compact JWS against the published keys.
func verifyJWT(jwt string, keys map[string]crypto.PublicKey) (map[string]any, error) {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a compact JWS")
	}
	var header struct{ Alg, Kid string }
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(hb, &header); err != nil {
		return nil, err
	}
	key, ok := keys[header.Kid]
	if !ok {
		return nil, fmt.Errorf("signed with %s, which the JWKS does not publish", header.Kid)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		if header.Alg != "ES256" || len(sig) != 64 {
			return nil, fmt.Errorf("an EC key with alg %s", header.Alg)
		}
		r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(k, digest[:], r, s) {
			return nil, errors.New("the signature does not verify")
		}
	case *rsa.PublicKey:
		if header.Alg != "RS256" {
			return nil, fmt.Errorf("an RSA key with alg %s", header.Alg)
		}
		if err := rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], sig); err != nil {
			return nil, err
		}
	}
	pb, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var claims map[string]any
	return claims, json.Unmarshal(pb, &claims)
}

// randText is 32 random bytes as 43 base64url characters, the shortest code verifier
// RFC 7636 §4.1 allows.
func randText() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
