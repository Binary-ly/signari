// Package drill runs a Signari deployment from its binary for the drills in this module:
// a database seeded through the CLI, the binary serving it, a person signing in through
// the authorization-code flow as a browser does, and the published signing keys checked
// against what is issued. Standard library only, and nothing from the engine, so a drill
// drives a release exactly as an operator would.
package drill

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
	"strings"
	"time"
)

// The person, application and group every drill seeds.
const (
	Repo        = "Binary-ly/signari"
	Email       = "alice@example.com"
	Password    = "Upgrade-check-7Rq2-long-passphrase"
	ClientID    = "upgrade-web"
	RedirectURI = "http://127.0.0.1:9/callback"
	GroupName   = "upgrade-staff"
)

// Deployment is one database and the binary serving it.
type Deployment struct {
	// PG is a superuser connection to a PostgreSQL server, without a database name.
	PG string
	// DB is the deployment's database on it.
	DB string
	// RootKey is the root key's file.
	RootKey string
	// Work holds the servers' logs.
	Work string
	// Addr is where serve listens, and AdminAddr the Admin API.
	Addr, AdminAddr string
	// IssuerURL is the issuer when it is not Addr, as behind a load balancer.
	IssuerURL string

	// Set by Seed.
	OrgID, UserID, Secret, AdminToken string
}

// Issuer is the plain-HTTP issuer the deployment is bootstrapped with and served at.
func (d *Deployment) Issuer() string {
	if d.IssuerURL != "" {
		return d.IssuerURL
	}
	return "http://" + d.Addr
}

// Psql runs one statement on the server's postgres database as the superuser.
func (d *Deployment) Psql(sql string) (string, error) {
	out, err := exec.Command("psql", "-v", "ON_ERROR_STOP=1", "-qAt", strings.TrimSuffix(d.PG, "/")+"/postgres", "-c", sql).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("psql %q: %w\n%s", sql, err, out)
	}
	return string(out), nil
}

// CreateDB makes the deployment's database, empty, dropping any left from an earlier run.
func (d *Deployment) CreateDB() error {
	if _, err := d.Psql("DROP DATABASE IF EXISTS " + d.DB + " WITH (FORCE)"); err != nil {
		return err
	}
	_, err := d.Psql("CREATE DATABASE " + d.DB)
	return err
}

// DropDB removes the deployment's database.
func (d *Deployment) DropDB() error {
	_, err := d.Psql("DROP DATABASE IF EXISTS " + d.DB + " WITH (FORCE)")
	return err
}

// SuperDSN is the database as the superuser, which the bootstrap and pg_dump need.
func (d *Deployment) SuperDSN() string {
	u, _ := url.Parse(d.PG)
	u.Path = "/" + d.DB
	return u.String()
}

// EngineDSN is the database as signari_engine, the role every command but the bootstrap uses.
func (d *Deployment) EngineDSN() string {
	u, _ := url.Parse(d.PG)
	u.User = url.User("signari_engine")
	u.Path = "/" + d.DB
	return u.String()
}

// Env is the process environment with the database, the root key and the plain-HTTP
// issuer set. os/exec keeps the last of two settings of one name, so extra may replace one.
func (d *Deployment) Env(extra ...string) []string {
	env := append(os.Environ(),
		"SIGNARI_DSN="+d.EngineDSN(),
		"SIGNARI_ROOT_KEY_FILE="+d.RootKey,
		"SIGNARI_INSECURE_ISSUER=1",
	)
	return append(env, extra...)
}

// Cmd runs a command of bin against the deployment and returns what it printed.
func (d *Deployment) Cmd(bin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = d.Env()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s: %w\n%s", strings.Join(args, " "), err, out)
	}
	return string(out), nil
}

var (
	orgLine    = regexp.MustCompile(`(?m)^organisation ([0-9a-f-]{36})`)
	userLine   = regexp.MustCompile(`(?m)^user ([0-9a-f-]{36})`)
	secretLine = regexp.MustCompile(`(?m)^\s*client_secret (\S+)`)
	adminLine  = regexp.MustCompile(`(?m)^\s*(sgnadm_\S+)`)
)

// Seed bootstraps the database with bin and writes, through its CLI, an organisation, a
// person with a password in a group, a confidential first-party application allowed the
// authorization-code, refresh-token and client-credentials grants, and an admin token
// that may read and write people and read groups.
func (d *Deployment) Seed(bin string) error {
	boot := exec.Command(bin, "migrate", "bootstrap")
	boot.Env = d.Env("SIGNARI_DSN=" + d.SuperDSN())
	if out, err := boot.CombinedOutput(); err != nil {
		return fmt.Errorf("migrate bootstrap: %w\n%s", err, out)
	}
	steps := []struct {
		args []string
		keep func(string) error
	}{
		{[]string{"migrate", "up"}, nil},
		{[]string{"bootstrap", "-issuer", d.Issuer(), "-email", "first@example.com"}, func(out string) error {
			return pick(orgLine, out, &d.OrgID)
		}},
		{[]string{"user", "create", "-org", "{org}", "-email", Email, "-password", Password}, func(out string) error {
			return pick(userLine, out, &d.UserID)
		}},
		{[]string{"client", "create", "-org", "{org}", "-client-id", ClientID, "-name", "Drill", "-redirect", RedirectURI}, func(out string) error {
			return pick(secretLine, out, &d.Secret)
		}},
		{[]string{"client", "set-first-party", "-client-id", ClientID}, nil},
		{[]string{"client", "set-grants", "-client-id", ClientID, "-grant-types", "authorization_code,refresh_token,client_credentials"}, nil},
		{[]string{"group", "create", "-org", "{org}", "-group", GroupName, "-name", "Drill staff"}, nil},
		{[]string{"group", "member", "-org", "{org}", "-group", GroupName, "-email-member", Email}, nil},
		{[]string{"admin-token", "create", "-name", "drill", "-scopes", "users:read,users:write,groups:read"}, func(out string) error {
			return pick(adminLine, out, &d.AdminToken)
		}},
	}
	for _, s := range steps {
		args := make([]string, len(s.args))
		for i, a := range s.args {
			args[i] = strings.ReplaceAll(a, "{org}", d.OrgID)
		}
		out, err := d.Cmd(bin, args...)
		if err != nil {
			return err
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

// Server is a binary's serve, running until stopped.
type Server struct {
	cmd    *exec.Cmd
	exited chan struct{}
	Log    string
}

// Serve starts bin serving the deployment on Addr, with the Admin API on AdminAddr, and
// waits for discovery to answer there, asked for by the issuer's host.
func (d *Deployment) Serve(bin, name string, extra ...string) (*Server, error) {
	iss, err := url.Parse(d.Issuer())
	if err != nil {
		return nil, err
	}
	log := filepath.Join(d.Work, d.DB+"-"+name+".log")
	f, err := os.Create(log)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(bin, "serve", "-addr", d.Addr)
	cmd.Env = d.Env(append([]string{"SIGNARI_ADMIN_ADDR=" + d.AdminAddr, "SIGNARI_ADMIN_INSECURE=1"}, extra...)...)
	cmd.Stdout, cmd.Stderr = f, f
	if err := cmd.Start(); err != nil {
		f.Close()
		return nil, err
	}
	s := &Server{cmd: cmd, Log: log}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); f.Close(); close(exited) }()
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-exited:
			return nil, fmt.Errorf("serve exited\n%s", Tail(log))
		default:
		}
		req, _ := http.NewRequest("GET", "http://"+d.Addr+"/.well-known/openid-configuration", nil)
		req.Host = iss.Host
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				s.exited = exited
				return s, nil
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	s.exited = exited
	s.Stop()
	return nil, fmt.Errorf("discovery never answered 200\n%s", Tail(log))
}

// Stop interrupts the server and waits for it, killing it after 30 seconds.
func (s *Server) Stop() {
	_ = s.cmd.Process.Signal(os.Interrupt)
	select {
	case <-s.exited:
	case <-time.After(30 * time.Second):
		_ = s.cmd.Process.Kill()
		<-s.exited
	}
}

// Kill ends the server at once, as a machine that fails does.
func (s *Server) Kill() {
	_ = s.cmd.Process.Kill()
	<-s.exited
}

// Tail is the last lines of a log.
func Tail(path string) string {
	b, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > 15 {
		lines = lines[len(lines)-15:]
	}
	return strings.Join(lines, "\n")
}

// Disco is the part of discovery the drills use.
type Disco struct {
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

// Discovery reads the deployment's discovery document.
func (d *Deployment) Discovery() (Disco, error) {
	var out Disco
	b, err := Fetch(d.Issuer() + "/.well-known/openid-configuration")
	if err != nil {
		return out, err
	}
	return out, json.Unmarshal(b, &out)
}

// JWKS is the deployment's published signing keys by kid.
func (d *Deployment) JWKS() (map[string]crypto.PublicKey, error) {
	disc, err := d.Discovery()
	if err != nil {
		return nil, err
	}
	b, err := Fetch(disc.JWKSURI)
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
			out[k.Kid] = &ecdsa.PublicKey{Curve: elliptic.P256(), X: b64int(k.X), Y: b64int(k.Y)}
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

// Tokens is a token endpoint's answer.
type Tokens struct {
	AccessToken  string `json:"access_token"`
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
}

// Token posts a grant to the token endpoint as the application, with its secret.
func (d *Deployment) Token(endpoint string, form url.Values) (Tokens, error) {
	var t Tokens
	req, _ := http.NewRequest("POST", endpoint, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(ClientID), url.QueryEscape(d.Secret))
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

// Admin calls the Admin API with the seeded admin token and decodes a 200 into into.
func (d *Deployment) Admin(method, path string, into any) error {
	req, _ := http.NewRequest(method, "http://"+d.AdminAddr+path, nil)
	req.Header.Set("Authorization", "Bearer "+d.AdminToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s %s with the admin token: %s %s", method, path, resp.Status, body)
	}
	if into == nil {
		return nil
	}
	return json.Unmarshal(body, into)
}

// Session is a person's sign-in: the browser's cookies and the application's tokens.
type Session struct {
	Jar http.CookieJar
	Tokens
}

var (
	formRe   = regexp.MustCompile(`(?is)<form\b[^>]*>.*?</form>`)
	actionRe = regexp.MustCompile(`(?i)\baction="([^"]*)"`)
	inputRe  = regexp.MustCompile(`(?i)<input\b[^>]*>`)
	attrRe   = regexp.MustCompile(`(?i)\b(name|value|type)="([^"]*)"`)
	titleRe  = regexp.MustCompile(`(?is)<title>(.*?)</title>`)
)

// SignIn runs the authorization-code flow with PKCE as the seeded person, with a cookie jar
// as a browser has, and checks the ID token's signature against keys, and its issuer,
// nonce, email and audience.
func (d *Deployment) SignIn(keys map[string]crypto.PublicKey) (Session, error) {
	return d.SignInAs(keys, Email)
}

// SignInAs is SignIn as another person with the seeded password.
func (d *Deployment) SignInAs(keys map[string]crypto.PublicKey, email string) (Session, error) {
	jar, _ := cookiejar.New(nil)
	none := Session{Jar: jar}
	disc, err := d.Discovery()
	if err != nil {
		return none, err
	}
	hc := &http.Client{Jar: jar, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	verifier := RandText()
	sum := sha256.Sum256([]byte(verifier))
	state, nonce := RandText(), RandText()
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {ClientID},
		"redirect_uri":          {RedirectURI},
		"scope":                 {"openid email offline_access"},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
	}
	next := disc.AuthorizationEndpoint + "?" + q.Encode()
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
			if strings.HasPrefix(loc, RedirectURI) {
				back, _ := url.Parse(loc)
				if e := back.Query().Get("error"); e != "" {
					return none, fmt.Errorf("the sign-in ended with %s: %s", e, back.Query().Get("error_description"))
				}
				if back.Query().Get("state") != state {
					return none, errors.New("the sign-in returned another state")
				}
				tok, err := d.redeem(disc.TokenEndpoint, back.Query().Get("code"), verifier, nonce, email, keys)
				return Session{Jar: jar, Tokens: tok}, err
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
		form.Set("password", Password)
		next, method, body, posted = resolve(next, action), "POST", form, true
	}
	return none, errors.New("the sign-in went round too many times")
}

// Account asks for the person's account page with a session's cookies, and says what came
// back: 200 for a session that is signed in, a redirect to /login for one that is not.
func (d *Deployment) Account(s Session) (int, string, error) {
	hc := &http.Client{Jar: s.Jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Get(d.Issuer() + "/account")
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, resp.Header.Get("Location"), nil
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

func (d *Deployment) redeem(endpoint, code, verifier, nonce, email string, keys map[string]crypto.PublicKey) (Tokens, error) {
	tok, err := d.Token(endpoint, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {RedirectURI},
		"code_verifier": {verifier},
	})
	if err != nil {
		return tok, err
	}
	claims, err := VerifyJWT(tok.IDToken, keys)
	if err != nil {
		return tok, fmt.Errorf("the ID token: %w", err)
	}
	if claims["iss"] != d.Issuer() || claims["nonce"] != nonce || claims["email"] != email {
		return tok, fmt.Errorf("the ID token says iss %v, nonce %v, email %v", claims["iss"], claims["nonce"], claims["email"])
	}
	if aud, ok := claims["aud"].(string); ok && aud != ClientID {
		return tok, fmt.Errorf("the ID token is for %s", aud)
	}
	return tok, nil
}

// VerifyJWT checks an ES256 or RS256 compact JWS against the published keys and returns
// its claims.
func VerifyJWT(jwt string, keys map[string]crypto.PublicKey) (map[string]any, error) {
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

// RandText is 32 random bytes as 43 base64url characters, the shortest code verifier
// RFC 7636 §4.1 allows.
func RandText() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// NewRootKey writes a fresh 32-byte root key, base64, to path.
func NewRootKey(path string) error {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(key)+"\n"), 0o600)
}

// ReleaseTags lists the release tags reachable from HEAD that do not point at it, oldest
// first, or the comma-separated ones in only.
func ReleaseTags(root, only string) ([]string, error) {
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

// Download fetches a release's linux-amd64 binary once into cache and checks it against
// the release's SHA256SUMS.
func Download(cache, tag string) (string, error) {
	name := "signari-" + tag + "-linux-amd64"
	path := filepath.Join(cache, name)
	base := "https://github.com/" + Repo + "/releases/download/" + tag + "/"
	sums, err := fetchRelease(base + "SHA256SUMS")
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
	if b, err := os.ReadFile(path); err == nil && Sha(b) == want {
		return path, nil
	}
	b, err := fetchRelease(base + name)
	if err != nil {
		return "", err
	}
	if got := Sha(b); got != want {
		return "", fmt.Errorf("%s has SHA-256 %s, SHA256SUMS says %s", name, got, want)
	}
	return path, os.WriteFile(path, b, 0o755)
}

// Fetch GETs a URL and returns a 200's body.
func Fetch(u string) ([]byte, error) {
	resp, err := http.Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s: %s %s", u, resp.Status, title(body))
	}
	return body, err
}

// Sha is the hex SHA-256 of b.
func Sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
