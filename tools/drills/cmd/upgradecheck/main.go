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
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"signari.dev/drills/internal/drill"
)

const (
	addr      = "127.0.0.1:18480"
	adminAddr = "127.0.0.1:18481"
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
	tags, err := drill.ReleaseTags(*root, *only)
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
	if err := drill.NewRootKey(rootKey); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}

	failed := 0
	for _, tag := range tags {
		bin, err := drill.Download(*cache, tag)
		if err != nil {
			fmt.Printf("%s: FAIL download: %v\n", tag, err)
			failed++
			continue
		}
		c := &check{tag: tag, old: bin, head: headBin, d: &drill.Deployment{
			PG: strings.TrimSuffix(*pg, "/"), RootKey: rootKey, Work: work, Addr: addr, AdminAddr: adminAddr,
			DB: "upgrade_" + strings.NewReplacer(".", "_", "-", "_").Replace(strings.TrimPrefix(tag, "v")),
		}}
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

type check struct {
	tag, old, head string
	d              *drill.Deployment

	oldKids []string
	refresh string
}

func (c *check) run() error {
	if err := c.d.CreateDB(); err != nil {
		return err
	}
	defer c.d.DropDB()

	if err := c.d.Seed(c.old); err != nil {
		return fmt.Errorf("seeding with %s: %w", c.tag, err)
	}
	if err := c.beforeUpgrade(); err != nil {
		return fmt.Errorf("serving with %s: %w", c.tag, err)
	}
	for _, args := range [][]string{{"migrate", "up"}, {"verify"}, {"audit", "verify"}} {
		if _, err := c.d.Cmd(c.head, args...); err != nil {
			return fmt.Errorf("head: %w", err)
		}
	}
	if err := c.afterUpgrade(); err != nil {
		return fmt.Errorf("serving with head: %w", err)
	}
	return nil
}

func (c *check) beforeUpgrade() error {
	s, err := c.d.Serve(c.old, "old")
	if err != nil {
		return err
	}
	defer s.Stop()
	keys, err := c.d.JWKS()
	if err != nil {
		return err
	}
	for kid := range keys {
		c.oldKids = append(c.oldKids, kid)
	}
	sort.Strings(c.oldKids)
	tok, err := c.d.SignIn(keys)
	if err != nil {
		return fmt.Errorf("signing in: %w\n%s", err, drill.Tail(s.Log))
	}
	if tok.RefreshToken == "" {
		return errors.New("the sign-in returned no refresh token")
	}
	c.refresh = tok.RefreshToken
	return nil
}

func (c *check) afterUpgrade() error {
	s, err := c.d.Serve(c.head, "head")
	if err != nil {
		return err
	}
	defer s.Stop()
	keys, err := c.d.JWKS()
	if err != nil {
		return err
	}
	for _, kid := range c.oldKids {
		if _, ok := keys[kid]; !ok {
			return fmt.Errorf("the signing key %s the release published is gone", kid)
		}
	}
	disc, err := c.d.Discovery()
	if err != nil {
		return err
	}
	// The refresh token issued before the upgrade.
	tok, err := c.d.Token(disc.TokenEndpoint, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {c.refresh}})
	if err != nil {
		return fmt.Errorf("refreshing a token issued before the upgrade: %w", err)
	}
	if tok.AccessToken == "" {
		return errors.New("the refresh returned no access token")
	}
	// The same person, the same password.
	if _, err := c.d.SignIn(keys); err != nil {
		return fmt.Errorf("signing in again: %w\n%s", err, drill.Tail(s.Log))
	}
	// The application's secret. A scope is named because the client's registered ones,
	// the default, include openid, which this grant refuses: it has no person to sign in.
	cc, err := c.d.Token(disc.TokenEndpoint, url.Values{"grant_type": {"client_credentials"}, "scope": {"email"}})
	if err != nil || cc.AccessToken == "" {
		return fmt.Errorf("client credentials with the secret from before the upgrade: %v", err)
	}
	// The admin token: the person, and the group with them in it.
	var person struct {
		Email string `json:"email"`
	}
	if err := c.d.Admin("GET", "/admin/users/"+c.d.UserID, &person); err != nil {
		return err
	}
	if person.Email != drill.Email {
		return fmt.Errorf("the Admin API's person has email %q", person.Email)
	}
	var groups struct {
		Groups []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"groups"`
	}
	if err := c.d.Admin("GET", "/admin/groups", &groups); err != nil {
		return err
	}
	groupID := ""
	for _, g := range groups.Groups {
		if g.Name == drill.GroupName {
			groupID = g.ID
		}
	}
	if groupID == "" {
		return fmt.Errorf("the Admin API lists no group %s: %+v", drill.GroupName, groups)
	}
	var members json.RawMessage
	if err := c.d.Admin("GET", "/admin/groups/"+groupID+"/members", &members); err != nil {
		return err
	}
	if !bytes.Contains(members, []byte(c.d.UserID)) {
		return fmt.Errorf("the group's members do not include the person: %s", members)
	}
	return nil
}
