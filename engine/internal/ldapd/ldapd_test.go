package ldapd

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	ldapclient "github.com/go-ldap/ldap/v3"
)

// The client here is go-ldap, a separate implementation by different authors.
// Testing our server with our own client would only prove we are
// self-consistent -- and self-consistency is exactly what a protocol bug looks
// like from the inside.

// fakeAuth's groups are every fixture's, so a test can put its binder in the
// search or write group.
type fakeAuth struct {
	calls  int
	groups []string
	// left is how long the last Authenticate's context had before its
	// deadline, or zero when it had none.
	left time.Duration
}

var fixtures = map[string]struct{ pw, email, name string }{
	"alice": {"correct-horse-battery", "alice@example.test", "Alice Example"},
	"bob":   {"hunter2hunter2", "bob@example.test", "Bob Example"},
}

func (f *fakeAuth) Authenticate(ctx context.Context, u, p string) (*Identity, error) {
	f.calls++
	f.left = 0
	if d, ok := ctx.Deadline(); ok {
		f.left = time.Until(d)
	}
	r, ok := fixtures[strings.ToLower(u)]
	if !ok || r.pw != p {
		return nil, errors.New("invalid credentials")
	}
	return &Identity{Username: strings.ToLower(u), Email: r.email, DisplayName: r.name, Active: true,
		Groups: f.groups}, nil
}

func (f *fakeAuth) Lookup(_ context.Context, u string) (*Identity, error) {
	r, ok := fixtures[strings.ToLower(u)]
	if !ok {
		return nil, nil
	}
	return &Identity{Username: strings.ToLower(u), Email: r.email, DisplayName: r.name, Active: true,
		Groups: f.groups}, nil
}

func (f *fakeAuth) List(context.Context, Query) ([]*Identity, error) {
	var out []*Identity
	for u, r := range fixtures {
		out = append(out, &Identity{Username: u, Email: r.email, DisplayName: r.name, Active: true})
	}
	return out, nil
}

const baseDN = "dc=example,dc=test"

func startServer(t *testing.T, cfg Config) (addr string, auth *fakeAuth) {
	t.Helper()
	if cfg.BaseDN == "" {
		cfg.BaseDN = baseDN
	}
	auth = &fakeAuth{}
	startServerWith(t, cfg, auth)
	return lastAddr, auth
}

// lastAddr is set by startServerWith so startServer can keep its signature.
var lastAddr string

func startServerWith(t *testing.T, cfg Config, a Authenticator) string {
	t.Helper()
	if cfg.BaseDN == "" {
		cfg.BaseDN = baseDN
	}
	s := New(cfg, a, slog.New(slog.NewTextHandler(io.Discard, nil)))

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = s.Serve(ctx, ln) }()
	t.Cleanup(func() { cancel(); _ = ln.Close() })
	lastAddr = ln.Addr().String()
	return lastAddr
}

func dial(t *testing.T, addr string) *ldapclient.Conn {
	t.Helper()
	c, err := ldapclient.DialURL("ldap://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// TestEmptyPasswordBindIsRefused is CVE-2017-14623 and RFC 4513 §5.1.2.
//
// A simple bind with a DN and an empty password is an UNAUTHENTICATED bind. The
// person supplied a name; they proved nothing. Applications ask "did bind
// return an error" and read nil as "authenticated", so a server that answers
// success here hands every one of them a bypass.
//
// There is no configuration under which this passes.
func TestEmptyPasswordBindIsRefused(t *testing.T) {
	addr, auth := startServer(t, Config{})
	c := dial(t, addr)

	// UnauthenticatedBind, not Bind: go-ldap's own client refuses to SEND an
	// empty password (its fix for this same CVE), so an ordinary Bind never
	// reaches the server and the test would prove nothing about it.
	err := c.UnauthenticatedBind("uid=alice," + baseDN)
	if err == nil {
		t.Fatal("a bind with an EMPTY PASSWORD succeeded -- every application that " +
			"checks only the bind error now has an authentication bypass")
	}
	// RFC 4513 §5.1.2 names the code: "Servers SHOULD by default fail
	// Unauthenticated Bind requests with a resultCode of unwillingToPerform."
	//
	// This test asserted invalidCredentials(49), which is what the server used
	// to send. Both refuse the bind, so the bypass was closed either way -- but
	// 49 sends an administrator hunting for a password problem when the fault is
	// that their client requested a mode this server does not offer.
	if !ldapclient.IsErrorWithCode(err, ldapclient.LDAPResultUnwillingToPerform) {
		t.Errorf("error = %v, want unwillingToPerform(53)", err)
	}
	// And it must not have reached the credential checker at all: the refusal is
	// structural, not a password comparison that happened to fail.
	if auth.calls != 0 {
		t.Errorf("the authenticator was called %d time(s) for an empty password", auth.calls)
	}
}

func TestCorrectBindSucceeds(t *testing.T) {
	addr, _ := startServer(t, Config{})
	c := dial(t, addr)
	if err := c.Bind("uid=alice,"+baseDN, "correct-horse-battery"); err != nil {
		t.Fatalf("a valid bind was refused: %v", err)
	}
}

// A bind's verification has a deadline. It waits for a slot in the hasher the
// sign-in form shares, on a context that otherwise lived as long as the
// connection, so a bind flood queued there without end.
func TestABindHasADeadline(t *testing.T) {
	addr, auth := startServer(t, Config{})
	c := dial(t, addr)
	if err := c.Bind("uid=alice,"+baseDN, "correct-horse-battery"); err != nil {
		t.Fatalf("a valid bind was refused: %v", err)
	}
	if auth.left <= 0 || auth.left > BindTimeout {
		t.Fatalf("the bind was verified with %v before its deadline, want (0, %v]", auth.left, BindTimeout)
	}
}

func TestWrongPasswordIsRefused(t *testing.T) {
	addr, _ := startServer(t, Config{})
	c := dial(t, addr)
	if err := c.Bind("uid=alice,"+baseDN, "wrong"); err == nil {
		t.Fatal("a wrong password bound successfully")
	}
}

// TestUnknownUserAndWrongPasswordAreIndistinguishable.
//
// Different answers here make the port a user-enumeration oracle for anybody
// who can reach it -- and LDAP ports are routinely reachable from more of a
// network than their operators think.
func TestUnknownUserAndWrongPasswordAreIndistinguishable(t *testing.T) {
	addr, _ := startServer(t, Config{})

	c1 := dial(t, addr)
	errKnown := c1.Bind("uid=alice,"+baseDN, "wrong-password")
	c2 := dial(t, addr)
	errUnknown := c2.Bind("uid=nobody-at-all,"+baseDN, "wrong-password")

	if errKnown == nil || errUnknown == nil {
		t.Fatal("one of these binds succeeded")
	}
	if errKnown.Error() != errUnknown.Error() {
		t.Errorf("the answers differ, so existing users can be enumerated:\n"+
			"  existing user: %v\n  unknown user:  %v", errKnown, errUnknown)
	}
}

// TestBindDNMustBeUnderTheBase. A DN from another tree must not be resolved
// against ours by taking whatever the first RDN happens to say.
func TestBindDNMustBeUnderTheBase(t *testing.T) {
	addr, _ := startServer(t, Config{})
	for _, dn := range []string{
		"uid=alice,dc=somewhere,dc=else",
		"uid=alice",
		"cn=alice," + baseDN,       // wrong naming attribute
		"ou=x,uid=alice," + baseDN, // username buried, not the leading RDN
		"uid=,%s" + baseDN,         // empty value
	} {
		c := dial(t, addr)
		if err := c.Bind(dn, "correct-horse-battery"); err == nil {
			t.Errorf("bound successfully with DN %q", dn)
		}
	}
}

// TestFailedRebindDropsTheIdentity.
//
// A connection that stays bound as its previous identity after a failed re-bind
// lets a client authenticate once and then keep the session while claiming to
// be somebody else.
func TestFailedRebindDropsTheIdentity(t *testing.T) {
	addr, _ := startServer(t, Config{})
	c := dial(t, addr)

	if err := c.Bind("uid=alice,"+baseDN, "correct-horse-battery"); err != nil {
		t.Fatal(err)
	}
	// Now fail a re-bind as somebody else.
	if err := c.Bind("uid=bob,"+baseDN, "wrong"); err == nil {
		t.Fatal("the failed re-bind succeeded")
	}
	// The connection must no longer be authorised for anything.
	_, err := c.Search(ldapclient.NewSearchRequest(baseDN,
		ldapclient.ScopeWholeSubtree, ldapclient.NeverDerefAliases, 0, 0, false,
		"(objectClass=inetOrgPerson)", nil, nil))
	if err == nil {
		t.Fatal("a search succeeded after a FAILED re-bind: the connection kept the " +
			"identity from the earlier successful bind")
	}
}

// TestAnonymousSearchIsRefusedByDefault. An anonymous search endpoint is a user
// directory published to anyone who can reach the port.
func TestAnonymousSearchIsRefusedByDefault(t *testing.T) {
	addr, _ := startServer(t, Config{})
	c := dial(t, addr)

	_, err := c.Search(ldapclient.NewSearchRequest(baseDN,
		ldapclient.ScopeWholeSubtree, ldapclient.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", nil, nil))
	if err == nil {
		t.Fatal("an unbound connection searched the directory")
	}
	if !ldapclient.IsErrorWithCode(err, ldapclient.LDAPResultInsufficientAccessRights) {
		t.Errorf("error = %v, want insufficientAccessRights(50)", err)
	}
}

func TestBoundSearchReturnsEntries(t *testing.T) {
	addr, _ := startServer(t, Config{})
	c := dial(t, addr)
	if err := c.Bind("uid=alice,"+baseDN, "correct-horse-battery"); err != nil {
		t.Fatal(err)
	}

	res, err := c.Search(ldapclient.NewSearchRequest(baseDN,
		ldapclient.ScopeWholeSubtree, ldapclient.NeverDerefAliases, 0, 0, false,
		"(uid=alice)", nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Entries) != 1 {
		t.Fatalf("got %d entries, want 1", len(res.Entries))
	}
	e := res.Entries[0]
	if e.DN != "uid=alice,"+baseDN {
		t.Errorf("DN = %q", e.DN)
	}
	if e.GetAttributeValue("mail") != "alice@example.test" {
		t.Errorf("mail = %q", e.GetAttributeValue("mail"))
	}
}

// A password is all it takes to bind, and a bind is not a grant to read the
// organisation. With no search group configured, a bound user's search returns
// their own entry and nobody else's, by subtree and by base alike, and asking
// for someone who exists is answered exactly as asking for someone who does not.
func TestABoundUserSeesOnlyThemselvesByDefault(t *testing.T) {
	addr, _ := startServer(t, Config{})
	c := dial(t, addr)
	if err := c.Bind("uid=alice,"+baseDN, "correct-horse-battery"); err != nil {
		t.Fatal(err)
	}
	search := func(base string, scope int, filter string) []*ldapclient.Entry {
		t.Helper()
		res, err := c.Search(ldapclient.NewSearchRequest(base, scope,
			ldapclient.NeverDerefAliases, 0, 0, false, filter, []string{"uid"}, nil))
		if err != nil {
			t.Fatalf("search %s %q: %v", base, filter, err)
		}
		return res.Entries
	}

	all := search(baseDN, ldapclient.ScopeWholeSubtree, "(objectClass=*)")
	if len(all) != 1 || all[0].DN != "uid=alice,"+baseDN {
		var dns []string
		for _, e := range all {
			dns = append(dns, e.DN)
		}
		t.Fatalf("a subtree search by an ordinary user returned %v, want only their own entry", dns)
	}
	if got := search(baseDN, ldapclient.ScopeWholeSubtree, "(uid=bob)"); len(got) != 0 {
		t.Errorf("searching for another user by name found them: %d entries", len(got))
	}
	if got := search("uid=alice,"+baseDN, ldapclient.ScopeBaseObject, "(objectClass=*)"); len(got) != 1 {
		t.Errorf("reading one's own entry by DN returned %d entries", len(got))
	}
	if got := search("uid=bob,"+baseDN, ldapclient.ScopeBaseObject, "(objectClass=*)"); len(got) != 0 {
		t.Errorf("reading another user's entry by DN returned it")
	}
	if got := search("uid=nobody,"+baseDN, ldapclient.ScopeBaseObject, "(objectClass=*)"); len(got) != 0 {
		t.Errorf("a DN that does not exist returned an entry")
	}
}

// Members of the search group, and only they, see the directory.
func TestTheSearchGroupSeesTheDirectory(t *testing.T) {
	for _, c := range []struct {
		groups []string
		want   int
	}{
		{[]string{"directory-readers"}, len(fixtures)},
		{[]string{"staff"}, 1},
		{nil, 1},
	} {
		addr := startServerWith(t, Config{SearchGroup: "directory-readers"},
			&fakeAuth{groups: c.groups})
		conn := dial(t, addr)
		if err := conn.Bind("uid=alice,"+baseDN, "correct-horse-battery"); err != nil {
			t.Fatal(err)
		}
		res, err := conn.Search(ldapclient.NewSearchRequest(baseDN, ldapclient.ScopeWholeSubtree,
			ldapclient.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"uid"}, nil))
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Entries) != c.want {
			t.Errorf("groups %v: %d entries, want %d", c.groups, len(res.Entries), c.want)
		}
	}
}

// TestNoPasswordAttributeIsEverReturned.
//
// Some directories return a hash in userPassword; some return a placeholder.
// Both teach applications to compare credentials themselves, which is how a
// password ends up compared with == in somebody else's code.
func TestNoPasswordAttributeIsEverReturned(t *testing.T) {
	addr, _ := startServer(t, Config{})
	c := dial(t, addr)
	if err := c.Bind("uid=alice,"+baseDN, "correct-horse-battery"); err != nil {
		t.Fatal(err)
	}

	for _, attrs := range [][]string{nil, {"*"}, {"userPassword"}, {"userpassword", "mail"}} {
		res, err := c.Search(ldapclient.NewSearchRequest(baseDN,
			ldapclient.ScopeWholeSubtree, ldapclient.NeverDerefAliases, 0, 0, false,
			"(uid=alice)", attrs, nil))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range res.Entries {
			for _, a := range e.Attributes {
				if strings.EqualFold(a.Name, "userPassword") {
					t.Errorf("userPassword was returned for attrs=%v", attrs)
				}
			}
		}
	}
}

// TestAttributeSelectionIsHonoured. Returning attributes nobody asked for is a
// disclosure, not a convenience.
func TestAttributeSelectionIsHonoured(t *testing.T) {
	addr, _ := startServer(t, Config{})
	c := dial(t, addr)
	if err := c.Bind("uid=alice,"+baseDN, "correct-horse-battery"); err != nil {
		t.Fatal(err)
	}

	res, err := c.Search(ldapclient.NewSearchRequest(baseDN,
		ldapclient.ScopeWholeSubtree, ldapclient.NeverDerefAliases, 0, 0, false,
		"(uid=alice)", []string{"uid"}, nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Entries) != 1 {
		t.Fatalf("entries = %d", len(res.Entries))
	}
	for _, a := range res.Entries[0].Attributes {
		if !strings.EqualFold(a.Name, "uid") {
			t.Errorf("returned %q when only uid was requested", a.Name)
		}
	}
}

// TestWriteOperationsAreRefused. This is a read-only shim; a write that
// silently does nothing is worse than one that fails, because the caller
// believes the directory changed.
func TestWriteOperationsAreRefused(t *testing.T) {
	addr, _ := startServer(t, Config{})
	c := dial(t, addr)
	if err := c.Bind("uid=alice,"+baseDN, "correct-horse-battery"); err != nil {
		t.Fatal(err)
	}

	add := ldapclient.NewAddRequest("uid=intruder,"+baseDN, nil)
	add.Attribute("objectClass", []string{"inetOrgPerson"})
	if err := c.Add(add); err == nil {
		t.Error("an add succeeded against a read-only directory")
	}

	mod := ldapclient.NewModifyRequest("uid=alice,"+baseDN, nil)
	mod.Replace("mail", []string{"attacker@evil.test"})
	if err := c.Modify(mod); err == nil {
		t.Error("a modify succeeded against a read-only directory")
	}

	if err := c.Del(ldapclient.NewDelRequest("uid=bob,"+baseDN, nil)); err == nil {
		t.Error("a delete succeeded against a read-only directory")
	}
}

// TestCompareIsRefused. Compare answers "does this attribute equal this value",
// which against a password attribute is a guessing oracle with no failed-login
// counter anywhere near it.
func TestCompareIsRefused(t *testing.T) {
	addr, _ := startServer(t, Config{})
	c := dial(t, addr)
	if err := c.Bind("uid=alice,"+baseDN, "correct-horse-battery"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Compare("uid=alice,"+baseDN, "userPassword", "correct-horse-battery"); err == nil {
		t.Error("compare succeeded; it is a credential-guessing oracle")
	}
}

// TestRootDSEIsReadableUnauthenticated -- clients probe it before binding, and
// it discloses nothing.
func TestRootDSEIsReadableUnauthenticated(t *testing.T) {
	addr, _ := startServer(t, Config{})
	c := dial(t, addr)

	res, err := c.Search(ldapclient.NewSearchRequest("",
		ldapclient.ScopeBaseObject, ldapclient.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", nil, nil))
	if err != nil {
		t.Fatalf("the root DSE probe failed: %v", err)
	}
	if len(res.Entries) != 1 {
		t.Fatalf("entries = %d", len(res.Entries))
	}
	if got := res.Entries[0].GetAttributeValue("namingContexts"); got != baseDN {
		t.Errorf("namingContexts = %q", got)
	}
	// StartTLS must not be advertised: a client that sees it will try it, be
	// refused, and may fall back to plaintext.
	for _, a := range res.Entries[0].Attributes {
		if strings.EqualFold(a.Name, "supportedExtension") {
			t.Error("an extension is advertised in the root DSE; StartTLS is refused")
		}
	}
}

// TestUnsupportedFilterMatchesNothing. Failing OPEN on a filter we do not
// understand answers it with the entire directory.
func TestUnsupportedFilterMatchesNothing(t *testing.T) {
	e := &entry{DN: "uid=alice", Attrs: map[string][]string{"uid": {"alice"}}}
	f := &filter{Kind: filterUnsupported}
	if f.Matches(e) {
		t.Error("an unsupported filter matched; a search we cannot parse would " +
			"return everything")
	}
}

func TestFilterEvaluation(t *testing.T) {
	e := &entry{DN: "uid=alice", Attrs: map[string][]string{
		"uid": {"alice"}, "mail": {"alice@example.test"},
		"objectClass": {"top", "inetOrgPerson"},
	}}
	cases := []struct {
		name string
		f    *filter
		want bool
	}{
		{"equality", &filter{Kind: filterEquality, Attr: "uid", Value: "alice"}, true},
		{"equality, wrong value", &filter{Kind: filterEquality, Attr: "uid", Value: "bob"}, false},
		{"attribute names are case-insensitive",
			&filter{Kind: filterEquality, Attr: "UID", Value: "alice"}, true},
		{"multi-valued attribute",
			&filter{Kind: filterEquality, Attr: "objectClass", Value: "inetOrgPerson"}, true},
		{"presence", &filter{Kind: filterPresent, Attr: "mail"}, true},
		{"presence of a missing attribute", &filter{Kind: filterPresent, Attr: "telephoneNumber"}, false},
		{"and", &filter{Kind: filterAnd, Children: []*filter{
			{Kind: filterEquality, Attr: "uid", Value: "alice"},
			{Kind: filterPresent, Attr: "mail"},
		}}, true},
		{"and, one false", &filter{Kind: filterAnd, Children: []*filter{
			{Kind: filterEquality, Attr: "uid", Value: "alice"},
			{Kind: filterPresent, Attr: "nope"},
		}}, false},
		{"or", &filter{Kind: filterOr, Children: []*filter{
			{Kind: filterEquality, Attr: "uid", Value: "bob"},
			{Kind: filterEquality, Attr: "uid", Value: "alice"},
		}}, true},
		{"not", &filter{Kind: filterNot, Children: []*filter{
			{Kind: filterEquality, Attr: "uid", Value: "bob"},
		}}, true},
		{"and containing an unsupported child fails closed",
			&filter{Kind: filterAnd, Children: []*filter{
				{Kind: filterEquality, Attr: "uid", Value: "alice"},
				{Kind: filterUnsupported},
			}}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := c.f.Matches(e); got != c.want {
				t.Errorf("Matches = %v, want %v", got, c.want)
			}
		})
	}
}

func TestAttrRequested(t *testing.T) {
	cases := []struct {
		name      string
		requested []string
		attr      string
		want      bool
	}{
		{"empty means all", nil, "mail", true},
		{"star means all", []string{"*"}, "mail", true},
		{"1.1 means none", []string{"1.1"}, "mail", false},
		{"explicit", []string{"mail"}, "mail", true},
		{"explicit, different attribute", []string{"uid"}, "mail", false},
		{"case-insensitive", []string{"MAIL"}, "mail", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := attrRequested(c.attr, c.requested); got != c.want {
				t.Errorf("attrRequested(%q, %v) = %v, want %v", c.attr, c.requested, got, c.want)
			}
		})
	}
}

func TestAnonymousSearchCanBeEnabledDeliberately(t *testing.T) {
	addr, _ := startServer(t, Config{AllowAnonymousSearch: true})
	c := dial(t, addr)
	res, err := c.Search(ldapclient.NewSearchRequest(baseDN,
		ldapclient.ScopeWholeSubtree, ldapclient.NeverDerefAliases, 0, 0, false,
		"(objectClass=inetOrgPerson)", nil, nil))
	if err != nil {
		t.Fatalf("anonymous search was refused despite being enabled: %v", err)
	}
	if len(res.Entries) == 0 {
		t.Error("no entries returned")
	}
}

// RFC 4514 escaping in a bind DN, which usernameFromDN does not decode.
//
// A DN value may legitimately contain an escaped comma (`uid=alice\,bob,...`) or
// a hex escape (`uid=alice\41`). `usernameFromDN` splits on the first raw comma
// and never unescapes, so neither form is decoded.
//
// That is the safe direction and this test pins it there. The two ways it could
// have gone wrong:
//
//   - an escaped comma parsed as a separator leaves a mangled leading RDN whose
//     remainder is not the base DN, so the suffix check refuses it; and
//   - a hex escape left undecoded is looked up as the literal string, so
//     `uid=alice\41` searches for `alice\41` and not for `aliceA`.
//
// Both refuse. What must never happen is either form resolving to a DIFFERENT
// existing user than the one the raw bytes name — that is the LDAP equivalent of
// the `uid=admin,ou=uid=alice` burial the leading-RDN rule already prevents.
//
// The cost is that a username containing a comma cannot bind. That is a real
// limitation and the right trade: decoding escapes correctly is a parser, and a
// half-correct DN parser in an authentication path is worse than a restriction.
func TestEscapedBindDNsAreRefusedRatherThanDecoded(t *testing.T) {
	addr, _ := startServer(t, Config{})
	for _, dn := range []string{
		`uid=alice\,bob,` + baseDN,   // escaped comma inside the value
		`uid=alice\41,` + baseDN,     // hex escape that would decode to aliceA
		`uid=alice\\,` + baseDN,      // escaped backslash
		`uid=al\ice,` + baseDN,       // stray escape
		`uid=alice+cn=bob,` + baseDN, // multi-valued RDN
	} {
		c := dial(t, addr)
		if err := c.Bind(dn, "correct-horse-battery"); err == nil {
			t.Errorf("bound successfully with DN %q. An escaped DN must be refused, "+
				"not decoded — a half-correct escape parser in a bind path is how one "+
				"DN comes to name a different user than its bytes say", dn)
		}
	}

	// The unescaped form still works, so the test above is not passing because
	// binding is broken.
	c := dial(t, addr)
	if err := c.Bind("uid=alice,"+baseDN, "correct-horse-battery"); err != nil {
		t.Fatalf("the ordinary DN stopped binding: %v", err)
	}
}

// RFC 4511 §4.5.1.6:
//
//	"Setting this field to TRUE causes only attribute descriptions (and not
//	values) to be returned."
//
// We parsed the SearchRequest and read fields 0, 1, 3, 6 and 7, leaving
// `typesOnly` (field 5) on the wire and unread. A client asking which attributes
// exist was answered with every value of every one of them — names, mail
// addresses, whatever this shim exposes — and had no way to tell it had been
// over-answered, because a correct response and this one differ only in content.
//
// The same objection this file already makes about attribute selection applies:
// returning attributes nobody asked for is a disclosure, not a convenience. It
// is sharper here, because typesOnly is what a client sends precisely when it
// wants the shape and not the data.
func TestTypesOnlyReturnsDescriptionsWithoutValues(t *testing.T) {
	addr, _ := startServer(t, Config{})
	c := dial(t, addr)
	if err := c.Bind("uid=alice,"+baseDN, "correct-horse-battery"); err != nil {
		t.Fatal(err)
	}

	// typesOnly = true is the sixth argument.
	res, err := c.Search(ldapclient.NewSearchRequest(baseDN,
		ldapclient.ScopeWholeSubtree, ldapclient.NeverDerefAliases, 0, 0, true,
		"(uid=alice)", nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Entries) == 0 {
		t.Fatal("no entries came back, so the test proves nothing")
	}
	named := 0
	for _, e := range res.Entries {
		for _, a := range e.Attributes {
			if a.Name == "" {
				t.Errorf("an attribute came back with no description")
			}
			named++
			if len(a.Values) != 0 {
				t.Errorf("attribute %q came back with %d value(s) %v — the client "+
					"asked for descriptions only, and RFC 4511 §4.5.1.6 says TRUE "+
					"returns \"only attribute descriptions (and not values)\"",
					a.Name, len(a.Values), a.Values)
			}
		}
	}
	if named == 0 {
		t.Error("no attribute descriptions were returned either; typesOnly means " +
			"fewer values, not fewer attributes — the client is asking what exists")
	}
}

// The same search without typesOnly must still carry values, or the fix has
// simply broken every ordinary search.
func TestAnOrdinarySearchStillCarriesValues(t *testing.T) {
	addr, _ := startServer(t, Config{})
	c := dial(t, addr)
	if err := c.Bind("uid=alice,"+baseDN, "correct-horse-battery"); err != nil {
		t.Fatal(err)
	}
	res, err := c.Search(ldapclient.NewSearchRequest(baseDN,
		ldapclient.ScopeWholeSubtree, ldapclient.NeverDerefAliases, 0, 0, false,
		"(uid=alice)", nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	values := 0
	for _, e := range res.Entries {
		for _, a := range e.Attributes {
			values += len(a.Values)
		}
	}
	if values == 0 {
		t.Fatal("an ordinary search returned no attribute values at all")
	}
}

// slowAuth blocks in List until the context is done, standing in for a directory
// query that is slower than the client is prepared to wait.
type slowAuth struct{ fakeAuth }

func (s *slowAuth) List(ctx context.Context, _ Query) ([]*Identity, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// RFC 4511 §4.5.1.5:
//
//	"A time limit that restricts the maximum time (in seconds) allowed for a
//	Search. A value of zero in this field indicates that no client-requested
//	time limit restrictions are in effect for the Search."
//
// Field 4 of the SearchRequest was read off the wire and dropped, like
// `typesOnly` beside it. A client that asked for a one-second search waited as
// long as the directory took — and a client sends a time limit precisely because
// it has promised the same bound to its own caller, so overrunning it turns one
// slow directory query into a stalled request somewhere the operator of this
// server cannot see.
//
// `timeLimitExceeded` (3) rather than `other` (80): a client that hit the limit
// it set should be told it was that limit, not handed an unclassified failure it
// has to guess about.
func TestASearchIsCutOffAtTheClientsTimeLimit(t *testing.T) {
	addr := startServerWith(t, Config{SearchGroup: "directory-readers"},
		&slowAuth{fakeAuth{groups: []string{"directory-readers"}}})
	c := dial(t, addr)
	if err := c.Bind("uid=alice,"+baseDN, "correct-horse-battery"); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	_, err := c.Search(ldapclient.NewSearchRequest(baseDN,
		ldapclient.ScopeWholeSubtree, ldapclient.NeverDerefAliases, 0, 1, false,
		"(uid=alice)", nil, nil))
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("a search against a backend that never returns came back successful")
	}
	if elapsed > 5*time.Second {
		t.Errorf("the search ran %v against a one-second limit; the client's "+
			"timeLimit is not being honoured", elapsed)
	}
	var lerr *ldapclient.Error
	if errors.As(err, &lerr) && lerr.ResultCode != 3 {
		t.Errorf("result code is %d, want 3 (timeLimitExceeded) — the client set "+
			"the limit it hit and should be told which one: %v", lerr.ResultCode, err)
	}
}
