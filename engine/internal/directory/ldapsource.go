package directory

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// Reading users FROM an LDAP directory.
//
// The other direction from internal/ldapd, which lets applications bind to this
// engine. This is the inbound half: an organisation that already has OpenLDAP,
// Active Directory or FreeIPA can use this as its identity provider without
// re-entering everybody.
//
// # The immutable identifier is the whole design
//
// A DN is not stable: moving somebody between organisational units rewrites it,
// and so does a rename. An email is not stable either. Both are the obvious
// choice and both make a rename look like a departure plus an arrival --
// deactivating an account and creating a new one, which is how a directory sync
// locks somebody out of everything they own.
//
// So every flavour is read through its own immutable attribute:
//
//	OpenLDAP             entryUUID   a UUID string
//	FreeIPA              ipaUniqueID a UUID string
//	Active Directory     objectGUID  binary, hex-encoded here
//
// Getting this wrong is not a subtle bug: it is a mass lockout on the day
// somebody reorganises an OU tree.

// LDAPFlavour selects the attribute conventions.
type LDAPFlavour string

const (
	FlavourOpenLDAP LDAPFlavour = "openldap"
	FlavourAD       LDAPFlavour = "ad"
	FlavourFreeIPA  LDAPFlavour = "freeipa"
)

// LDAPSource reads users from a directory server.
type LDAPSource struct {
	// URL is ldap:// or ldaps://, or several separated by spaces, replicas of one
	// directory, tried in order.
	URL      string
	BindDN   string
	Password string
	BaseDN   string
	// Filter is an LDAP filter. Empty gets a flavour-appropriate default.
	Filter  string
	Flavour LDAPFlavour

	// GroupAttribute names the attribute carrying a person's group memberships,
	// usually `memberOf`. EMPTY MEANS GROUPS ARE NOT FETCHED AT ALL, and that
	// distinction is load-bearing.
	//
	// A source that does not fetch groups reports every user with an empty group
	// list. Feeding that into BuildGroupPlan would read as "everybody is in no
	// groups" and propose removing every governed membership in the
	// organisation -- caught by the removal ceiling, but only after proposing a
	// change that was never real.
	//
	// So the sync only runs group reconciliation when this is set, and the
	// absence of the setting is what says "this source has nothing to say about
	// groups" rather than "this source says nobody is in any".
	GroupAttribute string

	// NestedGroups are the mapped groups whose members are resolved through
	// nesting, Active Directory only. `memberOf` lists the groups an
	// account is in directly, so somebody in "Developers", itself a member of
	// the mapped "Engineering", reads as outside Engineering. AD answers the
	// transitive question with the LDAP_MATCHING_RULE_IN_CHAIN rule,
	// 1.2.840.113556.1.4.1941: one search per mapped group.
	NestedGroups []string

	// AttributeMap is what else to read, LDAP name to local name. See
	// attributes.go.
	AttributeMap map[string]string

	// StartTLS upgrades a plaintext connection. Ignored for ldaps://.
	StartTLS bool
	// CAs verifies the server. nil uses the system roots.
	CAs *x509.CertPool
	// InsecureSkipVerify is deliberately absent. A directory sync carries every
	// employee's identity; an unverified server is a machine-in-the-middle
	// waiting to feed us a directory of its own choosing.

	// PageSize bounds each search page. Directories refuse unbounded searches
	// above a server-side limit, and hitting it silently truncates.
	PageSize uint32

	// Dial is overridden in tests.
	Dial func(context.Context, string) (ldapConn, error)
}

// ldapConn is the slice of go-ldap this package uses, so a test can supply its
// own without a server.
type ldapConn interface {
	Bind(username, password string) error
	// UnauthenticatedBind is how an anonymous bind is actually done. Bind("", "")
	// looks like the obvious way and is refused by the client library before it
	// reaches the wire -- see the comment in Fetch.
	UnauthenticatedBind(username string) error
	SearchWithPaging(req *ldap.SearchRequest, pageSize uint32) (*ldap.SearchResult, error)
	// Search is for a test, which wants a few entries. A sync pages: a plain
	// search stops at the server's limit and reports success.
	Search(req *ldap.SearchRequest) (*ldap.SearchResult, error)
	Close() error
}

func (s *LDAPSource) attributes() (uidAttr, mailAttr, nameAttr, idAttr, disabledAttr string) {
	switch s.Flavour {
	case FlavourAD:
		uidAttr, mailAttr, nameAttr, idAttr, disabledAttr = "sAMAccountName", "mail", "displayName", "objectGUID",
			"userAccountControl"
	case FlavourFreeIPA:
		uidAttr, mailAttr, nameAttr, idAttr, disabledAttr = "uid", "mail", "displayName", "ipaUniqueID", "nsAccountLock"
	default:
		uidAttr, mailAttr, nameAttr, idAttr = "uid", "mail", "cn", "entryUUID"
	}
	for remote, local := range s.AttributeMap {
		switch local {
		case MapEmail:
			mailAttr = remote
		case MapName:
			nameAttr = remote
		}
	}
	return uidAttr, mailAttr, nameAttr, idAttr, disabledAttr
}

func (s *LDAPSource) defaultFilter() string {
	switch s.Flavour {
	case FlavourAD:
		// Real people, not computers or service principals. Without the category
		// clause an AD sync imports every workstation as a user.
		return "(&(objectCategory=person)(objectClass=user))"
	case FlavourFreeIPA:
		return "(objectClass=posixaccount)"
	default:
		return "(objectClass=inetOrgPerson)"
	}
}

// Fetch reads every user under the base DN.
//
// A search that fails part-way is an ERROR, never a shorter list -- the same
// rule the Google and Entra adapters follow, and for the same reason: the
// reconciler downstream cannot tell a complete directory from a truncated one,
// and a truncated one looks exactly like a company where everybody left.
func (s *LDAPSource) Fetch(ctx context.Context) ([]RemoteUser, error) {
	if s.BaseDN == "" {
		return nil, fmt.Errorf("no base DN: without one the search has no scope and " +
			"most servers refuse it outright")
	}

	conn, _, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if err := s.bind(conn); err != nil {
		return nil, err
	}

	uidAttr, mailAttr, nameAttr, idAttr, disabledAttr := s.attributes()
	filter := s.Filter
	if filter == "" {
		filter = s.defaultFilter()
	}

	attrs := []string{uidAttr, mailAttr, nameAttr, idAttr}
	if disabledAttr != "" {
		attrs = append(attrs, disabledAttr)
	}
	// Only when asked for. Requesting the attribute unconditionally would make
	// every source look like it reports groups, and a source reporting none is
	// indistinguishable from one saying nobody is in any -- see GroupAttribute.
	if s.GroupAttribute != "" {
		attrs = append(attrs, s.GroupAttribute)
	}
	mapped := make(map[string]string, len(s.AttributeMap))
	for remote, local := range s.AttributeMap {
		if local != MapEmail && local != MapName {
			mapped[remote] = local
			attrs = append(attrs, remote)
		}
	}

	pageSize := s.PageSize
	if pageSize == 0 {
		pageSize = 500
	}

	req := ldap.NewSearchRequest(
		s.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		0, 0, false, filter, attrs, nil)

	// SearchWithPaging follows RFC 2696 to the end and returns an error if a page
	// fails. That is the behaviour this depends on: a plain Search stops at the
	// server's size limit and reports success, which is the silent truncation
	// this whole file is written to avoid.
	res, err := conn.SearchWithPaging(req, pageSize)
	if err != nil {
		return nil, fmt.Errorf("searching %q: %w", s.BaseDN, err)
	}

	out := make([]RemoteUser, 0, len(res.Entries))
	// Conflicting snapshots cannot safely determine status or groups.
	var adIndex map[string]int
	if s.Flavour == FlavourAD {
		adIndex = make(map[string]int, len(res.Entries))
	}
	var missingID int
	for _, e := range res.Entries {
		id := s.immutableID(e, idAttr)
		if adIndex != nil {
			if err := recordADAccount(adIndex, id, len(out)); err != nil {
				return nil, err
			}
		}
		if id == "" {
			// Cannot be tracked across a rename or a move. Counted and reported
			// rather than falling back to the DN, which is the mistake that
			// causes the mass lockout.
			missingID++
			continue
		}
		// By any case: a server answers with the schema's spelling, and an operator
		// typed this one.
		email := e.GetEqualFoldAttributeValue(mailAttr)
		if email == "" {
			// Some directories keep mail elsewhere or nowhere. The uid is not an
			// address, so it is used only as a last resort and the caller can see
			// what happened in the plan.
			email = e.GetEqualFoldAttributeValue(uidAttr)
		}
		var groups []string
		if s.GroupAttribute != "" {
			// Every value, not the first. A person is in several groups, and
			// GetAttributeValue returns one -- which would silently reduce
			// everybody to their alphabetically-first membership and propose
			// removing the rest.
			groups = e.GetEqualFoldAttributeValues(s.GroupAttribute)
		}
		var values map[string]string
		for remote, local := range mapped {
			// The first of several: an attribute here holds one value.
			if v := e.GetEqualFoldAttributeValue(remote); v != "" {
				if values == nil {
					values = make(map[string]string, len(mapped))
				}
				values[local] = v
			}
		}

		suspended, err := s.disabled(e, disabledAttr)
		if err != nil {
			return nil, err
		}
		out = append(out, RemoteUser{
			ID:         id,
			Email:      email,
			Name:       e.GetEqualFoldAttributeValue(nameAttr),
			Suspended:  suspended,
			Groups:     groups,
			Attributes: values,
		})
	}

	if missingID > 0 && len(out) == 0 {
		return nil, fmt.Errorf("every one of the %d entries found lacks %q. This is "+
			"usually the wrong flavour: Active Directory uses objectGUID, OpenLDAP and "+
			"FreeIPA use entryUUID or ipaUniqueID", missingID, idAttr)
	}
	if missingID > 0 {
		return nil, fmt.Errorf("%d of %d entries lack %q and cannot be tracked across "+
			"a rename; refusing rather than importing them under an unstable key",
			missingID, missingID+len(out), idAttr)
	}
	if s.Flavour == FlavourAD && s.GroupAttribute != "" {
		if err := s.addNestedMembers(conn, filter, idAttr, pageSize, out, adIndex); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// bind authenticates a connection, or anonymously when no bind DN is set.
func (s *LDAPSource) bind(conn ldapConn) error {
	if s.BindDN != "" {
		if s.Password == "" {
			return fmt.Errorf("bind DN %q has no password: on most servers that "+
				"is an UNAUTHENTICATED bind, which succeeds and leaves the connection "+
				"anonymous -- every later search would then read whatever the "+
				"directory publishes to strangers while appearing to be authorised",
				s.BindDN)
		}
		if err := conn.Bind(s.BindDN, s.Password); err != nil {
			return fmt.Errorf("binding as %q: %w", s.BindDN, err)
		}
	} else {
		// An anonymous bind reads whatever the directory publishes to strangers,
		// which is usually far less than the operator expects and occasionally
		// nothing at all. Allowed, because some directories are configured that
		// way, but never silently.
		//
		// UnauthenticatedBind, not Bind("", ""). The client library refuses a
		// simple bind with an empty password before it reaches the wire, because
		// a DN with an empty password succeeds AS ANONYMOUS on most servers --
		// so an application that binds with a real DN and a blank password gets a
		// successful bind and none of the access it thinks it has. Guarding
		// against that also blocks the legitimately anonymous case, which needs
		// this separate call.
		//
		// The first version called Bind("", "") and could never connect to any
		// server at all. The test's fake connection accepted it, which is what a
		// fake does.
		if err := conn.UnauthenticatedBind(""); err != nil {
			return fmt.Errorf("binding anonymously: %w (set a bind DN if this "+
				"directory does not allow anonymous search)", err)
		}
	}
	return nil
}

// addNestedMembers adds each mapped group to the people AD says are in it at
// any depth. A failed search is an error, never a partial answer: a missing
// page would read as people leaving the group.
func (s *LDAPSource) addNestedMembers(conn ldapConn, userFilter, idAttr string, pageSize uint32,
	users []RemoteUser, index map[string]int) error {
	for _, group := range s.NestedGroups {
		filter := "(&" + userFilter + "(memberOf:1.2.840.113556.1.4.1941:=" + ldap.EscapeFilter(group) + "))"
		res, err := conn.SearchWithPaging(ldap.NewSearchRequest(
			s.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
			0, 0, false, filter, []string{idAttr}, nil), pageSize)
		if err != nil {
			return fmt.Errorf("resolving the members of %q through nested groups: %w", group, err)
		}
		for _, e := range res.Entries {
			id := s.immutableID(e, idAttr)
			if id == "" {
				return errADIdentifier
			}
			i, ok := index[id]
			if !ok {
				return errors.New("the Active Directory group search found a person outside the initial result, retry the sync")
			}
			if slices.Contains(users[i].Groups, group) {
				continue
			}
			users[i].Groups = append(users[i].Groups, group)
		}
	}
	return nil
}

var errADIdentifier = errors.New("expected one readable 16-byte objectGUID per person in Active Directory, check the flavour and reader permissions")

func recordADAccount(index map[string]int, id string, position int) error {
	if id == "" {
		return errADIdentifier
	}
	if _, seen := index[id]; seen {
		return errors.New("the Active Directory search returned a repeated objectGUID, retry the read")
	}
	index[id] = position
	return nil
}

// immutableID reads the flavour's stable identifier.
func (s *LDAPSource) immutableID(e *ldap.Entry, attr string) string {
	if s.Flavour == FlavourAD {
		// objectGUID is binary. Hex here rather than the Microsoft display form:
		// the value only has to be stable and comparable, and the display form
		// reorders bytes in a way that is easy to get subtly wrong.
		raw := e.GetEqualFoldRawAttributeValues(attr)
		if len(raw) != 1 || len(raw[0]) != 16 {
			return ""
		}
		return hex.EncodeToString(raw[0])
	}
	return e.GetEqualFoldAttributeValue(attr)
}

// disabled reads whether the directory considers this account switched off.
func (s *LDAPSource) disabled(e *ldap.Entry, attr string) (bool, error) {
	switch s.Flavour {
	case FlavourAD:
		// Missing status must never look like an enabled account. Parse
		// the whole decimal field, including when the other bits vary.
		values := e.GetEqualFoldAttributeValues(attr)
		if len(values) != 1 {
			return false, errors.New("expected one readable userAccountControl per person in Active Directory, check the reader permissions")
		}
		n, err := strconv.ParseUint(values[0], 10, 32)
		if err != nil {
			return false, errors.New("invalid userAccountControl value in the Active Directory response")
		}
		return n&0x2 != 0, nil // ACCOUNTDISABLE
	case FlavourFreeIPA:
		// nsAccountLock is the string "TRUE" when locked.
		return strings.EqualFold(strings.TrimSpace(e.GetEqualFoldAttributeValue(attr)), "true"), nil
	}
	return false, nil
}

// connect reaches the first server that answers, of those URL lists separated by
// spaces, which is how a directory's replicas are named. Only a server that cannot
// be reached is passed over: one that answers and refuses the bind or the search
// has said something true about the credentials or the directory, and asking a
// replica would only ask it to say so again, or worse, read one that has fallen
// behind.
func (s *LDAPSource) connect(ctx context.Context) (ldapConn, string, error) {
	urls := strings.Fields(s.URL)
	if len(urls) == 0 {
		urls = []string{s.URL}
	}
	var failures []error
	for _, url := range urls {
		conn, err := s.dial(ctx, url)
		if err == nil {
			return conn, url, nil
		}
		failures = append(failures, err)
	}
	return nil, "", errors.Join(failures...)
}

// Check each replica both at registration and before opening a connection.
func ldapEndpoint(address string, startTLS bool) (*url.URL, error) {
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" || u.User != nil {
		return nil, errors.New("an LDAP server URL needs a hostname and no credentials")
	}
	if !strings.HasPrefix(address, "ldap://") && !strings.HasPrefix(address, "ldaps://") {
		return nil, fmt.Errorf("%q is not an ldap:// or ldaps:// URL", address)
	}
	if u.Scheme == "ldap" && !startTLS {
		return nil, fmt.Errorf("refusing a plaintext bind to %q: the bind password can usually "+
			"read the whole directory. Use ldaps:// or leave StartTLS on", address)
	}
	return u, nil
}

func (s *LDAPSource) dial(ctx context.Context, address string) (ldapConn, error) {
	if s.Dial != nil {
		return s.Dial(ctx, address)
	}

	// StartTLS upgrades an existing connection. Unlike a direct TLS dial,
	// it cannot infer which replica's certificate it must verify.
	u, err := ldapEndpoint(address, s.StartTLS)
	if err != nil {
		return nil, err
	}
	tlsCfg := &tls.Config{ServerName: u.Hostname(), RootCAs: s.CAs, MinVersion: tls.VersionTLS12}

	conn, err := ldap.DialURL(address, ldap.DialWithTLSConfig(tlsCfg))
	if err != nil {
		return nil, fmt.Errorf("connecting to %q: %w", address, err)
	}
	conn.SetTimeout(30 * time.Second)

	if u.Scheme == "ldap" {
		if err := conn.StartTLS(tlsCfg); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("StartTLS on %q: %w (a bind over plaintext sends "+
				"the bind password in the clear)", address, err)
		}
	}
	return conn, nil
}

// TestResult is what a connection test found: every step that passed, and the one
// that did not.
type TestResult struct {
	OK bool
	// Step is the one that failed, connect, bind, search or identity, "" for none.
	Step   string
	Detail string
	// Server is the URL that answered, and Found how many entries a small search
	// read, at most testEntries.
	Server string
	Found  int
}

// testEntries is how many entries a test reads: enough to see the filter finds
// people and that they carry what a sync needs, and not the directory.
const testEntries = 5

func failedAt(step string, err error) TestResult {
	return TestResult{Step: step, Detail: err.Error()}
}

// Test does what a sync would up to the point it changes anything, and says where
// it stopped. A sync that fails says so after an operator has already turned it
// on, and a wrong flavour reads as everybody lacking an identifier.
func (s *LDAPSource) Test(ctx context.Context) TestResult {
	conn, server, err := s.connect(ctx)
	if err != nil {
		return failedAt("connect", err)
	}
	defer func() { _ = conn.Close() }()
	if err := s.bind(conn); err != nil {
		r := failedAt("bind", err)
		r.Server = server
		return r
	}
	_, mailAttr, _, idAttr, disabledAttr := s.attributes()
	attrs := []string{idAttr, mailAttr}
	if disabledAttr != "" {
		attrs = append(attrs, disabledAttr)
	}
	filter := s.Filter
	if filter == "" {
		filter = s.defaultFilter()
	}
	req := ldap.NewSearchRequest(s.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		testEntries, 0, false, filter, attrs, nil)
	// Some servers return more than the requested sample. Stop parsing
	// locally too. Only this probe may use a size-limited result.
	req.EnforceSizeLimit = true
	res, err := conn.Search(req)
	if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) && !errors.Is(err, ldap.ErrSizeLimitExceeded) {
		r := failedAt("search", fmt.Errorf("searching %q: %w", s.BaseDN, err))
		r.Server = server
		return r
	}
	if res == nil || len(res.Entries) == 0 {
		return TestResult{Step: "search", Server: server, Detail: fmt.Sprintf("nothing under %q matches %s: a sync "+
			"would find nobody, and read that as everybody having left", s.BaseDN, filter)}
	}
	seen := make(map[string]int, testEntries)
	for i, e := range res.Entries {
		id := s.immutableID(e, idAttr)
		if s.Flavour == FlavourAD {
			if err := recordADAccount(seen, id, i); err != nil {
				return TestResult{Step: "identity", Server: server, Found: len(res.Entries), Detail: err.Error()}
			}
		} else if id == "" {
			return TestResult{Step: "identity", Server: server, Found: len(res.Entries), Detail: fmt.Sprintf(
				"%s lacks %q, which this flavour tracks people by. Active Directory uses objectGUID, OpenLDAP "+
					"and FreeIPA use entryUUID or ipaUniqueID", e.DN, idAttr)}
		}
		if _, err := s.disabled(e, disabledAttr); err != nil {
			return TestResult{Step: "identity", Server: server, Found: len(res.Entries), Detail: err.Error()}
		}
	}
	return TestResult{OK: true, Server: server, Found: len(res.Entries)}
}
