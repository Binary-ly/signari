package ldapd

import (
	"testing"

	ldap "github.com/go-ldap/ldap/v3"
)

// Each request carries the same sizeLimit, including when the client changes
// page size. Exercise the actual client so truncation must survive decoding.
func TestPagedSearchHonorsTheTotalSizeLimit(t *testing.T) {
	for _, tc := range []struct {
		name         string
		total, limit int
		page         uint32
		want         int
		truncated    bool
	}{
		{"partial last page", 9, 5, 2, 5, true},
		{"exact match", 5, 5, 2, 5, false},
		{"whole page", 8, 6, 3, 6, true},
		{"one page", 9, 5, 7, 5, true},
		{"larger than the server page", 15, 12, 7, 12, true},
		{"no client limit", 9, 0, 2, 9, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := dial(t, startServerWith(t, Config{AllowAnonymousSearch: true, MaxResults: 6}, &pagedDir{n: tc.total}))
			res, err := c.SearchWithPaging(anonymousSearch("(objectClass=person)", tc.limit), tc.page)
			if res == nil {
				t.Fatalf("missing result: %v", err)
			}
			if len(res.Entries) != tc.want || (tc.truncated && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded)) || (!tc.truncated && err != nil) {
				t.Fatalf("got %d entries, error %v, want %d entries, truncated=%t", len(res.Entries), err, tc.want, tc.truncated)
			}
		})
	}
}

func pageCookie(t *testing.T, c *ldap.Conn, req *ldap.SearchRequest, size uint32, cookie []byte, want int) []byte {
	t.Helper()
	p := ldap.NewControlPaging(size)
	p.SetCookie(cookie)
	req.Controls = []ldap.Control{p}
	res, err := c.Search(req)
	if err != nil || len(res.Entries) != want {
		t.Fatalf("expected %d results, got %v, %v", want, res, err)
	}
	control, ok := ldap.FindControl(res.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
	if !ok {
		t.Fatal("missing paging control")
	}
	if size > 0 && want == int(size) && len(control.Cookie) == 0 {
		t.Fatal("missing continuation")
	}
	return control.Cookie
}

func TestPagedSearchKeepsSeparatePositionsAndLimits(t *testing.T) {
	dir := newGroupDir(3, "eng", "ops", "marketing")
	c := dial(t, startServerWith(t, Config{AllowAnonymousSearch: true}, dir))
	a := anonymousSearch("(objectClass=*)", 4)
	b := anonymousSearch("(objectClass=person)", 0)
	first := pageCookie(t, c, a, 3, nil, 3)
	other := pageCookie(t, c, b, 1, nil, 1)
	p := ldap.NewControlPaging(2)
	p.SetCookie(first)
	a.Controls = []ldap.Control{p}
	res, err := c.Search(a)
	if !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) || res == nil || len(res.Entries) != 1 || res.Entries[0].DN != "cn=eng,ou=groups,"+baseDN {
		t.Errorf("expected only the first group before sizeLimitExceeded, got %v, %v", res, err)
	}
	if last := pageCookie(t, c, b, 3, other, 2); len(last) != 0 {
		t.Error("second search did not finish")
	}
}

func TestPagedSearchResumesOnlyTheOriginalRequest(t *testing.T) {
	addr := startServerWith(t, Config{AllowAnonymousSearch: true}, &pagedDir{n: 12})
	c := dial(t, addr)
	other := dial(t, addr)
	const filter = "(objectClass=person)"
	for _, action := range []string{"other connection", "changed filter", "raised limit", "changed attributes", "reused", "abandoned", "rebound"} {
		t.Run(action, func(t *testing.T) {
			req := anonymousSearch(filter, 9)
			used := pageCookie(t, c, req, 2, nil, 2)
			client := c
			switch action {
			case "other connection":
				client = other
			case "changed filter":
				req.Filter = "(uid=*)"
			case "raised limit":
				req.SizeLimit = 10
			case "changed attributes":
				req.Attributes = []string{"mail"}
			case "reused":
				pageCookie(t, c, req, 3, used, 3)
			case "abandoned":
				if len(pageCookie(t, c, req, 0, used, 0)) != 0 {
					t.Fatal("abandonment returned another cookie")
				}
			case "rebound":
				if err := c.Bind("uid=alice,"+baseDN, fixtures["alice"].pw); err != nil {
					t.Fatal(err)
				}
			}
			p := ldap.NewControlPaging(2)
			p.SetCookie(used)
			req.Controls = []ldap.Control{p}
			if res, err := client.Search(req); !ldap.IsErrorWithCode(err, ldap.LDAPResultProtocolError) || (res != nil && len(res.Entries) > 0) {
				t.Error("unexpected continuation accepted")
			}
		})
	}
}

func TestPagedSearchFailsIfReadAccessChanges(t *testing.T) {
	d := newWritableDir("readers")
	for _, id := range d.users {
		id.Position = id.Username
	}
	c := bound(t, startServerWith(t, Config{SearchGroup: "readers"}, d), "admin")
	req := anonymousSearch("(objectClass=*)", 0)
	cookie := pageCookie(t, c, req, 1, nil, 1)
	d.change("admin", nil, true)
	p := ldap.NewControlPaging(1)
	p.SetCookie(cookie)
	req.Controls = []ldap.Control{p}
	if res, err := c.Search(req); !ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights) || (res != nil && len(res.Entries) != 0) {
		t.Fatal("an incomplete search must fail when access changes")
	}
	req.Controls = nil
	if res, err := c.Search(req); err != nil || len(res.Entries) != 1 || res.Entries[0].GetAttributeValue("uid") != "admin" {
		t.Fatal("a new search should find only the bound person")
	}
}

func TestPagedSearchFailedRebindClearsAccess(t *testing.T) {
	addr, _ := startServer(t, Config{})
	c := dial(t, addr)
	if err := c.Bind("uid=alice,"+baseDN, fixtures["alice"].pw); err != nil {
		t.Fatal(err)
	}
	bind := ldap.NewSimpleBindRequest("uid=bob,"+baseDN, fixtures["bob"].pw, []ldap.Control{
		ldap.NewControlString(ldap.ControlTypeServerSideSorting, true, ""),
	})
	if _, err := c.SimpleBind(bind); !ldap.IsErrorWithCode(err, ldap.LDAPResultUnavailableCriticalExtension) {
		t.Fatalf("bind returned %v", err)
	}
	if _, err := c.Search(anonymousSearch("(objectClass=*)", 0)); !ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights) {
		t.Error("a rejected bind left the previous identity in place")
	}
}

func TestPagedSearchBoundsUnfinishedSearches(t *testing.T) {
	addr := startServerWith(t, Config{AllowAnonymousSearch: true}, &pagedDir{n: 4})
	c := dial(t, addr)
	req := anonymousSearch("(objectClass=person)", 0)
	cookies := make([][]byte, maxPagedSearches)
	for i := range cookies {
		cookies[i] = pageCookie(t, c, req, 1, nil, 1)
	}
	req.Controls = []ldap.Control{ldap.NewControlPaging(1)}
	if res, err := c.Search(req); !ldap.IsErrorWithCode(err, ldap.LDAPResultUnwillingToPerform) || (res != nil && len(res.Entries) > 0) {
		t.Fatal("the connection exceeded the unfinished search limit")
	}
	// Existing searches can still advance, finish, or release their slot.
	next := pageCookie(t, c, req, 1, cookies[0], 1)
	pageCookie(t, c, req, 3, next, 2)
	pageCookie(t, c, req, 1, nil, 1)
	pageCookie(t, c, req, 0, cookies[1], 0)
	pageCookie(t, c, req, 1, nil, 1)
}
