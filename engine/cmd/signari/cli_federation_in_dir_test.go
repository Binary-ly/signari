package main

import (
	"context"
	"crypto/tls"
	"net"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
)

// Directories a sync reads people from, and the SCIM upstreams that push people
// in.

// fedinPerson is one entry the fake directory returns, with the attributes an
// OpenLDAP directory is read by.
type fedinPerson struct{ dn, id, mail, name, uid string }

// fedinDirectory serves LDAPS on loopback: a simple bind for dn and password, and,
// once bound, a search answered with every one of people. It answers the URL, a
// file holding the certificate to trust, and a function that stops it, as an
// outage would.
func fedinDirectory(t *testing.T, dn, password string, people []fedinPerson) (url, caFile string, stop func()) {
	t.Helper()
	tlsSrv := httptest.NewTLSServer(nil)
	cert := tlsSrv.TLS.Certificates[0]
	caFile = fedinFile(t, "directory-ca.pem", fedinPEM("CERTIFICATE", tlsSrv.Certificate().Raw))
	tlsSrv.Close()

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	stop = func() { once.Do(func() { _ = ln.Close() }) }
	t.Cleanup(stop)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go fedinServeLDAP(c, dn, password, people)
		}
	}()
	return "ldaps://" + ln.Addr().String(), caFile, stop
}

// fedinServeLDAP answers one connection: BindRequest (0) with a BindResponse (1),
// SearchRequest (3) with a SearchResultEntry (4) for each person and a
// SearchResultDone (5), and anything else, an unbind, by hanging up. The search's
// filter and paging control are not read: a missing paging control in the answer
// is the last page.
func fedinServeLDAP(c net.Conn, dn, password string, people []fedinPerson) {
	defer func() { _ = c.Close() }()
	bound := false
	for {
		p, err := ber.ReadPacket(c)
		if err != nil || len(p.Children) < 2 {
			return
		}
		id, _ := p.Children[0].Value.(int64)
		op := p.Children[1]
		var replies []*ber.Packet
		switch op.Tag {
		case 0:
			if len(op.Children) < 3 {
				return
			}
			name, _ := op.Children[1].Value.(string)
			code := int64(49) // invalidCredentials
			if name == dn && op.Children[2].Data.String() == password {
				code, bound = 0, true
			}
			replies = append(replies, fedinLDAPResult(1, code))
		case 3:
			code := int64(50) // insufficientAccessRights
			if bound {
				for _, person := range people {
					replies = append(replies, fedinLDAPEntry(person))
				}
				code = 0
			}
			replies = append(replies, fedinLDAPResult(5, code))
		default:
			return
		}
		for _, r := range replies {
			msg := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
			msg.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
			msg.AppendChild(r)
			if _, err := c.Write(msg.Bytes()); err != nil {
				return
			}
		}
	}
}

// fedinLDAPResult is an LDAPResult under an application tag: a result code, an
// empty matched DN and an empty diagnostic message.
func fedinLDAPResult(tag ber.Tag, code int64) *ber.Packet {
	r := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
	r.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, ""))
	r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
	r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
	return r
}

// fedinLDAPEntry is a SearchResultEntry for one person.
func fedinLDAPEntry(p fedinPerson) *ber.Packet {
	entry := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 4, nil, "")
	entry.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, p.dn, ""))
	attrs := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	for _, a := range [][2]string{{"entryUUID", p.id}, {"mail", p.mail}, {"cn", p.name}, {"uid", p.uid}} {
		attr := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
		attr.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, a[0], ""))
		values := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
		values.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, a[1], ""))
		attr.AppendChild(values)
		attrs.AppendChild(attr)
	}
	entry.AppendChild(attrs)
	return entry
}

// An operator adds an LDAP directory, which starts in dry run; tests it; previews a
// sync, which writes nothing; turns dry run off and applies one, which creates the
// people it read and records what it did; maps a directory group; tunes the sync;
// takes the source out of service, when a sync is refused and a test still reads
// it; and sees a failed fetch recorded on the source when the directory goes away.
func TestAnLDAPDirectoryIsTestedPreviewedSyncedAndTuned(t *testing.T) {
	dsn, db := fedinDB(t)
	ctx := context.Background()
	org := fedinOrg(t, db)
	slug := fedinSlug("dir")
	domain := slug + ".example.test"
	url, ca, stop := fedinDirectory(t, "cn=reader,dc=example", "reader-secret", []fedinPerson{
		{dn: "uid=ada,ou=people,dc=example", id: "6f1c9a52-0000-4000-8000-000000000001", mail: "ada@" + domain,
			name: "Ada Lovelace", uid: "ada"},
		{dn: "uid=grace,ou=people,dc=example", id: "6f1c9a52-0000-4000-8000-000000000002", mail: "grace@" + domain,
			name: "Grace Hopper", uid: "grace"},
	})
	add := []string{"dir", "add", "-org", org, "-kind", "ldap", "-slug", slug, "-ldap-url", url,
		"-ldap-bind-dn", "cn=reader,dc=example", "-ldap-password", "reader-secret",
		"-ldap-base-dn", "ou=people,dc=example", "-ldap-ca", ca}
	people := func() int {
		t.Helper()
		var n int
		if err := db.QueryRow(ctx, `SELECT count(*) FROM core.users WHERE org_id = $1::uuid
			AND email_fold LIKE '%@' || $2`, org, domain).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	listed := func() map[string]any {
		t.Helper()
		return fedinRow(fedinRows(t, fedinMust(t, dsn, "dir", "list", "-org", org, "-o", "json")), "slug", slug)
	}

	fedinRefused(t, dsn, "give -org and -slug", "dir", "add", "-kind", "ldap", "-slug", slug)
	fedinRefused(t, dsn, "-group-attribute is for an ldap source", "dir", "add", "-org", org, "-slug", slug,
		"-kind", "google", "-group-attribute", "memberOf")
	fedinRefused(t, dsn, "-kind must be google, entra or ldap", "dir", "add", "-org", org, "-slug", slug, "-kind", "okta")
	fedinRefused(t, dsn, "give -file", "dir", "add", "-org", org, "-slug", slug, "-kind", "entra")
	fedinRefused(t, dsn, "give the LDAP URL and base DN", "dir", "add", "-org", org, "-slug", slug, "-kind", "ldap")
	fedinRefused(t, dsn, "refusing a plaintext bind", "dir", "add", "-org", org, "-slug", slug, "-kind", "ldap",
		"-ldap-url", "ldap://127.0.0.1:389", "-ldap-start-tls=false", "-ldap-base-dn", "dc=example")
	fedinRefused(t, dsn, "openldap, ad or freeipa", append(add, "-ldap-flavour", "novell")...)

	fedinSays(t, fedinMust(t, dsn, append(add, "-name", "Staff directory")...), "registered Staff directory (ldap)",
		"DRY RUN", "dir sync -slug "+slug)
	fedinRefused(t, dsn, "already exists in that organisation", add...)
	if row := listed(); row == nil || row["kind"] != "ldap" || row["enabled"] != true || row["dry_run"] != true ||
		row["last_sync"] != nil {
		t.Errorf("the new source is listed as %v", row)
	}
	fedinSays(t, fedinMust(t, dsn, "dir", "list", "-org", org), slug+"  (ldap, dry run", "last sync: never")

	fedinSays(t, fedinMust(t, dsn, "dir", "test", "-org", org, "-slug", slug), "answered by "+url, "read 2 people",
		"Nothing was changed")

	// Asked to apply while the source itself is in dry run, it still writes nothing.
	out := fedinMust(t, dsn, "dir", "sync", "-org", org, "-slug", slug, "-apply")
	fedinSays(t, out, "2 users upstream, 0 active here", "DRY RUN -- nothing was written", "configured dry_run=true")
	if n := people(); n != 0 {
		t.Errorf("a dry run created %d people", n)
	}

	out = fedinMust(t, dsn, "dir", "set", "-org", org, "-slug", slug, "-dry-run=false", "-on-missing", "report",
		"-max-deactivate", "10", "-sync-interval", "3600")
	fedinSays(t, out, "dry run        : false", "on missing     : report", "max deactivate : 10%",
		"sync interval  : 3600s")
	out = fedinMust(t, dsn, "dir", "sync", "-org", org, "-slug", slug)
	fedinSays(t, out, "DRY RUN -- nothing was written")
	if strings.Contains(out, "configured dry_run=true") {
		t.Errorf("the source is said to be configured dry run after -dry-run=false:\n%s", out)
	}

	fedinSays(t, fedinMust(t, dsn, "dir", "sync", "-org", org, "-slug", slug, "-apply"), "Applied.")
	if n := people(); n != 2 {
		t.Errorf("the sync created %d people, want 2", n)
	}
	row := listed()
	last, _ := row["last_sync"].(map[string]any)
	if row["dry_run"] != false || last == nil || last["created"] != float64(2) || row["last_error"] != "" {
		t.Errorf("after the sync the source is listed as %v", row)
	}
	fedinSays(t, fedinMust(t, dsn, "dir", "sync", "-org", org, "-slug", slug, "-apply"),
		"2 users upstream, 2 active here", "Applied.")
	if n := people(); n != 2 {
		t.Errorf("a second sync left %d people, want the same 2", n)
	}

	// A directory group mapped to a local one, while the source fetches no groups.
	if _, err := db.Exec(ctx, `INSERT INTO core.groups (org_id, name, display_name) VALUES ($1::uuid, 'staff', 'Staff')`,
		org); err != nil {
		t.Fatal(err)
	}
	fedinSays(t, fedinMust(t, dsn, "dir", "group-map", "-org", org, "-slug", slug, "-remote-group", "cn=staff,dc=example",
		"-group", "staff"), `directory group "cn=staff,dc=example" grants "staff"`)
	var mappings int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM core.directory_group_map WHERE org_id = $1::uuid`, org).
		Scan(&mappings); err != nil {
		t.Fatal(err)
	}
	if mappings != 1 {
		t.Errorf("%d group mappings, want 1", mappings)
	}
	fedinSays(t, fedinMust(t, dsn, "dir", "sync", "-org", org, "-slug", slug, "-apply"),
		"Group mappings are configured but this source does not fetch")
	fedinRefused(t, dsn, "`signari group create`", "dir", "group-map", "-org", org, "-slug", slug,
		"-remote-group", "cn=ops,dc=example", "-group", "operations")
	fedinSays(t, fedinMust(t, dsn, "dir", "group-map", "-org", org, "-slug", slug, "-remote-group", "cn=staff,dc=example",
		"-group", "staff", "-remove"), "no longer grants")
	fedinRefused(t, dsn, "does not map", "dir", "group-map", "-org", org, "-slug", slug, "-remote-group",
		"cn=staff,dc=example", "-group", "staff", "-remove")
	fedinRefused(t, dsn, "give -slug (the directory source)", "dir", "group-map", "-org", org)

	// Tuning, and what is refused.
	fedinSays(t, fedinMust(t, dsn, "dir", "set", "-org", org, "-slug", slug, "-on-missing", "deactivate",
		"-max-deactivate", "100"), "will be DEACTIVATED", "A 100% ceiling refuses nothing")
	fedinSays(t, fedinMust(t, dsn, "dir", "set", "-org", org, "-slug", slug, "-fetch-groups", "-group-attribute",
		"memberOf"), "group attribute: memberOf (ldap)")
	fedinMust(t, dsn, "dir", "set", "-org", org, "-slug", slug, "-attribute-map", "mail=email, cn=name")
	if m, _ := listed()["attribute_map"].(map[string]any); m["mail"] != "email" || m["cn"] != "name" {
		t.Errorf("the attribute map is listed as %v", m)
	}
	fedinRefused(t, dsn, "give at least one of", "dir", "set", "-org", org, "-slug", slug)
	fedinRefused(t, dsn, "on missing is report or deactivate", "dir", "set", "-org", org, "-slug", slug,
		"-on-missing", "sometimes")
	fedinRefused(t, dsn, "a percentage, 0 to 100", "dir", "set", "-org", org, "-slug", slug, "-max-deactivate", "101")
	fedinRefused(t, dsn, "or 0 to stop scheduled syncs", "dir", "set", "-org", org, "-slug", slug,
		"-sync-interval", "5")
	fedinRefused(t, dsn, "is remote=local", "dir", "set", "-org", org, "-slug", slug, "-attribute-map", "nonsense")
	fedinRefused(t, dsn, "declares no attribute", "dir", "set", "-org", org, "-slug", slug, "-attribute-map",
		"departmentNumber=department")
	fedinRefused(t, dsn, "give -slug", "dir", "set", "-org", org, "-enabled=false")
	fedinRefused(t, dsn, "no directory source", "dir", "set", "-org", org, "-slug", "nobody-"+slug, "-enabled=false")

	// Out of service: a sync is refused, and a test still reads it.
	fedinSays(t, fedinMust(t, dsn, "dir", "set", "-org", org, "-slug", slug, "-enabled=false"),
		"enabled        : false")
	fedinRefused(t, dsn, "no enabled directory source with slug", "dir", "sync", "-org", org, "-slug", slug)
	fedinSays(t, fedinMust(t, dsn, "dir", "test", "-org", org, "-slug", slug), "read 2 people")
	fedinMust(t, dsn, "dir", "set", "-org", org, "-slug", slug, "-enabled=true")

	// The directory goes away: the sync fails, the failure stays on the source, and
	// a test says where it stopped.
	stop()
	fedinRefused(t, dsn, "", "dir", "sync", "-org", org, "-slug", slug, "-apply")
	if row := listed(); row == nil || row["last_error"] == "" {
		t.Errorf("a failed sync left no error on the source: %v", row)
	}
	fedinSays(t, fedinMust(t, dsn, "dir", "list", "-org", org), "last error:")
	fedinRefused(t, dsn, "connect failed", "dir", "test", "-org", org, "-slug", slug)
	if n := people(); n != 2 {
		t.Errorf("a failed sync left %d people, want the 2 it had", n)
	}

	fedinRefused(t, dsn, "give -org", "dir", "list")
	fedinRefused(t, dsn, "give -slug", "dir", "sync", "-org", org)
	fedinRefused(t, dsn, "give -slug", "dir", "test", "-org", org)
}

// An organisation registers an upstream that provisions people in by SCIM: the
// bearer token is shown once and stored only as a hash; the source is listed,
// refused a second time, taken out of service and put back; and a source that
// deletes on deprovisioning is warned about.
func TestASCIMSourceIsRegisteredListedAndTakenOutOfService(t *testing.T) {
	dsn, db := fedinDB(t)
	ctx := context.Background()
	org := fedinOrg(t, db)
	slug := fedinSlug("hr")
	listed := func(s string) map[string]any {
		t.Helper()
		return fedinRow(fedinRows(t, fedinMust(t, dsn, "scim-source", "list", "-o", "json")), "slug", s)
	}

	fedinRefused(t, dsn, "give -org", "scim-source", "add", "-slug", slug)
	fedinRefused(t, dsn, "give -slug", "scim-source", "add", "-org", org)
	fedinRefused(t, dsn, "-on-deactivate must be deactivate or delete", "scim-source", "add", "-org", org,
		"-slug", slug, "-on-deactivate", "nothing")

	out := fedinMust(t, dsn, "scim-source", "add", "-org", org, "-slug", slug, "-name", "HR feed")
	fedinSays(t, out, "registered HR feed", "<issuer>/scim/v2", "shown ONCE")
	if strings.Contains(out, "WARNING") {
		t.Errorf("a source that deactivates was warned about:\n%s", out)
	}
	var token string
	for _, line := range strings.Split(out, "\n") {
		if _, after, ok := strings.Cut(line, "bearer token  : "); ok {
			token = strings.TrimSpace(after)
		}
	}
	if len(token) < 40 {
		t.Fatalf("no bearer token was shown:\n%s", out)
	}
	var stored string
	if err := db.QueryRow(ctx, `SELECT row_to_json(s)::text FROM core.scim_sources s
		WHERE org_id = $1::uuid AND slug = $2`, org, slug).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, token) {
		t.Error("the bearer token is stored as it was shown")
	}
	fedinRefused(t, dsn, "already exists in that organisation", "scim-source", "add", "-org", org, "-slug", slug)

	if row := listed(slug); row == nil || row["name"] != "HR feed" || row["on_delete"] != "deactivate" ||
		row["enabled"] != true || row["last_seen"] != "never" || row["users"] != float64(0) {
		t.Errorf("the source is listed as %v", row)
	}
	fedinSays(t, fedinMust(t, dsn, "scim-source", "list"), "SLUG", slug, "HR feed")

	fedinSays(t, fedinMust(t, dsn, "scim-source", "disable", "-org", org, "-slug", slug), "is disabled",
		"refused from the next request")
	if row := listed(slug); row == nil || row["enabled"] != false {
		t.Errorf("after disabling, the source is listed as %v", row)
	}
	fedinSays(t, fedinMust(t, dsn, "scim-source", "enable", "-org", org, "-slug", slug), "its token provisions again")
	if row := listed(slug); row == nil || row["enabled"] != true {
		t.Errorf("after enabling, the source is listed as %v", row)
	}

	deletes := fedinSlug("hrdel")
	fedinSays(t, fedinMust(t, dsn, "scim-source", "add", "-org", org, "-slug", deletes, "-on-deactivate", "delete"),
		"registered "+deletes, "WARNING: this source is set to DELETE")
	if row := listed(deletes); row == nil || row["on_delete"] != "delete" || row["name"] != deletes {
		t.Errorf("the deleting source is listed as %v", row)
	}

	fedinRefused(t, dsn, "`signari scim-source list`", "scim-source", "disable", "-org", org, "-slug", "nobody-"+slug)
	fedinRefused(t, dsn, "give -org and -slug", "scim-source", "enable", "-org", org)
}
