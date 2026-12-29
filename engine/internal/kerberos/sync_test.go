package kerberos

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIncompletePrincipalListingsAreNotImported(t *testing.T) {
	for _, tc := range []struct {
		name, command, reason string
	}{
		{"query failed", "echo 'listing refused' >&2; exit 1", "listing refused"},
		{"unreadable line", "printf '%070000d@EXAMPLE.TEST\\n' 0", "reading kadmin"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin := filepath.Join(t.TempDir(), "kadmin")
			script := "#!/bin/sh\necho alice@EXAMPLE.TEST\n" + tc.command + "\necho bob@EXAMPLE.TEST\n"
			if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			a := Admin{Realm: "EXAMPLE.TEST", Principal: "reader/admin", KeytabPath: "test.keytab", Binary: bin}
			got, err := a.Principals(t.Context())
			if len(got) != 0 || err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Errorf("incomplete listing returned %d names and %v, want no names and %q", len(got), err, tc.reason)
			}
		})
	}
}

// kadmin's output carries more than people, and every one of the things
// filtered out below would become an account somebody has to explain.
func TestParsePrincipalsKeepsOnlyPeople(t *testing.T) {
	out := `Authenticating as principal signari/admin@EXAMPLE.COM with keytab.
alice@EXAMPLE.COM
bob@EXAMPLE.COM
host/web01.example.com@EXAMPLE.COM
HTTP/auth.example.com@EXAMPLE.COM
alice/admin@EXAMPLE.COM
kadmin/admin@EXAMPLE.COM
krbtgt/EXAMPLE.COM@EXAMPLE.COM
carol@PARTNER.EXAMPLE
alice@EXAMPLE.COM
`
	got, err := ParsePrincipals(out, "EXAMPLE.COM")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"alice", "bob"}

	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestParsePrincipalsIsCaseInsensitiveOnRealm(t *testing.T) {
	got, err := ParsePrincipals("alice@example.com\n", "EXAMPLE.COM")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Errorf("a lower-case realm should still match: %v", got)
	}
}

// A missing kadmin and an empty realm produce the same empty list otherwise,
// and only one of them is something an operator can fix.
func TestMissingKadminIsReportedNotSilent(t *testing.T) {
	a := Admin{Realm: "EXAMPLE.COM", Principal: "p", KeytabPath: "k",
		Binary: "kadmin-that-does-not-exist"}
	err := a.Available()
	if err == nil {
		t.Fatal("a missing kadmin was not reported")
	}
	// The error should point at the better route rather than only complaining.
	if !strings.Contains(err.Error(), "LDAP") {
		t.Errorf("the error should mention the LDAP alternative: %v", err)
	}
}

func TestMissingArgumentsAreNamed(t *testing.T) {
	for _, tc := range []struct {
		name string
		a    Admin
	}{
		{"realm", Admin{Principal: "p", KeytabPath: "k"}},
		{"principal", Admin{Realm: "R", KeytabPath: "k"}},
		{"keytab", Admin{Realm: "R", Principal: "p"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.a.Principals(t.Context()); err == nil {
				t.Error("accepted")
			}
		})
	}
}
