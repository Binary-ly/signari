//go:build unix

package main

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// eapol_test combines wpa_supplicant's EAP peer with hostapd's RADIUS
// client. It compares the returned session keys with the peer's own keys.
// Leave that comparison enabled. A bare Access-Accept is insufficient.
func TestRADIUSWithEAPOLTest(t *testing.T) {
	tool, err := exec.LookPath("eapol_test")
	if err != nil {
		if os.Getenv("SIGNARI_REQUIRE_INTEROP") != "" {
			t.Fatal(err)
		}
		t.Skip("install eapoltest to exercise the independent EAP peer")
	}
	d := serveDeployment(t)
	serveHoldSignals(t)
	serveResetGlobals(t)
	ctx := t.Context()
	const account = "employee@example.test"
	pass := instPassword()
	// Execute only fixed arguments. If the guide changes, require the test
	// to exercise the new command without ever running a shell from Markdown.
	const grant = "radius authorize --org='<org-uuid>' --group=network-admins --vlan=20 " +
		"--filter-id=staff --session-timeout=28800 --radius-class=staff --vendor-attributes=9:1=shell:priv-lvl=15"
	page, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "radius.md"))
	if err != nil {
		t.Fatal(err)
	}
	command := strings.ReplaceAll(string(page), "\\\n", " ")
	if !strings.Contains(strings.Join(strings.Fields(command), " "), "signari "+grant+" ```") {
		t.Fatal("update the network settings check to match the example in docs/radius.md")
	}
	for _, args := range [][]string{
		{"user", "create", "-org", d.orgA, "-email", account, "-password", pass},
		{"group", "create", "-org", d.orgA, "-group", "network-admins"},
		{"group", "member", "-org", d.orgA, "-group", "network-admins", "-email-member", account},
		strings.Fields(strings.Replace(grant, "'<org-uuid>'", d.orgA, 1)),
	} {
		if _, err := outpCLI(t, d.dsn, args...); err != nil {
			t.Fatalf("%s %s: %v", args[0], args[1], err)
		}
	}

	dir := t.TempDir()
	ca := serveNewAuthority(t)
	now := time.Now()
	server := serveLeaf("radius.example.test", now.Add(-time.Hour), now.Add(time.Hour), x509.ExtKeyUsageServerAuth)
	cert, key := ca.issue(t, server)
	// Neither the outer identity nor the common name matches the account.
	leaf := serveLeaf("laptop.example.test", now.Add(-time.Hour), now.Add(time.Hour), x509.ExtKeyUsageClientAuth)
	leaf.EmailAddresses = []string{account}
	clientCert, clientKey := ca.issue(t, leaf)
	caFile := serveWrite(t, dir, "ca.pem", ca.pemBytes)
	addr := serveFreeUDP(t)
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	serveEnv(t, map[string]string{
		"SIGNARI_ROOT_KEY": serveRootKey, "SIGNARI_ISSUER": d.issuerA,
		"SIGNARI_RADIUS_ORG_ID": d.orgA, "SIGNARI_RADIUS_ADDR": addr,
		"SIGNARI_EAP_TLS_CERT":  serveWrite(t, dir, "server.pem", cert),
		"SIGNARI_EAP_TLS_KEY":   serveWrite(t, dir, "server.key", key),
		"SIGNARI_EAP_CLIENT_CA": caFile, "SIGNARI_EAP_IDENTITY_FROM": "email",
		"SIGNARI_EAP_TUNNELS": "ttls,peap",
	})
	httpAddr := serveFreeTCP(t)
	// Only the fixture uses the database owner. The listener uses the
	// engine role on the disposable test cluster, as it does in service.
	service, err := url.Parse(d.dsn)
	if err != nil {
		t.Fatal(err)
	}
	service.User = url.User("signari_engine")
	s := serveStart(t, "-dsn", service.String(), "-addr", httpAddr)
	s.ready(&http.Client{Transport: &http.Transport{}, Timeout: 5 * time.Second}, "http://"+httpAddr+"/readyz")
	ask := func(label, method, settings, version string, accept, granted bool) {
		t.Helper()
		config := fmt.Sprintf(`network={
	key_mgmt=WPA-EAP
	eap=%s
	identity="%s"
	anonymous_identity="anonymous@example.test"
	ca_cert="%s"
	domain_match="radius.example.test"
	fragment_size=450
	%s
}
`, method, account, caFile, settings)
		path := serveWrite(t, dir, "peer.conf", []byte(config))
		call, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		cmd := exec.CommandContext(call, tool, "-c", path, "-a", "127.0.0.1", "-p", port, "-s", serveSwitchSecret, "-t", "8")
		cmd.Env = []string{"LC_ALL=C"}
		raw, err := cmd.CombinedOutput()
		// Never echo the transcript. It can include the password and keys.
		out := string(raw)
		has := func(s string) bool { return strings.Contains(out, s) }
		if call.Err() != nil || has("TIMEOUT") || !has(version) {
			t.Fatalf("%s: expected a completed exchange using %s, got %v", label, version, err)
		}
		if accept {
			if err != nil || !has("Access-Accept") || has("Access-Reject") || !has("MPPE keys OK: 1  mismatch: 0") || !strings.HasSuffix(strings.TrimSpace(out), "SUCCESS") {
				t.Fatalf("%s: expected a successful exchange with matching session keys", label)
			}
		} else if err == nil || !has("Access-Reject") || has("Access-Accept") || !strings.HasSuffix(strings.TrimSpace(out), "FAILURE") {
			t.Fatalf("%s: expected an explicit refusal", label)
		}

		// The Ubuntu client prints the tag byte before the VLAN string.
		// Require all three attributes, class and timeout on a grant. Their
		// absence matters just as much when membership has been removed.
		lines := strings.Split(out, "\n")
		for _, attr := range []struct{ number, value string }{
			{"64", "0000000d"}, {"65", "00000006"}, {"81", "003230"},
			{"25", "7374616666"}, {"27", "28800"},
		} {
			found := false
			for i, line := range lines {
				if !strings.HasPrefix(strings.TrimSpace(line), "Attribute "+attr.number+" (") {
					continue
				}
				if i+1 == len(lines) || strings.TrimSpace(lines[i+1]) != "Value: "+attr.value {
					t.Fatalf("%s: wrong value for RADIUS attribute %s", label, attr.number)
				}
				found = true
			}
			if found != granted {
				t.Fatalf("%s: unexpected RADIUS attribute %s (group grant=%t)", label, attr.number, granted)
			}
		}
		t.Logf("%s over %s: accepted=%t, network group settings=%t", label, version, accept, granted)
	}
	tlsSettings := func(cert, key []byte, disable13 int) string {
		return fmt.Sprintf("client_cert=%q\n\tprivate_key=%q\n\tphase1=\"tls_disable_tlsv1_3=%d\"",
			serveWrite(t, dir, "peer.pem", cert), serveWrite(t, dir, "peer.key", key), disable13)
	}
	status := func(value string) {
		t.Helper()
		res, err := d.conn.Exec(ctx, `UPDATE core.users SET status=$1 WHERE org_id=$2::uuid AND email=$3`, value, d.orgA, account)
		if err != nil || res.RowsAffected() != 1 {
			t.Fatalf("changing account status: %v", err)
		}
	}
	const tls13, tls12 = "TLSv1.3", "TLSv1.2"
	client := tlsSettings(clientCert, clientKey, 0)
	ask("active", "TLS", client, tls13, true, true)
	status("deactivated")
	ask("deactivated", "TLS", client, tls13, false, false)
	status("active")
	ask("reactivated", "TLS", client, tls13, true, true)
	ask("older peer", "TLS", tlsSettings(clientCert, clientKey, 1), tls12, true, true)
	for _, tt := range []struct{ method, inner string }{{"TTLS", "PAP"}, {"PEAP", "GTC"}} {
		settings := func(password string) string {
			return fmt.Sprintf("phase2=\"auth=%s\"\n\tpassword=%q", tt.inner, password)
		}
		ask(tt.method, tt.method, settings(pass), tls12, true, true)
		ask(tt.method+" wrong password", tt.method, settings(pass+"x"), tls12, false, false)
	}

	if _, err := outpCLI(t, d.dsn, "group", "member", "-org", d.orgA, "-group", "network-admins", "-email-member", account, "-remove"); err != nil {
		t.Fatal(err)
	}
	ask("after group removal", "TLS", tlsSettings(clientCert, clientKey, 0), tls13, true, false)
	otherCert, otherKey := serveNewAuthority(t).issue(t, leaf)
	ask("untrusted client CA", "TLS", tlsSettings(otherCert, otherKey, 0), tls13, false, false)
	var good, inactive int
	err = d.conn.QueryRow(ctx, `SELECT count(*) FILTER (WHERE event_type = 'login.succeeded'),
		count(*) FILTER (WHERE event_type = 'login.failed' AND detail->>'reason'='inactive')
		FROM core.audit_events WHERE detail->>'via'='eap-tls' AND detail->>'certificate_serial'=$1
		AND subject_id=(SELECT id FROM core.users WHERE org_id=$2::uuid AND email=$3)`, leaf.SerialNumber.String(), d.orgA, account).Scan(&good, &inactive)
	if err != nil || good != 4 || inactive != 1 {
		t.Fatalf("certificate audits: %d successes, %d inactive, %v", good, inactive, err)
	}
	s.signal()
	if err := s.wait(time.Minute); err != nil {
		t.Fatal(err)
	}
}
