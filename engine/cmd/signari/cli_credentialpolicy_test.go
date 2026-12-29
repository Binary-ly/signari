package main

import "testing"

func TestIssuerEncryptionPolicyCommand(t *testing.T) {
	db, dsn := clientsDB(t)
	cli := clientsCLI{t: t, dsn: dsn}
	d, other := clientsNewDeployment(t, db, true), clientsNewDeployment(t, db, true)
	const cmd, flag = "credential encryption-policy", "-credential-encryption"
	t.Setenv("SIGNARI_ISSUER", "")
	cli.refused("instances; set SIGNARI_ISSUER", cmd)
	t.Setenv("SIGNARI_ISSUER", d.issuer)
	clientsSays(t, cli.must(cmd), d.issuer, "optional")
	cli.refused("choose optional", cmd, flag, "")
	cli.refused("choose optional", cmd, flag, "response")
	cli.refused("signari credential encryption-key", cmd, flag, "both")
	cli.must("credential encryption-key")
	before := clientsValue[int64](t, db, "SELECT version FROM core.config_version")
	clientsSays(t, cli.must(cmd, flag, "request"), d.issuer, "request")
	clientsSays(t, cli.must(cmd, flag, "both"), d.issuer, "both")
	if after := clientsValue[int64](t, db, "SELECT version FROM core.config_version"); after <= before {
		t.Fatal("policy write left the configuration version unchanged")
	}
	clientsSays(t, cli.must(cmd), d.issuer, "both")
	t.Setenv("SIGNARI_ISSUER", other.issuer)
	clientsSays(t, cli.must(cmd), other.issuer, "optional")
	cli.refused("signari credential encryption-key", cmd, flag, "request")
	t.Setenv("SIGNARI_ISSUER", d.issuer)
	clientsSays(t, cli.must(cmd, flag, "optional"), d.issuer, "optional")
	if n := clientsValue[int](t, db, `SELECT count(*) FROM core.audit_events WHERE
		event_type='admin.credential_encryption_policy_set' AND detail->>'instance_id'=$1 AND admin_token_id IS NULL`, d.instance); n != 3 {
		t.Errorf("expected three host changes, got %d", n)
	}
}
