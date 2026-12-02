package mail

import (
	"context"
	"strings"
	"testing"
)

// preflightFinding is the finding for one check, failing the test if there is
// not exactly one.
func preflightFinding(t *testing.T, r Report, check string) Finding {
	t.Helper()
	var found []Finding
	for _, f := range r.Findings {
		if f.Check == check {
			found = append(found, f)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d %s findings in %+v", len(found), check, r.Findings)
	}
	return found[0]
}

// An operator who sets an organisation's sender is shown what the sending
// domain's DNS says. When none of it can be read -- here, a lookup that cannot
// be made, so no network is needed -- every record mail depends on fails, each
// with the record to publish under the domain taken from the sender's address,
// and the mail is reported undeliverable. Without a DKIM selector the DKIM check
// is a warning saying why it could not run, not a failure, and a bare domain is
// taken as the domain.
func TestAPreflightThatCannotReadTheDomainSaysWhatToPublish(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	r := Preflight(ctx, "noreply@mail.signari.test", "s1")
	if r.Domain != "mail.signari.test" {
		t.Fatalf("the domain was taken as %q", r.Domain)
	}
	if len(r.Findings) != 4 || r.Deliverable() {
		t.Errorf("findings %+v, deliverable %v", r.Findings, r.Deliverable())
	}
	if f := preflightFinding(t, r, "SPF"); f.Severity != Fail ||
		!strings.Contains(f.Detail, "could not read TXT records for mail.signari.test") {
		t.Errorf("SPF: %+v", f)
	}
	if f := preflightFinding(t, r, "DKIM"); f.Severity != Fail ||
		!strings.Contains(f.Detail, "no DKIM key at s1._domainkey.mail.signari.test") ||
		!strings.HasPrefix(f.Fix, `s1._domainkey.mail.signari.test.  TXT  "v=DKIM1;`) {
		t.Errorf("DKIM: %+v", f)
	}
	if f := preflightFinding(t, r, "DMARC"); f.Severity != Fail ||
		f.Fix != `_dmarc.mail.signari.test.  TXT  "v=DMARC1; p=none; rua=mailto:dmarc@mail.signari.test"` {
		t.Errorf("DMARC: %+v", f)
	}
	if f := preflightFinding(t, r, "MX"); f.Severity != Warn || !strings.Contains(f.Detail, "no MX record") {
		t.Errorf("MX: %+v", f)
	}

	bare := Preflight(ctx, "signari.test", "")
	if bare.Domain != "signari.test" {
		t.Errorf("a bare domain was taken as %q", bare.Domain)
	}
	if f := preflightFinding(t, bare, "DKIM"); f.Severity != Warn || !strings.Contains(f.Detail, "no selector configured") ||
		f.Fix != "" {
		t.Errorf("DKIM with no selector: %+v", f)
	}
	if f := preflightFinding(t, bare, "DMARC"); !strings.Contains(f.Fix, "rua=mailto:dmarc@signari.test") {
		t.Errorf("DMARC for a bare domain: %+v", f)
	}
}
