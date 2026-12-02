package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"signari.dev/engine/internal/ssf"
)

// fedoutStdin runs fn with text as standard input, as a credential piped to a
// command arrives.
func fedoutStdin(t *testing.T, text string, fn func()) {
	t.Helper()
	f, err := os.Open(fedoutFile(t, "stdin", text))
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stdin
	os.Stdin = f
	defer func() {
		os.Stdin = saved
		_ = f.Close()
	}()
	fn()
}

// fedoutSecret is the signing secret a command printed, the one time it does.
func fedoutSecret(t *testing.T, out string) string {
	t.Helper()
	for _, field := range strings.Fields(out) {
		if strings.HasPrefix(field, "whsec_") {
			return field
		}
	}
	t.Fatalf("no signing secret printed:\n%s", out)
	return ""
}

// A Shared Signals stream is registered for a client of the organisation, push
// or poll, never both and never with an event the engine does not emit; its
// status changes tell the receiver, through the outbox or the poll queue, and a
// change to what it already is sends nothing.
func TestSSFStreamsAreRegisteredAndTheirStatusTellsTheReceiver(t *testing.T) {
	e := fedoutSetup(t)
	stamp := time.Now().UnixNano()
	push := fmt.Sprintf("fedout-push-%d", stamp)
	bare := fmt.Sprintf("fedout-bare-%d", stamp)
	poll := fmt.Sprintf("fedout-poll-%d", stamp)
	other := e.newOrg(t)
	elsewhere := fmt.Sprintf("fedout-elsewhere-%d", stamp)
	for _, c := range []struct{ id, org string }{{push, e.org}, {bare, e.org}, {poll, e.org}, {elsewhere, other}} {
		e.exec(t, `INSERT INTO core.clients (client_id, org_id, display_name, client_type, enabled)
			VALUES ($1, $2::uuid, 'Stream receiver', 'public', true)`, c.id, c.org)
	}
	// Status changes queue deliveries the outbox would send; none outlives the test.
	t.Cleanup(func() {
		_, _ = e.db.Exec(e.ctx, `DELETE FROM core.outbox WHERE topic = 'ssf_event' AND payload->>'client_id' = ANY($1)`,
			[]string{push, bare, poll})
	})
	const endpoint = "https://receiver.example.test/ssf"
	both := ssf.EventSessionRevoked + "," + ssf.EventCredentialChange

	e.refused(t, "give -org", "ssf add-stream", "-client-id", push, "-endpoint", endpoint)
	e.refused(t, "give -client-id", "ssf add-stream", "-org", e.org, "-endpoint", endpoint)
	e.refused(t, "the endpoint must be https", "ssf add-stream", "-org", e.org, "-client-id", push,
		"-endpoint", "http://receiver.example.test/ssf")
	e.refused(t, "give the https URL to push", "ssf add-stream", "-org", e.org, "-client-id", push)
	e.refused(t, "is not one this engine emits", "ssf add-stream", "-org", e.org, "-client-id", push,
		"-endpoint", endpoint, "-events", "https://example.test/not-an-event")
	e.refused(t, "a poll stream has no endpoint", "ssf add-stream", "-org", e.org, "-client-id", poll, "-poll",
		"-endpoint", endpoint)
	e.refused(t, "a poll stream has no receiver token", "ssf add-stream", "-org", e.org, "-client-id", poll, "-poll",
		"-receiver-token", "x")
	e.refused(t, fmt.Sprintf("that organisation has no client %q", elsewhere), "ssf add-stream", "-org", e.org,
		"-client-id", elsewhere, "-endpoint", endpoint)
	if n := e.count(t, `SELECT count(*) FROM core.ssf_streams WHERE org_id IN ($1::uuid, $2::uuid)`, e.org, other); n != 0 {
		t.Fatalf("refused registrations left %d streams", n)
	}

	out := e.must(t, "ssf add-stream", "-org", e.org, "-client-id", push, "-endpoint", endpoint,
		"-receiver-token", "fedout-receiver-token", "-events", both)
	fedoutWant(t, "ssf add-stream", out, "registered a stream for "+push, "endpoint : "+endpoint,
		"events   : "+ssf.EventSessionRevoked+", "+ssf.EventCredentialChange, "sealed with the root key")
	e.refused(t, "already has a stream; one receiver per relying party", "ssf add-stream", "-org", e.org,
		"-client-id", push, "-endpoint", endpoint)
	out = e.must(t, "ssf add-stream", "-org", e.org, "-client-id", bare, "-endpoint", endpoint)
	fedoutWant(t, "ssf add-stream with no token", out, "events   : "+ssf.EventSessionRevoked,
		"No -receiver-token given")
	out = e.must(t, "ssf add-stream", "-org", e.org, "-client-id", poll, "-poll")
	fedoutWant(t, "ssf add-stream -poll", out, "registered a POLL stream for "+poll,
		"events   : "+ssf.EventSessionRevoked, "POST /ssf/poll")
	stored := e.joined(t, `SELECT client_id || ' ' || delivery_method || ' ' || COALESCE(endpoint_url, '-') || ' ' ||
		       (auth_token IS NOT NULL) || ' ' || array_to_string(events_requested, ',')
		  FROM core.ssf_streams WHERE org_id = $1::uuid ORDER BY client_id`, e.org)
	if want := fmt.Sprintf("%s push %s false %s, %s poll - false %s, %s push %s true %s", bare, endpoint,
		ssf.EventSessionRevoked, poll, ssf.EventSessionRevoked, push, endpoint, both); stored != want {
		t.Errorf("streams stored as\n  %s\nwant\n  %s", stored, want)
	}
	if n := e.count(t, `SELECT count(*) FROM core.ssf_streams WHERE client_id = $1
		AND position(convert_to('fedout-receiver-token', 'UTF8') in auth_token) = 0`, push); n != 1 {
		t.Errorf("the receiver's token is not stored sealed")
	}

	rows := fedoutRows(t, e.must(t, "ssf list", "-o", "json"))
	if r := fedoutRow(rows, "client_id", push); r == nil || r["delivery"] != "push" || r["endpoint"] != endpoint ||
		r["status"] != "enabled" || r["has_receiver_token"] != true || r["event_types"] != float64(2) {
		t.Errorf("ssf list -o json shows the push stream as %v", r)
	}
	if r := fedoutRow(rows, "client_id", poll); r == nil || r["delivery"] != "poll" || r["endpoint"] != "" ||
		r["has_receiver_token"] != false || r["event_types"] != float64(1) {
		t.Errorf("ssf list -o json shows the poll stream as %v", r)
	}
	fedoutWant(t, "ssf list", e.must(t, "ssf list"), "STREAM", "(pulled from /ssf/poll)")

	told := func(client string) string {
		t.Helper()
		return e.joined(t, `SELECT payload->>'status' || ':' || COALESCE(payload->>'reason', '')
			  FROM core.outbox WHERE topic = 'ssf_event' AND payload->>'client_id' = $1
			   AND payload->>'event' = $2 ORDER BY id`, client, ssf.StreamUpdated)
	}
	status := func(client string) string {
		t.Helper()
		return e.text(t, `SELECT status FROM core.ssf_streams WHERE client_id = $1`, client)
	}
	e.refused(t, "give -org, -client-id and -status", "ssf set-status", "-org", e.org, "-client-id", push)
	e.refused(t, `enabled, paused or disabled, not "stopped"`, "ssf set-status", "-org", e.org, "-client-id", push,
		"-status", "stopped")
	e.refused(t, "`signari ssf list` shows the streams", "ssf set-status", "-org", e.org, "-client-id", elsewhere,
		"-status", "paused")

	out = e.must(t, "ssf set-status", "-org", e.org, "-client-id", push, "-status", "paused", "-reason", "maintenance")
	fedoutWant(t, "ssf set-status paused", out, push+"'s stream is paused", "events from now on are held")
	if got := status(push); got != "paused" {
		t.Errorf("a paused stream is stored as %s", got)
	}
	if got := told(push); got != "paused:maintenance" {
		t.Errorf("pausing told the receiver %q", got)
	}
	out = e.must(t, "ssf set-status", "-org", e.org, "-client-id", push, "-status", "paused")
	fedoutWant(t, "ssf set-status paused again", out, "already paused; nothing changed or was sent")
	if got := told(push); got != "paused:maintenance" {
		t.Errorf("a change to what it already was told the receiver %q", got)
	}
	out = e.must(t, "ssf set-status", "-org", e.org, "-client-id", push, "-status", "disabled")
	fedoutWant(t, "ssf set-status disabled", out, push+"'s stream is disabled", "held are discarded")
	if got := status(push); got != "disabled" {
		t.Errorf("a disabled stream is stored as %s", got)
	}
	out = e.must(t, "ssf set-status", "-org", e.org, "-client-id", push, "-status", "enabled", "-reason", "back")
	fedoutWant(t, "ssf set-status enabled", out, push+"'s stream is enabled", "anything held while it was paused")
	if got := told(push); got != "paused:maintenance, enabled:back" {
		t.Errorf("after enabling again the receiver was told %q", got)
	}

	out = e.must(t, "ssf set-status", "-org", e.org, "-client-id", poll, "-status", "paused")
	fedoutWant(t, "ssf set-status paused on a poll stream", out, poll+"'s stream is paused")
	if n := e.count(t, `SELECT count(*) FROM core.ssf_poll_queue q JOIN core.ssf_streams s ON s.id = q.stream_id
		WHERE s.client_id = $1 AND q.event_type = $2`, poll, ssf.StreamUpdated); n != 1 {
		t.Errorf("pausing a poll stream queued %d stream-updated events for it to pull, want 1", n)
	}
	if got := told(poll); got != "" {
		t.Errorf("a poll stream's change was pushed: %q", got)
	}
}

// A transmitter is registered with everything that makes its events believable,
// and with only one organisation per issuer and audience. Polling it takes its
// credential on standard input and is stopped by name, and `ssf received` says
// how the polling goes and what arrived.
func TestSSFSourcesArePolledAndWhatTheySentIsShown(t *testing.T) {
	e := fedoutSetup(t)
	stamp := time.Now().UnixNano()
	issuer := fmt.Sprintf("https://tx-%d.example.test", stamp)
	audience := fmt.Sprintf("https://rx-%d.example.test", stamp)
	queue := issuer + "/ssf/queue"
	add := func(org, name string, flags ...string) []string {
		return append([]string{"-org", org, "-name", name, "-source-issuer", issuer, "-source-jwks", issuer + "/jwks",
			"-source-audience", audience}, flags...)
	}

	e.refused(t, "-org and -name are required", "ssf add-source", "-org", e.org, "-source-issuer", issuer)
	e.refused(t, "-source-issuer is required", "ssf add-source", "-org", e.org, "-name", "Transmitter")
	e.refused(t, "-source-jwks is required", "ssf add-source", "-org", e.org, "-name", "Transmitter",
		"-source-issuer", issuer)
	e.refused(t, "-source-jwks must be https", "ssf add-source", "-org", e.org, "-name", "Transmitter",
		"-source-issuer", issuer, "-source-jwks", "http://tx.example.test/jwks")
	e.refused(t, "-source-audience is required", "ssf add-source", "-org", e.org, "-name", "Transmitter",
		"-source-issuer", issuer, "-source-jwks", issuer+"/jwks")
	e.refused(t, "-events is required", "ssf add-source", add(e.org, "Transmitter")...)

	out := e.must(t, "ssf add-source", add(e.org, "Transmitter", "-events", ssf.EventSessionRevoked,
		"-critical-subject-members", "tenant, device")...)
	fedoutWant(t, "ssf add-source", out, "source Transmitter", "issuer   "+issuer, "audience "+audience,
		"critical tenant, device", "POST <this engine>/ssf/receive")
	source := func() string {
		t.Helper()
		return e.text(t, `SELECT display_name || ' ' || array_to_string(allowed_events, ',') || ' [' ||
			       array_to_string(critical_subject_members, ',') || '] ' || enabled || ' ' || COALESCE(poll_url, '-') ||
			       ' ' || COALESCE(poll_client_id, '-') || ' ' || (poll_secret_sealed IS NOT NULL)
			  FROM core.ssf_sources WHERE org_id = $1::uuid AND issuer = $2`, e.org, issuer)
	}
	if got, want := source(), "Transmitter "+ssf.EventSessionRevoked+" [tenant,device] true - - false"; got != want {
		t.Errorf("the source is stored as %q, want %q", got, want)
	}
	other := e.newOrg(t)
	e.refused(t, "another organisation already accepts events from", "ssf add-source",
		add(other, "Theirs", "-events", ssf.EventSessionRevoked)...)
	// Registered again, it is replaced, including what it was told to discard.
	out = e.must(t, "ssf add-source", add(e.org, "Renamed", "-events", ssf.EventSessionRevoked+","+ssf.EventCredentialChange)...)
	if strings.Contains(out, "critical") {
		t.Errorf("a source with no critical members printed some:\n%s", out)
	}
	if got, want := source(), "Renamed "+ssf.EventSessionRevoked+","+ssf.EventCredentialChange+" [] true - - false"; got != want {
		t.Errorf("the re-registered source is stored as %q, want %q", got, want)
	}

	e.refused(t, "-org and -source-issuer are required", "ssf poll-source", "-org", e.org)
	e.refused(t, "-remove stops polling, so it takes no -url or -client-id", "ssf poll-source", "-org", e.org,
		"-source-issuer", issuer, "-remove", "-url", queue)
	e.refused(t, "-url is required", "ssf poll-source", "-org", e.org, "-source-issuer", issuer)
	e.refused(t, "-url: the URL must be https", "ssf poll-source", "-org", e.org, "-source-issuer", issuer,
		"-url", "http://tx.example.test/ssf/queue")
	fedoutStdin(t, "", func() {
		e.refused(t, "give the credential on standard input", "ssf poll-source", "-org", e.org,
			"-source-issuer", issuer, "-url", queue)
	})
	fedoutStdin(t, "fedout-poll-secret\n", func() {
		e.refused(t, "no source with that issuer", "ssf poll-source", "-org", e.org,
			"-source-issuer", "https://nobody.example.test", "-url", queue)
	})
	if got := source(); !strings.HasSuffix(got, " - - false") {
		t.Errorf("a refused poll was stored: %q", got)
	}
	fedoutStdin(t, "fedout-poll-secret\n", func() {
		out = e.must(t, "ssf poll-source", "-org", e.org, "-source-issuer", issuer, "-url", queue,
			"-client-id", "fedout-receiver")
	})
	fedoutWant(t, "ssf poll-source", out, "polling "+queue+" every 30 seconds")
	// Setting a poll makes it due at once. Nothing in this test polls, and a
	// poller some other process runs against this database must not take the
	// turn and record a failure to reach a .test host before the next checks.
	e.exec(t, `UPDATE core.ssf_sources SET next_poll_at = now() + interval '1 day'
		WHERE org_id = $1::uuid AND issuer = $2`, e.org, issuer)
	if got := source(); !strings.HasSuffix(got, " "+queue+" fedout-receiver true") {
		t.Errorf("the poll is stored as %q", got)
	}
	if n := e.count(t, `SELECT count(*) FROM core.ssf_sources WHERE org_id = $1::uuid AND issuer = $2
		AND position(convert_to('fedout-poll-secret', 'UTF8') in poll_secret_sealed) = 0`, e.org, issuer); n != 1 {
		t.Errorf("the transmitter's credential is not stored sealed")
	}

	e.refused(t, "-org is required", "ssf received")
	e.refused(t, "-o is text or json", "ssf received", "-org", e.org, "-o", "yaml")
	out = e.must(t, "ssf received", "-org", e.org)
	fedoutWant(t, "ssf received before a turn", out, "polling "+queue+": no turn yet", "no events received")
	e.exec(t, `UPDATE core.ssf_sources SET last_poll_error = 'the transmitter answered 503'
		WHERE org_id = $1::uuid AND issuer = $2`, e.org, issuer)
	fedoutWant(t, "ssf received after a failed turn", e.must(t, "ssf received", "-org", e.org),
		"polling "+queue+": the transmitter answered 503")
	e.exec(t, `UPDATE core.ssf_sources SET last_poll_error = NULL, last_polled_at = now()
		WHERE org_id = $1::uuid AND issuer = $2`, e.org, issuer)
	fedoutWant(t, "ssf received after a turn", e.must(t, "ssf received", "-org", e.org),
		"polling "+queue+": last turn ")
	if got := e.must(t, "ssf received", "-org", e.org, "-o", "json"); strings.TrimSpace(got) != "[]" {
		t.Errorf("ssf received -o json with nothing received printed %s", got)
	}

	e.exec(t, `INSERT INTO core.ssf_received (source_id, org_id, jti, event_type, subject, action, detail)
		SELECT id, org_id, 'fedout-jti-1', $3, '{"format":"email","email":"someone@example.test"}',
		       'no_subject', 'nobody here has that address'
		  FROM core.ssf_sources WHERE org_id = $1::uuid AND issuer = $2`, e.org, issuer, ssf.EventSessionRevoked)
	out = e.must(t, "ssf received", "-org", e.org)
	fedoutWant(t, "ssf received", out, "session-revoked", "no_subject", "nobody here has that address")
	if strings.Contains(out, "no events received") {
		t.Errorf("an event received was not shown:\n%s", out)
	}
	rows := fedoutRows(t, e.must(t, "ssf received", "-org", e.org, "-o", "json"))
	if len(rows) != 1 || rows[0]["event_type"] != ssf.EventSessionRevoked || rows[0]["action"] != "no_subject" ||
		rows[0]["detail"] != "nobody here has that address" {
		t.Errorf("ssf received -o json shows %v", rows)
	}
	if rows := fedoutRows(t, e.must(t, "ssf received", "-org", other, "-o", "json")); len(rows) != 0 {
		t.Errorf("another organisation is shown this one's events: %v", rows)
	}

	out = e.must(t, "ssf poll-source", "-org", e.org, "-source-issuer", issuer, "-remove")
	fedoutWant(t, "ssf poll-source -remove", out, "no longer polling "+issuer)
	if got := source(); !strings.HasSuffix(got, " - - false") {
		t.Errorf("a stopped poll is stored as %q; its credential should be forgotten", got)
	}
	if got := e.must(t, "ssf received", "-org", e.org); strings.Contains(got, "polling ") {
		t.Errorf("a source no longer polled is reported as polled:\n%s", got)
	}
}

// An event subscription from creation to removal: its secret is shown once and
// replaced on rotation, it is listed with how its deliveries go, switched back
// on after the deliverer gave up on it, sent a test delivery through the same
// outbox real events take, and removed by name.
func TestAnEventSubscriptionIsRotatedReenabledTestedAndRemoved(t *testing.T) {
	e := fedoutSetup(t)
	hook := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(hook.Close)
	fedoutTrust(t, hook)
	endpoint := hook.URL + "/hooks/signari"
	// What is queued for the outbox to send to this organisation's subscriptions
	// does not outlive the test.
	t.Cleanup(func() {
		_, _ = e.db.Exec(e.ctx, `DELETE FROM core.outbox WHERE topic = 'event' AND payload->>'org_id' = $1`, e.org)
	})
	named := func(name string) []string { return []string{"-org", e.org, "-name", name} }

	e.refused(t, "-org, -name and -url are all required", "events subscribe", named("everything")...)
	e.refused(t, "the URL must be https", "events subscribe", append(named("everything"), "-url",
		"http://hooks.example.test/signari")...)
	out := e.must(t, "events subscribe", append(named("everything"), "-url", endpoint)...)
	fedoutWant(t, "events subscribe", out, "url    "+endpoint, "events every event in this organisation",
		"shown once, store it now", "Signari-Signature")
	first := fedoutSecret(t, out)
	out = e.must(t, "events subscribe", append(named("logins"), "-url", endpoint, "-events", "login.failed")...)
	fedoutWant(t, "events subscribe -events", out, "events login.failed")
	if second := fedoutSecret(t, out); second == first {
		t.Error("two subscriptions were given one secret")
	}
	var subscription string
	if err := e.db.QueryRow(e.ctx, `SELECT id::text FROM core.event_subscriptions WHERE org_id = $1::uuid
		AND display_name = 'logins'`, e.org).Scan(&subscription); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, `SELECT count(*) FROM core.event_subscriptions WHERE org_id = $1::uuid
		AND position(convert_to($2, 'UTF8') in secret_sealed) > 0`, e.org, first); n != 0 {
		t.Error("a signing secret is stored in the clear")
	}

	listed := func() map[string]map[string]any {
		t.Helper()
		out := map[string]map[string]any{}
		for _, r := range fedoutRows(t, e.must(t, "events list", "-org", e.org, "-o", "json")) {
			out[fmt.Sprint(r["name"])] = r
		}
		return out
	}
	rows := listed()
	if r := rows["everything"]; r == nil || r["url"] != endpoint || r["enabled"] != true || r["event_types"] != float64(0) {
		t.Errorf("events list -o json shows the first subscription as %v", r)
	}
	if r := rows["logins"]; r == nil || r["event_types"] != float64(1) || r["outstanding"] != float64(0) ||
		r["delivered"] != float64(0) {
		t.Errorf("events list -o json shows the second subscription as %v", r)
	}
	fedoutWant(t, "events list", e.must(t, "events list", "-org", e.org), "everything", "all events",
		"1 event type(s)", "delivered 0, outstanding 0")
	e.refused(t, "-org is required", "events list")

	sealed := func() string {
		t.Helper()
		return e.text(t, `SELECT encode(secret_sealed, 'hex') FROM core.event_subscriptions
			WHERE org_id = $1::uuid AND display_name = 'everything'`, e.org)
	}
	before := sealed()
	out = e.must(t, "events rotate", named("everything")...)
	fedoutWant(t, "events rotate", out, `rotated the signing secret of "everything"`, "the old one no longer verifies")
	if rotated := fedoutSecret(t, out); rotated == first {
		t.Error("rotating printed the secret it replaced")
	}
	if sealed() == before {
		t.Error("rotating left the stored secret as it was")
	}
	e.refused(t, `no subscription named "nobody" in this organisation`, "events rotate", named("nobody")...)
	e.refused(t, "-org and -name are required", "events rotate", "-org", e.org)

	// The deliverer gives up on a subscription that keeps failing; enabling it
	// clears why.
	e.exec(t, `UPDATE core.event_subscriptions SET enabled = false, disabled_at = now(),
		disabled_reason = '10 deliveries in a row failed' WHERE org_id = $1::uuid AND display_name = 'everything'`, e.org)
	fedoutWant(t, "events list with one given up on", e.must(t, "events list", "-org", e.org), "DISABLED",
		"reason: 10 deliveries in a row failed")
	if r := listed()["everything"]; r["enabled"] != false || r["disabled_reason"] != "10 deliveries in a row failed" {
		t.Errorf("events list -o json shows the given-up subscription as %v", r)
	}
	out = e.must(t, "events enable", named("everything")...)
	fedoutWant(t, "events enable", out, `enabled "everything". Events recorded while it was off are not sent.`)
	if r := listed()["everything"]; r["enabled"] != true || r["disabled_reason"] != "" {
		t.Errorf("an enabled subscription is listed as %v", r)
	}
	e.refused(t, `no subscription named "nobody"`, "events enable", named("nobody")...)

	// A test delivery is queued for the outbox, signed and sent from there as
	// every delivery is, so it is outstanding until the outbox worker runs.
	out = e.must(t, "events test", named("logins")...)
	fedoutWant(t, "events test", out, `queued a signari.test delivery to "logins", id ev_`, "`signari events list`")
	if n := e.count(t, `SELECT count(*) FROM core.event_deliveries WHERE subscription_id = $1::uuid
		AND event_type = 'signari.test' AND delivered_at IS NULL`, subscription); n != 1 {
		t.Errorf("events test left %d undelivered test deliveries, want 1", n)
	}
	if got := e.joined(t, `SELECT (payload->>'url') || ' ' || (payload->'envelope'->>'type')
		  FROM core.outbox WHERE topic = 'event' AND payload->>'subscription_id' = $1`, subscription); got != endpoint+" signari.test" {
		t.Errorf("the outbox holds %q for the subscription, want a signari.test delivery to %s", got, endpoint)
	}
	if r := listed()["logins"]; r["outstanding"] != float64(1) {
		t.Errorf("after events test the subscription is listed as %v", r)
	}
	e.refused(t, `no subscription named "nobody"`, "events test", named("nobody")...)

	out = e.must(t, "events remove", named("logins")...)
	fedoutWant(t, "events remove", out, `removed subscription "logins"; nothing more is delivered to it`)
	e.refused(t, `no subscription named "logins" in this organisation`, "events remove", named("logins")...)
	if rows := listed(); len(rows) != 1 || rows["everything"] == nil {
		t.Errorf("after removing one, events list -o json shows %v", rows)
	}
	if n := e.count(t, `SELECT count(*) FROM core.event_deliveries WHERE subscription_id = $1::uuid`, subscription); n != 0 {
		t.Errorf("a removed subscription kept %d deliveries", n)
	}
}
