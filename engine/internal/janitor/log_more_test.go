package janitor

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"signari.dev/engine/internal/store"
)

// janitorLines runs Stats.Log into a JSON log and returns its lines, decoded.
func janitorLines(t *testing.T, s Stats) []map[string]any {
	t.Helper()
	var buf bytes.Buffer
	s.Log(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("a log line that is not JSON: %q", line)
		}
		out = append(out, m)
	}
	return out
}

// An operator reads the janitor's log to tell a pass that deleted rows from one
// that found nothing and one another node ran. A pass skipped for a peer, and
// one with nothing to do, write nothing. A pass that did work writes one line
// naming each count it moved, and no count that stayed at zero, with retention
// deletes named by table and a signed audit head said; a pass that ran out of
// time warns with what it left, and every relying party a back-channel logout
// gave up on is its own warning.
func TestAJanitorPassIsLoggedAsAnOperatorNeedsToReadIt(t *testing.T) {
	if lines := janitorLines(t, Stats{Skipped: true, SessionsSwept: 5, Behind: []string{"expired sessions"},
		Parked: []string{"rp"}}); len(lines) != 0 {
		t.Errorf("a pass another node ran logged %v", lines)
	}
	if lines := janitorLines(t, Stats{}); len(lines) != 0 {
		t.Errorf("a pass with nothing to do logged %v", lines)
	}

	counts := map[string]int64{}
	next := int64(0)
	n := func(name string) int64 {
		next++
		counts[name] = next
		return next
	}
	s := Stats{
		SessionsSwept:              n("sessions_swept"),
		CodesPurged:                n("codes_purged"),
		RevocationsPurged:          n("revocations_purged"),
		OpaqueTokensPurged:         n("opaque_tokens_purged"),
		RecoveriesPurged:           n("recoveries_purged"),
		DeviceCodesPurged:          n("device_codes_purged"),
		LogoutChainsSwept:          n("logout_chains_swept"),
		SAMLArtifactsSwept:         n("saml_artifacts_swept"),
		FederatedLoginsSwept:       n("federated_logins_swept"),
		DPoPProofsSwept:            n("dpop_proofs_swept"),
		CeremoniesSwept:            n("ceremonies_swept"),
		OffersSwept:                n("offers_swept"),
		KeptOffersSwept:            n("kept_offers_swept"),
		PersistedClaimsSwept:       n("persisted_claims_swept"),
		NotificationsSwept:         n("notifications_swept"),
		CredentialRequestsSwept:    n("credential_requests_swept"),
		CredentialStatusListsSwept: n("credential_status_lists_swept"),
		ClientGrantsSwept:          n("client_grants_swept"),
		PushedRequestsSwept:        n("pushed_requests_swept"),
		SAMLSourceStateSwept:       n("saml_source_state_swept"),
		RateWindowsPurged:          n("rate_windows_purged"),
		DuoChallengesSwept:         n("duo_challenges_swept"),
		FactorChallengesSwept:      n("factor_challenges_swept"),
		ImpersonationsExpired:      n("impersonations_expired"),
		// These three were left out of the line, so a pass that only did them
		// logged nothing.
		AttestationChallengesPurged: n("attestation_challenges_purged"),
		AssertionsSwept:             n("assertions_swept"),
		PollEventsPurged:            n("poll_events_purged"),
		Retained:                    map[string]int{},
		HeadSigned:                  true,
	}
	for _, table := range store.RetentionTables {
		s.Retained[table] = int(n(table + "_deleted"))
	}
	counts["audit_head_signed"] = 1

	lines := janitorLines(t, s)
	if len(lines) != 1 || lines[0]["level"] != "INFO" || lines[0]["msg"] != "janitor pass" {
		t.Fatalf("a pass that did work logged %v", lines)
	}
	for name, want := range counts {
		if got, ok := lines[0][name].(float64); !ok || int64(got) != want {
			t.Errorf("the pass line gives %s as %v, want %d", name, lines[0][name], want)
		}
	}

	// One count moved: the line names it and nothing else.
	lines = janitorLines(t, Stats{CodesPurged: 7, Retained: map[string]int{"outbox": 0}})
	if len(lines) != 1 || lines[0]["codes_purged"] != float64(7) {
		t.Fatalf("a pass that purged codes alone logged %v", lines)
	}
	for k := range lines[0] {
		if k != "time" && k != "level" && k != "msg" && k != "codes_purged" {
			t.Errorf("a count that stayed at zero was logged: %s", k)
		}
	}

	// Out of time, and two relying parties never told: warnings, with no pass
	// line when nothing was deleted.
	lines = janitorLines(t, Stats{Behind: []string{"expired sessions", "outbox"},
		Parked: []string{"rp-one: 503", "rp-two: timeout"}})
	if len(lines) != 3 {
		t.Fatalf("a pass behind with two parked logouts logged %v", lines)
	}
	if lines[0]["level"] != "WARN" || !strings.Contains(lines[0]["msg"].(string), "ran out of time") {
		t.Errorf("a pass behind logged %v", lines[0])
	}
	if sweeps, _ := lines[0]["sweeps"].([]any); len(sweeps) != 2 || sweeps[0] != "expired sessions" {
		t.Errorf("the warning does not name the sweeps left: %v", lines[0]["sweeps"])
	}
	for i, want := range []string{"rp-one: 503", "rp-two: timeout"} {
		l := lines[i+1]
		if l["level"] != "WARN" || !strings.Contains(l["msg"].(string), "back-channel logout gave up") || l["detail"] != want {
			t.Errorf("parked logout %d logged %v", i, l)
		}
	}
}
