package main

// Exercise the actual JSON encoders and both readers on complete synthetic
// schedules. Files exist only under t.TempDir and never become study evidence.
import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func sampleResources(seconds int) *resourceUse {
	limits := groupLimits{Quota: 200000, Period: 100000, CPUs: "0-1", Memory: 1 << 30}
	return &resourceUse{
		Application: groupUse{groupLimits: limits, CPU: uint64(seconds) * 10000, SampledMax: 10 << 20},
		Database:    groupUse{groupLimits: limits, CPU: uint64(seconds) * 1000, SampledMax: 5 << 20, Periods: 1, Throttled: 500},
		Samples:     seconds + 2, Observed: int64(seconds)*1000000 + 100,
	}
}

func sampleLoginPhase(mode string, seconds int) loginPhase {
	ph := loginPhase{Seconds: float64(seconds), Ops: seconds * 100, PerSecond: 100, Resources: sampleResources(seconds)}
	ph.Handshakes = map[string]int{"reused": pairWorkers, "fresh": ph.Ops, "split": 2 * ph.Ops}[mode]
	for remaining := seconds; remaining > 0; remaining -= 60 {
		ph.Completions = append(ph.Completions, min(remaining, 60)*100)
	}
	ph.Total = loginTimes{10, 20, 30}
	ph.Form, ph.Exchange, ph.Profile = loginTimes{6, 11, 13}, loginTimes{3, 6, 10}, loginTimes{1, 3, 7}
	return ph
}

func TestResourceSchedulesReachBothReaders(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("the independent result readers need Python 3")
	}
	versions := []string{"abcdef123456", "2.0.0", "3.0.0", "4.0.0", "5.0.0"}
	file := filepath.Join(t.TempDir(), "synthetic.jsonl")
	var data bytes.Buffer
	enc := json.NewEncoder(&data)
	encode := func(row any) {
		t.Helper()
		if err := enc.Encode(row); err != nil {
			t.Fatal(err)
		}
	}
	check := func(args ...string) []map[string]any {
		t.Helper()
		if err := os.WriteFile(file, data.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), python, append([]string{"-B"}, args...)...)
		raw, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", args[0], err, raw)
		}
		var out []map[string]any
		for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
			var row map[string]any
			if err := json.Unmarshal(line, &row); err != nil {
				t.Fatal(err)
			}
			out = append(out, row)
		}
		data.Reset()
		return out
	}
	verify := func(raw any) {
		t.Helper()
		pair := raw.(map[string]any)
		for role, want := range map[string]float64{"application": 100, "database": 10} {
			fields := pair[role].(map[string]any)
			if fields["cpu_us_per_success"] != want {
				t.Fatalf("wrong %s CPU per success: %v", role, fields)
			}
		}
	}
	for _, w := range comparisonPlan(true) {
		r := result{Target: w.Target, Scenario: w.Scenario, Round: w.Round, Concurrency: w.Workers,
			Checks:  &serviceChecks{Method: serviceMethod, Ops: w.Warmup * 100},
			Seconds: float64(w.Seconds), Ops: 100 * w.Seconds, PerSecond: 100, Shed: 2, Resources: sampleResources(w.Seconds)}
		encode(comparisonRecord{r, versions[w.Target[0]-'A'], w.Position, w.Warmup, w.Seconds, "RS256/2048"})
	}
	services := check(append([]string{"check_comparison.py", "--services", "--resources", file}, versions...)...)
	if len(services) != 30 {
		t.Fatalf("got %d service summaries", len(services))
	}
	for _, summary := range services {
		rounds := summary["resources_by_round"].([]any)
		if len(rounds) != 5 || summary["shed"] != float64(10) {
			t.Fatal("missing service round or refusal")
		}
		for _, usage := range rounds {
			verify(usage)
		}
	}
	for _, w := range loginPlan() {
		encode(loginVisit{w, versions[w.Target[0]-'A'], sampleLoginPhase(w.Mode, w.Warmup), sampleLoginPhase(w.Mode, w.Seconds)})
	}
	logins := check("check_signins.py", "--resources", file, versions[0], versions[1])
	if len(logins) != 24 {
		t.Fatalf("got %d sign-in summaries", len(logins))
	}
	for _, entry := range logins {
		orders := entry["by_order"].(map[string]any)
		for _, order := range []string{"AB", "BA"} {
			visit := orders[order].(map[string]any)
			verify(visit["resources"])
			verify(visit["warm_resources"])
		}
	}
	for _, w := range fourLoginPlan() {
		encode(loginVisit{w, versions[w.Target[0]-'A'], sampleLoginPhase(w.Mode, w.Warmup), sampleLoginPhase(w.Mode, w.Seconds)})
	}
	four := check(append([]string{"check_signins.py", "--four", file}, versions[:4]...)...)
	if len(four) != 8 {
		t.Fatalf("got %d four-provider summaries", len(four))
	}
	for _, entry := range four {
		rounds := entry["rounds"].([]any)
		if len(rounds) != 5 || entry["median_rate"] != float64(100) {
			t.Fatal("missing sign-in round or median")
		}
		for _, row := range rounds {
			visit := row.(map[string]any)
			verify(visit["resources"])
			verify(visit["warm_resources"])
		}
	}
	t.Logf("%d service windows, %d diagnostic and %d four-provider sign-in visits verified", len(services)*5, len(logins)*2, len(four)*5)
}
