package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func putStat(t *testing.T, root, name, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, name)+".tmp", []byte(text+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(root, name)
	if err := os.Rename(p+".tmp", p); err != nil {
		t.Fatal(err)
	}
}

func fakeGroups(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, name := range []string{"one-app", "one-db", "two-app", "two-db"} {
		path := filepath.Join(root, name)
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		for k, v := range map[string]string{
			"cpu.max": "200000 100000", "memory.max": "2147483648", "cpuset.cpus.effective": "0-1,4",
			"cgroup.events": "populated 1\nfrozen 0", "cpu.stat": "nr_throttled 4\nusage_usec 9100\nsystem_usec 25\nthrottled_usec 30",
			"memory.current": "30000", "memory.events": "oom 0\noom_kill 0\nmax 0"} {
			putStat(t, path, k, v)
		}
	}
	return root
}

const validGroups = "A one-app one-db\nB two-app two-db\n"

func testMeters(t *testing.T, root string) []*resourceMeter {
	t.Helper()
	meters, err := readMeters(root, strings.NewReader(validGroups), 2)
	if err != nil {
		t.Fatal(err)
	}
	return meters
}

func TestResourceMappingRejectsAmbiguousOrUnequalGroups(t *testing.T) {
	root := fakeGroups(t)
	if err := os.Symlink("one-db", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"", "A one-app one-db\n", validGroups + "C x y\n", "B two-app two-db\nA one-app one-db\n"} {
		if _, err := readMeters(root, strings.NewReader(s), 2); err == nil {
			t.Error("incomplete or reordered mapping")
		}
	}
	for _, path := range []string{"one-db", "one-app", "link", "one-app/child", ".", "../one-db", "/one-db", "one-db/../two-db", "private-missing"} {
		if _, err := readMeters(root, strings.NewReader(strings.Replace(validGroups, "two-db", path, 1)), 2); err == nil || strings.Contains(err.Error(), "private-missing") {
			t.Errorf("unsafe mapping: %q", path)
		}
	}
	for key, bad := range map[string]string{"cpu.max": "100000 100000", "memory.max": "max", "cpuset.cpus.effective": "1,4", "cpu.stat": "usage_usec 200", "cgroup.events": "populated 0", "memory.events": "oom 0", "memory.current": "-1"} {
		group := fakeGroups(t)
		putStat(t, group, "two-db/"+key, bad)
		if _, err := readMeters(group, strings.NewReader(validGroups), 2); err == nil {
			t.Errorf("accepted bad %s", key)
		}
	}
}

func TestResourceWindowCountsDeltasAndSampledMemory(t *testing.T) {
	root := fakeGroups(t)
	meter := testMeters(t, root)[0]
	meter.period = 5 * time.Millisecond
	putStat(t, root, "one-db/cpu.stat", "usage_usec 14000\nnr_throttled 4\nthrottled_usec 30")
	window, err := meter.start()
	if err != nil {
		t.Fatal(err)
	}
	putStat(t, root, "one-app/memory.current", "50000")
	time.Sleep(55 * time.Millisecond)
	putStat(t, root, "one-app/memory.current", "25000")
	putStat(t, root, "one-app/cpu.stat", "usage_usec 12345\nthrottled_usec 55\nnr_throttled 5")
	putStat(t, root, "one-db/cpu.stat", "usage_usec 14100\nthrottled_usec 30\nnr_throttled 4")
	usage, err := window.finish()
	if err != nil {
		t.Fatal(err)
	}
	if usage.Application.CPU != 3245 || usage.Application.Throttled != 25 || usage.Application.Periods != 1 ||
		usage.Application.SampledMax != 50000 || usage.Database.CPU != 100 || usage.Database.SampledMax != 30000 || usage.Samples < 3 {
		t.Fatalf("wrong accounting: %+v", usage)
	}
	b, _ := json.Marshal(usage)
	if strings.Contains(string(b), "one-") || strings.Contains(string(b), root) {
		t.Fatal("private cgroup name in results")
	}
}

func TestResourceWindowRejectsChangesAndFailures(t *testing.T) {
	for k, v := range map[string]string{"cpu.stat": "usage_usec 70\nthrottled_usec 30\nnr_throttled 4", "memory.max": "22222", "memory.events": "oom 1\noom_kill 1", "cpu.max": "200000 50000", "cpuset.cpus.effective": "1,2", "cgroup.events": "populated 0", "memory.current": "bad", "replaced": ""} {
		t.Run(k, func(t *testing.T) {
			root := fakeGroups(t)
			meter := testMeters(t, root)[0]
			window, err := meter.start()
			if err != nil {
				t.Fatal(err)
			}
			putStat(t, root, "one-app/cpu.stat", "usage_usec 12000\nthrottled_usec 30\nnr_throttled 4")
			if k == "replaced" {
				if err := os.Rename(filepath.Join(root, "one-db"), filepath.Join(root, "old")); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(filepath.Join(root, "two-db"), filepath.Join(root, "one-db")); err != nil {
					t.Fatal(err)
				}
			} else {
				putStat(t, root, "one-db/"+k, v)
			}
			if _, err := window.finish(); err == nil {
				t.Error("accepted invalid sample")
			}
		})
	}
}

func TestResourceWindowServiceExcludesWarmup(t *testing.T) {
	root := fakeGroups(t)
	meter := testMeters(t, root)[0]
	if meter.preflight(func() error { return nil }) == nil {
		t.Fatal("accepted an idle application counter")
	}
	c := &config{meter: meter, Concurrency: 1, Warmup: 35 * time.Millisecond, Duration: 45 * time.Millisecond}
	calls := 0
	sc := scenario{worker: func(context.Context, *env) (func(context.Context) error, error) {
		return func(context.Context) error {
			calls++
			// Replace the synthetic counter once per completed operation.
			putStat(t, root, "one-app/cpu.stat", fmt.Sprintf("usage_usec %d\nnr_throttled 4\nthrottled_usec 30", 9100+calls*5))
			time.Sleep(time.Millisecond)
			return nil
		}, nil
	}}
	r, err := measure(t.Context(), c, "discovery", sc)
	if err != nil || r.Resources == nil || calls <= r.Ops || r.Resources.Application.CPU != uint64(5*r.Ops) || r.Resources.Database.CPU != 0 {
		t.Fatalf("included warm-up or lost service accounting: %v, %+v", err, r.Resources)
	}
}

func TestResourceWindowTracksBothLoginPhases(t *testing.T) {
	f, factory, _ := mockLoginPair(t)
	p, err := prepareLogin(t.Context(), f, factory())
	if err != nil {
		t.Fatal(err)
	}
	root := fakeGroups(t)
	p.meter = testMeters(t, root)[0]
	for pass := 1; pass <= 2; pass++ {
		var created atomic.Int32
		tr := func() *http.Transport {
			// All workers have created their shared transports before the timer starts.
			if created.Add(1) == pairWorkers+1 {
				putStat(t, root, "one-app/cpu.stat", fmt.Sprintf("usage_usec %d\nnr_throttled 4\nthrottled_usec 30", 9100+pass*20))
				putStat(t, root, "one-db/cpu.stat", fmt.Sprintf("usage_usec %d\nnr_throttled 4\nthrottled_usec 30", 9100+pass*8))
			}
			return factory()
		}
		phase, err := p.timeLogins(t.Context(), "fresh", 120*time.Millisecond, tr)
		if err != nil || !phase.valid() || phase.Resources == nil || phase.Resources.Application.CPU != 20 || phase.Resources.Database.CPU != 8 || phase.Handshakes != phase.Ops {
			t.Fatalf("phase %d wrong: %v %+v", pass, err, phase)
		}
	}
	putStat(t, root, "one-app/cpu.max", "max 100000")
	if phase, err := p.timeLogins(t.Context(), "fresh", time.Second, factory); err == nil || phase.Ops != 0 {
		t.Fatal("started a login after the limits changed")
	}
}

func TestResourcePlansNeverReadMappings(t *testing.T) {
	if compare([]string{"-plan", "-cgroups", "private"}) == nil {
		t.Fatal("accepted service mapping in offline plan")
	}
	if pairedSignins([]string{"-plan", "-cgroups", "private"}, nil, nil) == nil {
		t.Fatal("accepted sign-in mapping in offline plan")
	}
}
