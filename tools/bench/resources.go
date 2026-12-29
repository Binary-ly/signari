package main

// Read-only cgroup v2 accounting for the loopback lab. Read the two
// workloads separately. Never reset a shared kernel counter or report a path.
import (
	"bufio"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type groupLimits struct {
	Quota  uint64 `json:"quota_us"`
	Period uint64 `json:"period_us"`
	CPUs   string `json:"cpus"`
	Memory uint64 `json:"limit_bytes"`
}

type groupUse struct {
	groupLimits
	CPU        uint64 `json:"cpu_us"`
	Throttled  uint64 `json:"throttled_us"`
	Periods    uint64 `json:"throttled_periods"`
	SampledMax uint64 `json:"sampled_max_bytes"`
}

type resourceUse struct {
	Application groupUse `json:"application"`
	Database    groupUse `json:"database"`
	Samples     int      `json:"samples"`
	Observed    int64    `json:"observed_us"`
}

type groupReading struct {
	groupUse
	oom, kills uint64
}

type workloadGroup struct {
	path     string
	original os.FileInfo
	limits   groupLimits
}
type resourceMeter struct {
	groups [2]workloadGroup
	period time.Duration
}

var (
	errMapping  = errors.New("expected distinct populated application and database cgroups in target order, with matching limits per role")
	errCounters = errors.New("missing or inconsistent cgroup v2 counters, limits or workload")
	errPressure = errors.New("cgroup reported an out-of-memory event during measurement")
	cpuList     = regexp.MustCompile(`^[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*$`)
)

func loadMeters(path string, n int) ([]*resourceMeter, error) {
	if path == "" {
		return make([]*resourceMeter, n), nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errMapping
	}
	defer f.Close()
	return readMeters("/sys/fs/cgroup", f, n)
}

// Accept only independent subtrees. An application cgroup that contained its
// database would charge database CPU to both components.
func readMeters(root string, input io.Reader, n int) ([]*resourceMeter, error) {
	root, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, errMapping
	}
	scan := bufio.NewScanner(input)
	var seen []workloadGroup
	var meters []*resourceMeter
	for scan.Scan() {
		fields := strings.Fields(scan.Text())
		i := len(meters)
		if i >= n || len(fields) != 3 || fields[0] != string(rune('A'+i)) {
			return nil, errMapping
		}
		meter := &resourceMeter{period: time.Second}
		for j, name := range fields[1:] {
			if !fs.ValidPath(name) || name == "." || strings.Contains(name, "\\") {
				return nil, errMapping
			}
			dir := filepath.Join(root, name)
			canonical, err := filepath.EvalSymlinks(dir)
			if err != nil || canonical != dir {
				return nil, errMapping
			}
			st, err := os.Stat(dir)
			if err != nil || !st.IsDir() {
				return nil, errMapping
			}
			for _, other := range seen {
				if os.SameFile(st, other.original) || strings.HasPrefix(dir, other.path+"/") || strings.HasPrefix(other.path, dir+"/") {
					return nil, errMapping
				}
			}
			g := workloadGroup{path: dir, original: st}
			r, err := g.read()
			if err != nil {
				return nil, err
			}
			g.limits = r.groupLimits
			if i > 0 && g.limits != meters[0].groups[j].limits {
				return nil, errMapping
			}
			meter.groups[j] = g
			seen = append(seen, g)
		}
		meters = append(meters, meter)
	}
	if scan.Err() != nil || len(meters) != n {
		return nil, errMapping
	}
	return meters, nil
}

// Require activity on the application during fixture checks. A static
// discovery or key response can legitimately use no database CPU.
func (m *resourceMeter) preflight(check func() error) error {
	window, err := m.start()
	if err != nil {
		return err
	}
	checkErr := check()
	_, err = window.finish()
	if checkErr != nil {
		return checkErr
	}
	return err
}

// cgroup files use named counters. Additional kernel fields and their
// order can change independently from the counters needed here.
func namedCounters(raw string, dest map[string]*uint64) bool {
	for line := range strings.Lines(raw) {
		f := strings.Fields(line)
		if len(f) != 2 {
			return false
		}
		value, ok := dest[f[0]]
		if !ok {
			continue
		}
		if value == nil {
			return false
		}
		n, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			return false
		}
		*value = n
		dest[f[0]] = nil
	}
	for _, v := range dest {
		if v != nil {
			return false
		}
	}
	return true
}

func (g workloadGroup) read() (groupReading, error) {
	var r groupReading
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(g.path, name))
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	var populated uint64
	if !namedCounters(read("cgroup.events"), map[string]*uint64{"populated": &populated}) || populated != 1 ||
		!namedCounters(read("cpu.stat"), map[string]*uint64{"usage_usec": &r.CPU, "nr_throttled": &r.Periods, "throttled_usec": &r.Throttled}) ||
		!namedCounters(read("memory.events"), map[string]*uint64{"oom": &r.oom, "oom_kill": &r.kills}) {
		return r, errCounters
	}
	bandwidth := strings.Fields(read("cpu.max"))
	r.CPUs = read("cpuset.cpus.effective")
	if len(bandwidth) != 2 || len(r.CPUs) > 512 || !cpuList.MatchString(r.CPUs) {
		return r, errCounters
	}
	for _, entry := range []struct {
		raw   string
		field *uint64
	}{
		{bandwidth[0], &r.Quota}, {bandwidth[1], &r.Period}, {read("memory.max"), &r.Memory}, {read("memory.current"), &r.SampledMax},
	} {
		v, err := strconv.ParseUint(entry.raw, 10, 64)
		if err != nil || v == 0 {
			return r, errCounters
		}
		*entry.field = v
	}
	info, err := os.Stat(g.path)
	if err != nil || !os.SameFile(info, g.original) || (g.limits.Quota != 0 && g.limits != r.groupLimits) {
		return r, errCounters
	}
	return r, nil
}

type resourceWindow struct {
	meter    *resourceMeter
	started  time.Time
	previous [2]groupReading
	usage    resourceUse
	stop     chan struct{}
	done     chan error
}

func (w *resourceWindow) sample() error {
	for i, g := range w.meter.groups {
		r, err := g.read()
		if err != nil {
			return err
		}
		u := &w.usage.Application
		if i == 1 {
			u = &w.usage.Database
		}
		u.groupLimits = r.groupLimits
		u.SampledMax = max(u.SampledMax, r.SampledMax)
		if w.usage.Samples != 0 {
			prev := w.previous[i]
			if r.CPU < prev.CPU || r.Throttled < prev.Throttled || r.Periods < prev.Periods {
				return errCounters
			}
			if r.oom != prev.oom || r.kills != prev.kills {
				return errPressure
			}
			u.CPU += r.CPU - prev.CPU
			u.Throttled += r.Throttled - prev.Throttled
			u.Periods += r.Periods - prev.Periods
		}
		w.previous[i] = r
	}
	w.usage.Samples++
	return nil
}

// Only the first and last reads bracket the measured window. No sampler
// survives a failed visit. A nil meter leaves the historical format intact.
func (m *resourceMeter) start() (*resourceWindow, error) {
	if m == nil {
		return nil, nil
	}
	w := &resourceWindow{meter: m, started: time.Now(), stop: make(chan struct{}), done: make(chan error, 1)}
	if err := w.sample(); err != nil {
		return nil, err
	}
	go func() {
		tick := time.NewTicker(m.period)
		defer tick.Stop()
		for {
			select {
			case <-tick.C:
				if err := w.sample(); err != nil {
					w.done <- err
					return
				}
			case <-w.stop:
				w.done <- w.sample()
				return
			}
		}
	}()
	return w, nil
}

func (w *resourceWindow) finish() (*resourceUse, error) {
	if w == nil {
		return nil, nil
	}
	close(w.stop)
	if err := <-w.done; err != nil {
		return nil, err
	}
	w.usage.Observed = time.Since(w.started).Microseconds()
	if w.usage.Application.CPU == 0 {
		return nil, errCounters
	}
	return &w.usage, nil
}
