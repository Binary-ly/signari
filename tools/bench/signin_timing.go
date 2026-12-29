package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"
)

// Cross the two warm-ups with both measurement lengths so a warm-up
// difference cannot masquerade as a duration effect. Reverse the order of
// the cases as well as the providers for the second pass.
type loginWindow struct {
	Round    int    `json:"round,omitempty"`
	Position int    `json:"position,omitempty"`
	Target   string `json:"target"`
	Order    string `json:"order"`
	Mode     string `json:"mode"`
	Workers  int    `json:"workers"`
	Warmup   int    `json:"warmup_s"`
	Seconds  int    `json:"window_s"`
}

func loginPlan() []loginWindow {
	var cases, plan []loginWindow
	for _, mode := range []string{"reused", "fresh", "split"} {
		warm, measured := [2]int{5, 10}, [2]int{25, 65}
		if mode == "reused" {
			warm, measured = [2]int{6, 120}, [2]int{28, 360}
		}
		for _, w := range warm {
			for _, seconds := range measured {
				cases = append(cases, loginWindow{Mode: mode, Workers: pairWorkers, Warmup: w, Seconds: seconds})
			}
		}
	}
	for _, order := range []string{"AB", "BA"} {
		for _, w := range cases {
			w.Order = order
			for _, target := range order {
				w.Target = string(target)
				plan = append(plan, w)
			}
		}
		slices.Reverse(cases)
	}
	return plan
}

// Four rotations put every provider in every position. Run the first
// rotation backwards for the fifth observation of each workload.
func fourLoginPlan() []loginWindow {
	var plan []loginWindow
	for round, order := range []string{"ABCD", "BCDA", "CDAB", "DABC", "DCBA"} {
		for _, w := range []loginWindow{
			{Mode: "reused", Workers: pairWorkers, Warmup: 120, Seconds: 360},
			{Mode: "fresh", Workers: pairWorkers, Warmup: 10, Seconds: 65},
		} {
			w.Round, w.Order = round+1, order
			for pos, target := range order {
				w.Position, w.Target = pos+1, string(target)
				plan = append(plan, w)
			}
		}
	}
	return plan
}

type loginTimes struct {
	P50 float64 `json:"p50_ms"`
	P95 float64 `json:"p95_ms"`
	P99 float64 `json:"p99_ms"`
}
type loginPhase struct {
	Resources  *resourceUse `json:"resources,omitempty"`
	Seconds    float64      `json:"seconds"`
	Ops        int          `json:"ops"`
	PerSecond  float64      `json:"per_second"`
	Errors     int          `json:"errors"`
	Shed       int          `json:"shed"`
	Handshakes int          `json:"full_tls"`
	// Complete minutes, then any remainder. The last bin includes drain.
	Completions []int      `json:"completions"`
	Total       loginTimes `json:"total"`
	Form        loginTimes `json:"form"`
	Exchange    loginTimes `json:"exchange"`
	Profile     loginTimes `json:"profile"`
}
type loginVisit struct {
	loginWindow
	Version  string     `json:"version"`
	Warm     loginPhase `json:"warmup"`
	Measured loginPhase `json:"measured"`
}

func loginLatency(samples []loginSample, span func(loginSample) time.Duration) loginTimes {
	times := make([]time.Duration, len(samples))
	for i, s := range samples {
		times[i] = span(s)
	}
	slices.Sort(times)
	ms := func(p int) float64 { return float64(percentile(times, p)) / float64(time.Millisecond) }
	return loginTimes{ms(50), ms(95), ms(99)}
}

// Each worker has 200 synthetic people. Use independent sequences on both
// visits and on every provider so a slow request cannot duplicate a login.
func (p *loginProvider) timeLogins(ctx context.Context, mode string, duration time.Duration, factory func() *http.Transport) (loginPhase, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var mu sync.Mutex
	var samples []loginSample
	bins := int((duration + time.Minute - 1) / time.Minute)
	out := loginPhase{Completions: make([]int, bins)}
	var ready, done sync.WaitGroup
	var start time.Time
	begin := make(chan struct{})
	for worker := range pairWorkers {
		ready.Add(1)
		done.Add(1)
		go func() {
			defer done.Done()
			tr := factory()
			defer tr.CloseIdleConnections()
			ready.Done()
			<-begin
			for i := worker; ctx.Err() == nil && time.Since(start) < duration; i = (i + pairWorkers) % pairUsers {
				s, err := p.login(ctx, i+1, mode, tr, factory)
				elapsed := time.Since(start)
				mu.Lock()
				out.Handshakes += s.handshakes
				if err == nil {
					samples = append(samples, s)
					out.Completions[min(int(elapsed/time.Minute), bins-1)]++
				} else {
					// Never keep submitting a failed fixture or hide the
					// attempt that stopped the run. Count all work in flight.
					if errors.Is(err, errLoginLimited) {
						out.Shed++
					} else {
						out.Errors++
					}
					cancel()
				}
				mu.Unlock()
			}
		}()
	}
	ready.Wait()
	window, err := p.meter.start()
	if err != nil {
		cancel()
		close(begin)
		done.Wait()
		return out, err
	}
	start = time.Now()
	close(begin)
	done.Wait()
	out.Seconds = time.Since(start).Seconds()
	out.Resources, err = window.finish()
	out.Ops = len(samples)
	out.PerSecond = float64(out.Ops) / out.Seconds
	out.Total = loginLatency(samples, func(s loginSample) time.Duration { return s.total })
	out.Form = loginLatency(samples, func(s loginSample) time.Duration { return s.form })
	out.Exchange = loginLatency(samples, func(s loginSample) time.Duration { return s.exchange })
	out.Profile = loginLatency(samples, func(s loginSample) time.Duration { return s.profile })
	return out, err
}

func (s loginPhase) valid() bool { return s.Ops > 0 && s.Errors == 0 && s.Shed == 0 }

func (s loginPhase) complete(mode string, seconds int) bool {
	if !s.valid() || s.Seconds < float64(seconds) || s.Seconds > float64(seconds+30) {
		return false
	}
	switch mode {
	case "reused":
		return s.Handshakes > 0 && s.Handshakes < s.Ops
	case "fresh":
		return s.Handshakes == s.Ops
	case "split":
		return s.Handshakes == 2*s.Ops
	}
	return false
}

func (p *loginProvider) preflight(ctx context.Context, factory func() *http.Transport) error {
	tr := factory()
	defer tr.CloseIdleConnections()
	for _, check := range []struct {
		person int
		mode   string
	}{{1, "reused"}, {12, "reused"}, {pairUsers, "fresh"}, {1, "split"}} {
		s, err := p.login(ctx, check.person, check.mode, tr, factory)
		if err != nil {
			return fmt.Errorf("%s sign-in failed: %w", check.mode, err)
		}
		if check.mode == "reused" && ((check.person == 1 && s.handshakes != 1) || (check.person == 12 && s.handshakes != 0)) {
			return errors.New("fixture does not reuse the connection")
		}
	}
	return nil
}

func pairedSignins(args []string, in io.Reader, out io.Writer) error {
	encode := json.NewEncoder(out)
	opts := flag.NewFlagSet("signins", flag.ContinueOnError)
	opts.SetOutput(io.Discard)
	plan := opts.Bool("plan", false, "print the schedule offline")
	check := opts.Bool("check", false, "check the local fixtures")
	run := opts.Bool("run", false, "execute all timed visits")
	four := opts.Bool("four", false, "compare four local password providers over five rounds")
	port := opts.Int("port", 8443, "local TLS listener port")
	ca := opts.String("ca", "", "PEM trust bundle for the test hosts")
	groups := opts.String("cgroups", "", "private Linux cgroup v2 mapping")
	if err := opts.Parse(args); err != nil || opts.NArg() != 0 || *port < 1024 || *port > 65535 ||
		(*plan && (*check || *run || *ca != "" || *groups != "" || *port != 8443)) || (!*plan && *check == *run) {
		return errors.New("usage: bench signins [-four] (-plan | -check | -run) [-ca lab.pem] [-port PORT] [-cgroups FILE]")
	}
	schedule, count, limit := loginPlan(), 2, 110*time.Minute
	if *four {
		if *run && *groups == "" {
			return errors.New("four-provider timing requires a cgroup mapping")
		}
		schedule, count, limit = fourLoginPlan(), 4, 235*time.Minute
	}
	if *plan {
		for _, w := range schedule {
			if err := encode.Encode(w); err != nil {
				return err
			}
		}
		return nil
	}
	fs, err := readLoginFixtures(in, count)
	if err != nil {
		return err
	}
	meters, err := loadMeters(*groups, len(fs))
	if err != nil {
		return err
	}
	roots, err := labRoots(*ca)
	if err != nil {
		return err
	}
	factory := func() *http.Transport {
		tr := loopbackTransport(strconv.Itoa(*port))
		tr.TLSClientConfig.RootCAs = roots
		return tr
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	providers := make(map[string]*loginProvider)
	for i, f := range fs {
		label := string(rune('A' + i))
		p, err := prepareLogin(ctx, f, factory())
		if err == nil {
			err = meters[i].preflight(func() error { return p.preflight(ctx, factory) })
		}
		if err != nil {
			return fmt.Errorf("preflight %s: %w", label, err)
		}
		p.meter = meters[i]
		providers[label] = p
	}
	if *check {
		return nil
	}
	for _, w := range schedule {
		p := providers[w.Target]
		visit := loginVisit{loginWindow: w, Version: p.fixture.Version}
		visit.Warm, err = p.timeLogins(ctx, w.Mode, time.Duration(w.Warmup)*time.Second, factory)
		if err == nil && visit.Warm.complete(w.Mode, w.Warmup) {
			visit.Measured, err = p.timeLogins(ctx, w.Mode, time.Duration(w.Seconds)*time.Second, factory)
		}
		if err := encode.Encode(visit); err != nil {
			return err
		}
		if err != nil {
			return fmt.Errorf("fixture %s, %s: %w", w.Target, w.Mode, err)
		}
		if !visit.Warm.complete(w.Mode, w.Warmup) || !visit.Measured.complete(w.Mode, w.Seconds) || ctx.Err() != nil {
			return fmt.Errorf("incomplete sign-in study at fixture %s, %s", w.Target, w.Mode)
		}
	}
	return nil
}
