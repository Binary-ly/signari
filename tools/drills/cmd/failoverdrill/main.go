// Command failoverdrill runs three copies of Signari on one database behind a load
// balancer, kills one with SIGKILL while people sign in through the balancer, and checks
// that no sign-in fails except one with a request in flight on the copy when it died.
//
// The balancer is in this command, and does what one in front of Signari does: it sends
// each request to the next copy whose /readyz answers 200, asking every copy each quarter
// second, and a request a copy refuses to connect to goes to the next one, as nginx does by
// default. A request a copy accepted and then dropped cannot be sent again, since the copy
// may have acted on it: the balancer answers 502, marked as in flight.
//
// Each person signs in again and again, the whole authorization-code flow with PKCE and a
// password, each time in a new browser: the sign-in page, the password, the code, the
// token, and the ID token checked against the published keys. Their steps are spread
// across the copies, so a sign-in the dead copy started is finished by the others.
//
// Usage:
//
//	failoverdrill -head <binary> -pg postgres://postgres@localhost:5432
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"signari.dev/drills/internal/drill"
)

const (
	balancerAddr = "127.0.0.1:18500"
	inFlight     = "in flight on a copy that died"
)

func main() {
	os.Exit(run())
}

func run() int {
	head := flag.String("head", "", "the binary to drill")
	pg := flag.String("pg", "", "a superuser connection to a PostgreSQL server, without a database name")
	people := flag.Int("people", 6, "how many people sign in at once")
	before := flag.Duration("before", 15*time.Second, "how long they sign in before the kill")
	after := flag.Duration("after", 20*time.Second, "how long they sign in after it")
	flag.Parse()
	if *head == "" || *pg == "" {
		fmt.Fprintln(os.Stderr, "usage: failoverdrill -head <binary> -pg postgres://user@host:port")
		return 2
	}
	work, err := os.MkdirTemp("", "failoverdrill-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	defer os.RemoveAll(work)
	if err := drillRun(*head, strings.TrimSuffix(*pg, "/"), work, *people, *before, *after); err != nil {
		fmt.Printf("FAIL %v\n", err)
		return 1
	}
	fmt.Println("failover drill passed")
	return 0
}

func drillRun(bin, pg, work string, people int, before, after time.Duration) error {
	key := work + "/root-key"
	if err := drill.NewRootKey(key); err != nil {
		return err
	}
	base := drill.Deployment{PG: pg, DB: "drill_failover", RootKey: key, Work: work,
		Addr: "127.0.0.1:18501", AdminAddr: "127.0.0.1:18511", IssuerURL: "http://" + balancerAddr}
	if err := base.CreateDB(); err != nil {
		return err
	}
	defer base.DropDB()
	if err := base.Seed(bin); err != nil {
		return fmt.Errorf("seeding: %w", err)
	}
	// The drill signs in faster than an organisation's default budgets, 1200 sign-ins
	// and 6000 tokens a minute, so it raises them as a deployment expecting this does.
	if _, err := base.Cmd(bin, "instance", "org-budgets", "-org", base.OrgID,
		"-sign-ins-per-minute", "1000000", "-tokens-per-minute", "1000000"); err != nil {
		return err
	}
	emails := []string{drill.Email}
	for i := 2; i <= people; i++ {
		e := fmt.Sprintf("person%d@example.com", i)
		if _, err := base.Cmd(bin, "user", "create", "-org", base.OrgID, "-email", e, "-password", drill.Password); err != nil {
			return err
		}
		emails = append(emails, e)
	}

	// Three copies: same database, root key and issuer, each on its own address.
	lb := &balancer{tr: &http.Transport{MaxIdleConnsPerHost: 64}}
	var servers []*drill.Server
	defer func() {
		for _, s := range servers {
			if s != nil {
				s.Stop()
			}
		}
	}()
	for i := 1; i <= 3; i++ {
		d := base
		d.Addr = fmt.Sprintf("127.0.0.1:%d", 18500+i)
		d.AdminAddr = fmt.Sprintf("127.0.0.1:%d", 18510+i)
		s, err := d.Serve(bin, fmt.Sprintf("copy%d", i))
		if err != nil {
			return fmt.Errorf("copy %d: %w", i, err)
		}
		servers = append(servers, s)
		b := &backend{name: fmt.Sprintf("copy %d", i), addr: d.Addr}
		b.up.Store(true)
		lb.nodes = append(lb.nodes, b)
	}
	ln, err := net.Listen("tcp", balancerAddr)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: lb}
	go srv.Serve(ln)
	defer srv.Close()
	stop := make(chan struct{})
	defer close(stop)
	go lb.check(stop)

	keys, err := base.JWKS()
	if err != nil {
		return err
	}
	fmt.Printf("three copies of Signari on one database behind a balancer; %d people signing in\n", people)

	// The load.
	var (
		mu      sync.Mutex
		results []result
		wg      sync.WaitGroup
	)
	start := time.Now()
	end := start.Add(before + after)
	for _, e := range emails {
		wg.Add(1)
		go func(email string) {
			defer wg.Done()
			for time.Now().Before(end) {
				t0 := time.Now()
				_, err := base.SignInAs(keys, email)
				r := result{start: t0, end: time.Now(), err: err}
				mu.Lock()
				results = append(results, r)
				mu.Unlock()
				if err != nil {
					// A person whose sign-in failed tries again, but not at once.
					time.Sleep(time.Second)
				}
			}
		}(e)
	}

	// The kill. A response the copy sent just before it died may still be on its way
	// through the balancer, so its count is taken once that has settled.
	time.Sleep(before)
	victim := lb.nodes[1]
	killedAt := time.Now()
	servers[1].Kill()
	servers[1] = nil
	time.Sleep(time.Second)
	servedBefore := victim.served.Load()
	fmt.Printf("  %s killed with SIGKILL after %s, having answered %d requests\n", victim.name, killedAt.Sub(start).Round(time.Millisecond), servedBefore)
	wg.Wait()
	if v := victim.served.Load(); v != servedBefore {
		return fmt.Errorf("%s answered %d requests after it was killed", victim.name, v-servedBefore)
	}
	return judge(lb, victim, servedBefore, killedAt, results, people)
}

type result struct {
	start, end time.Time
	err        error
}

// judge holds the run to the claim: no failed sign-in beyond those in flight.
func judge(lb *balancer, victim *backend, servedBefore int64, killedAt time.Time, results []result, people int) error {
	var beforeOK, spanOK, afterOK, inFlightFailed int
	var other []error
	for _, r := range results {
		switch {
		case r.err == nil && r.end.Before(killedAt):
			beforeOK++
		case r.err == nil && r.start.Before(killedAt):
			spanOK++
		case r.err == nil:
			afterOK++
		case strings.Contains(r.err.Error(), inFlight+": "+victim.name):
			inFlightFailed++
		default:
			other = append(other, r.err)
		}
	}
	for _, n := range lb.nodes {
		fmt.Printf("  %s answered %d requests; /readyz failed %d of %d checks", n.name, n.served.Load(), n.failed.Load(), n.checks.Load())
		if why, ok := n.lastFailure.Load().(string); ok {
			fmt.Printf(", last with %s", why)
		}
		fmt.Println()
	}
	fmt.Printf("  sign-ins: %d before the kill, %d begun before it and finished after it, %d after it\n", beforeOK, spanOK, afterOK)
	fmt.Printf("  requests the balancer sent elsewhere when %s refused to connect: %d\n", victim.name, lb.rerouted.Load())
	fmt.Printf("  requests in flight on %s when it died: %d; sign-ins they failed: %d\n", victim.name, lb.broken.Load(), inFlightFailed)
	if len(other) > 0 {
		for i, e := range other {
			if i == 10 {
				fmt.Printf("  and %d more\n", len(other)-i)
				break
			}
			fmt.Printf("  a sign-in failed without a request in flight: %v\n", e)
		}
		return fmt.Errorf("%d sign-ins failed beyond those in flight", len(other))
	}
	if servedBefore == 0 {
		return fmt.Errorf("%s answered nothing before it was killed, so killing it tested nothing", victim.name)
	}
	if spanOK == 0 || afterOK == 0 {
		return errors.New("no sign-in finished after the kill, so the copies left were not shown to carry on")
	}
	if int64(inFlightFailed) > lb.broken.Load() || inFlightFailed > people {
		return fmt.Errorf("%d sign-ins failed in flight, more than the %d requests in flight", inFlightFailed, lb.broken.Load())
	}
	fmt.Printf("  no failed sign-in beyond those in flight\n")
	return nil
}

// balancer sends each request to the next copy that is up.
type balancer struct {
	nodes    []*backend
	next     atomic.Uint64
	tr       *http.Transport
	rerouted atomic.Int64
	broken   atomic.Int64
}

type backend struct {
	name, addr     string
	up             atomic.Bool
	served         atomic.Int64
	checks, failed atomic.Int64
	lastFailure    atomic.Value
}

// check asks each copy's /readyz every quarter second, as a balancer's health check does.
func (l *balancer) check(stop <-chan struct{}) {
	hc := &http.Client{Timeout: time.Second}
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		for _, b := range l.nodes {
			resp, err := hc.Get("http://" + b.addr + "/readyz")
			ok := err == nil && resp.StatusCode == 200
			b.checks.Add(1)
			if !ok {
				b.failed.Add(1)
				why := fmt.Sprint(err)
				if resp != nil {
					body, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
					why = resp.Status + " " + strings.TrimSpace(string(body))
				}
				b.lastFailure.Store(why)
			}
			if resp != nil {
				resp.Body.Close()
			}
			b.up.Store(ok)
		}
	}
}

func (l *balancer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// Round robin over the copies that are up, so each takes an even share.
	var up []*backend
	for _, b := range l.nodes {
		if b.up.Load() {
			up = append(up, b)
		}
	}
	first := int(l.next.Add(1))
	for i := range up {
		b := up[(first+i)%len(up)]
		out, _ := http.NewRequestWithContext(r.Context(), r.Method, "http://"+b.addr+r.URL.RequestURI(), bytes.NewReader(body))
		out.Header = r.Header.Clone()
		out.Host = r.Host
		resp, err := l.tr.RoundTrip(out)
		if err != nil {
			var op *net.OpError
			if errors.As(err, &op) && op.Op == "dial" {
				// Never sent: another copy may take it.
				b.up.Store(false)
				l.rerouted.Add(1)
				continue
			}
			l.broken.Add(1)
			w.WriteHeader(http.StatusBadGateway)
			fmt.Fprintf(w, "<title>%s: %s</title>", inFlight, b.name)
			return
		}
		b.served.Add(1)
		for k, v := range resp.Header {
			w.Header()[k] = v
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
		resp.Body.Close()
		return
	}
	w.WriteHeader(http.StatusServiceUnavailable)
	fmt.Fprint(w, "<title>no copy is up</title>")
}
