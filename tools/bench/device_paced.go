package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"
)

// Keep a device's wait and the endpoint's response time separate. There is
// no approval in this workload, so even an issued token is a failed trial.
type deviceObservation struct {
	WaitMS    float64 `json:"wait_ms"`
	RequestMS float64 `json:"request_ms"`
	Answer    string  `json:"answer"`
}

type deviceTrial struct {
	Scenario string              `json:"scenario"`
	Round    int                 `json:"round"`
	Interval int                 `json:"interval_seconds"`
	Expires  int                 `json:"expires_in"`
	Polls    []deviceObservation `json:"polls"`
	Complete bool                `json:"complete"`
}

func pacedDevice(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("device", flag.ContinueOnError)
	c := &config{Concurrency: 1}
	fs.StringVar(&c.Issuer, "issuer", "", "verified HTTPS test issuer")
	fs.StringVar(&c.ClientID, "client-id", "", "public device client")
	ca := fs.String("ca", "", "test CA bundle")
	count := fs.Int("polls", 2, "number of pending replies to observe per code")
	repeat := fs.Int("repeat", 1, "rounds with independent codes")
	limit := fs.Duration("timeout", 2*time.Minute, "maximum time per round")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *count < 1 || *repeat < 1 || *limit <= 0 {
		return errors.New("device takes flags only and needs positive -polls, -repeat and -timeout")
	}
	roots, err := labRoots(*ca)
	if err != nil {
		return err
	}
	c.httpRoots = roots
	ctx := context.Background()
	e, err := newEnv(ctx, c, false)
	if err != nil {
		return err
	}
	if err := discoverDevice(ctx, e); err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	for i := range *repeat {
		trial := deviceTrial{Scenario: "device-paced", Round: i + 1}
		round, cancel := context.WithTimeout(ctx, *limit)
		err := trial.run(round, e, *count)
		cancel()
		trial.Complete = err == nil
		if writeErr := enc.Encode(trial); writeErr != nil {
			return writeErr
		}
		if err != nil {
			return fmt.Errorf("device round %d: %w", i+1, err)
		}
	}
	return nil
}

func (t *deviceTrial) run(ctx context.Context, e *env, count int) error {
	hc := deviceClient(e.cfg)
	defer hc.CloseIdleConnections()
	grant, err := startDevice(ctx, hc, e)
	if err != nil {
		return err
	}
	t.Interval = int(grant.interval / time.Second)
	t.Expires = int(grant.lifetime / time.Second)
	return t.observe(ctx, grant, count, func(ctx context.Context) (string, error) {
		return pollDevice(ctx, hc, e, grant.code)
	})
}

// RFC 8628 section 3.5. Start every wait after receiving the previous
// answer. Retain increases for the rest of this code's lifetime. A timeout
// or slow_down is recorded but never satisfies the requested pending count.
func (t *deviceTrial) observe(ctx context.Context, grant deviceGrant, count int, poll func(context.Context) (string, error)) error {
	last := time.Now()
	expires := last.Add(grant.lifetime)
	ctx, cancel := context.WithDeadline(ctx, expires)
	defer cancel()
	interval := grant.interval
	for count > 0 {
		next := last.Add(interval)
		if !next.Before(expires) {
			return errors.New("device code would expire before the next poll")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Until(next)):
		}
		start := time.Now()
		if ctx.Err() != nil || !start.Before(expires) {
			return errors.New("device poll deadline reached")
		}
		answer, err := poll(ctx)
		end := time.Now()
		p := deviceObservation{WaitMS: float64(start.Sub(last)) / 1e6, RequestMS: float64(end.Sub(start)) / 1e6, Answer: answer}
		last = end
		switch {
		case errors.Is(err, errDeviceTimeout):
			p.Answer = "timeout"
			interval *= 2
		case err != nil:
			var shed shedError
			p.Answer = "error"
			if errors.As(err, &shed) {
				p.Answer = "http_429"
			}
		case answer == "slow_down":
			interval += 5 * time.Second
		case answer == "authorization_pending":
			count--
		default:
			return errDeviceReply
		}
		t.Polls = append(t.Polls, p)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !end.Before(expires) {
			return errors.New("device code expired during the poll")
		}
		if err != nil && !errors.Is(err, errDeviceTimeout) {
			return err
		}
	}
	return nil
}
