package drill

import (
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestReleaseDownload(t *testing.T) {
	for _, tc := range []struct {
		name       string
		status     int
		retryAfter string
		recover    bool
		attempts   int
	}{
		{"first try", 200, "", true, 1},
		{"temporary gateway failure", 502, "", true, 2},
		{"partial response", 0, "", true, 2},
		{"persistent outage", 503, "", false, 3},
		{"missing release", 404, "", false, 1},
		{"permission denied", 403, "", false, 1},
		{"explicit backoff", 503, "60", false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				if tc.status == 200 || n > 1 && tc.recover {
					_, _ = w.Write([]byte("complete"))
					return
				}
				if tc.status == 0 {
					w.Header().Set("Content-Length", "100")
					_, _ = w.Write([]byte("partial"))
					return
				}
				if tc.retryAfter != "" {
					w.Header().Set("Retry-After", tc.retryAfter)
				}
				w.WriteHeader(tc.status)
			}))
			defer s.Close()
			var sleeps []time.Duration
			b, err := downloadWithRetry(s.Client(), s.URL, func(d time.Duration) { sleeps = append(sleeps, d) })
			if int(calls.Load()) != tc.attempts {
				t.Fatalf("got %d requests, want %d", calls.Load(), tc.attempts)
			}
			if tc.recover && (err != nil || string(b) != "complete") || !tc.recover && (err == nil || b != nil) {
				t.Fatalf("unexpected download result %q, %v", b, err)
			}
			want := []time.Duration{time.Second, 2 * time.Second}[:tc.attempts-1]
			if !slices.Equal(sleeps, want) {
				t.Fatalf("unexpected delays %v", sleeps)
			}
		})
	}
}

func TestReleaseConnectionErrors(t *testing.T) {
	if !transientDownloadError(&url.Error{Op: "Get", Err: syscall.ECONNRESET}) {
		t.Fatal("a reset connection should be retried")
	}
	for _, err := range []error{x509.UnknownAuthorityError{}, errors.New("permanent failure")} {
		if transientDownloadError(&url.Error{Op: "Get", Err: err}) {
			t.Errorf("retrying %T", err)
		}
	}
}
