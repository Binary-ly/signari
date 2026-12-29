package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"signari.dev/engine/internal/oauth"
	"signari.dev/engine/internal/store"
)

// Time the token handler with a different code on every request. Creation,
// approval, human interaction and the client's waiting interval are separate.
// Keep authentication, rate accounting, token issuance and persistence in.
func BenchmarkDeviceCollection(b *testing.B) {
	for _, state := range []string{"approved", "pending", "slow_down"} {
		b.Run(state, func(b *testing.B) {
			b.StopTimer()
			f := newCIBAFixture(b)
			ctx := b.Context()
			if _, err := f.pool.Exec(ctx, `UPDATE core.clients SET grant_types=grant_types || $2::text,
				token_endpoint_auth_method='client_secret_post' WHERE client_id=$1`, f.clientID, oauth.GrantTypeDeviceCode); err != nil {
				b.Fatal(err)
			}
			sid := f.sessionFor(b, f.userID)
			samples := make([]time.Duration, 0, b.N)
			b.ReportAllocs()
			b.ResetTimer()
			for i := range b.N {
				id, code := pendingDevice(b, f, i)
				switch state {
				case "approved":
					if err := store.ApproveDeviceAuthorization(ctx, f.pool, id, f.userID, sid); err != nil {
						b.Fatal(err)
					}
				case "slow_down":
					if _, err := store.PollDeviceCode(ctx, f.pool, store.HashToken(code), f.clientID, "device"); err != store.ErrDeviceCodePending {
						b.Fatalf("first poll: %v", err)
					}
				}
				form := url.Values{"grant_type": {oauth.GrantTypeDeviceCode}, "client_id": {f.clientID}, "client_secret": {f.secret}, "device_code": {code}}
				req := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				rec := httptest.NewRecorder()
				b.StartTimer()
				start := time.Now()
				f.srv.handleToken(rec, req)
				elapsed := time.Since(start)
				b.StopTimer()
				var body struct {
					Access string `json:"access_token"`
					ID     string `json:"id_token"`
					Error  string `json:"error"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
					b.Fatal(err)
				}
				if state == "approved" {
					if rec.Code != http.StatusOK || body.Access == "" || body.ID == "" || body.Error != "" {
						b.Fatalf("approval returned %d, error %q", rec.Code, body.Error)
					}
				} else {
					want := "authorization_pending"
					if state == "slow_down" {
						want = state
					}
					if rec.Code != http.StatusBadRequest || body.Error != want || body.Access != "" || body.ID != "" {
						b.Fatalf("%s returned %d, error %q", state, rec.Code, body.Error)
					}
				}
				samples = append(samples, elapsed)
			}
			slices.Sort(samples)
			for i, q := range []int{50, 95, 99, 100} {
				b.ReportMetric(float64(samples[(q*len(samples)+99)/100-1].Nanoseconds())/1e3, []string{"p50-us", "p95-us", "p99-us", "max-us"}[i])
			}
		})
	}
}
