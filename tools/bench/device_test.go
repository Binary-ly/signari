package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const deviceFixture = `{"device_code":"private-example","user_code":"ABCD","verification_uri":"https://test.invalid/device","expires_in":100}`

// Only the device endpoints use this fixture. Discovery and both POSTs
// must use verified TLS and must never share browser cookies.
func deviceServer(t *testing.T, start, token http.HandlerFunc) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		issuer := "https://" + r.Host
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": issuer, "token_endpoint": issuer + "/token", "device_authorization_endpoint": issuer + "/device"})
	})
	mux.HandleFunc("POST /device", start)
	mux.HandleFunc("POST /token", token)
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func deviceCA(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	return ca
}

func deviceLab(t *testing.T, start, token http.HandlerFunc) *config {
	t.Helper()
	srv := deviceServer(t, start, token)
	return &config{Issuer: srv.URL, ClientID: "tv", Concurrency: 1, httpRoots: providerRoots(srv)}
}

func deviceReply(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

func TestDeviceAnswersExcludeCredentialsAndInvalidReplies(t *testing.T) {
	for _, tc := range []struct {
		name, scenario string
		status         int
		body           string
	}{
		{"missing fields", "device-start", 200, `{"device_code":"private-example"}`},
		{"invalid timing", "device-start", 200, strings.Replace(deviceFixture, "100", "0", 1)},
		{"contradictory start", "device-start", 200, strings.Replace(deviceFixture, "}", `,"error":"denied"}`, 1)},
		{"invalid start", "device-start", 200, `{"user_code":"private-example"}`},
		{"refused start", "device-start", 429, "private-example"},
		{"failed start", "device-start", 503, "private-example"},
		{"wrong status", "device-start", 201, deviceFixture},
		{"token as a poll", "device-poll", 200, `{"access_token":"private-example"}`},
		{"mixed poll", "device-poll", 400, `{"error":"authorization_pending","refresh_token":"private-example"}`},
		{"two errors", "device-poll", 400, `{"error":"private-example","error":"slow_down"}`},
		{"refused poll", "device-poll", 429, "private-example"},
		{"terminal poll", "device-poll", 400, `{"error":"expired_token","error_description":"private-example"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start, poll := deviceReply(200, deviceFixture), deviceReply(400, `{"error":"authorization_pending"}`)
			if tc.scenario == "device-start" {
				start = deviceReply(tc.status, tc.body)
			} else {
				poll = deviceReply(tc.status, tc.body)
			}
			c := deviceLab(t, start, poll)
			ctx := context.Background()
			e, err := newEnv(ctx, c, false)
			if err != nil {
				t.Fatal(err)
			}
			if err := discoverDevice(ctx, e); err != nil {
				t.Fatal(err)
			}
			op, err := scenarios[tc.scenario].worker(ctx, e)
			if err != nil {
				t.Fatal("unexpected setup error")
			}
			err = op(ctx)
			var shed shedError
			if err == nil || errors.As(err, &shed) != (tc.status == 429) {
				t.Error("wrong classification")
			}
			if strings.Contains(fmt.Sprint(err), "private-example") {
				t.Error("response leaked into the result")
			}
			if e.slowDown.Load() != 0 {
				t.Error("counted an invalid slow_down")
			}
		})
	}
}

func TestDeviceScheduleKeepsBackoffAndCountsOnlyPending(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		grant := deviceGrant{interval: 3 * time.Second, lifetime: 120 * time.Second}
		var trial deviceTrial
		start := time.Now()
		answers := []string{"slow_down", "authorization_pending", "timeout", "slow_down", "authorization_pending"}
		err := trial.observe(t.Context(), grant, 2, func(context.Context) (string, error) {
			time.Sleep(200 * time.Millisecond)
			if len(trial.Polls) >= len(answers) {
				t.Fatal("extra poll")
			}
			next := answers[len(trial.Polls)]
			if next == "timeout" {
				return "", errDeviceTimeout
			}
			return next, nil
		})
		if err != nil || len(trial.Polls) != len(answers) || time.Since(start) != 57*time.Second {
			t.Fatalf("trial %+v, elapsed %v, err %v", trial, time.Since(start), err)
		}
		for i, ms := range []float64{3000, 8000, 8000, 16000, 21000} {
			p := trial.Polls[i]
			if p.WaitMS != ms || p.RequestMS != 200 || p.Answer != answers[i] {
				t.Fatalf("poll %d: %+v", i, p)
			}
		}
	})
}

func TestDeviceStopsOnDeadlineOrTerminalReply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		grant := deviceGrant{interval: 5 * time.Second, lifetime: 5 * time.Second}
		noPoll := func(context.Context) (string, error) { t.Fatal("poll at deadline"); return "", nil }
		if err := new(deviceTrial).observe(t.Context(), grant, 1, noPoll); err == nil {
			t.Fatal("counted an expired code")
		}
		grant.lifetime = time.Minute
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if err := new(deviceTrial).observe(ctx, grant, 1, noPoll); err == nil {
			t.Fatal("ignored trial timeout")
		}
		for _, failure := range []error{errDeviceReply, shedError{"limited"}} {
			var trial deviceTrial
			err := trial.observe(t.Context(), grant, 2, func(context.Context) (string, error) {
				if len(trial.Polls) > 0 {
					t.Fatal("retried terminal error")
				}
				return "", failure
			})
			if !errors.Is(err, failure) || len(trial.Polls) != 1 || (trial.Polls[0].Answer == "http_429") != (failure != errDeviceReply) {
				t.Fatalf("terminal result %+v, %v", trial, err)
			}
		}
	})
}

func TestDeviceChecksTimingAndCredentials(t *testing.T) {
	for _, suffix := range []string{`"interval":null`, `"interval":0`, `"interval":-1`, `"interval":0.5`, `"interval":2147483648`, `"id_token":null`, `"error":null`, `"user_code":"duplicate"`, `"verification_uri_complete":"http://test.invalid/"`} {
		body := strings.TrimSuffix(deviceFixture, "}") + "," + suffix + "}"
		c := deviceLab(t, deviceReply(200, body), deviceReply(500, ""))
		e := &env{cfg: c}
		if err := discoverDevice(t.Context(), e); err != nil {
			t.Fatal(err)
		}
		if _, err := startDevice(t.Context(), deviceClient(c), e); err == nil {
			t.Errorf("accepted %s", suffix)
		}
	}
}

func TestDeviceRejectsUntrustedOrOffOriginMetadata(t *testing.T) {
	for _, kind := range []string{"issuer", "device_authorization_endpoint", "token_endpoint", "duplicate", "missing", "error", "untrusted", "insecure"} {
		t.Run(kind, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" {
					t.Error("sent credentials before validation")
				}
				issuer := "https://" + r.Host
				md := map[string]string{"issuer": issuer, "token_endpoint": issuer + "/token", "device_authorization_endpoint": issuer + "/start"}
				switch kind {
				case "duplicate":
					_, _ = fmt.Fprintf(w, `{"issuer":"private-example","issuer":%q,"token_endpoint":%q,"device_authorization_endpoint":%q}`, issuer, issuer+"/token", issuer+"/start")
					return
				case "error":
					http.Error(w, "private-example", 500)
					return
				case "missing":
					delete(md, "token_endpoint")
				default:
					md[kind] = "https://foreign.invalid/private-example"
				}
				_ = json.NewEncoder(w).Encode(md)
			}))
			t.Cleanup(srv.Close)
			c := &config{Issuer: srv.URL, ClientID: "tv", httpRoots: providerRoots(srv), Insecure: kind == "insecure"}
			if kind == "untrusted" {
				c.httpRoots = nil
			}
			err := discoverDevice(t.Context(), &env{cfg: c})
			if err == nil || strings.Contains(err.Error(), "private-example") {
				t.Error("accepted or exposed untrusted metadata")
			}
		})
	}
}

func TestDeviceCLIRejectsBadFlagsBeforeDiscovery(t *testing.T) {
	for _, args := range [][]string{{"-polls", "0"}, {"-timeout", "0s"}, {"-repeat", "-1"}, {"surplus"}, {"-issuer", "http://localhost"}, {"-issuer", "https://private-example@test.invalid", "-client-id", "tv"}} {
		var output bytes.Buffer
		if err := pacedDevice(args, &output); err == nil || output.Len() != 0 || strings.Contains(err.Error(), "private-example") {
			t.Error("accepted or exposed invalid arguments")
		}
	}
}

func TestDeviceCommandsUseOnlyThePublicClientAndRedactFailures(t *testing.T) {
	var polls atomic.Int64
	srv := deviceServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("client_id") != "tv" || r.FormValue("scope") != "openid" || r.Header.Get("Authorization") != "" {
			t.Error("wrong public client start")
		}
		http.SetCookie(w, &http.Cookie{Name: "browser", Value: "private-example", Path: "/"})
		deviceReply(200, strings.Replace(deviceFixture, "}", `,"interval":1}`, 1))(w, r)
	}, func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("client_id") != "tv" || r.FormValue("device_code") != "private-example" ||
			r.FormValue("grant_type") != "urn:ietf:params:oauth:grant-type:device_code" ||
			r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected context in device request")
		}
		if polls.Add(1) == 1 {
			deviceReply(400, `{"error":"authorization_pending","error_description":"private-example"}`)(w, r)
			return
		}
		deviceReply(200, `{"access_token":"private-example"}`)(w, r)
	})
	args := []string{"-ca", deviceCA(t, srv), "-issuer", srv.URL, "-client-id", "tv"}
	var output bytes.Buffer
	err := pacedDevice(append(args, "-repeat", "3", "-polls", "1"), &output)
	if err == nil || strings.Contains(err.Error()+output.String(), "private-example") || polls.Load() != 2 {
		t.Fatal("disclosed a value, accepted a token or retried after failure")
	}
	var first, second deviceTrial
	dec := json.NewDecoder(&output)
	if dec.Decode(&first) != nil || dec.Decode(&second) != nil || first.Round != 1 || !first.Complete || second.Round != 2 || second.Complete ||
		len(first.Polls) != 1 || first.Polls[0].WaitMS < 1000 || first.Polls[0].Answer != "authorization_pending" ||
		len(second.Polls) != 1 || second.Polls[0].Answer != "error" {
		t.Fatal("unexpected device results")
	}
	output.Reset()
	if err := runBench(append(args, "-c", "1", "-warmup", "0", "-d", "50ms", "device-poll"), &output); err != nil {
		t.Fatal(err)
	}
	var row result
	if strings.Contains(output.String(), "private-example") || json.Unmarshal(output.Bytes(), &row) != nil || row.Errors == 0 || row.Ops != 0 || row.Shed != 0 {
		t.Fatal("unexpected rapid poll results")
	}
}

func TestDeviceRejectsNonJSONAndOversizeReplies(t *testing.T) {
	for _, tc := range []struct{ media, body string }{
		{"text/html", deviceFixture},
		{"application/json", deviceFixture + strings.Repeat(" ", 1<<20)},
		{"application/json", strings.Replace(deviceFixture, "ABCD", "\xff", 1)},
	} {
		c := deviceLab(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", tc.media)
			_, _ = w.Write([]byte(tc.body))
		}, deviceReply(500, ""))
		e := &env{cfg: c}
		if err := discoverDevice(t.Context(), e); err != nil {
			t.Fatal(err)
		}
		if _, err := startDevice(t.Context(), deviceClient(c), e); !errors.Is(err, errDeviceReply) {
			t.Error("accepted malformed device reply")
		}
	}
}
