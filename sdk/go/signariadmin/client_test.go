package signariadmin

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

// A generated method sends what its operation says -- the method, the path
// with its parameters escaped, the body, the precondition -- and answers the
// decoded body and the version from the ETag.
func TestAMethodSendsItsOperation(t *testing.T) {
	var method, path, ifMatch string
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method, path, ifMatch = r.Method, r.URL.EscapedPath(), r.Header.Get("If-Match")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		w.Header().Set("ETag", `"42"`)
		fmt.Fprint(w, `{"id":"u/1","config_version":42}`)
	}))
	t.Cleanup(srv.Close)
	c := &Client{Endpoint: srv.URL, Token: "t"}
	out, v, err := c.PatchUsersUserID(context.Background(), "u/1",
		PatchUsersUserIDRequest{DisplayName: Ptr("Ada"), Active: Ptr(false)}, IfMatch(41))
	if err != nil || v != 42 || out.ID != "u/1" {
		t.Fatalf("answered %+v %d %v", out, v, err)
	}
	if method != http.MethodPatch || path != "/admin/users/u%2F1" || ifMatch != `"41"` {
		t.Errorf("sent %s %s If-Match %s", method, path, ifMatch)
	}
	if len(body) != 2 || body["display_name"] != "Ada" || body["active"] != false {
		t.Errorf("sent the body %v, want the two fields set and nothing else", body)
	}
}

// A refused precondition is an error that says so, with both versions.
func TestARefusedPreconditionIsAConflict(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusPreconditionFailed)
		fmt.Fprint(w, `{"error":"precondition_failed","expected_version":3,"current_version":5}`)
	}))
	t.Cleanup(srv.Close)
	_, _, err := (&Client{Endpoint: srv.URL}).DeleteGroupsGroupID(context.Background(), "g", IfMatch(3))
	var e *Error
	if !IsConflict(err) || !errors.As(err, &e) || e.ExpectedVersion != 3 || e.CurrentVersion != 5 {
		t.Errorf("answered %v", err)
	}
}

// Body hands over the answer as the server wrote it, undecoded: an empty
// section stays {}, the order stays the server's, and a number past what a
// float holds stays exact. A refusal is still an error, and leaves dst alone.
func TestBodyKeepsTheAnswerAsTheServerWroteIt(t *testing.T) {
	const document = `{"subject_id":"s","tables":{"consents":{}},"format":"signari-subject-export/1","n":9007199254740993}`
	var refuse atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if refuse.Load() {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"error":"insufficient_scope","detail":"this token does not hold subjects:export"}`)
			return
		}
		w.Header().Set("ETag", `"7"`)
		fmt.Fprint(w, document)
	}))
	t.Cleanup(srv.Close)
	c := &Client{Endpoint: srv.URL, Token: "t"}

	var raw []byte
	out, v, err := c.GetSubjectsSubjectIDExport(context.Background(), "s", Body(&raw))
	if err != nil || v != 7 {
		t.Fatalf("answered %v %d", err, v)
	}
	if string(raw) != document {
		t.Errorf("kept %s, want %s", raw, document)
	}
	if out.SubjectID != "" || out.Format != "" {
		t.Errorf("decoded the body as well: %+v", out)
	}

	refuse.Store(true)
	raw = nil
	_, _, err = c.GetSubjectsSubjectIDExport(context.Background(), "s", Body(&raw))
	var e *Error
	if !errors.As(err, &e) || e.Status != http.StatusForbidden || raw != nil {
		t.Errorf("a refusal answered %v and kept %q", err, raw)
	}
}

// The client against a REAL Admin API:
//
//	SIGNARI_E2E_ENDPOINT=http://127.0.0.1:18081 SIGNARI_E2E_TOKEN=sgnadm_... \
//	SIGNARI_E2E_ORG_ID=<uuid> go test ./...
//
// A group made, read with its version, renamed on that version, refused on a
// version the deployment has moved past, and deleted. Skipped when unset.
func TestE2EAGroupThroughTheGeneratedClient(t *testing.T) {
	endpoint, token, org := os.Getenv("SIGNARI_E2E_ENDPOINT"), os.Getenv("SIGNARI_E2E_TOKEN"),
		os.Getenv("SIGNARI_E2E_ORG_ID")
	if endpoint == "" || token == "" || org == "" {
		t.Skip("SIGNARI_E2E_ENDPOINT, SIGNARI_E2E_TOKEN and SIGNARI_E2E_ORG_ID not set")
	}
	ctx := context.Background()
	c := &Client{Endpoint: endpoint, Token: token}
	// macOS uses the system keychain. Trust a disposable test issuer for
	// this client only, without changing the machine's trusted roots.
	if path := os.Getenv("SSL_CERT_FILE"); path != "" {
		pem, err := os.ReadFile(path)
		roots := x509.NewCertPool()
		if err != nil || !roots.AppendCertsFromPEM(pem) {
			t.Fatal("could not load the test certificate bundle")
		}
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
		t.Cleanup(tr.CloseIdleConnections)
		c.HTTP = &http.Client{Transport: tr, Timeout: 30 * time.Second}
	}
	name := fmt.Sprintf("sdk-go-%d", time.Now().UnixNano())
	made, _, err := c.PostGroups(ctx, PostGroupsRequest{OrgID: Ptr(org), Name: Ptr(name)})
	if err != nil {
		t.Fatalf("making the group: %v", err)
	}
	t.Cleanup(func() { _, _, _ = c.DeleteGroupsGroupID(context.Background(), made.ID) })
	g, read, err := c.GetGroupsGroupID(ctx, made.ID)
	if err != nil || g.Name != name || read == 0 {
		t.Fatalf("reading it: %+v at %d (%v)", g, read, err)
	}
	if _, _, err := c.PatchGroupsGroupID(ctx, made.ID, PatchGroupsGroupIDRequest{DisplayName: Ptr("Renamed")},
		IfMatch(read)); err != nil {
		t.Fatalf("renaming it on the version read: %v", err)
	}
	if _, _, err := c.PatchGroupsGroupID(ctx, made.ID, PatchGroupsGroupIDRequest{DisplayName: Ptr("Stale")},
		IfMatch(read)); !IsConflict(err) {
		t.Errorf("a write on a version the deployment moved past answered %v, want a conflict", err)
	}
	if g, _, _ := c.GetGroupsGroupID(ctx, made.ID); g == nil || g.DisplayName != "Renamed" {
		t.Errorf("the group is %+v", g)
	}
	if _, _, err := c.DeleteGroupsGroupID(ctx, made.ID); err != nil {
		t.Fatalf("deleting it: %v", err)
	}
	if _, _, err := c.GetGroupsGroupID(ctx, made.ID); !IsNotFound(err) {
		t.Errorf("after the delete it reads %v", err)
	}
}

// A missing or unusable tag must not turn a protected write into an
// unconditional one. Exercise the read followed by a PATCH from the guide.
func TestGroupWriteRequiresTheExactVersionRead(t *testing.T) {
	for _, tc := range []struct {
		tags []string
		want int64
	}{
		{nil, 0}, {[]string{`"0"`}, 0}, {[]string{`W/"17"`}, 0}, {[]string{"17"}, 0},
		{[]string{`"17x"`}, 0}, {[]string{`"017"`}, 0}, {[]string{`"-17"`}, 0},
		{[]string{`"17", "18"`}, 0}, {[]string{`"17"`, `"18"`}, 0},
		{[]string{`"9223372036854775808"`}, 0},
		{[]string{`"17"`}, 17}, {[]string{`"9223372036854775807"`}, 1<<63 - 1},
	} {
		t.Run(fmt.Sprint(tc.tags), func(t *testing.T) {
			var writes atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					for _, h := range tc.tags {
						w.Header().Add("ETag", h)
					}
				} else {
					writes.Add(1)
					if tc.want > 0 && r.Header.Get("If-Match") != tc.tags[0] {
						t.Errorf("wrong If-Match %q", r.Header.Get("If-Match"))
					}
				}
				fmt.Fprint(w, `{"id":"g"}`)
			}))
			t.Cleanup(srv.Close)
			c := &Client{Endpoint: srv.URL}
			ctx := context.Background()
			_, v, err := c.GetGroupsGroupID(ctx, "g")
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = c.PatchGroupsGroupID(ctx, "g", PatchGroupsGroupIDRequest{DisplayName: Ptr("Platform")}, IfMatch(v))
			if v != tc.want || (tc.want == 0 && (err == nil || writes.Load() != 0)) || (tc.want > 0 && (err != nil || writes.Load() != 1)) {
				t.Fatalf("version %d, writes %d, error %v", v, writes.Load(), err)
			}
		})
	}
}

func TestOmissionIsDifferentFromAnInvalidVersion(t *testing.T) {
	var sent atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent.Add(1)
		if r.Header.Get("If-Match") != "" {
			t.Error("unexpected conditional header")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	c := &Client{Endpoint: srv.URL}
	for _, v := range []int64{0, -1} {
		if _, _, err := c.DeleteGroupsGroupID(context.Background(), "g", IfMatch(v)); err == nil || sent.Load() != 0 {
			t.Errorf("version %d caused %d requests, error %v", v, sent.Load(), err)
		}
	}
	if _, _, err := c.DeleteGroupsGroupID(context.Background(), "g"); err != nil || sent.Load() != 1 {
		t.Fatal("omitted option should send one request")
	}
}
