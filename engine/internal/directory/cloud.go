package directory

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"signari.dev/engine/internal/safedial"
)

// CloudClient prepares a client for authenticated directory requests. A redirect is never part of
// either paging protocol. Don't forward a POST or bearer token, and don't
// change the caller's client (also used for provisioning).
func CloudClient(client *http.Client) *http.Client {
	if client == nil {
		client = safedial.Client(30 * time.Second)
	}
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

// Errors here are saved on the directory source. Keep opaque page tokens,
// credential errors and upstream response bodies out of that record.
func readCloud(client *http.Client, req *http.Request, body any, operation, forbidden string) error {
	resp, err := client.Do(req)
	if err != nil {
		var u *url.Error
		if errors.As(err, &u) {
			err = u.Err
		}
		return fmt.Errorf("%s: %w", operation, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusForbidden && forbidden != "" {
			return fmt.Errorf("%s: HTTP 403, %s", operation, forbidden)
		}
		return fmt.Errorf("%s: HTTP %d", operation, resp.StatusCode)
	}
	if err := DecodeCloudResponse(resp.Body, body); err != nil {
		return fmt.Errorf("%s: %w", operation, err)
	}
	return nil
}

// DecodeCloudResponse requires exactly one JSON value and a clean EOF.
// A complete prefix of a failed transfer cannot be trusted as a full page.
func DecodeCloudResponse(reader io.ReadCloser, body any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, reader, 16<<20))
	if dec.Decode(body) != nil || dec.Decode(new(any)) != io.EOF {
		return errors.New("expected a complete JSON response of at most 16 MiB")
	}
	return nil
}

// Each person has their own group cursor. These limits apply per list.
type pageHistory map[string]bool

func (h pageHistory) visit(cursor string, limit int) error {
	if h[cursor] {
		return errors.New("directory returned a repeated page, stopping sync")
	}
	if len(h) >= limit {
		return fmt.Errorf("directory exceeded %d pages, stopping sync", limit)
	}
	h[cursor] = true
	return nil
}

// Duplicate users on successive pages may mean the list changed mid-read.
// Applying both could disable a person and then restore them in one run.
func validatePeople(users []RemoteUser) error {
	seen := make(map[string]bool, len(users))
	for _, u := range users {
		if strings.TrimSpace(u.ID) == "" || strings.TrimSpace(u.Email) == "" {
			return errors.New("directory returned a person without an ID or address")
		}
		if seen[u.ID] {
			return errors.New("directory returned the same person twice, retry the sync")
		}
		seen[u.ID] = true
	}
	return nil
}
