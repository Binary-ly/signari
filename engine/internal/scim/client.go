// Package scim implements outbound SCIM 2.0 provisioning (RFC 7643, RFC 7644).
//
// # Which half of this matters
//
// Provisioning failing is a support ticket. Somebody cannot get into Slack and
// says so within the hour.
//
// DEPROVISIONING failing is a security incident nobody reports, because the
// person it affects has left and the administrator who deactivated them saw a
// success message. Months later an audit finds an active account for somebody
// who resigned last spring.
//
// So this package is built around being able to PROVE the second one worked.
// Every remote account is recorded with the id the target assigned it, and
// `signari scim verify` goes and reads the target's actual state back rather
// than trusting what we recorded when we sent it.
package scim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"signari.dev/engine/internal/safedial"
)

const (
	schemaUser  = "urn:ietf:params:scim:schemas:core:2.0:User"
	schemaPatch = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	schemaList  = "urn:ietf:params:scim:api:messages:2.0:ListResponse"

	// contentType is what RFC 7644 specifies. Several targets accept
	// application/json as well, and at least as many reject it.
	contentType = "application/scim+json"

	defaultTimeout = 20 * time.Second
)

// How a target's client authenticates at its token endpoint (Target.OAuthClientAuth).
const (
	ClientSecretBasic = "client_secret_basic"
	ClientSecretPost  = "client_secret_post"
)

// CheckClientAuth refuses a client authentication method a target cannot be given.
func CheckClientAuth(method string) error {
	switch method {
	case ClientSecretBasic, ClientSecretPost:
		return nil
	}
	return fmt.Errorf("the client authenticates by %s or %s, not %q", ClientSecretBasic, ClientSecretPost, method)
}

// Target is a configured downstream application.
type Target struct {
	ID           string
	OrgID        string
	Slug         string
	DisplayName  string
	BaseURL      string
	Token        string
	DryRun       bool
	OnDeactivate string

	// Kind is scim, google or entra. Empty means scim, for targets registered
	// before native provisioning existed.
	Kind string
	// Credentials is the unsealed service account or client secret for a native
	// target. Empty for SCIM.
	Credentials []byte
	// Impersonate is the administrator a Google service account acts as.
	Impersonate string
	// TargetDomain is the domain new accounts are created under.
	TargetDomain string

	// ScopeGroupIDs restricts provisioning to these groups' members.
	//
	// Empty provisions every active user in the organisation, which is what
	// every target did before this existed. Narrowing an existing target is a
	// mass DEPROVISION at the remote system -- the next reconciliation sees
	// accounts that should no longer exist and deactivates them -- which is
	// why provision.CheckSafety checks both the number and share of removals.
	ScopeGroupIDs []string

	// RecreateMissing has a sync give somebody active here a new account when
	// the one linked to them is gone from the target.
	RecreateMissing bool

	// OAuthTokenURL, when set, is where a bearer token is asked for by the client
	// credentials grant, as OAuthClientID with Token as the client's secret and
	// OAuthScope as the scope, which may be empty.
	OAuthTokenURL, OAuthClientID, OAuthScope string
	// OAuthClientAuth is how the client authenticates there: client_secret_basic,
	// the default, which a token endpoint "MUST support" (specs/rfc6749.txt:875-877),
	// or client_secret_post, the id and secret in the form (:883-893), which the
	// RFC calls NOT RECOMMENDED (:903-904) and some token endpoints take alone.
	OAuthClientAuth string
	// OAuthAuthorizeURL, when set, has the target take the authorization code grant
	// instead: somebody signs in there once (provision.BeginAuthorization), and each
	// pass asks OAuthTokenURL for an access token with the refresh token that sign-in
	// left, which Refresh keeps.
	OAuthAuthorizeURL string
	// Refresh holds that refresh token between passes. Nil for any other target.
	Refresh RefreshTokens

	// Compatibility names what this target needs that the protocol does not say
	// it should (Compatibilities).
	Compatibility []string
}

// User is the subset of the SCIM user schema we send.
//
// Deliberately small. SCIM's user schema is large and mostly optional, and
// every attribute sent is an attribute that can be rejected by a target with a
// stricter idea of what it accepts -- so this carries what is needed to create
// a working account and nothing else.
type User struct {
	Schemas    []string `json:"schemas"`
	ExternalID string   `json:"externalId,omitempty"`
	UserName   string   `json:"userName"`
	Active     bool     `json:"active"`
	// StatusUnknown distinguishes a list entry without active from an
	// explicitly suspended account. It is never a SCIM attribute.
	StatusUnknown bool    `json:"-"`
	Name          *Name   `json:"name,omitempty"`
	Emails        []Email `json:"emails,omitempty"`
	DisplayName   string  `json:"displayName,omitempty"`

	// ID is assigned BY THE TARGET and only ever read, never sent.
	ID string `json:"id,omitempty"`

	// Enterprise is the extension as an upstream sends it, read by
	// EnterpriseValues. Never sent to a target.
	Enterprise json.RawMessage `json:"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User,omitempty"`
}

// InboundUser is a User as an UPSTREAM sends it.
//
// The one difference is Active, and it matters: as a plain bool, a create that
// omits `active` decodes as false and silently provisions a disabled account.
// The person is then told their brand new account does not work, and the
// upstream reports a successful sync. SCIM leaves the attribute optional, so
// absence has to mean "not stated" rather than "no".
type InboundUser struct {
	User
	Active *bool `json:"active"`
}

// ActiveOrDefault reads the flag, defaulting to active when it was not sent.
func (u InboundUser) ActiveOrDefault() bool {
	if u.Active == nil {
		return true
	}
	return *u.Active
}

// Resolved returns the user with Active filled in from the pointer.
func (u InboundUser) Resolved() User {
	out := u.User
	out.Active = u.ActiveOrDefault()
	return out
}

type Name struct {
	Formatted string `json:"formatted,omitempty"`
}

type Email struct {
	Value   string `json:"value"`
	Primary bool   `json:"primary,omitempty"`
	Type    string `json:"type,omitempty"`
}

// NewUser builds a SCIM user from our own record.
//
// externalID is OUR user id, sent so the target can correlate back to us. It is
// the value that makes a re-provision idempotent at targets that honour it.
func NewUser(externalID, userName, displayName, email string, active bool) User {
	u := User{
		Schemas:    []string{schemaUser},
		ExternalID: externalID,
		UserName:   userName,
		Active:     active,
	}
	if displayName != "" {
		u.Name = &Name{Formatted: displayName}
	}
	if email != "" {
		u.Emails = []Email{{Value: email, Primary: true, Type: "work"}}
	}
	return u
}

// Client talks to one target.
type Client struct {
	target Target
	http   *http.Client

	// tokenMu guards a token asked for by the client credentials grant.
	tokenMu     sync.Mutex
	access      string
	accessUntil time.Time
}

// NewClient talks to t over hc, or over safedial's client when hc is nil.
func NewClient(t Target, hc *http.Client) *Client {
	if hc == nil {
		hc = safedial.Client(defaultTimeout)
	}
	// A redirect can change the target, or turn a POST into a read. Neither
	// is a confirmation that the configured service made the requested change.
	client := *hc
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{target: t, http: &client}
}

// Error is a SCIM error response, kept structured so the caller can decide
// whether a failure is worth retrying.
type Error struct {
	Status int
	Detail string
	// Conflict marks 409, which for a create means the account already exists --
	// not a failure to retry forever, but a signal to go and find its id.
	Conflict bool
	// OAuthError is the error code a token endpoint refused with, such as
	// invalid_grant; "" from anything else.
	OAuthError string
}

func (e *Error) Error() string {
	return fmt.Sprintf("the target answered %d: %s", e.Status, e.Detail)
}

// Retryable reports whether trying again could plausibly succeed.
//
// The distinction is what stops a queue burning attempts on a request that will
// never work -- a 400 from a target that rejects an attribute is not going to
// start working on the fifth try, and retrying it hides the real problem behind
// a growing backlog.
func (e *Error) Retryable() bool {
	return e.Status == http.StatusTooManyRequests || e.Status >= 500
}

// CreateUser provisions a user and returns the id the target assigned.
func (c *Client) CreateUser(ctx context.Context, u User) (string, error) {
	if c.target.DryRun {
		return "", nil
	}
	var created User
	if err := c.do(ctx, http.MethodPost, "/Users", u, &created); err != nil {
		return "", err
	}
	if created.ID == "" {
		// Without an id we cannot deprovision this account later by anything
		// except guesswork, so it is treated as a failure rather than a partial
		// success that looks fine until somebody leaves.
		return "", fmt.Errorf("the target created the user but returned no id, so it " +
			"could not be deprovisioned later")
	}
	return created.ID, nil
}

// SetActive turns a remote account on or off.
//
// PATCH rather than PUT. A PUT replaces the whole resource, so it silently
// erases any attribute the target holds that we do not send -- group
// memberships, profile fields, anything a local administrator set there. That
// is a destructive operation dressed up as a status change.
func (c *Client) SetActive(ctx context.Context, remoteID string, active bool) error {
	if c.target.DryRun {
		return nil
	}
	if c.target.needs(CompatNoPatch) {
		return c.replaceResource(ctx, "/Users/"+url.PathEscape(remoteID), func(user map[string]any) {
			user["active"] = active
		})
	}
	patch := map[string]any{
		"schemas": []string{schemaPatch},
		"Operations": []map[string]any{
			{"op": "replace", "path": "active", "value": active},
		},
	}
	return c.do(ctx, http.MethodPatch, "/Users/"+url.PathEscape(remoteID), patch, nil)
}

// DeleteUser removes a remote account.
func (c *Client) DeleteUser(ctx context.Context, remoteID string) error {
	if c.target.DryRun {
		return nil
	}
	err := c.do(ctx, http.MethodDelete, "/Users/"+url.PathEscape(remoteID), nil, nil)
	var se *Error
	if errorsAs(err, &se) && se.Status == http.StatusNotFound {
		// Already gone is the desired state. Reporting it as a failure would have
		// the queue retry forever against an account that does not exist.
		return nil
	}
	return err
}

// GetUser reads a remote account back.
//
// The whole point of verify: what we believe is in a column we wrote; what is
// true is only knowable by asking.
func (c *Client) GetUser(ctx context.Context, remoteID string) (*User, error) {
	var u User
	if err := c.do(ctx, http.MethodGet, "/Users/"+url.PathEscape(remoteID), nil, &u); err != nil {
		return nil, err
	}
	return &u, nil
}

// ListResponse is a SCIM list result.
type ListResponse struct {
	Schemas      []string `json:"schemas"`
	TotalResults int      `json:"totalResults"`
	ItemsPerPage int      `json:"itemsPerPage"`
	StartIndex   int      `json:"startIndex"`
	Resources    []User   `json:"Resources"`
}

// FindByUserName looks up an account by userName.
//
// Used ONLY to recover from a 409 during create -- to find the id of an account
// that already exists so it can be recorded. Never used for deprovisioning: a
// userName can change, and deleting whatever currently answers to a name is how
// the wrong account gets removed.
func (c *Client) FindByUserName(ctx context.Context, userName string) (*User, error) {
	if c.target.needs(CompatNoFilter) {
		everybody, err := c.ListUsers(ctx, 0)
		if err != nil {
			return nil, err
		}
		for i := range everybody {
			if strings.EqualFold(everybody[i].UserName, userName) {
				return &everybody[i], nil
			}
		}
		return nil, nil
	}
	// The comparison value is a JSON string, not a Go one.
	//
	// RFC 7644 §3.4.2.2, of the filter grammar: "the `compValue` (comparison
	// value) rule is built on JSON Data Interchange format ABNF rules as
	// specified in [RFC7159]".
	//
	// This was fmt.Sprintf("userName eq %q", userName). Go's %q agrees with JSON
	// on the cases that matter for injection -- a quote becomes \" and a
	// backslash \\ either way, so a crafted userName could never break out of
	// the literal -- but it diverges on control characters, emitting Go escapes
	// that JSON does not define:
	//
	//	input          %q            JSON
	//	"bell\aname"    "bell\aname"   "bell\u0007name"
	//	"ctrl\x01name"  "ctrl\x01name" "ctrl\u0001name"
	//
	// A userName carrying one of those produced a filter the target is right to
	// reject, and the failure would look like the target misbehaving. Marshalling
	// the string is both shorter and exactly what the grammar asks for.
	quoted, err := json.Marshal(userName)
	if err != nil {
		return nil, fmt.Errorf("encoding the userName filter: %w", err)
	}
	filter := url.Values{"filter": {"userName eq " + string(quoted)}}
	var list ListResponse
	if err := c.do(ctx, http.MethodGet, "/Users?"+filter.Encode(), nil, &list); err != nil {
		return nil, err
	}
	for i := range list.Resources {
		if strings.EqualFold(list.Resources[i].UserName, userName) {
			return &list.Resources[i], nil
		}
	}
	return nil, nil
}

// ListUsers pages through every user the target holds.
func (c *Client) ListUsers(ctx context.Context, pageSize int) ([]User, error) {
	if pageSize <= 0 {
		pageSize = 100
	}
	var all []User
	const maximum = 100000
	seen := make(map[string]bool)
	total := -1
	for {
		start := len(all) + 1
		q := url.Values{
			"startIndex": {fmt.Sprint(start)},
			"count":      {fmt.Sprint(pageSize)},
		}
		// Distinguish a missing total from an explicit empty list. Some
		// services omit the positioning fields on a single, complete page.
		var list struct {
			TotalResults *int          `json:"totalResults"`
			ItemsPerPage *int          `json:"itemsPerPage"`
			StartIndex   *int          `json:"startIndex"`
			Resources    []InboundUser `json:"Resources"`
		}
		if err := c.do(ctx, http.MethodGet, "/Users?"+q.Encode(), nil, &list); err != nil {
			return nil, err
		}
		if list.TotalResults == nil || *list.TotalResults < 0 || *list.TotalResults > maximum {
			return nil, fmt.Errorf("expected totalResults between 0 and %d in the SCIM user list", maximum)
		}
		if total < 0 {
			total = *list.TotalResults
		}
		n := len(list.Resources)
		// Some providers report the page capacity even on a short final
		// page. Accept that only when the position and all IDs account for
		// the full total. Never use the capacity to advance or infer absence.
		finalPage := n > 0 && len(all)+n == total && list.StartIndex != nil && *list.StartIndex == start
		if size := list.ItemsPerPage; size != nil && *size != n &&
			!(finalPage && *size > n && *size <= pageSize) {
			return nil, fmt.Errorf("inconsistent SCIM page size at startIndex %d", start)
		}
		if total != *list.TotalResults || n > total-len(all) || (n == 0 && total != 0) ||
			(list.StartIndex != nil && *list.StartIndex != start) {
			return nil, fmt.Errorf("inconsistent SCIM user page at startIndex %d", start)
		}
		for _, u := range list.Resources {
			if strings.TrimSpace(u.ID) == "" || seen[u.ID] {
				return nil, fmt.Errorf("missing or repeated ID in SCIM user list")
			}
			seen[u.ID] = true
			// Only an inbound create defaults an omitted active to true.
			u.User.StatusUnknown = u.Active == nil
			u.User.Active = u.Active != nil && *u.Active
			all = append(all, u.User)
		}
		// RFC 7644 section 3.4.2.4 allows the service to return fewer
		// resources than requested. Continue at the first unread result.
		if len(all) == total {
			return all, nil
		}
	}
}

func (c *Client) do(ctx context.Context, method, path string, body, into any) error {
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return err
		}
	}

	status, raw, err := c.send(ctx, method, path, payload, false)
	if err == nil && status == http.StatusUnauthorized && c.target.OAuthTokenURL != "" {
		// A token can be revoked before its time. Asked for once more, and then
		// the target's answer stands: this is not a loop to spend a credential in.
		status, raw, err = c.send(ctx, method, path, payload, true)
	}
	if err != nil {
		return err
	}

	if status < 200 || status >= 300 {
		return &Error{
			Status:   status,
			Detail:   scimErrorDetail(raw),
			Conflict: status == http.StatusConflict,
		}
	}
	if into != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, into); err != nil {
			return fmt.Errorf("the target's response did not parse: %w", err)
		}
	}
	return nil
}

func (c *Client) send(ctx context.Context, method, path string, payload []byte, renew bool) (int, []byte, error) {
	bearer, err := c.bearer(ctx, renew)
	if err != nil {
		return 0, nil, err
	}
	var reader io.Reader
	if payload != nil {
		reader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method,
		strings.TrimSuffix(c.target.BaseURL, "/")+path, reader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", contentType)
	if payload != nil {
		req.Header.Set("Content-Type", contentType)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("calling the target: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	const maxBody = 4 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return 0, nil, fmt.Errorf("reading the target response: %w", err)
	}
	if len(raw) > maxBody {
		return 0, nil, fmt.Errorf("target response exceeds 4 MiB")
	}
	return resp.StatusCode, raw, nil
}

// tokenSlack is how long before it expires a token is replaced, so one is not
// sent to die on the way.
const tokenSlack = 30 * time.Second

// bearer is what a request authenticates with: the target's token, or one asked
// for and kept until it nears its end. Kept here and not anywhere longer, since a
// client lives for one pass: what a target issues is never written down.
func (c *Client) bearer(ctx context.Context, renew bool) (string, error) {
	if c.target.OAuthTokenURL == "" {
		return c.target.Token, nil
	}
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()
	if !renew && c.access != "" && time.Now().Before(c.accessUntil) {
		return c.access, nil
	}
	var issued issuedToken
	var err error
	if c.target.OAuthAuthorizeURL != "" {
		issued, err = c.refresh(ctx)
	} else {
		form := url.Values{"grant_type": {"client_credentials"}}
		if c.target.OAuthScope != "" {
			form.Set("scope", c.target.OAuthScope)
		}
		issued, err = requestToken(ctx, c.http, c.target, form)
	}
	if err != nil {
		return "", err
	}
	if err := issued.usable(); err != nil {
		return "", err
	}
	life := time.Duration(issued.ExpiresIn) * time.Second
	if life <= 0 {
		life = time.Hour
	}
	c.access, c.accessUntil = issued.AccessToken, time.Now().Add(life-tokenSlack)
	return c.access, nil
}

// issuedToken is a token endpoint's answer (specs/rfc6749.txt:2386-2418).
type issuedToken struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
}

// usable refuses an answer that gives nothing a SCIM request can carry.
func (t issuedToken) usable() error {
	if t.AccessToken == "" {
		return errors.New("the token endpoint answered no access_token")
	}
	if !strings.EqualFold(t.TokenType, "bearer") {
		return fmt.Errorf("the token endpoint issued a %q token, and a SCIM target is sent a bearer one",
			t.TokenType)
	}
	return nil
}

// requestToken asks t's token endpoint for a token with form, as t's client.
func requestToken(ctx context.Context, hc *http.Client, t Target, form url.Values) (issuedToken, error) {
	post := t.OAuthClientAuth == ClientSecretPost
	if post {
		// Both in the body (specs/rfc6749.txt:887-893), and then not in a header
		// as well: the client "MUST NOT use more than one authentication method
		// in each request" (:864-865).
		form.Set("client_id", t.OAuthClientID)
		form.Set("client_secret", t.Token)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.OAuthTokenURL,
		strings.NewReader(form.Encode()))
	if err != nil {
		return issuedToken{}, err
	}
	if !post {
		// Form-encoded first, which HTTP Basic alone is not: a secret with a colon
		// or a percent sign in it is otherwise a different secret at the far end.
		req.SetBasicAuth(url.QueryEscape(t.OAuthClientID), url.QueryEscape(t.Token))
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := hc.Do(req)
	if err != nil {
		return issuedToken{}, fmt.Errorf("asking the target's token endpoint: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return issuedToken{}, &Error{Status: resp.StatusCode, Detail: "the token endpoint: " + tokenErrorDetail(raw),
			OAuthError: tokenErrorCode(raw)}
	}
	var issued issuedToken
	if err := json.Unmarshal(raw, &issued); err != nil {
		return issuedToken{}, fmt.Errorf("the token endpoint's response did not parse: %w", err)
	}
	return issued, nil
}

// tokenErrorDetail is the part of a token endpoint's refusal fit to repeat: what
// it says went wrong, and never a body that could echo what it was sent.
func tokenErrorDetail(raw []byte) string {
	var e struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	if err := json.Unmarshal(raw, &e); err != nil || e.Error == "" {
		return "(no error it could name)"
	}
	if e.Description == "" {
		return e.Error
	}
	return e.Error + ": " + e.Description
}

// tokenErrorCode is the error code alone, "" when the body names none.
func tokenErrorCode(raw []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(raw, &e) != nil {
		return ""
	}
	return e.Error
}

// scimErrorDetail pulls the human-readable part out of a SCIM error.
func scimErrorDetail(raw []byte) string {
	var e struct {
		Detail string `json:"detail"`
		Status any    `json:"status"`
	}
	if err := json.Unmarshal(raw, &e); err == nil && e.Detail != "" {
		return e.Detail
	}
	s := strings.TrimSpace(string(raw))
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	if s == "" {
		return "(no body)"
	}
	return s
}

// errorsAs is errors.As, kept local so this package's only dependency on the
// standard errors package is the one line that needs it.
func errorsAs(err error, target **Error) bool {
	for err != nil {
		if e, ok := err.(*Error); ok {
			*target = e
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}
