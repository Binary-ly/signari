// Package signin signs an operator in to the console through Signari itself, as
// admin/app/Services/SignariSignIn.php does for the PHP console.
//
// It is the authorization code flow with PKCE against the issuer, for the console's own
// client, asking for a second factor (acr_values=2) and the Admin API's audience
// (<issuer>/admin, RFC 8707). Who signed in is then asked of the Admin API, GET
// /admin/me, with the token just issued: the engine verifies the token and answers with
// the person, their organisation and their roles, or refuses it (401, or 403 for a
// session that proved no second factor). So the console never decides who someone is
// from a token it parsed itself, and a person who signed in with a password alone never
// gets in.
package signin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Refused is a sign-in the console turns away. Reason is a message the operator may read,
// an English key of the language catalogues; Detail, when set, takes its :error.
type Refused struct {
	Reason string
	Detail string
}

func (e *Refused) Error() string { return strings.ReplaceAll(e.Reason, ":error", e.Detail) }

// Client signs operators in. Issuer, ClientID, RedirectURI and AdminURL are required.
type Client struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURI  string
	// AdminURL is the engine's Admin API base, SIGNARI_ADMIN_URL.
	AdminURL string
	// HTTP reaches the issuer. AdminHTTP reaches the Admin API, and carries the console's
	// client certificate when the engine asks for one; it is HTTP when nil.
	HTTP      *http.Client
	AdminHTTP *http.Client
}

// Configured reports whether sign-in through Signari is set up: an issuer and a client.
func (c *Client) Configured() bool {
	return c != nil && c.Issuer != "" && c.ClientID != ""
}

// Pending is what a sign-in keeps between Begin and Complete, in the operator's session.
type Pending struct {
	State    string
	Verifier string
}

// Tokens are what the token endpoint issued.
type Tokens struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
	// IDToken is kept only to sign out with: the hint that lets Signari end its own
	// session without asking the person first. The console reads nothing from it.
	IDToken string `json:"id_token"`
}

// Me is the engine's answer to GET /admin/me (engine/internal/adminapi/me.go).
type Me struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	// OrgID is the organisation the person administers, nil for none.
	OrgID *string `json:"org_id"`
	User  struct {
		ID          string `json:"id"`
		Email       string `json:"email"`
		DisplayName string `json:"display_name"`
	} `json:"user"`
	Scopes []string `json:"scopes"`
	// Delegated narrows a scope to groups: a user manager delegated over them.
	Delegated map[string][]string `json:"delegated"`
}

// Label is what the console calls the person: their name, else their address.
func (m Me) Label() string {
	switch {
	case m.User.DisplayName != "":
		return m.User.DisplayName
	case m.User.Email != "":
		return m.User.Email
	case m.Name != "":
		return m.Name
	}
	return "Signari operator"
}

// SignedOutURI is where Signari sends the browser back once it has signed the person out:
// the console's sign-in page, at the host the sign-in comes back to.
func (c *Client) SignedOutURI() string {
	u, err := url.Parse(c.RedirectURI)
	if err != nil {
		return ""
	}
	u.Path, u.RawPath, u.RawQuery, u.Fragment = "/sign-in", "", "", ""
	return u.String()
}

// SignOutURL is where Sign out sends the browser so that Signari ends its own session
// with the console's, as OpenID Connect RP-Initiated Logout 1.0 describes: Signari's
// end-session endpoint, with idToken as the hint that lets it end the session without
// asking, the console as the client, and the sign-in page to come back to. Signari goes
// back there only when the console's client registers it (`signari client set-logout
// -post-logout-redirects`); otherwise the person stays on Signari's signed-out page.
//
// An endpoint on another origin than the issuer's is refused: the console's
// Content-Security-Policy lets its forms lead to the issuer's origin and no other
// (headers.PolicyFor), so the browser would not follow it.
func (c *Client) SignOutURL(ctx context.Context, idToken string) (string, error) {
	endpoint, err := c.endpoint(ctx, "end_session_endpoint")
	if err != nil {
		return "", err
	}
	if Origin(endpoint) == "" || Origin(endpoint) != Origin(c.Issuer) {
		return "", errors.New("signin: Signari's end-session endpoint is not at its issuer's origin")
	}
	q := url.Values{"client_id": {c.ClientID}, "post_logout_redirect_uri": {c.SignedOutURI()}}
	if idToken != "" {
		q.Set("id_token_hint", idToken)
	}
	return endpoint + "?" + q.Encode(), nil
}

// Origin is raw's scheme and host, lower-cased, as a Content-Security-Policy source names
// an origin: empty unless raw is an http or https URL with a host of letters, digits,
// dots, hyphens, a port and IPv6 brackets only, so it can go into a policy as it is.
func Origin(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return ""
	}
	for _, r := range u.Host {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(".-:[]", r)) {
			return ""
		}
	}
	return strings.ToLower(u.Scheme + "://" + u.Host)
}

// AdminAudience is the Admin API's audience, as the engine names it (tokens.AdminAudience).
func (c *Client) AdminAudience() string { return strings.TrimRight(c.Issuer, "/") + "/admin" }

// Begin starts a sign-in: the URL to send the browser to, and what to keep for Complete.
func (c *Client) Begin(ctx context.Context) (string, Pending, error) {
	endpoint, err := c.endpoint(ctx, "authorization_endpoint")
	if err != nil {
		return "", Pending{}, err
	}
	p := Pending{State: random(30), Verifier: random(48)}
	challenge := sha256.Sum256([]byte(p.Verifier))
	// offline_access, or the engine issues no refresh token, and the sign-in ends with its
	// first access token, minutes after it began.
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {c.ClientID},
		"redirect_uri":          {c.RedirectURI},
		"scope":                 {"openid offline_access"},
		"state":                 {p.State},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
		"acr_values":            {"2"},
		"resource":              {c.AdminAudience()},
	}

	return endpoint + "?" + q.Encode(), p, nil
}

// Complete finishes a sign-in: the state checked, the code exchanged, and the person the
// engine says the token is for. The caller removes pending from the session before
// calling, so a callback replayed finds nothing to complete.
func (c *Client) Complete(ctx context.Context, pending Pending, state, code string) (Me, Tokens, error) {
	if pending.State == "" || subtle.ConstantTimeCompare([]byte(pending.State), []byte(state)) != 1 {
		return Me{}, Tokens{}, &Refused{Reason: "That sign-in was not started here, or was already used. Start again."}
	}
	tokens, err := c.token(ctx, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {c.RedirectURI},
		"code_verifier": {pending.Verifier},
	})
	if err != nil {
		return Me{}, Tokens{}, err
	}
	me, ok, err := c.Me(ctx, tokens.AccessToken)
	if err != nil {
		return Me{}, Tokens{}, err
	}
	if !ok || me.Kind != "person" || me.User.ID == "" {
		return Me{}, Tokens{}, &Refused{Reason: "Signari did not sign a person in to administer with."}
	}
	if len(me.Scopes) == 0 {
		return Me{}, Tokens{}, &Refused{Reason: "You hold no administrative role in Signari."}
	}

	return me, tokens, nil
}

// Me asks the engine who accessToken is for. ok is false when the engine refuses the
// token: 401, or 403 for a session without a second factor.
func (c *Client) Me(ctx context.Context, accessToken string) (Me, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.AdminURL, "/")+"/admin/me", nil)
	if err != nil {
		return Me{}, false, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	res, err := c.Admin().Do(req)
	if err != nil {
		return Me{}, false, fmt.Errorf("signin: the engine Admin API is unreachable: %w", err)
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden:
		return Me{}, false, nil
	case res.StatusCode != http.StatusOK:
		return Me{}, false, fmt.Errorf("signin: the engine Admin API answered %d", res.StatusCode)
	}
	var me Me
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&me); err != nil {
		return Me{}, false, fmt.Errorf("signin: the engine's answer to /admin/me: %w", err)
	}

	return me, true, nil
}

// Admin is what reaches the Admin API: AdminHTTP, which carries the console's client
// certificate when the engine asks for one, or HTTP when there is none.
func (c *Client) Admin() *http.Client {
	if c.AdminHTTP != nil {
		return c.AdminHTTP
	}
	return c.client()
}

// Refresh trades a refresh token for new tokens. A refusal is a *Refused: the grant has
// ended, and the operator signs in again.
func (c *Client) Refresh(ctx context.Context, refreshToken string) (Tokens, error) {
	return c.token(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}})
}

// Revoke gives a refresh token up (RFC 7009), so a console session that has ended holds no
// grant. The engine ending the Signari session ends the grant anyway; this only saves it
// waiting for that, so the caller may log a failure and carry on.
func (c *Client) Revoke(ctx context.Context, refreshToken string) error {
	endpoint, err := c.endpoint(ctx, "revocation_endpoint")
	if err != nil {
		return err
	}
	form := url.Values{"token": {refreshToken}, "token_type_hint": {"refresh_token"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(c.ClientID), url.QueryEscape(c.ClientSecret))
	res, err := c.client().Do(req)
	if err != nil {
		return fmt.Errorf("signin: Signari is unreachable: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("signin: Signari answered %d to revoking the refresh token", res.StatusCode)
	}
	return nil
}

func (c *Client) token(ctx context.Context, form url.Values) (Tokens, error) {
	endpoint, err := c.endpoint(ctx, "token_endpoint")
	if err != nil {
		return Tokens{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return Tokens{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.SetBasicAuth(url.QueryEscape(c.ClientID), url.QueryEscape(c.ClientSecret))
	res, err := c.client().Do(req)
	if err != nil {
		return Tokens{}, fmt.Errorf("signin: Signari is unreachable: %w", err)
	}
	defer res.Body.Close()
	var body struct {
		Tokens
		Error string `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&body)
	if res.StatusCode != http.StatusOK || body.AccessToken == "" {
		reason := body.Error
		if reason == "" {
			reason = fmt.Sprint(res.StatusCode)
		}
		return Tokens{}, &Refused{Reason: "Signari refused the sign-in (:error).", Detail: reason}
	}

	return body.Tokens, nil
}

// endpoint is one of the issuer's endpoints, from its discovery document, which must name
// the issuer the console is configured with.
func (c *Client) endpoint(ctx context.Context, name string) (string, error) {
	issuer := strings.TrimRight(c.Issuer, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/json")
	res, err := c.client().Do(req)
	if err != nil {
		return "", fmt.Errorf("signin: Signari is unreachable: %w", err)
	}
	defer res.Body.Close()
	var doc map[string]any
	if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&doc) != nil {
		return "", fmt.Errorf("signin: Signari's discovery document cannot be read (%d)", res.StatusCode)
	}
	named, _ := doc["issuer"].(string)
	endpoint, _ := doc[name].(string)
	if strings.TrimRight(named, "/") != issuer || endpoint == "" {
		return "", errors.New("signin: Signari's discovery document does not name its " + name)
	}

	return endpoint, nil
}

func (c *Client) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 5 * time.Second}
}

// random is n random bytes, base64url without padding.
func random(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand does not fail on any platform Go supports
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
