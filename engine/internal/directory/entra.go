package directory

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Microsoft Entra ID, through Microsoft Graph.
//
// Simpler than Google: a confidential client with application permissions, the
// ordinary client_credentials grant, no impersonation. The complexity is on the
// other side -- Graph paginates with an absolute @odata.nextLink rather than a
// token, and that link must be followed as given.

// EntraCredentials is an app registration.
type EntraCredentials struct {
	TenantID     string `json:"tenant_id"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

// ParseEntraCredentials reads them from JSON.
func ParseEntraCredentials(raw []byte) (*EntraCredentials, error) {
	var c EntraCredentials
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("this is not an Entra credential file: %w", err)
	}
	if c.TenantID == "" || c.ClientID == "" || c.ClientSecret == "" {
		return nil, fmt.Errorf("an Entra credential needs tenant_id, client_id and " +
			"client_secret")
	}
	return &c, nil
}

// EntraSource reads users from a tenant.
type EntraSource struct {
	Creds *EntraCredentials
	// Filter is OData, empty for everybody.
	Filter string
	// Groups asks Graph for each person's groups, reported by object
	// id: a display name is not unique, and anybody who can create a group
	// could name one after a mapped group. User.Read.All suffices for the ID.
	Groups bool

	Client   *http.Client
	BaseURL  string // overridden in tests
	TokenURL string // overridden in tests
}

func (e *EntraSource) baseURL() string {
	if e.BaseURL != "" {
		return e.BaseURL
	}
	return "https://graph.microsoft.com"
}

func (e *EntraSource) tokenURL() string {
	if e.TokenURL != "" {
		return e.TokenURL
	}
	return "https://login.microsoftonline.com/" + url.PathEscape(e.Creds.TenantID) + "/oauth2/v2.0/token"
}

// The continuation URL is opaque, but its origin is not. Check it before
// attaching the token and preserve the query exactly as Graph supplied it.
func (e *EntraSource) page(ctx context.Context, next, token string, groups bool, dest any) error {
	base, err := url.Parse(e.baseURL())
	if err != nil {
		return fmt.Errorf("invalid Microsoft Graph base URL")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, next, nil)
	if err != nil || !strings.EqualFold(req.URL.Scheme, base.Scheme) || !strings.EqualFold(req.URL.Host, base.Host) ||
		req.URL.User != nil || req.URL.Fragment != "" {
		return fmt.Errorf("invalid Microsoft Graph continuation URL")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if groups {
		// The cast to microsoft.graph.group is an advanced query. The header
		// must be sent again on every page, even when $count is no longer in
		// the supplied URL.
		req.Header.Set("ConsistencyLevel", "eventual")
		return readCloud(CloudClient(e.Client), req, dest, "reading Microsoft Graph group memberships",
			"check User.Read.All application consent and any hidden membership permissions")
	}
	return readCloud(CloudClient(e.Client), req, dest, "reading Microsoft Graph users",
		"check the User.Read.All application permission and admin consent")
}

// Fetch returns every user in the tenant.
//
// Like the Google adapter, a failure part-way through pagination is an error and
// never a short list: the reconciler downstream cannot tell the difference
// between "these are all the users" and "these are the users we managed to read
// before something broke", so this layer must not blur it.
func (e *EntraSource) Fetch(ctx context.Context) ([]RemoteUser, error) {
	token, err := e.accessToken(ctx)
	if err != nil {
		return nil, err
	}

	q := url.Values{}
	q.Set("$select", "id,userPrincipalName,displayName,accountEnabled,mail")
	q.Set("$top", "999")
	if e.Filter != "" {
		q.Set("$filter", e.Filter)
	}
	next := e.baseURL() + "/v1.0/users?" + q.Encode()

	var out []RemoteUser
	pages := pageHistory{}
	for next != "" {
		if err := pages.visit(next, 500); err != nil {
			return nil, err
		}
		var body struct {
			Value []struct {
				ID                string `json:"id"`
				UserPrincipalName string `json:"userPrincipalName"`
				Mail              string `json:"mail"`
				DisplayName       string `json:"displayName"`
				AccountEnabled    *bool  `json:"accountEnabled"`
			} `json:"value"`
			NextLink string `json:"@odata.nextLink"`
		}
		if err := e.page(ctx, next, token, false, &body); err != nil {
			return nil, err
		}
		if body.Value == nil {
			return nil, fmt.Errorf("missing user list in the Microsoft Graph response")
		}

		for _, u := range body.Value {
			if u.AccountEnabled == nil {
				return nil, fmt.Errorf("missing accountEnabled in Microsoft Graph, check the app's read permissions")
			}
			// mail is the routable address and is often empty; the principal name
			// always exists. Preferring mail and falling back is what matches how
			// people actually sign in.
			email := u.Mail
			if email == "" {
				email = u.UserPrincipalName
			}
			out = append(out, RemoteUser{
				ID:        u.ID,
				Email:     email,
				Name:      u.DisplayName,
				Suspended: !*u.AccountEnabled,
			})
		}

		// Followed as given. Graph's nextLink is absolute and carries opaque
		// skip tokens; rebuilding the query from parts silently loses them and
		// re-reads page one forever.
		next = body.NextLink
	}
	if err := validatePeople(out); err != nil {
		return nil, err
	}
	if e.Groups {
		for i := range out {
			ids, err := e.groupIDs(ctx, token, out[i].ID)
			if err != nil {
				return nil, err
			}
			out[i].Groups = ids
		}
	}
	return out, nil
}

// groupIDs is every group a person is in, at any depth: transitiveMemberOf,
// because memberOf would leave somebody in a nested group outside the group a
// mapping names. Every page or an error.
func (e *EntraSource) groupIDs(ctx context.Context, token, userID string) ([]string, error) {
	q := url.Values{}
	q.Set("$select", "id")
	q.Set("$count", "true")
	q.Set("$top", "999")
	next := e.baseURL() + "/v1.0/users/" + url.PathEscape(userID) +
		"/transitiveMemberOf/microsoft.graph.group?" + q.Encode()
	ids := []string{}
	var expected *int
	pages := pageHistory{}
	for next != "" {
		if err := pages.visit(next, 100); err != nil {
			return nil, err
		}
		var body struct {
			Count *int `json:"@odata.count"`
			Value []struct {
				ID string `json:"id"`
			} `json:"value"`
			NextLink string `json:"@odata.nextLink"`
		}
		if err := e.page(ctx, next, token, true, &body); err != nil {
			return nil, err
		}
		if body.Value == nil {
			return nil, fmt.Errorf("missing group list in the Microsoft Graph response")
		}
		if len(pages) == 1 {
			expected = body.Count
		}
		for _, g := range body.Value {
			if strings.TrimSpace(g.ID) == "" {
				return nil, fmt.Errorf("missing group ID in the Microsoft Graph response")
			}
			ids = append(ids, g.ID)
		}
		next = body.NextLink
	}
	if expected != nil && *expected != len(ids) {
		return nil, fmt.Errorf("inconsistent Microsoft Graph group count, retry the sync")
	}
	return ids, nil
}

func (e *EntraSource) accessToken(ctx context.Context) (string, error) {
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", e.Creds.ClientID)
	form.Set("client_secret", e.Creds.ClientSecret)
	// Application permissions, not delegated. The .default scope asks for
	// whatever was consented to in the portal.
	form.Set("scope", "https://graph.microsoft.com/.default")

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.tokenURL(),
		strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	var body struct {
		AccessToken string `json:"access_token"`
	}
	if err := readCloud(CloudClient(e.Client), req, &body, "getting a Microsoft Entra access token", ""); err != nil {
		return "", err
	}
	if body.AccessToken == "" {
		return "", fmt.Errorf("missing Microsoft Entra access token")
	}
	return body.AccessToken, nil
}
