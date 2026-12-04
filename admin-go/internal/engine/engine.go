// Package engine is the console's client of the engine's Admin API, the only way the
// console changes anything (ADR-004). It is the Go twin of the PHP console's
// EngineAdminApi, over the Go SDK, and keeps its two rules.
//
// Every write is held, as If-Match, to the configuration version the page was rendered
// from, read before the rows the page shows. A form opened before somebody else's change
// therefore cannot overwrite that change unseen, however long it was open. The version is
// one counter for the whole instance, so any configuration change since the page was
// rendered refuses the write, the operator's own included; refusing too much is the side
// to err on. A write with no version to hold it to is not made.
//
// Every refusal comes back as a sentence the operator can act on, and says that nothing
// was written: an operator who does not know a refused write left everything untouched
// will reasonably assume a partial change and go looking for it. A failure that does not
// settle it, a timeout or a 5xx, says only that the engine did not confirm the write, since
// the write may have arrived; the list the operator returns to shows what is true.
package engine

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/crypt"
	"go.laravel.com/model"

	"signari.dev/console/internal/locale"
	"signari.dev/console/models"
	"signari.dev/sdk/go/signariadmin"
)

// OperatorHeader names the person the console acts for. The engine writes it onto every
// audit record the request makes, beside the token that made it.
const OperatorHeader = "Signari-Operator"

// PreconditionScope is what the console's preconditions catch and what they do not, in the
// PHP console's EngineAdminApi::PRECONDITION_SCOPE words: a constant, so it is in the code
// an operator's engineer reads and not only in a document they may not have. A
// precondition believed stronger than it is would be worse than none.
const PreconditionScope = "Each console write sends, as If-Match, the configuration version its page " +
	"was rendered from, read before the rows it shows. A change anywhere in the " +
	"configuration after that, including one made while a form was open, refuses " +
	"the write and nothing is written. It does NOT say which change moved the " +
	"version: the version is one counter for the whole instance."

// What the console says when the engine does not make a write, English keys of the
// language catalogues. The engine's own detail, when it gives one, is shown as it is.
const (
	MsgUnreachable = "The engine Admin API is unreachable. The console is read-only until it returns."
	MsgSignedOut   = "Your Signari sign-in has ended. Sign in again; nothing was written."
	MsgForbidden   = "Your roles in Signari do not permit that."
	// MsgTokenRejected and MsgTokenForbidden are the same two refusals of a write made
	// with the deployment's admin token, as the break-glass account's are, in the PHP
	// console's words: a revoked token reads exactly like a wrong one, so the operator is
	// pointed at where the answer is.
	MsgTokenRejected  = "The engine rejected the admin token. It may have been revoked or expired -- run `signari admin-token list` to check."
	MsgTokenForbidden = "This admin token is not permitted to do that."
	MsgUnknown        = "The engine does not know that record."
	MsgExists         = "That record already exists."
	MsgMoved          = "Somebody else changed the configuration while you were working (it moved from version :expected to :current). Nothing was written. Reload and try again."
	MsgNoVersion      = "This page did not carry the configuration version it was shown at, so the change cannot be held to what you saw. Nothing was written. Reload and try again."
	MsgRejected       = "The engine rejected that."
	MsgFailed         = "The engine Admin API answered :status (:error)."
	// MsgNoToken is a break-glass operator's write on a console whose environment names no
	// token, as the PHP console says it.
	MsgNoToken = "SIGNARI_ADMIN_TOKEN is not set. The admin console cannot write without it, and it has no database fallback by design (ADR-004)."

	// The headings over them: a refusal, and a failure that may have written.
	MsgNothingChanged = "Nothing was changed"
	MsgUnconfirmed    = "The engine did not confirm that"
)

// Messages lists every message above, for the test that each has a translation.
var Messages = []string{
	MsgUnreachable, MsgSignedOut, MsgForbidden, MsgTokenRejected, MsgTokenForbidden, MsgUnknown, MsgExists, MsgMoved,
	MsgNoVersion, MsgRejected, MsgFailed, MsgNoToken, MsgNothingChanged, MsgUnconfirmed,
}

// budget bounds one call, the SDK's waits on a busy engine included: the operator is
// waiting on the page, and a write is not sent again once it may have arrived.
const budget = 10 * time.Second

// Refusal is a write the engine did not make, as the operator reads it.
type Refusal struct {
	// Key is a message above, with Replace's values put into it.
	Key     string
	Replace map[string]string
	// Detail is the engine's own reason, which the operator reads instead of Key.
	Detail string
	// Unsure is set when the write may have been made all the same: the request may have
	// reached the engine before the failure.
	Unsure bool
	// Err is what went wrong underneath, for the log.
	Err error
}

// Title is the refusal's heading, a key of the language catalogues: nothing was changed,
// or, when that is not known, that the engine did not confirm the change.
func (r *Refusal) Title() string {
	if r.Unsure {
		return MsgUnconfirmed
	}
	return MsgNothingChanged
}

func (r *Refusal) Error() string {
	text := r.Key
	if r.Detail != "" {
		text = r.Detail
	}
	for name, value := range r.Replace {
		text = strings.ReplaceAll(text, ":"+name, value)
	}
	if r.Err != nil {
		return "engine: " + text + ": " + r.Err.Error()
	}
	return "engine: " + text
}

func (r *Refusal) Unwrap() error { return r.Err }

// Message is the refusal in the request's language.
func (r *Refusal) Message(ctx context.Context) string {
	if r.Detail != "" {
		return r.Detail
	}
	return locale.Message(ctx, r.Key, r.Replace)
}

// Client is the Admin API acting for one operator.
type Client struct {
	api *signariadmin.Client
	// at is the version the page making the writes was rendered from; 0 for none, since
	// the engine's version starts at 1.
	at int64
	// deployment is set when the token is the deployment's admin token, not a person's
	// Signari sign-in, so a refusal of it is about that token.
	deployment bool
}

// WithDeploymentToken is c for a token that is the deployment's admin token
// (SIGNARI_ADMIN_TOKEN), as the break-glass account writes with: a 401 or a bare 403 is
// then said of that token, as the PHP console says it, and not of a sign-in.
func (c *Client) WithDeploymentToken() *Client {
	d := *c
	d.deployment = true
	return &d
}

// New is a client that calls the Admin API at endpoint with token, through hc (which
// carries the console's client certificate when the engine asks for one), and names
// operator in Signari-Operator on every call. operator is an opaque reference, never an
// address: the audit trail it is written into is append-only.
func New(endpoint string, hc *http.Client, token, operator string) *Client {
	var with http.Client
	if hc != nil {
		with = *hc
	} else {
		with.Timeout = 5 * time.Second
	}
	with.Transport = naming{next: with.Transport, operator: operator}
	return &Client{api: &signariadmin.Client{Endpoint: endpoint, Token: token, HTTP: &with}}
}

// naming adds Signari-Operator to each request.
type naming struct {
	next     http.RoundTripper
	operator string
}

func (n naming) RoundTrip(r *http.Request) (*http.Response, error) {
	next := n.next
	if next == nil {
		next = http.DefaultTransport
	}
	if n.operator == "" {
		return next.RoundTrip(r)
	}
	r = r.Clone(r.Context())
	r.Header.Set(OperatorHeader, n.operator)
	return next.RoundTrip(r)
}

// AsOf is the client with its writes held to version, the one the page was rendered
// from. Zero, or less, holds them to nothing, and they are refused.
func (c *Client) AsOf(version int64) *Client {
	held := *c
	held.at = version
	return &held
}

// EndSession ends one session: the person is out on their next request (ADR-007).
func (c *Client) EndSession(ctx context.Context, sid string) (int64, error) {
	return c.held(ctx, func(ctx context.Context, at signariadmin.Option) (int64, error) {
		out, _, err := c.api.DeleteSessionsSID(ctx, sid, at)
		if err != nil {
			return 0, err
		}
		return out.ConfigVersion, nil
	})
}

// SetGroupMember makes the person a member of the group, or takes them out of it. The
// engine answers one already so as done, and so does the console, as the PHP one did.
func (c *Client) SetGroupMember(ctx context.Context, groupID, userID string, member bool) (int64, error) {
	return c.held(ctx, func(ctx context.Context, at signariadmin.Option) (int64, error) {
		if member {
			out, _, err := c.api.PutGroupsGroupIDMembersUserID(ctx, groupID, userID, at)
			if err != nil {
				return 0, err
			}
			return out.ConfigVersion, nil
		}
		out, _, err := c.api.DeleteGroupsGroupIDMembersUserID(ctx, groupID, userID, at)
		if err != nil {
			return 0, err
		}
		return out.ConfigVersion, nil
	})
}

// SetMessage rewords one of the organisation's messages in one language. The engine
// refuses a language it renders nothing in, a key nothing renders, and a placeholder the
// message is never given, and says which.
func (c *Client) SetMessage(ctx context.Context, orgID, locale, key, text string) (int64, error) {
	return c.held(ctx, func(ctx context.Context, at signariadmin.Option) (int64, error) {
		body := signariadmin.PutOrganizationsOrgIDMessagesLocaleKeyRequest{Text: &text}
		out, _, err := c.api.PutOrganizationsOrgIDMessagesLocaleKey(ctx, orgID, locale, key, body, at)
		if err != nil {
			return 0, err
		}
		return out.ConfigVersion, nil
	})
}

// RemoveMessage returns one of the organisation's messages to the catalogue's wording.
func (c *Client) RemoveMessage(ctx context.Context, orgID, locale, key string) (int64, error) {
	return c.held(ctx, func(ctx context.Context, at signariadmin.Option) (int64, error) {
		out, _, err := c.api.DeleteOrganizationsOrgIDMessagesLocaleKey(ctx, orgID, locale, key, at)
		if err != nil {
			return 0, err
		}
		return out.ConfigVersion, nil
	})
}

// Brand is what an organisation sets of its own appearance, over its instance's. What is
// left blank is the instance's, and the four colours go together or not at all: the engine
// refuses a palette that cannot be read, and says why, so the check has one home.
type Brand struct {
	ProductName, LogoURL, SupportURL                             string
	ColourPrimary, ColourOnPrimary, ColourBackground, ColourText string
}

// SetBrand sets the organisation's appearance. Every field is sent as it is, a blank one
// blank, as the PHP console sends it: a field the operator emptied is the instance's again.
func (c *Client) SetBrand(ctx context.Context, orgID string, b Brand) (int64, error) {
	return c.held(ctx, func(ctx context.Context, at signariadmin.Option) (int64, error) {
		body := signariadmin.PutOrganizationsOrgIDBrandRequest{
			ProductName: &b.ProductName, LogoURL: &b.LogoURL, SupportURL: &b.SupportURL,
			ColourPrimary: &b.ColourPrimary, ColourOnPrimary: &b.ColourOnPrimary,
			ColourBackground: &b.ColourBackground, ColourText: &b.ColourText,
		}
		out, _, err := c.api.PutOrganizationsOrgIDBrand(ctx, orgID, body, at)
		if err != nil {
			return 0, err
		}
		return out.ConfigVersion, nil
	})
}

// RemoveBrand returns the organisation to its instance's appearance.
func (c *Client) RemoveBrand(ctx context.Context, orgID string) (int64, error) {
	return c.held(ctx, func(ctx context.Context, at signariadmin.Option) (int64, error) {
		out, _, err := c.api.DeleteOrganizationsOrgIDBrand(ctx, orgID, at)
		if err != nil {
			return 0, err
		}
		return out.ConfigVersion, nil
	})
}

// Journeys are every way an organisation's sign-in can go, as the engine's own walker of
// its flow finds them, so what the console says is what happens. Applied is false for an
// organisation with no flow of its own, whose journeys are the built-in ones.
type Journeys struct {
	Applied bool
	Flows   []Flow
}

// Flow is one of an organisation's flows: its name, the event it runs on, and each path
// through it.
type Flow struct {
	Name, On string
	Paths    []Path
}

// Path is one journey: the stages a person passes, in order, and the conditions it is
// taken under, none for the path taken when no other is.
type Path struct {
	Stages, When []string
}

// Journeys reads the organisation's sign-in journeys.
func (c *Client) Journeys(ctx context.Context, orgID string) (Journeys, error) {
	var j Journeys
	err := c.read(ctx, func(ctx context.Context) error {
		out, _, err := c.api.GetOrganizationsOrgIDSignInFlowPaths(ctx, orgID)
		if err != nil {
			return err
		}
		j.Applied = out.Applied
		for _, f := range out.Flows {
			flow := Flow{Name: f.Name, On: f.On}
			for _, p := range f.Paths {
				flow.Paths = append(flow.Paths, Path{Stages: p.Stages, When: p.When})
			}
			j.Flows = append(j.Flows, flow)
		}
		return nil
	})
	return j, err
}

// NewClient is an application the engine registers. orgID is the operator's organisation,
// never what a form said. A blank secret is left out, and the engine makes one; a public
// client is given none, since it proves itself with PKCE. Secret is the one the engine
// made or took, which it keeps only as a hash: this answer is the only time it is shown.
type NewClient struct {
	OrgID, ClientID, DisplayName string
	RedirectURIs                 []string
	Public                       bool
	Secret                       string
}

// CreateClient registers c, and says the configuration's version after it and the
// client's secret, empty for a public client.
func (c *Client) CreateClient(ctx context.Context, n NewClient) (version int64, secret string, err error) {
	version, err = c.held(ctx, func(ctx context.Context, at signariadmin.Option) (int64, error) {
		body := signariadmin.PostClientsRequest{
			ClientID: &n.ClientID, DisplayName: &n.DisplayName, OrgID: &n.OrgID,
			RedirectURIs: &n.RedirectURIs, Public: &n.Public,
		}
		if n.Secret != "" {
			body.Secret = &n.Secret
		}
		out, _, err := c.api.PostClients(ctx, body, at)
		if err != nil {
			return 0, err
		}
		secret = out.ClientSecret
		return out.ConfigVersion, nil
	})
	return version, secret, err
}

// SetClientEnabled lets the client sign people in again, or stops it: the engine reads
// enabled on every request, so a disabled client is refused from its next one. Sessions it
// already made are not ended.
func (c *Client) SetClientEnabled(ctx context.Context, clientID string, enabled bool) (int64, error) {
	return c.held(ctx, func(ctx context.Context, at signariadmin.Option) (int64, error) {
		out, _, err := c.api.PatchClientsClientID(ctx, clientID, signariadmin.PatchClientsClientIDRequest{Enabled: &enabled}, at)
		if err != nil {
			return 0, err
		}
		return out.ConfigVersion, nil
	})
}

// RotateClientSecret gives a confidential client a new secret, and says it. The old one
// stops working at once: rotating is what an operator does when a secret has leaked.
func (c *Client) RotateClientSecret(ctx context.Context, clientID string) (version int64, secret string, err error) {
	version, err = c.held(ctx, func(ctx context.Context, at signariadmin.Option) (int64, error) {
		out, _, err := c.api.PostClientsClientIDRotateSecret(ctx, clientID, at)
		if err != nil {
			return 0, err
		}
		secret = out.ClientSecret
		return out.ConfigVersion, nil
	})
	return version, secret, err
}

// NewUser is a person the engine creates. OrgID is the operator's organisation, never what
// a form said. Each of the rest left blank is left out: a person invited without a password
// sets their own through recovery, so nobody invents a credential for them and sends it on.
type NewUser struct {
	OrgID, Email, Username, Password string
}

// CreateUser creates u.
func (c *Client) CreateUser(ctx context.Context, u NewUser) (int64, error) {
	return c.held(ctx, func(ctx context.Context, at signariadmin.Option) (int64, error) {
		body := signariadmin.PostUsersRequest{OrgID: &u.OrgID}
		if u.Email != "" {
			body.Email = &u.Email
		}
		if u.Username != "" {
			body.Username = &u.Username
		}
		if u.Password != "" {
			body.Password = &u.Password
		}
		out, _, err := c.api.PostUsers(ctx, body, at)
		if err != nil {
			return 0, err
		}
		return out.ConfigVersion, nil
	})
}

// SetUserActive lets the person sign in again, approving one who signed themselves up, or
// stops them, which ends every session they hold in the same transaction. It says how many
// sessions were ended.
func (c *Client) SetUserActive(ctx context.Context, userID string, active bool) (ended int64, err error) {
	return c.patchUser(ctx, userID, signariadmin.PatchUsersUserIDRequest{Active: &active})
}

// SetUserPassword gives the person password, and ends every session they hold: each one
// predates it. It says how many were ended.
func (c *Client) SetUserPassword(ctx context.Context, userID, password string) (ended int64, err error) {
	return c.patchUser(ctx, userID, signariadmin.PatchUsersUserIDRequest{Password: &password})
}

func (c *Client) patchUser(ctx context.Context, userID string, body signariadmin.PatchUsersUserIDRequest) (ended int64, err error) {
	_, err = c.held(ctx, func(ctx context.Context, at signariadmin.Option) (int64, error) {
		out, _, err := c.api.PatchUsersUserID(ctx, userID, body, at)
		if err != nil {
			return 0, err
		}
		ended = out.SessionsEnded
		return out.ConfigVersion, nil
	})
	return ended, err
}

// Factor is one of a person's sign-in methods as the engine lists it: what it is, never
// what it holds. ID is set for a kind a person may hold several of, such as a passkey.
type Factor struct {
	Type, ID, Label string
	Disabled        bool
}

// Factors are a person's sign-in methods, and their recovery codes, counted, not listed.
type Factors struct {
	Factors          []Factor
	RecoveryUnused   int64
	RecoveryDisabled bool
}

// UserFactors lists the person's sign-in methods.
func (c *Client) UserFactors(ctx context.Context, userID string) (Factors, error) {
	var f Factors
	err := c.read(ctx, func(ctx context.Context) error {
		out, _, err := c.api.GetUsersUserIDFactors(ctx, userID)
		if err != nil {
			return err
		}
		for _, item := range out.Factors {
			f.Factors = append(f.Factors, Factor{Type: item.Type, ID: item.ID, Label: item.Label, Disabled: item.Disabled})
		}
		f.RecoveryUnused, f.RecoveryDisabled = out.RecoveryCodesUnused, out.RecoveryCodesDisabled
		return nil
	})
	return f, err
}

// RemoveUserFactor takes away one of the person's sign-in methods, for somebody whose phone
// or key is lost: the one of its kind, or, named by id, one of several. The engine ends
// every session they hold and tells them. It says how many sessions were ended.
func (c *Client) RemoveUserFactor(ctx context.Context, userID, kind, id string) (ended int64, err error) {
	_, err = c.held(ctx, func(ctx context.Context, at signariadmin.Option) (int64, error) {
		if id == "" {
			out, _, err := c.api.DeleteUsersUserIDFactorsKind(ctx, userID, kind, at)
			if err != nil {
				return 0, err
			}
			ended = out.SessionsEnded
			return out.ConfigVersion, nil
		}
		out, _, err := c.api.DeleteUsersUserIDFactorsKindFactorID(ctx, userID, kind, id, at)
		if err != nil {
			return 0, err
		}
		ended = out.SessionsEnded
		return out.ConfigVersion, nil
	})
	return ended, err
}

// SendPasskeyLink emails the person a link that registers one passkey, for the engine's
// own lifetime of a day, and says when it stops working, as the engine wrote it. The
// link's token never reaches the console: the engine makes it as it sends the email.
func (c *Client) SendPasskeyLink(ctx context.Context, userID string) (expires string, err error) {
	_, err = c.held(ctx, func(ctx context.Context, at signariadmin.Option) (int64, error) {
		out, _, err := c.api.PostUsersUserIDPasskeyLink(ctx, userID, signariadmin.PostUsersUserIDPasskeyLinkRequest{TTLSeconds: signariadmin.Ptr(int64(0))}, at)
		if err != nil {
			return 0, err
		}
		expires = out.ExpiresAt
		return out.ConfigVersion, nil
	})
	return expires, err
}

// EraseSubject erases the person: the engine destroys their key, ends their sessions and
// removes their account, none of which can be undone. The id is sent twice, as the
// engine's own confirmation asks.
func (c *Client) EraseSubject(ctx context.Context, userID string) (int64, error) {
	return c.held(ctx, func(ctx context.Context, at signariadmin.Option) (int64, error) {
		out, _, err := c.api.PostSubjectsSubjectIDErase(ctx, userID, signariadmin.PostSubjectsSubjectIDEraseRequest{ConfirmSubjectID: &userID}, at)
		if err != nil {
			return 0, err
		}
		return out.ConfigVersion, nil
	})
}

// ExportSubject is everything the engine keeps about the person, its export document, as
// the engine wrote it: decoded and encoded again, its order could change, and a number
// past what a float holds. The engine records the export against the operator. It is a
// read, held to no version, as the PHP console's is.
func (c *Client) ExportSubject(ctx context.Context, userID string) ([]byte, error) {
	var document []byte
	err := c.read(ctx, func(ctx context.Context) error {
		_, _, err := c.api.GetSubjectsSubjectIDExport(ctx, userID, signariadmin.Body(&document))
		return err
	})
	return document, err
}

// read makes one read, bounded by budget, and says what the operator is told of an error.
// A read writes nothing, so no failure of one leaves the operator unsure.
func (c *Client) read(ctx context.Context, do func(ctx context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	if err := do(ctx); err != nil {
		r := c.refusal(err)
		r.Unsure = false
		return r
	}
	return nil
}

// held makes one write, held to the version the page was shown at (at, its If-Match) and
// bounded by budget, and says what the operator is told of an error. It sends nothing
// without a version.
func (c *Client) held(ctx context.Context, write func(ctx context.Context, at signariadmin.Option) (int64, error)) (int64, error) {
	if c.at <= 0 {
		return 0, &Refusal{Key: MsgNoVersion}
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	version, err := write(ctx, signariadmin.IfMatch(c.at))
	if err != nil {
		return 0, c.refusal(err)
	}
	return version, nil
}

// refusal is what the operator is told of an error from the SDK, said of the deployment's
// token when c writes with it.
func (c *Client) refusal(err error) *Refusal {
	r := refusal(err)
	if c.deployment {
		switch r.Key {
		case MsgSignedOut:
			r.Key = MsgTokenRejected
		case MsgForbidden:
			r.Key = MsgTokenForbidden
		}
	}
	return r
}

// refusal is what the operator is told of an error from the SDK.
func refusal(err error) *Refusal {
	var e *signariadmin.Error
	if !errors.As(err, &e) {
		// A refused connection wrote nothing, but a timeout may have come after the
		// engine committed; the two are not told apart, so neither is called a refusal.
		return &Refusal{Key: MsgUnreachable, Unsure: true, Err: err}
	}
	r := &Refusal{Err: err}
	switch e.Status {
	case http.StatusUnauthorized:
		r.Key = MsgSignedOut
	case http.StatusForbidden:
		// The engine names the missing role or the organisation boundary on purpose:
		// passing it on is the difference between a one-line fix and an afternoon of
		// guessing.
		r.Key, r.Detail = MsgForbidden, e.Detail
	case http.StatusNotFound:
		r.Key = MsgUnknown
	case http.StatusConflict:
		r.Key, r.Detail = MsgExists, e.Detail
	case http.StatusPreconditionFailed:
		// The precondition did its job. The engine names both versions, which makes
		// "somebody else saved" a fact rather than a guess.
		r.Key, r.Replace = MsgMoved, map[string]string{"expected": version(e.ExpectedVersion), "current": version(e.CurrentVersion)}
	case http.StatusBadRequest:
		r.Key, r.Detail = MsgRejected, e.Detail
		if r.Detail == "" && e.Code != http.StatusText(e.Status) {
			r.Detail = e.Code
		}
	default:
		// A 5xx may come from a proxy after the engine committed. Anything else the engine
		// answered before writing: a 429 is not retried past the SDK's waits.
		r.Key, r.Replace = MsgFailed, map[string]string{"status": strconv.Itoa(e.Status), "error": e.Code}
		r.Unsure = e.Status >= http.StatusInternalServerError
	}
	return r
}

func version(v int64) string {
	if v <= 0 {
		return "?"
	}
	return strconv.FormatInt(v, 10)
}

// Version is the configuration's version now. A page that writes reads it before the
// rows it shows, in the same request, so it is never newer than what the operator is
// looking at: a change that commits between the two reads moves the version past the
// one the page carries, and the write is refused rather than made over it.
func Version(ctx context.Context) (int64, error) {
	status, err := model.Query[models.ConfigStatus]().First(ctx)
	if err != nil {
		return 0, fmt.Errorf("engine: reading the configuration version: %w", err)
	}
	return status.ID, nil
}

// sealed marks a sealed version, so no other value the console encrypts reads as one.
const sealed = "config-version:"

// Seal is version as a page carries it to its writes: encrypted under APP_KEY, so the
// browser holds it between requests but cannot move the precondition its own write is
// held to, as Livewire's #[Locked] keeps it on the PHP console.
func Seal(ctx context.Context, version int64) (string, error) {
	return crypt.EncryptString(ctx, sealed+strconv.FormatInt(version, 10))
}

// Unseal is the version a page carried, or 0 when it carried none that Seal made.
func Unseal(ctx context.Context, carried string) int64 {
	if carried == "" {
		return 0
	}
	plain, err := crypt.DecryptString(ctx, carried)
	if err != nil {
		return 0
	}
	digits, ok := strings.CutPrefix(plain, sealed)
	if !ok {
		return 0
	}
	v, err := strconv.ParseInt(digits, 10, 64)
	if err != nil || v <= 0 {
		return 0
	}
	return v
}
