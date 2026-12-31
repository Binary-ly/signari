// Package doctor inspects a deployment and reports what is wrong with it.
//
// # Why this exists
//
// Every feature in this product ships with something that proves it works:
// `proxy check` proves the forward-auth route is protected, `scim verify` proves
// deprovisioning happened, `policy test` proves the rules match their stated
// intent. Each answers one question well.
//
// None of them answers the question an operator actually has on the first day,
// which is "is this deployment sound". That question spans configuration nobody
// checks until it fails: an issuer over plaintext, a root key nobody rotated, a
// SAML provider with no certificate, recovery email that goes to a log file.
//
// # The rule this follows
//
// A finding names what is wrong, why it matters, and what to do. A checker that
// reports "TLS: warning" teaches an operator to ignore it. And a clean result
// says what was checked, because "no findings" and "nothing ran" have looked
// identical at least three times in this project's own history.
package doctor

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"signari.dev/engine/internal/audit"
	"signari.dev/engine/internal/authzen"
	"signari.dev/engine/internal/clients"
	"signari.dev/engine/internal/flow"
	"signari.dev/engine/internal/i18n"
	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/migrate"
	"signari.dev/engine/internal/pages"
	"signari.dev/engine/internal/policy"
	"signari.dev/engine/internal/provider"
	"signari.dev/engine/internal/risk"
	"signari.dev/engine/internal/sms"
	"signari.dev/engine/internal/store"
	"signari.dev/engine/internal/yamlfile"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Severity ranks a finding.
type Severity int

const (
	// Critical: the deployment is unsafe or a core function is broken.
	Critical Severity = iota
	// Warning: something will fail later, or a protection is off.
	Warning
	// Info: worth knowing, not worth acting on tonight.
	Info
)

func (s Severity) String() string {
	switch s {
	case Critical:
		return "CRITICAL"
	case Warning:
		return "warning"
	default:
		return "info"
	}
}

// Finding is one thing wrong.
type Finding struct {
	Severity Severity
	Area     string
	Summary  string
	Fix      string
}

// Report is the outcome of an inspection.
type Report struct {
	Findings []Finding
	// Checked names every check that RAN, so a clean report is evidence rather
	// than silence.
	Checked []string
}

func (r *Report) add(sev Severity, area, summary, fix string) {
	r.Findings = append(r.Findings, Finding{sev, area, summary, fix})
}

// JSON is the report for a script: a monitoring job that wants to
// alert on a critical finding parsed the text, which changes whenever a
// finding's wording does. Severities are lower case; every check that ran is
// listed, as in the text, so an empty findings list is evidence.
func (r *Report) JSON() ([]byte, error) {
	type finding struct {
		Severity string `json:"severity"`
		Area     string `json:"area"`
		Summary  string `json:"summary"`
		Fix      string `json:"fix,omitempty"`
	}
	out := struct {
		Findings []finding `json:"findings"`
		Checked  []string  `json:"checked"`
		Critical int       `json:"critical"`
		Warning  int       `json:"warning"`
		Info     int       `json:"info"`
	}{Findings: []finding{}, Checked: r.Checked,
		Critical: r.Count(Critical), Warning: r.Count(Warning), Info: r.Count(Info)}
	for _, f := range r.Findings {
		out.Findings = append(out.Findings, finding{strings.ToLower(f.Severity.String()), f.Area, f.Summary, f.Fix})
	}
	return json.MarshalIndent(out, "", "  ")
}

func (r *Report) ran(what string) { r.Checked = append(r.Checked, what) }

// Count returns how many findings of a severity there are.
func (r *Report) Count(s Severity) int {
	n := 0
	for _, f := range r.Findings {
		if f.Severity == s {
			n++
		}
	}
	return n
}

// Inspect examines a deployment.
func Inspect(ctx context.Context, conn *pgx.Conn, issuer string) (*Report, error) {
	r := &Report{}

	checkIssuer(r, issuer)
	checkRootKey(r)
	checkAdminToken(r)
	checkMail(r)
	checkSMS(r)
	checkAuthenticatorModels(r)
	if err := checkSigningKeys(ctx, conn, r); err != nil {
		return nil, err
	}
	if err := checkClients(ctx, conn, r); err != nil {
		return nil, err
	}
	if err := checkSAMLCertificateExpiry(ctx, conn, r); err != nil {
		return nil, err
	}
	if err := checkSAML(ctx, conn, r); err != nil {
		return nil, err
	}
	if err := checkFederation(ctx, conn, r); err != nil {
		return nil, err
	}
	if err := checkOutbox(ctx, conn, r); err != nil {
		return nil, err
	}
	if err := checkPolicy(ctx, conn, r); err != nil {
		return nil, err
	}
	if err := checkSignInFlows(ctx, conn, r); err != nil {
		return nil, err
	}
	if err := checkAuthorizationModels(ctx, conn, r); err != nil {
		return nil, err
	}
	if err := checkGrantsToNoGroup(ctx, conn, r); err != nil {
		return nil, err
	}
	if err := checkClaimMapperScopes(ctx, conn, r); err != nil {
		return nil, err
	}
	if err := checkProviderSecrets(ctx, conn, r); err != nil {
		return nil, err
	}
	if err := checkAdminTokens(ctx, conn, r); err != nil {
		return nil, err
	}
	if err := checkEmailFactor(ctx, conn, r); err != nil {
		return nil, err
	}
	if err := checkCredentialLifetimes(ctx, conn, r); err != nil {
		return nil, err
	}
	if err := checkErasure(ctx, conn, r); err != nil {
		return nil, err
	}
	if err := checkMTLS(ctx, conn, r); err != nil {
		return nil, err
	}
	if err := checkProviderHooks(ctx, conn, r); err != nil {
		return nil, err
	}
	if err := checkOutposts(ctx, conn, r); err != nil {
		return nil, err
	}
	if err := checkClientProfiles(ctx, conn, r); err != nil {
		return nil, err
	}
	if err := checkAuthenticatorAllowList(ctx, conn, r); err != nil {
		return nil, err
	}
	if err := checkPasswordOnlyBinds(ctx, conn, r); err != nil {
		return nil, err
	}
	if err := checkPOSIXNumbers(ctx, conn, r); err != nil {
		return nil, err
	}
	if err := checkNotificationChannels(ctx, conn, r); err != nil {
		return nil, err
	}
	if err := checkSchemaLedger(ctx, conn, r); err != nil {
		return nil, err
	}
	checkQueryExecMode(conn, r)
	if err := checkServerVersion(ctx, conn, r); err != nil {
		return nil, err
	}
	if err := checkServingRole(ctx, conn, r); err != nil {
		return nil, err
	}
	for _, check := range []func(context.Context, *pgx.Conn, *Report) error{
		checkTenantIsolation, checkJanitorBacklog, checkGrowth, checkFIPS, checkPasswordHashes,
	} {
		if err := check(ctx, conn, r); err != nil {
			return nil, err
		}
	}
	if err := checkAuditChain(ctx, conn, r); err != nil {
		return nil, err
	}
	checkSchemaPin(r)
	checkTheme(r)

	sort.SliceStable(r.Findings, func(i, j int) bool {
		return r.Findings[i].Severity < r.Findings[j].Severity
	})
	return r, nil
}

func checkIssuer(r *Report, issuer string) {
	r.ran("issuer URL")
	switch {
	case issuer == "":
		r.add(Critical, "issuer", "no issuer is configured",
			"set SIGNARI_ISSUER to the public URL relying parties will use")
	case strings.HasPrefix(issuer, "http://"):
		local := strings.Contains(issuer, "localhost") || strings.Contains(issuer, "127.0.0.1")
		sev := Critical
		note := "every token, code and client secret in the flow crosses the network readable"
		if local {
			sev = Info
			note = "acceptable for local development only"
		}
		r.add(sev, "issuer", "the issuer is plaintext HTTP: "+note,
			"serve over HTTPS and set SIGNARI_ISSUER to the https:// URL")
	}
	if strings.HasSuffix(issuer, "/") {
		r.add(Warning, "issuer", "the issuer ends with a slash",
			"remove it: `iss` is compared exactly, and a trailing slash makes every "+
				"token fail validation at relying parties that normalise")
	}
}

func checkRootKey(r *Report) {
	r.ran("root key")
	// SIGNARI_ROOT_KEY alone. SIGNARI_ROOT_KEY_REF is the label stored beside
	// what the key seals and fetches no key from anywhere, and this passed on
	// it while `serve` refused to start without the key itself.
	// Through the loader serve uses, so a key file serve would refuse -- one
	// its group or others may read, or set beside the variable -- is refused
	// here too.
	if os.Getenv("SIGNARI_ROOT_KEY") == "" && os.Getenv("SIGNARI_ROOT_KEY_FILE") == "" {
		r.add(Critical, "root key", "no root key is configured",
			"set SIGNARI_ROOT_KEY to base64 of 32 random bytes, or SIGNARI_ROOT_KEY_FILE to a "+
				"file holding it, readable by this user alone. It wraps every stored "+
				"private signing key; without it nothing can be unsealed, and "+
				"SIGNARI_ROOT_KEY_REF, a label, is no substitute")
		return
	}
	if _, err := keys.LoadRootKeyring(os.Getenv); err != nil {
		r.add(Critical, "root key", "the root key cannot be loaded: "+err.Error(),
			"`serve` refuses to start on it too. Fix the source the message names.")
	}
}

func checkAdminToken(r *Report) {
	r.ran("admin API token")
	tok := os.Getenv("SIGNARI_ADMIN_TOKEN")
	if tok == "" {
		// Not a finding. The admin API is off unless an address is given, and a
		// deployment that does not run it needs no token.
		return
	}
	if len(tok) < 32 {
		r.add(Critical, "admin API",
			fmt.Sprintf("the admin token is %d characters", len(tok)),
			"use at least 32 random characters. This token is the write surface for "+
				"the entire identity provider, and no rate limit makes a short shared "+
				"secret safe")
	}
}

func checkMail(r *Report) {
	r.ran("outbound mail")
	if os.Getenv("SIGNARI_SMTP_HOST") == "" || os.Getenv("SIGNARI_MAIL_FROM") == "" {
		r.add(Warning, "mail", "no SMTP is configured, so account recovery cannot send email",
			"set SIGNARI_SMTP_HOST and SIGNARI_MAIL_FROM. Until then recovery messages "+
				"are written to the log, which is fine for development and means nobody "+
				"can recover an account in production")
	}
}

// checkSMS names an SMS gateway left open to every country, the shape SMS
// pumping needs, and a malformed limit, which `serve` refuses to start on.
func checkSMS(r *Report) {
	if os.Getenv("SIGNARI_SMS_GATEWAY") == "" {
		return
	}
	r.ran("text messages")
	p, err := sms.PolicyFromEnv(os.Getenv)
	if err != nil {
		r.add(Critical, "sms", err.Error(), "correct it; the server will not start until it is")
		return
	}
	if v, err := sms.NewVerifierFromEnv(os.Getenv); err != nil {
		r.add(Critical, "sms", err.Error(), "correct it; the server will not start until it is")
		return
	} else if v != nil {
		r.add(Info, "sms", "SMS codes are made, sent and checked by "+v.Describe()+
			", so account notices go by email only",
			"a person whose email is compromised hears about changes to their account nowhere else")
	}
	if !p.Restricted() {
		number, org := p.Limits()
		r.add(Warning, "sms", "SMS is enabled for numbers in every country",
			fmt.Sprintf("set SIGNARI_SMS_ALLOWED_PREFIXES to the countries you serve (+1,+44 ...). "+
				"Until then a number on a high-cost range can be enrolled and sent codes, "+
				"capped only by %d a day per number and %d per organisation", number, org))
	}
}

// checkAuthenticatorModels validates a configured FIDO metadata source.
//
// The feature is off by default and purely cosmetic -- it turns a stored AAGUID
// into "YubiKey 5 NFC" on a passkey notice -- so an unconfigured source is not a
// finding. But a PATH that points at a file the process cannot read is a silent
// misconfiguration: the operator asked for model names and will never see them,
// with nothing to say why. That is worth surfacing here, cheaply and locally,
// without the network fetch the running resolver does.
func checkAuthenticatorModels(r *Report) {
	r.ran("authenticator models")
	path := os.Getenv("SIGNARI_FIDO_MDS_PATH")
	if path == "" {
		return
	}
	if _, err := os.Stat(path); err != nil {
		r.add(Warning, "authenticator models",
			"SIGNARI_FIDO_MDS_PATH is set but the file cannot be read: "+err.Error(),
			"point SIGNARI_FIDO_MDS_PATH at a readable copy of the FIDO Metadata "+
				"Service BLOB, or unset it and use SIGNARI_FIDO_MDS_FETCH=1 to fetch "+
				"it. Until then passkeys are named by their nickname only")
	}
}

// checkAuthenticatorAllowList reports an approved-model allow-list that nothing
// can satisfy.
//
// An allow-list admits a passkey only when its attestation is a certificate
// chain anchored in the FIDO catalogue: an AAGUID on its own is the
// authenticator's claim about itself. With no catalogue configured nothing can
// be anchored, so every registration in that organisation is refused -- the
// correct failure, and one an operator should hear about here rather than from
// users who cannot add a passkey.
func checkAuthenticatorAllowList(ctx context.Context, conn interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, r *Report) error {
	r.ran("approved authenticator models")
	if os.Getenv("SIGNARI_FIDO_MDS_PATH") != "" || os.Getenv("SIGNARI_FIDO_MDS_URL") != "" ||
		os.Getenv("SIGNARI_FIDO_MDS_FETCH") == "1" {
		return nil
	}
	var orgs int
	if err := conn.QueryRow(ctx, `
		SELECT count(*) FROM core.webauthn_policy WHERE cardinality(allowed_aaguids) > 0`).Scan(&orgs); err != nil {
		return fmt.Errorf("checking authenticator allow-lists: %w", err)
	}
	if orgs > 0 {
		r.add(Warning, "approved authenticator models",
			fmt.Sprintf("%d organisation(s) accept only approved authenticator models, and no FIDO "+
				"metadata catalogue is configured, so no passkey can be registered in them", orgs),
			"set SIGNARI_FIDO_MDS_PATH, SIGNARI_FIDO_MDS_URL or SIGNARI_FIDO_MDS_FETCH=1 so attestation "+
				"can be anchored, or remove the allow-list with `signari webauthn policy`")
	}
	return nil
}

// checkPasswordOnlyBinds names each organisation where a password alone signs in
// over LDAP, RADIUS PAP or an outpost, whatever its sign-in flow demands.
//
// Those protocols carry nothing but a password. An organisation set to `allow`
// (every organisation that existed before 0128) has a sign-in page that asks
// for a second factor and a directory port beside it that does not, which is an
// MFA mandate with a side door. Reported only where the side door is open: an
// LDAP or RADIUS listener serving the organisation, or an enabled outpost of
// either kind.
func checkPasswordOnlyBinds(ctx context.Context, conn interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, r *Report) error {
	r.ran("password-only binds")
	rows, err := conn.Query(ctx, `
		SELECT o.id::text, o.slug,
		       EXISTS (SELECT 1 FROM core.outposts p
		                WHERE p.org_id = o.id AND p.enabled AND p.kind IN ('ldap', 'radius'))
		  FROM core.organizations o
		 WHERE o.password_only_binds = 'allow'
		 ORDER BY o.slug`)
	if err != nil {
		return fmt.Errorf("checking password-only binds: %w", err)
	}
	defer rows.Close()

	listener := func(addrVar, orgVar, id string) bool {
		return os.Getenv(addrVar) != "" && os.Getenv(orgVar) == id
	}
	for rows.Next() {
		var id, slug string
		var outpost bool
		if err := rows.Scan(&id, &slug, &outpost); err != nil {
			return err
		}
		var doors []string
		if listener("SIGNARI_LDAP_ADDR", "SIGNARI_LDAP_ORG_ID", id) {
			doors = append(doors, "the LDAP listener")
		}
		if listener("SIGNARI_RADIUS_ADDR", "SIGNARI_RADIUS_ORG_ID", id) {
			doors = append(doors, "the RADIUS listener")
		}
		if outpost {
			doors = append(doors, "an LDAP or RADIUS outpost")
		}
		if len(doors) == 0 {
			continue
		}
		r.add(Warning, "password-only binds",
			fmt.Sprintf("organisation %q accepts a password alone through %s, even from people "+
				"its sign-in page would ask for a second factor", slug, strings.Join(doors, " and ")),
			fmt.Sprintf("`signari instance password-binds -org %s -binds refuse_when_mfa`, once "+
				"the service accounts that bind there have no second factor", id))
	}
	return rows.Err()
}

// A person's UID doubles as their private primary GID in the LDAP view.
// Imported UIDs and GIDs are independently unique, so a shared number can
// make a host treat somebody as a member of an unrelated group.
func checkPOSIXNumbers(ctx context.Context, conn interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, r *Report) error {
	r.ran("POSIX numbers")
	local := os.Getenv("SIGNARI_LDAP_ADDR") != "" && os.Getenv("SIGNARI_LDAP_POSIX") == "1"
	org := os.Getenv("SIGNARI_LDAP_ORG_ID")
	rows, err := conn.Query(ctx, `
		SELECT o.id::text, o.slug, count(*), min(u.posix_uid),
		       (SELECT count(*) = 1 FROM core.organizations),
		       EXISTS (SELECT 1 FROM core.outposts p
		               WHERE p.org_id = o.id AND p.enabled AND p.kind = 'ldap')
		  FROM core.users u
		  JOIN core.groups g ON g.org_id = u.org_id AND g.posix_gid = u.posix_uid
		  JOIN core.organizations o ON o.id = u.org_id
		 WHERE u.status = 'active'
		 GROUP BY o.id, o.slug
		 ORDER BY o.slug`)
	if err != nil {
		return fmt.Errorf("checking POSIX numbers: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, slug string
		var count, first int
		var only, outpost bool
		if err := rows.Scan(&id, &slug, &count, &first, &only, &outpost); err != nil {
			return err
		}
		// An outpost enables POSIX locally. The core knows its organisation
		// and protocol but cannot tell whether it publishes POSIX accounts.
		sev := Warning
		if local && (strings.EqualFold(id, org) || (org == "" && only)) {
			sev = Critical
		} else if !outpost {
			continue
		}
		r.add(sev, "POSIX numbers",
			fmt.Sprintf("organisation %q has %d overlapping user and group number(s), starting at %d", slug, count, first),
			"Check POSIX hosts and file ownership. Give each user and group a distinct number before using LDAP for system accounts, then refresh the hosts' directory caches.")
	}
	return rows.Err()
}

// checkProviderHooks reports a registered provider whose hook nothing consults.
//
// `internal/provider` carries the predicate for this -- `Hook.Called()` -- for
// the reason its own comment gives: a thing an operator can configure, which
// parses, validates, has tests and governs nothing is the exact shape of a bug
// this codebase has had before. The comment said `signari doctor` reads that
// predicate. It did not, and a claim in a comment is worth nothing until
// something executes it.
//
// An operator who registers an authorization provider and sees it listed has
// every reason to believe it is being consulted. If the hook is staged rather
// than wired, this is where they find out -- before an incident, not during one.
func checkProviderHooks(ctx context.Context, conn *pgx.Conn, r *Report) error {
	r.ran("extension hooks")

	rows, err := conn.Query(ctx, `
		SELECT p.hook, count(*), o.slug
		  FROM core.providers p
		  JOIN core.organizations o ON o.id = p.org_id
		 WHERE p.enabled
		 GROUP BY p.hook, o.slug`)
	if err != nil {
		// A deployment predating the providers table is not a finding.
		return nil
	}
	defer rows.Close()

	for rows.Next() {
		var hook, slug string
		var n int
		if err := rows.Scan(&hook, &n, &slug); err != nil {
			return err
		}
		if provider.Hook(hook).Called() {
			continue
		}
		r.add(Warning, "extension hooks",
			fmt.Sprintf("%s has %d enabled provider(s) on the %q hook, which no "+
				"decision point consults", slug, n, hook),
			"the provider is registered and reachable, and nothing asks it anything. "+
				"Either the hook is staged and not yet wired, or the registration names "+
				"a hook that does not exist. Until it is consulted, this provider "+
				"governs nothing.")
	}
	return rows.Err()
}

// checkClientProfiles says which clients have left the security profile they are held
// to, by a command that has never heard of one. Such a client is refused at the token
// endpoint, safely and with no word to it of why, so this is where an operator hears.
func checkClientProfiles(ctx context.Context, conn *pgx.Conn, r *Report) error {
	r.ran("client profiles")
	rows, err := conn.Query(ctx, `SELECT client_id FROM core.clients WHERE security_profile <> 'none' ORDER BY client_id`)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, id := range ids {
		c, err := clients.Lookup(ctx, conn, id)
		if err != nil {
			return err
		}
		if problems := c.ProfileProblems(); len(problems) > 0 {
			r.add(Warning, "client profiles",
				fmt.Sprintf("client %s is held to %s and does not meet it, so it is refused: %s", id,
					c.SecurityProfile, strings.Join(problems, "; ")),
				"put the setting back, or `signari client set-profile -security-profile none` to release it.")
		}
	}
	return nil
}

// checkOutposts reports a running outpost the core has stopped hearing from. It
// says hello once a minute whether or not anybody uses it, so its silence is not
// a quiet branch office: the protocol it served has stopped answering somewhere
// nobody is looking.
func checkOutposts(ctx context.Context, conn *pgx.Conn, r *Report) error {
	r.ran("outposts")
	rows, err := conn.Query(ctx, `SELECT DISTINCT o.id::text, o.slug
		  FROM core.organizations o JOIN core.outposts p ON p.org_id = o.id WHERE p.enabled`)
	if err != nil {
		return err
	}
	type org struct{ id, slug string }
	orgs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (org, error) {
		var o org
		err := row.Scan(&o.id, &o.slug)
		return o, err
	})
	if err != nil {
		return err
	}
	now := time.Now()
	for _, o := range orgs {
		outposts, err := store.Outposts(ctx, conn, o.id)
		if err != nil {
			return err
		}
		for _, p := range outposts {
			if !p.Stale(now) {
				continue
			}
			r.add(Warning, "outposts",
				fmt.Sprintf("%s's %s outpost %s was last heard from %s ago", o.slug, p.Kind, p.Name,
					now.Sub(*p.LastSeenAt).Round(time.Minute)),
				"a running outpost says hello once a minute, so this one has stopped or lost "+
					"its way here. `signari outpost disable` it if it is meant to be gone.")
		}
	}
	return nil
}

// checkNotificationChannels surfaces NIST SP 800-63B-4's two-notification-address
// SHALL per deployment.
//
// The engine SUPPORTS two channels (an account email and a verified SMS number,
// fanned out by internal/httpapi/notify.go), which is what the SHALL asks a CSP
// to do. What it cannot do is make a given account HAVE two -- that depends on
// whether users have enrolled and verified an SMS number. So the finding is
// informational and counts the exposure: active accounts whose only notification
// channel is the email address, where a compromised mailbox means a security
// notice reaches nobody who can act on it. It is Info, not Warning, because
// forcing a second channel is a lockout risk that is the operator's call.
func checkNotificationChannels(ctx context.Context, conn *pgx.Conn, r *Report) error {
	r.ran("notification channels")

	var oneChannel int
	if err := conn.QueryRow(ctx, `
		SELECT count(*) FROM core.users u
		WHERE u.status = 'active' AND u.email IS NOT NULL AND u.email <> ''
		  AND NOT EXISTS (
		    SELECT 1 FROM core.sms_otp_credentials s
		    WHERE s.user_id = u.id AND s.verified_at IS NOT NULL)`).Scan(&oneChannel); err != nil {
		return err
	}
	if oneChannel > 0 {
		r.add(Info, "notifications",
			fmt.Sprintf("%d active account(s) have only one notification channel (email)",
				oneChannel),
			"NIST SP 800-63B-4 asks a CSP to support at least two independent "+
				"notification addresses per account, so a security notice reaches the "+
				"owner even if their mailbox is taken over. This engine supports a "+
				"second channel -- a verified SMS number -- and uses it automatically "+
				"when present; these accounts have not enrolled one. Nothing is broken; "+
				"the exposure is that for these accounts a passkey-added or "+
				"reset-requested notice reaches only the email address")
	}
	return nil
}

func checkSigningKeys(ctx context.Context, conn *pgx.Conn, r *Report) error {
	r.ran("signing keys")
	// A key made smaller than the default on purpose, for a relying party that
	// could take no more, stays in view so the reason can be asked about again.
	small, err := conn.Query(ctx, `
		SELECT kid, algorithm, length(public_jwk->>'n') * 6 / 8 * 8
		  FROM core.signing_keys
		 WHERE purpose = 'oidc' AND state IN ('active', 'next') AND public_jwk ? 'n'
		   AND length(public_jwk->>'n') * 6 / 8 * 8 < $1
		 ORDER BY kid LIMIT 20`, keys.RSABits)
	if err != nil {
		return err
	}
	for small.Next() {
		var kid, alg string
		var bits int
		if err := small.Scan(&kid, &alg, &bits); err != nil {
			small.Close()
			return err
		}
		r.add(Warning, "keys", fmt.Sprintf("%s key %s is %d bits, below the %d this server makes by default",
			alg, kid, bits, keys.RSABits),
			"it was asked for, and rotation keeps the size. `signari keys rotate -alg "+alg+" -rsa-bits 3072` "+
				"goes back once the relying party can take it")
	}
	small.Close()
	if err := small.Err(); err != nil {
		return err
	}
	rows, err := conn.Query(ctx, `
		SELECT algorithm, count(*) FILTER (WHERE state = 'active'),
		       count(*) FILTER (WHERE state = 'next')
		FROM core.signing_keys WHERE purpose = 'oidc' GROUP BY algorithm`)
	if err != nil {
		return err
	}
	defer rows.Close()

	active := map[string]int{}
	for rows.Next() {
		var alg string
		var act, next int
		if err := rows.Scan(&alg, &act, &next); err != nil {
			return err
		}
		active[alg] = act
	}
	if len(active) == 0 {
		r.add(Critical, "keys", "there are no signing keys",
			"run `signari instance create` for this issuer")
		return rows.Err()
	}
	total := 0
	for _, n := range active {
		total += n
	}
	if total == 0 {
		r.add(Critical, "keys", "no signing key is active",
			"run `signari keys rotate` to promote one")
	}
	// SAML needs RS256 specifically, and finding that out when a service provider
	// rejects an assertion is a much worse discovery.
	if active["RS256"] == 0 {
		r.add(Info, "keys", "no active RS256 key",
			"SAML needs one -- most service providers cannot verify ECDSA. Add one "+
				"with `signari keys rotate -alg RS256` before enabling SAML")
	}
	return rows.Err()
}

func checkClients(ctx context.Context, conn interface {
	QueryRow(context.Context, string, ...any) pgx.Row
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, r *Report) error {
	r.ran("OAuth clients")

	var plaintextRedirects int
	if err := conn.QueryRow(ctx, `
		SELECT count(*) FROM core.client_redirect_uris
		WHERE redirect_uri LIKE 'http://%'
		  AND redirect_uri NOT LIKE 'http://localhost%'
		  AND redirect_uri NOT LIKE 'http://127.0.0.1%'`).Scan(&plaintextRedirects); err != nil {
		return err
	}
	if plaintextRedirects > 0 {
		r.add(Critical, "clients",
			fmt.Sprintf("%d redirect URI(s) are plaintext HTTP on a non-loopback host",
				plaintextRedirects),
			"an authorization code sent to one crosses the network in the clear. "+
				"Re-register those clients with https URIs")
	}

	var noPKCE int
	if err := conn.QueryRow(ctx,
		`SELECT count(*) FROM core.clients WHERE NOT require_pkce AND enabled`).
		Scan(&noPKCE); err != nil {
		return err
	}
	if noPKCE > 0 {
		r.add(Warning, "clients", fmt.Sprintf("%d enabled client(s) do not require PKCE", noPKCE),
			"PKCE is what stops an intercepted authorization code being exchanged by "+
				"somebody else. Turn it on unless a client genuinely cannot do it")
	}

	// A client signing with an algorithm its instance holds no active key for.
	// `client set-alg` refuses one, but a key can be retired afterwards, and
	// then every token request from that client fails at the signature.
	unsigned, err := conn.Query(ctx, `
		SELECT c.client_id, a.alg FROM core.clients c
		  JOIN core.organizations o ON o.id = c.org_id
		 CROSS JOIN LATERAL (SELECT DISTINCT unnest(ARRAY[c.id_token_signed_alg,
		                            COALESCE(c.access_token_signed_alg, c.id_token_signed_alg),
		                            COALESCE(c.authorization_signed_response_alg, c.id_token_signed_alg)]) AS alg) a
		 WHERE c.enabled AND NOT EXISTS (
		       SELECT 1 FROM core.signing_keys k
		        WHERE k.instance_id = o.instance_id AND k.algorithm = a.alg
		          AND k.state = 'active' AND k.purpose = 'oidc')
		 ORDER BY c.client_id LIMIT 20`)
	if err != nil {
		return err
	}
	for unsigned.Next() {
		var id, alg string
		if err := unsigned.Scan(&id, &alg); err != nil {
			unsigned.Close()
			return err
		}
		r.add(Critical, "clients",
			fmt.Sprintf("%s signs with %s and its instance holds no active %s key, so every "+
				"token it asks for fails to sign", id, alg, alg),
			fmt.Sprintf("publish and promote one with `signari keys rotate -alg %s`, or move the "+
				"client with `signari client set-alg`", alg))
	}
	unsigned.Close()
	if err := unsigned.Err(); err != nil {
		return err
	}

	// The hybrid-flow exemption's review date. `client set-hybrid` demands one
	// and the column says "Reported, not enforced", and nothing reported it:
	// the date was asked for, stored, and never mentioned again.
	rows, err := conn.Query(ctx, `
		SELECT client_id, hybrid_review_by::text FROM core.clients
		 WHERE allow_hybrid AND hybrid_review_by IS NOT NULL AND hybrid_review_by < current_date
		 ORDER BY hybrid_review_by`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, due string
		if err := rows.Scan(&id, &due); err != nil {
			return err
		}
		r.add(Warning, "clients",
			fmt.Sprintf("%s still allows the hybrid flow; its exemption was due for review on %s", id, due),
			"the hybrid flow exists for migration only. Move the client to the code flow and "+
				"turn it off, or record a new review date with `signari client set-hybrid`")
	}
	return rows.Err()
}

func checkSAML(ctx context.Context, conn *pgx.Conn, r *Report) error {
	if _, err := conn.Exec(ctx, `SELECT 1 FROM core.saml_providers LIMIT 1`); err != nil {
		return nil // table absent in an old schema; nothing to check
	}
	r.ran("SAML service providers")

	var sloWithoutCert int
	if err := conn.QueryRow(ctx, `
		SELECT count(*) FROM core.saml_providers p
		WHERE p.sp_signing_cert IS NULL
		  AND EXISTS (SELECT 1 FROM core.saml_slo_urls u WHERE u.provider_id = p.id)`).
		Scan(&sloWithoutCert); err != nil {
		return err
	}
	// The same half-configuration in the other direction. The CLI refuses to
	// create it, but the admin console and a hand-written UPDATE can, and the
	// symptom -- every login through that provider refused with a signature error
	// -- looks like the service provider's fault from every angle except this one.
	var signedWithoutCert int
	if err := conn.QueryRow(ctx, `
		SELECT count(*) FROM core.saml_providers
		WHERE want_authn_requests_signed AND sp_signing_cert IS NULL`).
		Scan(&signedWithoutCert); err != nil {
		return err
	}
	if signedWithoutCert > 0 {
		r.add(Critical, "saml",
			fmt.Sprintf("%d provider(s) require signed AuthnRequests but have no signing "+
				"certificate", signedWithoutCert),
			"nothing can verify the signature, so every login through them is refused. "+
				"Register the certificate, or turn the requirement off")
	}

	if sloWithoutCert > 0 {
		r.add(Warning, "saml",
			fmt.Sprintf("%d provider(s) have a logout URL but no signing certificate",
				sloWithoutCert),
			"a LogoutRequest is only acted on when signed, so every logout from those "+
				"providers is refused. Register their certificate with "+
				"`signari saml add-sp -sp-cert`")
	}
	return nil
}

// checkSAMLCertificateExpiry reports a signing certificate approaching its end.
//
// A SAML certificate here is self-signed for ten years and reused forever,
// deliberately: regenerating it changes its fingerprint, and every service
// provider pinning that fingerprint would begin rejecting assertions -- the
// failure that looks like "SAML randomly stopped working for some users".
//
// The consequence is that the expiry is a cliff nobody is standing near until
// they fall off it. Service providers that validate certificate expiry -- many
// do -- start refusing every assertion on a date chosen a decade earlier, and
// nothing in the system had mentioned it.
//
// core.signing_keys.certificate_not_after was already stored for exactly this
// check. Nothing read it, which is how a stored value becomes a promise the
// system does not keep.
//
// Re-issuing is NOT automated. It has to be coordinated with every service
// provider that pinned the old fingerprint, which is a conversation rather than
// a command -- so the useful thing this can do is give an operator a year of
// notice instead of a morning.
func checkSAMLCertificateExpiry(ctx context.Context, conn *pgx.Conn, r *Report) error {
	rows, err := conn.Query(ctx, `
		SELECT kid, certificate_not_after,
		       (certificate_not_after - now()) < interval '90 days' AS urgent
		FROM core.signing_keys
		WHERE certificate_not_after IS NOT NULL
		  AND certificate_not_after < now() + interval '365 days'
		ORDER BY certificate_not_after`)
	if err != nil {
		return nil // column absent in an old schema
	}
	defer rows.Close()
	r.ran("SAML certificate expiry")

	for rows.Next() {
		var kid string
		var notAfter time.Time
		var urgent bool
		if err := rows.Scan(&kid, &notAfter, &urgent); err != nil {
			return err
		}
		days := int(time.Until(notAfter).Hours() / 24)

		switch {
		case days < 0:
			r.add(Critical, "SAML",
				fmt.Sprintf("the SAML certificate for key %s expired %d days ago",
					kid, -days),
				"Service providers that check expiry are already refusing assertions "+
					"signed with it. Issue a new key and coordinate the new certificate "+
					"with every service provider before switching.")
		case urgent:
			r.add(Warning, "SAML",
				fmt.Sprintf("the SAML certificate for key %s expires in %d days", kid, days),
				"Re-issuing changes the fingerprint, so every service provider "+
					"pinning it needs the new one first. Start that conversation now.")
		default:
			r.add(Info, "SAML",
				fmt.Sprintf("the SAML certificate for key %s expires in %d days", kid, days),
				"No action yet. Re-issuing has to be coordinated with each service "+
					"provider, so this is worth putting in a calendar rather than "+
					"discovering on the day.")
		}
	}
	return rows.Err()
}

func checkFederation(ctx context.Context, conn *pgx.Conn, r *Report) error {
	if _, err := conn.Exec(ctx, `SELECT 1 FROM core.identity_providers LIMIT 1`); err != nil {
		return nil
	}
	r.ran("external sign-in providers")

	var untrustedSignup int
	if err := conn.QueryRow(ctx, `
		SELECT count(*) FROM core.identity_providers
		WHERE enabled AND allow_signup AND kind = 'oidc' AND NOT trust_email_verification`).
		Scan(&untrustedSignup); err != nil {
		return err
	}
	if untrustedSignup > 0 {
		r.add(Info, "federation",
			fmt.Sprintf("%d generic OIDC provider(s) allow sign-up but their email "+
				"verification is not trusted", untrustedSignup),
			"sign-up through them will always refuse. Either turn off allow_signup, or "+
				"pass -trust-email-verification if you know that provider verifies addresses")
	}
	return nil
}

func checkOutbox(ctx context.Context, conn *pgx.Conn, r *Report) error {
	r.ran("delivery queue")

	var parked int
	if err := conn.QueryRow(ctx, `
		SELECT count(*) FROM core.outbox
		WHERE delivered_at IS NULL AND attempts >= 8`).Scan(&parked); err != nil {
		return err
	}
	if parked > 0 {
		r.add(Critical, "logout delivery",
			fmt.Sprintf("%d notice(s) have exhausted their retries and been parked", parked),
			"these are logouts and security events that never reached the relying "+
				"party. Those sessions may still be live at the application. Inspect "+
				"core.outbox last_error and fix the endpoint")
	}
	return nil
}

func checkPolicy(ctx context.Context, conn *pgx.Conn, r *Report) error {
	if _, err := conn.Exec(ctx, `SELECT 1 FROM core.access_policies LIMIT 1`); err != nil {
		return nil
	}
	r.ran("access policy")
	// The document is validated on load by the engine; the useful thing to
	// report here is simply whether one is in force, because "no policy" means
	// "everything is allowed" and that is worth stating out loud.
	var n int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM core.access_policies`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		r.add(Info, "policy", "no access policy is in force, so every client is open "+
			"to every user",
			"that may be correct. If not, write one and apply it with `signari policy apply`")
	}
	noGeo := os.Getenv("SIGNARI_GEOIP_DB") == "" && os.Getenv("SIGNARI_GEOIP_STATIC") == ""
	// The ASN source as the engine would build it, so a file that is named and
	// unreadable, or is not an ASN database, counts as no source.
	asn := risk.NewASNResolver()
	noASN := !risk.ASNConfigured(asn)
	// Nothing to place an address with, and a rule that asks where it is: from_countries
	// is not met by an address it cannot place, so everybody it covers is refused, and
	// not_from_countries refuses nobody. The same for networks and from_asns.
	rows, err := conn.Query(ctx, `SELECT o.slug, p.document FROM core.access_policies p
		JOIN core.organizations o ON o.id = p.org_id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var slug, doc string
		if err := rows.Scan(&slug, &doc); err != nil {
			return err
		}
		checkStoredYAML(r, "policy", slug, doc, "policy apply")
		if !noGeo && !noASN {
			continue
		}
		f, err := policy.ParseStored([]byte(doc))
		if err != nil {
			continue
		}
		if noGeo && f.UsesCountries() {
			r.add(Warning, "policy", fmt.Sprintf("%s's access policy asks where an address is, and no GeoIP "+
				"source is configured, so nothing can be placed", slug),
				"set SIGNARI_GEOIP_DB or SIGNARI_GEOIP_STATIC: until then from_countries refuses "+
					"everybody it covers and not_from_countries refuses nobody")
		}
		if noASN && f.UsesASNs() {
			why := risk.ExplainASN(asn)
			if why == "" {
				why = "set SIGNARI_GEOIP_ASN_DB or SIGNARI_GEOIP_ASN_STATIC: until then from_asns refuses " +
					"everybody it covers and not_from_asns refuses nobody"
			}
			r.add(Warning, "policy", fmt.Sprintf("%s's access policy asks which network an address is on, "+
				"and no ASN source can answer", slug), why)
		}
	}
	return rows.Err()
}

// Older versions stored entire YAML streams but used only the first
// document. Identify the affected setting without printing its contents.
func checkStoredYAML(r *Report, area, slug, doc, command string) {
	if yamlfile.HasTrailing([]byte(doc)) {
		r.add(Critical, area, fmt.Sprintf("%s has content after the first YAML document. Only the first document took effect", slug),
			"Review the extra content and submit one document with `signari "+command+"`.")
	}
}

// checkSignInFlows reports a stored flow the engine refuses to load.
//
// `signari flow apply` parses before it stores, so such a row was written
// before a rule existed or around the command. The engine then runs the last
// flow that loaded or the built-in one, which is not the journey the operator
// applied, and says so only in its log. Critical, because the difference is
// who gets asked for what on the way in: a flow that branched on a condition
// no journey evaluates (refused since 2.20) is the expected case.
func checkSignInFlows(ctx context.Context, conn interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}, r *Report) error {
	r.ran("sign-in flows")
	rows, err := conn.Query(ctx, `
		SELECT o.id::text, o.slug, f.document,
		       EXISTS (SELECT 1 FROM core.prompts p WHERE p.org_id = f.org_id AND p.enabled)
		  FROM core.sign_in_flows f
		JOIN core.organizations o ON o.id = f.org_id ORDER BY o.slug`)
	if err != nil {
		return fmt.Errorf("reading sign-in flows: %w", err)
	}
	type applied struct {
		orgID, slug string
		fl          *flow.Flow
	}
	var loaded []applied
	for rows.Next() {
		var orgID, slug, doc string
		var enabledPrompts bool
		if err := rows.Scan(&orgID, &slug, &doc, &enabledPrompts); err != nil {
			rows.Close()
			return err
		}
		checkStoredYAML(r, "flows", slug, doc, "flow apply")
		file, perr := flow.ParseStored([]byte(doc))
		if perr != nil {
			r.add(Critical, "flows", fmt.Sprintf("the sign-in flow applied to %s does not load, "+
				"so that organisation is running the last flow that did or the built-in one: %v",
				slug, perr),
				"fix the file and apply it again with `signari flow apply`, which refuses "+
					"exactly what the engine refuses")
			continue
		}
		// The engine selects the first matching designation. An absent
		// authentication flow uses the built-in prompt stage.
		if fl, ok := file.For(flow.Authentication); ok {
			loaded = append(loaded, applied{orgID, slug, fl})
			if enabledPrompts {
				if proof := fl.UnpromptedProof(); proof != "" {
					r.add(Warning, "flows", fmt.Sprintf("the sign-in flow %q in %s can reach a session by %s without answering an enabled prompt", fl.Name, slug, proof),
						"Review the routes in `signari flow paths`. To require a reply, add `{stage: prompt, when: prompts_pending}` before `session` and update the flow tests.")
				}
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	// A flow that loads and refuses a way in the organisation uses. A
	// sign-in's proving stage must be the proof presented, so a flow naming
	// only password, written when the walker passed every such stage, now
	// refuses everybody who signs in with a passkey or through a provider.
	for _, a := range loaded {
		// And a condition only a provider answers, with no provider to: it reads
		// false, which guards nothing and looks like a guard.
		if a.fl.AsksProvider() {
			var n int
			if err := conn.QueryRow(ctx, `SELECT count(*) FROM core.providers
				WHERE org_id = $1::uuid AND hook = 'flow_condition' AND enabled`, a.orgID).Scan(&n); err != nil {
				return err
			}
			if n == 0 {
				r.add(Warning, "flows", fmt.Sprintf("the sign-in flow %q applied to %s branches on a "+
					"condition only a flow_condition provider answers, and it has none, so it reads false",
					a.fl.Name, a.slug),
					"register one with `signari provider add -hook flow_condition`, or take the condition out")
			}
		}
		for _, use := range []struct {
			stage flow.StageName
			query string
			what  string
		}{
			{flow.StagePasskey, `SELECT count(DISTINCT w.user_id) FROM core.webauthn_credentials w
				JOIN core.users u ON u.id = w.user_id WHERE u.org_id = $1::uuid AND u.status = 'active'`,
				"people hold passkeys"},
			{flow.StageFederated, `SELECT count(*) FROM core.identity_providers
				WHERE org_id = $1::uuid AND enabled`, "upstream providers are enabled"},
		} {
			if a.fl.AdmitsProof(use.stage) {
				continue
			}
			var n int
			if err := conn.QueryRow(ctx, use.query, a.orgID).Scan(&n); err != nil {
				return err
			}
			if n > 0 {
				r.add(Warning, "flows", fmt.Sprintf("in %s %d %s, and the sign-in flow %q applied "+
					"to it refuses a %s sign-in", a.slug, n, use.what, a.fl.Name, use.stage),
					fmt.Sprintf("a sign-in's proving stage must be the proof presented; add "+
						"`{stage: %s, when: proved_by_%s}` to a one_of with the password, or "+
						"leave it out on purpose", use.stage, use.stage))
			}
		}
	}
	return nil
}

// checkClaimMapperScopes reports a claim mapper waiting for a scope no grant can
// carry: neither standard nor declared by its organisation. The Admin API
// refuses one since 2.33, but a mapper saved before that, with a typo in
// required_scope, still releases nothing to anybody and looks configured.
func checkClaimMapperScopes(ctx context.Context, conn interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, r *Report) error {
	r.ran("claim mapper scopes")
	rows, err := conn.Query(ctx, `
		SELECT o.slug, m.claim_name, m.required_scope
		FROM core.claim_mappers m
		JOIN core.organizations o ON o.id = m.org_id
		WHERE m.required_scope <> ''
		  AND m.required_scope <> ALL ($1::text[])
		  AND NOT EXISTS (SELECT 1 FROM core.scopes s
		                  WHERE s.org_id = m.org_id AND s.name = m.required_scope)
		ORDER BY o.slug, m.claim_name`, store.StandardScopes)
	if err != nil {
		return fmt.Errorf("reading claim mappers: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var slug, claim, scope string
		if err := rows.Scan(&slug, &claim, &scope); err != nil {
			return err
		}
		r.add(Warning, "claim mappers", fmt.Sprintf("organisation %s: the %s claim "+
			"waits for scope %q, which is neither standard nor declared, so it is "+
			"released to nobody", slug, claim, scope),
			"declare the scope, or replace the mapper with one naming the scope you meant")
	}
	return rows.Err()
}

// checkProviderSecrets reports an enabled extension provider called unsigned.
// Registration mints a signing secret since 2.04; one registered before that
// has none, and its service cannot tell this engine's calls from anybody's.
func checkProviderSecrets(ctx context.Context, conn interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, r *Report) error {
	r.ran("provider signing")
	rows, err := conn.Query(ctx, `
		SELECT o.slug, p.hook FROM core.providers p
		JOIN core.organizations o ON o.id = p.org_id
		WHERE p.enabled AND p.token_wrapped IS NULL
		ORDER BY o.slug, p.hook`)
	if err != nil {
		return fmt.Errorf("reading providers: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var slug, hook string
		if err := rows.Scan(&slug, &hook); err != nil {
			return err
		}
		r.add(Warning, "providers", fmt.Sprintf("organisation %s: the %s provider is "+
			"called without a Signari-Signature, so it cannot tell this engine's calls "+
			"from anybody else's", slug, hook),
			fmt.Sprintf("signari provider rotate -org <id> -hook %s, and give the service the secret", hook))
	}
	return rows.Err()
}

// checkAuthorizationModels reports a stored model that does not load: the engine
// evaluates the compiled copy, and nothing else would say that it cannot.
func checkAuthorizationModels(ctx context.Context, conn interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, r *Report) error {
	r.ran("authorization models")
	rows, err := conn.Query(ctx, `
		SELECT o.slug, m.compiled, m.source FROM core.authorization_models m
		JOIN core.organizations o ON o.id = m.org_id ORDER BY o.slug`)
	if err != nil {
		return fmt.Errorf("reading authorization models: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var slug, source string
		var compiled []byte
		if err := rows.Scan(&slug, &compiled, &source); err != nil {
			return err
		}
		checkStoredYAML(r, "authorization", slug, source, "authz set-model")
		var m authzen.Model
		if err := json.Unmarshal(compiled, &m); err != nil {
			r.add(Critical, "authorization", fmt.Sprintf("the authorization model of %s "+
				"does not load: %v", slug, err), "set it again with `signari authz set-model`")
		}
	}
	return rows.Err()
}

// checkGrantsToNoGroup names relations granted to a group that does not exist.
// Since migration 0179 a group's deletion takes its relations with it. Before,
// they stayed, and a group created later under the same name held every one.
// A grant made ahead of the sync that will create its group looks the same,
// so this reports rather than removes.
func checkGrantsToNoGroup(ctx context.Context, conn interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, r *Report) error {
	r.ran("grants to groups")
	rows, err := conn.Query(ctx, `
		SELECT o.slug, count(*), array_agg(DISTINCT r.subject_id ORDER BY r.subject_id)
		  FROM core.relations r JOIN core.organizations o ON o.id = r.org_id
		 WHERE r.subject_type = 'group'
		   AND NOT EXISTS (SELECT 1 FROM core.groups g WHERE g.org_id = r.org_id AND g.name = r.subject_id)
		 GROUP BY o.slug ORDER BY o.slug`)
	if err != nil {
		return fmt.Errorf("reading grants to groups: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var slug string
		var n int
		var names []string
		if err := rows.Scan(&slug, &n, &names); err != nil {
			return err
		}
		shown := names
		if len(shown) > 5 {
			shown = append(shown[:5:5], fmt.Sprintf("and %d more", len(names)-5))
		}
		r.add(Warning, "authorization", fmt.Sprintf("%d relation(s) in %s are granted to groups that "+
			"do not exist (%s): a group created under one of those names holds all of them",
			n, slug, strings.Join(shown, ", ")),
			"revoke each with `signari authz revoke`, unless it was granted ahead of the sync that creates the group")
	}
	return rows.Err()
}

func checkAdminTokens(ctx context.Context, conn *pgx.Conn, r *Report) error {
	if _, err := conn.Exec(ctx, `SELECT 1 FROM core.admin_tokens LIMIT 1`); err != nil {
		return nil // older schema
	}
	r.ran("admin API tokens")

	var live, expiringSoon, neverUsed int
	if err := conn.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE revoked_at IS NULL
		                          AND (expires_at IS NULL OR expires_at > now())),
		       count(*) FILTER (WHERE revoked_at IS NULL
		                          AND expires_at BETWEEN now() AND now() + interval '14 days'),
		       count(*) FILTER (WHERE revoked_at IS NULL AND last_used_at IS NULL
		                          AND created_at < now() - interval '30 days')
		FROM core.admin_tokens`).Scan(&live, &expiringSoon, &neverUsed); err != nil {
		return err
	}

	// An expiry that arrives unannounced takes the console down, and the symptom
	// -- every admin action returning 401 -- looks like a credential leak rather
	// than a calendar entry.
	if expiringSoon > 0 {
		r.add(Warning, "admin API",
			fmt.Sprintf("%d admin token(s) expire within 14 days", expiringSoon),
			"mint replacements and cut over before they lapse: `signari admin-token list` "+
				"shows the dates")
	}

	// Not an error, just unearned standing access. A credential nobody has used
	// in a month is one nobody will notice being used by somebody else.
	if neverUsed > 0 {
		r.add(Info, "admin API",
			fmt.Sprintf("%d admin token(s) created over 30 days ago have never been used",
				neverUsed),
			"revoke them: `signari admin-token revoke -token-id <id>`")
	}

	// The environment token grants everything, in every organisation, and cannot
	// be revoked without restarting every node. It is the right break-glass path
	// and the wrong day-to-day one.
	if os.Getenv("SIGNARI_ADMIN_TOKEN") != "" && live == 0 {
		r.add(Warning, "admin API",
			"the admin API is reachable only with SIGNARI_ADMIN_TOKEN and no scoped "+
				"tokens exist",
			"that credential grants every scope in every organisation and cannot be "+
				"revoked without restarting every node. Mint scoped ones with "+
				"`signari admin-token create` and keep the environment token for "+
				"break-glass")
	}
	return nil
}

// checkEmailFactor catches the combination that locks people out.
//
// Email codes with no way to send email is not a degraded configuration, it is
// an outage: the person is asked for a code that will never arrive, and unlike
// account recovery there is no alternative path in the middle of a sign-in.
func checkEmailFactor(ctx context.Context, conn *pgx.Conn, r *Report) error {
	if _, err := conn.Exec(ctx, `SELECT 1 FROM core.email_otp_credentials LIMIT 1`); err != nil {
		return nil // older schema
	}
	r.ran("email second factor")

	var enrolled int
	if err := conn.QueryRow(ctx,
		`SELECT count(*) FROM core.email_otp_credentials`).Scan(&enrolled); err != nil {
		return err
	}
	if enrolled > 0 && (os.Getenv("SIGNARI_SMTP_HOST") == "" || os.Getenv("SIGNARI_MAIL_FROM") == "") {
		r.add(Critical, "mail",
			fmt.Sprintf("%d user(s) use email as a second factor and no SMTP is configured",
				enrolled),
			"they cannot sign in: the code is written to the log instead of sent. "+
				"Set SIGNARI_SMTP_HOST and SIGNARI_MAIL_FROM")
	}
	return nil
}

// checkMTLS catches the configuration that refuses every mutual-TLS client.
//
// tls_client_auth needs an authority to verify against. Registered without one,
// the client is refused on every request -- correctly, and in a way that looks
// like the client's fault from every angle except this one.
func checkMTLS(ctx context.Context, conn *pgx.Conn, r *Report) error {
	if _, err := conn.Exec(ctx, `SELECT tls_subject_dn FROM core.clients LIMIT 1`); err != nil {
		return nil // older schema
	}
	r.ran("mutual-TLS clients")

	var pkiClients int
	if err := conn.QueryRow(ctx, `
		SELECT count(*) FROM core.clients
		WHERE tls_subject_dn IS NOT NULL OR tls_san_dns IS NOT NULL
		   OR tls_san_uri IS NOT NULL OR tls_san_ip IS NOT NULL
		   OR tls_san_email IS NOT NULL`).Scan(&pkiClients); err != nil {
		return err
	}
	if pkiClients > 0 && os.Getenv("SIGNARI_TLS_CLIENT_CA") == "" {
		r.add(Critical, "mutual-TLS",
			fmt.Sprintf("%d client(s) use tls_client_auth and SIGNARI_TLS_CLIENT_CA is not set",
				pkiClients),
			"there is no authority to verify their certificates against, so every "+
				"request from them is refused. Set it to the CA that issues those "+
				"certificates, or move them to self_signed_tls_client_auth")
	}
	return nil
}

// checkErasure reports how much of this deployment is protected by subject keys.
//
// # What this used to report, and what closed it
//
// The mechanism exists and works. `core.subject_keys` holds each subject's
// data-encryption key wrapped by a root key that is not in the database, with an
// `erased_at` column and a constraint that a shredded key has no DEK. The audit
// chain hashes ciphertext rather than plaintext precisely so it stays verifiable
// after a shred. `keys.EraseSubject` performs the destruction and is tested.
//
// For a long time NOTHING CALLED IT. There was no admin API, CLI or console path
// that erased a subject, so a deployment holding personal data had no way to
// destroy it on request -- a mechanism with no handle, in a schema that advertised
// the capability everywhere.
//
// That is closed. `signari erase subject` and `POST /admin/subjects/{id}/erase`
// both invoke it, each requiring the subject identifier to be repeated as the
// confirmation rather than a boolean, because which subject is the only mistake
// here that nobody can undo.
//
// The open question was never the mechanism but the SEMANTICS -- immediate,
// delay-and-notify like account recovery, or two-person -- and this check said so
// for good reason. The engine implements immediate and refuses to erase a still
// active account unless the caller says what should happen to it, which is a
// guard rather than a choice: an erased subject can never hold a key again, so an
// account left active afterwards fails permanently rather than working with less
// data.
//
// The check stays because the number is still worth knowing: it says how much of
// this deployment is protected by subject keys, and therefore how much a single
// erasure destroys. Info, always -- it reports scale, not a fault.
func checkErasure(ctx context.Context, conn *pgx.Conn, r *Report) error {
	r.ran("subject erasure")

	var subjects, erased int
	if err := conn.QueryRow(ctx, `
		SELECT count(*), count(*) FILTER (WHERE erased_at IS NOT NULL)
		FROM core.subject_keys`).Scan(&subjects, &erased); err != nil {
		// The table not existing is not a doctor failure; an older schema is a
		// migration problem and is reported by the migration check.
		return nil
	}
	reportErasure(r, subjects)
	return nil
}

// reportErasure is the judgement, separated from the query so it can be tested
// the way every other check in this package is.
func reportErasure(r *Report, subjects int) {
	if subjects == 0 {
		// Nothing is protected by a subject key yet, so nothing needs erasing.
		return
	}
	r.add(Info, "erasure",
		fmt.Sprintf("%d subject key(s) are stored; each one is what an erasure destroys",
			subjects),
		"Erasing one destroys the key its data is sealed with, permanently and "+
			"including in every backup taken beforehand. Run it with `signari "+
			"erase subject -subject-id <uuid> -confirm <uuid>` or POST to "+
			"/admin/subjects/{id}/erase; both require the identifier to be "+
			"repeated as the confirmation, because which subject is the only "+
			"mistake here that nobody can undo. See docs/erasure.md.")
}

// checkCredentialLifetimes reports the credential configurations that hold
// passive signing keys in the JWKS.
//
// # The trap this defused, and what it became
//
// `keys.MinPassiveBeforeRetire` is 24 hours, and its comment says the value
// "must exceed the longest lifetime of any token it signed". That was true when
// it was written: access and ID tokens live five minutes, logout tokens and
// security event tokens less, and refresh tokens are opaque -- looked up by
// hash, never signed.
//
// OID4VCI changed it. A verifiable credential is signed with the same
// `oidc`-purpose key, and its lifetime is an operator-configured interval on
// `core.credential_configurations` with **no ceiling**. A credential issued for
// ninety days, signed by a key retired twenty-four hours after demotion, would
// stop verifying with eighty-nine days left to run.
//
// When this check was written there was no retirement path at all, so the hazard
// was latent and aimed at whoever built one: they would reach for that constant,
// and the deployments where reaching for it is wrong are exactly the ones that
// cannot notice.
//
// **Retirement now exists, and it does not reach for the constant.**
// keys.RequiredPassiveDwell takes the maximum of the floor and the longest
// credential lifetime on the instance, so a key stays published for exactly as
// long as anything it signed can still be valid. The failure this check was
// written to prevent cannot now occur.
//
// So the finding changed meaning rather than going away. These configurations are
// the reason a passive key will sit in the JWKS for weeks or months, and an
// operator looking at a key that will not retire deserves to be told which
// configuration is holding it rather than left to work it out. That is an
// operational fact, reported at Info, not a warning about anything broken.
func checkCredentialLifetimes(ctx context.Context, conn *pgx.Conn, r *Report) error {
	r.ran("credential lifetime against key retention")

	// Probe for the table separately, so that every error after this point can
	// be treated as real. `Query` reports a missing relation through `rows.Err`
	// rather than at call time, and a check that cannot distinguish "old schema"
	// from "the database is broken" either breaks doctor on old schemas or goes
	// silent on real ones. `checkErasure` sidesteps this by using `QueryRow`;
	// this check needs many rows, so it asks first.
	var present *string
	if err := conn.QueryRow(ctx,
		`SELECT to_regclass('core.credential_configurations')::text`).Scan(&present); err != nil || present == nil {
		// An older schema is a migration matter, reported by the migration check.
		return nil
	}

	// DISTINCT because `config_id` is unique per organisation, not per
	// deployment: without it, ten tenants sharing one configuration name are
	// reported ten times as if they were ten separate problems. Longest first,
	// because the worst offender is the one worth reading.
	//
	// The boundary is deliberately exclusive, though the constant's own comment
	// -- "must exceed the longest lifetime of any token it signed" -- reads as
	// though it should be inclusive. The window starts at *demotion*, and
	// `Set.Active` hands out only active keys, so a demoted key never signs
	// again. A credential signed at time T by a key demoted at D >= T is
	// published until D+24h and expires at T+lifetime <= D+lifetime. It can
	// therefore outlive its key only when lifetime > 24h; at exactly 24h the key
	// is still published at every instant the credential is valid. Flagging that
	// case would be a false positive, and a diagnostic nobody believes is worse
	// than no diagnostic.
	//
	// `IS NOT NULL` is redundant against three-valued logic -- `NULL > interval`
	// is already not TRUE -- and kept because a credential with no expiry is the
	// one case where a reader would most want to know it was considered.
	rows, err := conn.Query(ctx, `
		SELECT DISTINCT config_id, lifetime
		FROM core.credential_configurations
		WHERE lifetime IS NOT NULL AND lifetime > $1::interval
		ORDER BY lifetime DESC, config_id`,
		keys.MinPassiveBeforeRetire.String())
	if err != nil {
		return err
	}
	defer rows.Close()

	var over []string
	for rows.Next() {
		var id string
		var life time.Duration
		if err := rows.Scan(&id, &life); err != nil {
			return err
		}
		over = append(over, fmt.Sprintf("%s (%s)", id, life.Round(time.Hour)))
	}
	if err := rows.Err(); err != nil {
		return err
	}
	reportCredentialLifetimes(r, over)
	return nil
}

// reportCredentialLifetimes is the judgement, separated from the query so it can
// be tested the way every other check in this package is.
func reportCredentialLifetimes(r *Report, over []string) {
	if len(over) == 0 {
		return
	}
	// A deployment with a hundred configurations must not turn one finding into
	// a wall of text -- but a truncated list that does not say it is truncated
	// reads as the whole answer. Name the count, show the longest few, and say
	// what was left out.
	const shown = 5
	listed, extra := over, 0
	if len(listed) > shown {
		listed, extra = listed[:shown], len(over)-shown
	}
	summary := fmt.Sprintf("%d credential configuration(s) outlive the %s key retention floor: %s",
		len(over), keys.MinPassiveBeforeRetire, strings.Join(listed, ", "))
	if extra > 0 {
		summary += fmt.Sprintf(", and %d more (longest first)", extra)
	}
	r.add(Info, "keys", summary,
		"These credentials are signed by the same key as access and ID tokens, so a "+
			"demoted key must stay in the JWKS until the longest of them expires. "+
			"Nothing is wrong: `signari keys retire` computes the dwell from these "+
			"lifetimes rather than from the 24h floor, so no credential can be left "+
			"unverifiable. This is why a passive key may remain published for weeks "+
			"or months -- run `signari keys retire -dry-run` to see the deadline and "+
			"which configuration set it.")
}

// checkSchemaPin reports whether this binary actually performs the drift check it
// is built to perform.
//
// # The failure this makes visible
//
// migrate.Verify compares the schema VERSION always, and the schema FINGERPRINT
// only when ExpectedFingerprint was pinned at build time. Unpinned, it returns
// before it ever reads the live schema -- so the check exists, is tested, and does
// nothing.
//
// That is invisible from outside. Nothing logs it, no endpoint reports it, and the
// engine starts normally either way; the only symptom is that a hand-patched
// database is accepted, which is the exact situation the fingerprint exists to
// catch and the one where nobody is watching. The variable's own comment has
// always said the zero value is "acceptable during early development, never in a
// release", and until now nothing checked.
//
// Warning rather than Critical: the version counter still gates every ordinary
// upgrade, and since 3.04 an unpinned binary compares the schema with its
// ledger (checkSchemaLedger). What is missing is refusing a hand change made
// together with a rewrite of the ledger row, which the database being checked
// cannot be trusted to say.
func checkSchemaPin(r *Report) {
	r.ran("schema fingerprint pinning")
	if migrate.ExpectedFingerprint != "" {
		return
	}
	r.add(Warning, "schema",
		"this binary has no pinned schema fingerprint, so it compares the schema only "+
			"with the ledger in the same database, and accepts a hand-patched database "+
			"whose ledger row was rewritten along with it",
		"Build with the fingerprint pinned: `scripts/build-release.sh`, or pass "+
			"--build-arg SIGNARI_SCHEMA_FINGERPRINT=\"$(scripts/schema-fingerprint.sh)\" "+
			"to docker build. The version counter and the ledger comparison gate an "+
			"unpinned binary either way.")
}

// checkTenantIsolation names every organisation-scoped table without row-level
// security, or with it and not forced on its owner. The views the
// console reads run as that owner, so a table that is not forced returns every
// organisation's rows to every console request.
func checkTenantIsolation(ctx context.Context, conn *pgx.Conn, r *Report) error {
	r.ran("tenant isolation")
	rows, err := conn.Query(ctx, `
		SELECT c.relname FROM pg_catalog.pg_class c
		JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'core' AND c.relkind IN ('r', 'p')
		  AND EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a
		              WHERE a.attrelid = c.oid AND a.attname = 'org_id' AND NOT a.attisdropped)
		  AND NOT (c.relrowsecurity AND c.relforcerowsecurity)
		ORDER BY 1`)
	if err != nil {
		return err
	}
	open, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	if len(open) > 0 {
		r.add(Critical, "tenancy",
			fmt.Sprintf("%d organisation-scoped table(s) without forced row-level security: %s",
				len(open), strings.Join(open, ", ")),
			"ALTER TABLE core.<table> ENABLE ROW LEVEL SECURITY, then FORCE ROW LEVEL SECURITY. "+
				"Until then the console's views return every organisation's rows from them.")
	}
	return nil
}

// checkJanitorBacklog reports work the janitor should have done and has not.
// It sweeps every minute; sessions past their end by more than an
// hour, or codes kept a day past their retention, mean no node has run it.
// Read from the database, because the janitor runs in `serve` and doctor is
// another process.
func checkJanitorBacklog(ctx context.Context, conn *pgx.Conn, r *Report) error {
	r.ran("janitor backlog")
	var sessions, codes int
	if err := conn.QueryRow(ctx, `
		SELECT (SELECT count(*) FROM core.sessions
		         WHERE revoked_at IS NULL AND not_after <= now() - interval '1 hour'),
		       (SELECT count(*) FROM core.authorization_codes
		         WHERE expires_at < now() - interval '2 days')`).Scan(&sessions, &codes); err != nil {
		return err
	}
	if sessions > 0 || codes > 0 {
		r.add(Warning, "janitor",
			fmt.Sprintf("%d session(s) ended more than an hour ago are still marked live, and %d "+
				"authorization code(s) are a day past their retention: the janitor has not run",
				sessions, codes),
			"It runs inside `serve`, every minute, on whichever node holds its lock. Check that a "+
				"node is serving; `signari janitor once` runs a pass by hand.")
	}
	return nil
}

// checkGrowth names the largest tables, so a table growing without
// bound is seen before the disk is full. The audit trail grows by design
// until it can be archived; the others should not.
func checkGrowth(ctx context.Context, conn *pgx.Conn, r *Report) error {
	r.ran("table growth")
	rows, err := conn.Query(ctx, `
		SELECT c.relname || ' ' || pg_catalog.pg_size_pretty(pg_catalog.pg_total_relation_size(c.oid))
		FROM pg_catalog.pg_class c
		JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'core' AND c.relkind = 'r'
		ORDER BY pg_catalog.pg_total_relation_size(c.oid) DESC LIMIT 3`)
	if err != nil {
		return err
	}
	largest, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	if len(largest) > 0 {
		r.add(Info, "database", "largest tables: "+strings.Join(largest, ", "), "")
	}
	return nil
}

// checkServerVersion says when PostgreSQL is a major this release was not
// tested on. One older than it runs on is refused by `verify` and
// `migrate` before this is reached.
func checkServerVersion(ctx context.Context, conn *pgx.Conn, r *Report) error {
	r.ran("PostgreSQL version")
	major, err := migrate.ServerMajor(ctx, conn)
	if err != nil {
		return err
	}
	if major < migrate.MinServerMajor {
		r.add(Critical, "database", fmt.Sprintf("PostgreSQL %d is older than %d, the oldest this "+
			"release runs on", major, migrate.MinServerMajor), "Upgrade the database first.")
	} else if !migrate.Tested(major) {
		r.add(Warning, "database", fmt.Sprintf("PostgreSQL %d is not one this release was tested "+
			"on (%v)", major, migrate.TestedServerMajors),
			"It is new enough to run; run the release's own checks against a copy before "+
				"relying on it.")
	}
	return nil
}

// Role is a database role, and whether serving as it gives the engine powers
// it never needs.
//
// Not row-level security: signari_engine reads every organisation by design.
// core.is_engine() is session_user = 'signari_engine', and every
// organisation's policy lets it through (migration 0018). What the engine
// never needs is a superuser's reach beyond its own tables: running programs
// and reading files on the database server (COPY ... PROGRAM,
// pg_read_server_files), changing the server's configuration (ALTER SYSTEM),
// and every database on the cluster, the console's admin schema among them.
// Nor BYPASSRLS, which passes every row-level policy on every table the role
// may read, not only the organisation policies the engine is exempt from.
// Signed in as either, or able to become one with SET ROLE, a compromised
// engine or one SQL injection holds all of it.
type Role struct {
	Name             string
	Super, BypassRLS bool
	// Reaches is a superuser or BYPASSRLS role this one may SET ROLE to, and
	// ReachesSuper says it is a superuser: a session one statement away from
	// such a role is as good as one.
	Reaches      string
	ReachesSuper bool
}

// Privileged says whether serving as this role gives the engine more than it
// needs: it is a superuser, has BYPASSRLS, or may SET ROLE to one that is.
func (r Role) Privileged() bool { return r.Super || r.BypassRLS || r.Reaches != "" }

// Kind says what the role is, for a message.
func (r Role) Kind() string {
	switch {
	case r.Super:
		return "a superuser"
	case r.BypassRLS:
		return "a role with BYPASSRLS"
	case r.ReachesSuper:
		return "a role that may SET ROLE to " + r.Reaches + ", a superuser"
	}
	return "a role that may SET ROLE to " + r.Reaches + ", which has BYPASSRLS"
}

// ConnectionRoles are the role conn signed in as and the one it acts as,
// which differ under SET ROLE or a role= option, with the superuser or
// BYPASSRLS role the session may SET ROLE to, if any: PostgreSQL checks SET
// ROLE against the session's role, by the SET option of its memberships
// (pg_has_role's 'SET', PostgreSQL 16). `serve` refuses to start, and this
// package reports, on the same answer.
func ConnectionRoles(ctx context.Context, conn *pgx.Conn) (session, current Role, err error) {
	var reaches *string
	var reachesSuper *bool
	err = conn.QueryRow(ctx, `
		SELECT s.rolname, s.rolsuper, s.rolbypassrls, c.rolname, c.rolsuper, c.rolbypassrls, t.rolname, t.rolsuper
		  FROM pg_catalog.pg_roles s CROSS JOIN pg_catalog.pg_roles c
		  LEFT JOIN LATERAL (
		        SELECT r.rolname, r.rolsuper FROM pg_catalog.pg_roles r
		         WHERE (r.rolsuper OR r.rolbypassrls) AND r.oid <> s.oid
		           AND pg_catalog.pg_has_role(s.oid, r.oid, 'SET')
		         ORDER BY r.rolsuper DESC, r.rolname LIMIT 1) t ON true
		 WHERE s.rolname = session_user AND c.rolname = current_user`).
		Scan(&session.Name, &session.Super, &session.BypassRLS, &current.Name, &current.Super, &current.BypassRLS,
			&reaches, &reachesSuper)
	if reaches != nil {
		session.Reaches, session.ReachesSuper = *reaches, reachesSuper != nil && *reachesSuper
	}
	return
}

// PrivilegedRole is the first of the two that is privileged, the one signed
// in as before the one acted as: signed in as a superuser, a RESET ROLE is one
// statement away whatever it acts as.
func PrivilegedRole(session, current Role) (Role, bool) {
	for _, r := range []Role{session, current} {
		if r.Privileged() {
			return r, true
		}
	}
	return Role{}, false
}

// checkServingRole says when the role this connection signs in as, or acts
// as, or may become, is privileged. It is the role `serve` signs in as, from
// the same SIGNARI_DSN, and serve refuses it unless told by name. Every
// documented way to start Signari served as a superuser until November 2026.
func checkServingRole(ctx context.Context, conn *pgx.Conn, r *Report) error {
	r.ran("database role")
	session, current, err := ConnectionRoles(ctx, conn)
	if err != nil {
		return err
	}
	reportServingRole(r, session, current)
	return nil
}

// reportServingRole is checkServingRole's finding.
func reportServingRole(r *Report, session, current Role) {
	role, privileged := PrivilegedRole(session, current)
	if !privileged {
		return
	}
	r.add(Critical, "database", fmt.Sprintf("the database connection signs in as, acts as or may become %s, %s: "+
		"a compromised engine or one SQL injection would hold powers the engine never needs, such as running "+
		"programs and reading files on the database server, changing its configuration, and reaching every "+
		"database on the cluster, and serve refuses to start on it", role.Name, role.Kind()),
		"Serve as signari_engine. `signari setup` gives it a password and writes SIGNARI_DSN for it; or "+
			"ALTER ROLE signari_engine PASSWORD '...' and point SIGNARI_DSN at that role (docs/upgrading.md). "+
			"Keep the superuser for `signari migrate bootstrap` alone, and grant signari_engine no role "+
			"it could SET ROLE to.")
}

// checkAuditChain says whether the audit trail verifies, judged as an export
// judges it. Nothing reported a broken chain until somebody exported
// the trail, which is when it is already needed as evidence.
func checkAuditChain(ctx context.Context, conn *pgx.Conn, r *Report) error {
	r.ran("audit chain")
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	s, err := audit.JudgeChain(ctx, tx)
	if err != nil {
		return err
	}
	switch {
	case s.HeadFailure != "":
		r.add(Critical, "audit",
			fmt.Sprintf("the audit chain's hashes agree with each other but not with the signed head "+
				"at entry %d: %s", s.BrokenAt, s.HeadFailure),
			"The trail was rewritten and its hashes recomputed after that head was signed. Hold it "+
				"against a head kept outside the database too: `signari audit verify -head @<file>`.")
	case !s.Verified:
		r.add(Critical, "audit",
			fmt.Sprintf("the audit chain is broken at entry %d: a row was altered or removed, "+
				"and no checkpoint covers it", s.BrokenAt),
			"Do not declare a checkpoint to make this go away. Find what changed the row "+
				"first: `signari audit verify` names the entry, and the entries around it "+
				"say when.")
	case s.Checkpoint != nil:
		r.add(Info, "audit",
			fmt.Sprintf("the audit chain verifies over %d entries since the checkpoint declared on %s; "+
				"the %d before it are not asserted", s.Checked, s.Checkpoint.At.Format("2006-01-02"),
				s.Checkpoint.SkippedEntries), "")
	}

	// Heads that stopped appearing. Removing every head and recomputing
	// the chain leaves nothing to compare in the database; it leaves this.
	interval, err := audit.HeadInterval(os.Getenv)
	if err != nil {
		r.add(Warning, "audit", err.Error(), "serve refuses to start on it too.")
		return nil
	}
	age, since, ok, err := audit.HeadAge(ctx, tx, time.Now())
	if err != nil {
		return err
	}
	switch {
	case since > 0 && !ok:
		r.add(Warning, "audit",
			fmt.Sprintf("no signed audit head exists, and the trail holds %d entries", since),
			"serve's janitor signs one within a minute of starting, then every "+
				"SIGNARI_AUDIT_HEAD_INTERVAL. If serve is running, its log says why signing failed; "+
				"if every head was removed, compare with one kept outside the database.")
	case since > 0 && age > 2*interval:
		r.add(Warning, "audit",
			fmt.Sprintf("the newest signed audit head is %s old, with %d entries written since",
				age.Round(time.Minute), since),
			"Heads are signed every SIGNARI_AUDIT_HEAD_INTERVAL by the node running the janitor; "+
				"its log says why signing stopped.")
	}
	return nil
}

// checkQueryExecMode refuses the two query modes the engine does not work in.
// They are the ones pgx's own documentation suggests for a proxy such
// as PgBouncer, and they send parameters without the types the server
// expects: run with either, the test suites fail on JSON written as bytes
// ("invalid input syntax for type json") and on an empty identifier sent for
// a uuid. The describe modes send typed parameters and pass.
func checkQueryExecMode(conn *pgx.Conn, r *Report) {
	r.ran("query mode")
	switch mode := conn.Config().DefaultQueryExecMode; mode {
	case pgx.QueryExecModeExec, pgx.QueryExecModeSimpleProtocol:
		r.add(Critical, "database",
			fmt.Sprintf("SIGNARI_DSN sets default_query_exec_mode=%s, in which the engine's queries "+
				"fail: JSON it writes is refused as invalid and identifiers it sends empty are "+
				"refused as uuids", mode),
			"Behind a transaction-mode pooler use default_query_exec_mode=cache_describe, and "+
				"connected directly leave it unset. See docs/connection-pooling.md.")
	}
}

// checkSchemaLedger compares the live schema, tenant boundary included, with
// the fingerprint the ledger recorded when the latest migration was applied.
// A difference means something changed the schema by hand since, and `serve`
// refuses to start on it; doctor says so before a restart finds out.
func checkSchemaLedger(ctx context.Context, conn *pgx.Conn, r *Report) error {
	r.ran("schema against its ledger")
	c, err := migrate.CompareLedger(ctx, conn)
	if err != nil {
		return err
	}
	switch {
	case c.Drifted():
		r.add(Critical, "schema",
			fmt.Sprintf("the live schema (%.12s) is not what migration %d recorded (%.12s): "+
				"a table, policy, view, grant, function or trigger has been changed by hand "+
				"since, and `serve` refuses to start on it", c.Live, c.Version, c.Recorded),
			"Find the change by comparing `pg_dump --schema-only` of this database with one "+
				"of a database freshly migrated to the same version, and undo it. Changing the "+
				"ledger row to match instead would make the drift the new normal.")
	case !c.Comparable:
		r.add(Warning, "schema",
			"the schema cannot be compared with its ledger: "+c.Reason,
			"Run `signari migrate up` if a migration is pending. After a PostgreSQL "+
				"upgrade there is nothing to do: the next migration records a fingerprint "+
				"that can be compared.")
	}
	return nil
}

// checkTheme reports whether an operator's page overrides are actually in force.
//
// # The failure this makes visible
//
// A theme whose page fails validation is refused and the built-in is served in
// its place. That is the right behaviour for a running server -- the alternative
// is a mistyped filename locking every user out of every application -- but it
// means the symptom of a broken theme is a page that looks *normal*. An operator
// who wrote a theme, deployed it, and sees the stock sign-in form has no way to
// tell "the theme was refused" from "I set the wrong directory" or "I edited the
// wrong file", and the warning that would have said so scrolled past at startup.
//
// So this reports both halves: what was refused, and -- when nothing is
// configured at all -- that nothing is.
//
// Warning rather than Critical for a refusal: the deployment is serving correct,
// working pages. What it is not doing is what the operator asked for.
func checkTheme(r *Report) {
	r.ran("page theme")

	dir := os.Getenv("SIGNARI_THEME_DIR")
	if dir == "" {
		// Not a finding. Most deployments never theme anything, and reporting the
		// absence of an optional feature on every run is how a report stops being
		// read.
		return
	}

	set, problems, err := pages.Load(dir)
	if err != nil {
		r.add(Critical, "theme",
			"SIGNARI_THEME_DIR is set to "+dir+" and cannot be read: "+err.Error(),
			"Point it at a readable directory, or unset it to serve the built-in "+
				"pages. Every sign-in page is currently coming from the binary.")
		return
	}
	for _, p := range problems {
		// The error from Load already names the file, says the built-in is being
		// used, and gives the reason. Restating any of that here produces a finding
		// that says the same thing twice before it says anything.
		r.add(Warning, "theme", p.Error(),
			"Run `signari theme check -theme-dir "+dir+"` to see it in isolation. "+
				"The page a user sees is correct and working -- it is simply not "+
				"yours, and nothing on the page says so.")
	}
	if set == nil {
		return
	}
	var overridden int
	for _, n := range set.Names() {
		if set.Origin(n) != "built-in" {
			overridden++
		}
	}
	if overridden == 0 && len(problems) == 0 && !hasLocaleOverrides(dir) {
		r.add(Warning, "theme",
			"SIGNARI_THEME_DIR is set to "+dir+" but no page there overrides "+
				"anything, so every page is the built-in one",
			"Check the filenames: a page is overridden by a file named exactly "+
				"after it, such as `login.html` or `layout.html`. "+
				"`signari theme list` prints every name and where it is coming from.")
	}

	checkLanguages(r, set.Bundle())
}

// hasLocaleOverrides reports whether a theme directory carries a catalogue.
//
// A directory holding only locales/ is a complete and normal theme -- rewording
// without forking a page is the cheapest thing an operator can do -- so it must
// not be reported as one that overrides nothing.
func hasLocaleOverrides(dir string) bool {
	entries, err := os.ReadDir(filepath.Join(dir, "locales"))
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			return true
		}
	}
	return false
}

// checkLanguages reports catalogues that are loaded but incomplete.
//
// A half-translated language is the finding worth making, because it is the one
// that looks fine from here: the page renders, the fallback fills the gaps in
// English, and the only person who sees the result is somebody signing in who
// now has a page half in their language and half in another. On a screen asking
// for a password, that reads as a tampered-with site.
func checkLanguages(r *Report, b *i18n.Bundle) {
	if b == nil {
		return
	}
	for _, lang := range b.Languages() {
		if lang == i18n.Default {
			continue
		}
		missing := b.Missing(lang)
		if len(missing) == 0 {
			continue
		}
		shown := missing[0]
		if len(missing) > 1 {
			shown = fmt.Sprintf("%s and %d more", shown, len(missing)-1)
		}
		r.add(Warning, "theme",
			fmt.Sprintf("the %s pages are missing %d message(s) -- %s -- and "+
				"fall back to English", lang, len(missing), shown),
			"Run `signari i18n status` for the full list. Until they are "+
				"translated, anybody whose browser asks for "+lang+" gets a "+
				"sign-in page in two languages at once.")
	}
}
