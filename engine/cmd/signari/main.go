// Command signari is the engine's operator CLI.
//
//	signari migrate bootstrap   roles, schemas, grants  (requires superuser)
//	signari migrate up          tables, policies, views (runs as signari_engine)
//	signari migrate status      what the database is at, and what this binary expects
//	signari verify              the startup gate, runnable on its own
package main

import (
	"context"
	"crypto/fips140"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"signari.dev/engine/internal/clientip"
	"signari.dev/engine/internal/clients"
	"signari.dev/engine/internal/config"
	"signari.dev/engine/internal/kerberos"
	"signari.dev/engine/internal/logouttest"
	"signari.dev/engine/internal/oauth"
	"signari.dev/engine/internal/oid4vci"
	"signari.dev/engine/internal/outpost"
	"signari.dev/engine/internal/prompts"
	"signari.dev/engine/internal/provision"
	"signari.dev/engine/internal/yamlfile"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"signari.dev/engine/internal/adminapi"
	"signari.dev/engine/internal/audit"
	"signari.dev/engine/internal/auditsink"
	"signari.dev/engine/internal/authzen"
	"signari.dev/engine/internal/brand"
	"signari.dev/engine/internal/directory"
	"signari.dev/engine/internal/doctor"
	"signari.dev/engine/internal/duo"
	"signari.dev/engine/internal/ech"
	"signari.dev/engine/internal/federation"
	"signari.dev/engine/internal/fidomds"
	"signari.dev/engine/internal/flow"
	"signari.dev/engine/internal/httpapi"
	"signari.dev/engine/internal/importer"
	"signari.dev/engine/internal/janitor"
	"signari.dev/engine/internal/keys"
	"signari.dev/engine/internal/ldapd"
	"signari.dev/engine/internal/logging"
	"signari.dev/engine/internal/mail"
	"signari.dev/engine/internal/metrics"
	"signari.dev/engine/internal/mfa"
	"signari.dev/engine/internal/migrate"
	"signari.dev/engine/internal/oidc"
	"signari.dev/engine/internal/oidfed"
	"signari.dev/engine/internal/outbox"
	"signari.dev/engine/internal/passwords"
	"signari.dev/engine/internal/policy"
	"signari.dev/engine/internal/posture"
	"signari.dev/engine/internal/provider"
	"signari.dev/engine/internal/proxycheck"
	"signari.dev/engine/internal/proxyproto"
	"signari.dev/engine/internal/radius"
	"signari.dev/engine/internal/safedial"
	"signari.dev/engine/internal/saml"
	"signari.dev/engine/internal/scim"
	"signari.dev/engine/internal/sms"
	"signari.dev/engine/internal/ssf"
	"signari.dev/engine/internal/store"
	"signari.dev/engine/internal/tokens"
	"signari.dev/engine/internal/tracing"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "signari: %v\n", err)
		os.Exit(exitCode(err))
	}
}

// twoWordCommands are the groups whose first word is followed by a verb.
//
// A set rather than a chain of comparisons. As a chain it was a list every new
// command group had to be added to, and forgetting -- which happened with
// `scim-source` -- makes the command print the usage text instead of running,
// with no hint that the dispatch is what is wrong.
var twoWordCommands = map[string]bool{
	"migrate": true, "instance": true, "user": true, "client": true, "duo": true,
	"janitor": true, "keys": true, "import": true, "proxy": true, "client-metadata": true,
	"saml": true, "idp": true, "scim": true, "scim-source": true, "brand": true, "message": true,
	"group": true, "policy": true, "admin-token": true, "radius": true,
	"invite": true, "signup": true, "outpost": true, "provision": true,
	"provider": true, "migration-source": true, "restore": true, "external-factor": true,
	"erase":    true,
	"prompt":   true,
	"attester": true,
	"flow":     true,
	"kerberos": true,
	"ssf":      true, "registration": true, "export": true, "dir": true, "audit": true, "rac": true,
	"events":     true,
	"authz":      true,
	"federation": true,
	"trust-mark": true,
	"uma":        true,
	"theme":      true,
	"i18n":       true,
	"credential": true,
	"rar":        true,
	"webauthn":   true,
	"resource":   true,
	"passwords":  true,
	"role":       true,
	"ech":        true,
}

func usage() error {
	fmt.Fprint(os.Stderr, usageText)
	return usageError{fmt.Errorf("no command given")}
}

// usageText is what `signari` and `signari help` print, and where `signari
// help <command>` finds the command's one-line description.
const usageText = `usage: signari <command> [flags]

first run:
  setup                take a machine with PostgreSQL to a deployment a person can sign in to
  uninstall            remove what the installer and setup made here; the root key and database on request
  healthcheck          exit 0 when the engine on this machine answers /readyz with 200, for a container

schema:
  migrate bootstrap    apply 0001 (roles, schemas, grants) -- needs a superuser DSN
  migrate up           apply 0002+ (tables, policies, views) as signari_engine
  migrate all          bootstrap then up, in one invocation (for containers)
  bootstrap            a first run: instance, keys, organisation and a link for its first person
  migrate status       applied version, pending migrations, live fingerprint, ledger
  migrate fingerprint  print only the schema fingerprint, for pinning a build
  verify               run the startup schema gate and exit

running it:
  serve                serve the OIDC endpoints, and with -admin-addr the Admin API
  doctor               inspect this deployment and report what is wrong with it
  version              the release, commit, toolchain, schema and its pin
  janitor once         run one maintenance pass (serve runs this continuously)
  plan                 diff a configuration file against the deployment; exits 3 on drift
  apply                make the deployment match a configuration file
  help                 every command, the commands of a group, or one command and its flags
  completion           a completion script for bash or zsh
  api                  send one request to the Admin API: signari api GET /admin/me
  passwords calibrate  time Argon2id on this host against a target duration
  ech new              an Encrypted Client Hello key for the listener, and its DNS record

instances and organisations:
  instance create             create an instance and its first signing keys
  instance add-alias          claim a legacy issuer while relying parties move across
  instance retire-alias       stop accepting an alias, now or at a time
  instance aliases            the instance's aliases and how many clients each pins
  instance webauthn           set the passkey Relying Party ID and name
  instance related-origins    further origins a passkey under the RP ID may be used from
  instance org-status         suspend an organisation, or reactivate it
  instance org-delete         delete a suspended organisation, in two steps
  instance org-budgets        show or set an organisation's token and sign-in budgets
  instance session-lifetime   how long sessions last, idle and offline
  instance session-limit      how many sessions one person may hold at once
  instance remember-device    offer "remember this device" after a second factor
  instance new-device-notice  whether a sign-in from a new device is mailed to the person
  instance reauth-window      how recent a sign-in must be to change the account
  instance password-binds     whether a password-only bind may sign in somebody needing MFA
  instance login-throttle     the sign-in delay: free attempts and the longest wait
  instance mail-sender        the address an organisation's mail comes from, and its DNS checked
  instance sms-numbers        keep each SMS number, or only a keyed hash of it
  instance totp-policy        the algorithm, digits and period new authenticators use

people:
  user create          create a user with a password
  user approve         let a self-sign-up waiting for approval sign in
  user unlock          clear the wrong guesses charged to a person
  user locale          the language a person's notices and pages are written in
  user remove-factor   remove a sign-in method from a person
  user passkey-link    email a person a link that registers one passkey
  user assign-otp      give a person a hardware token from its seed file
  erase subject        destroy a subject key, making their data unreadable forever
  export subject       write everything kept about one person as JSON
  restore finalize     end what a restored backup brought back, before serving it
  invite create        make an invitation link, or mail it
  invite list          the organisation's invitations and their state
  invite revoke        close an open invitation at once
  signup enable        open self-sign-up, by email domain
  signup disable       close self-sign-up
  signup show          the organisation's self-sign-up rule
  group create         create a group
  group list           show groups and their sizes
  group member         add or remove a member (-remove)
  group nest           put a group inside another, so its members are in that one too (-remove)
  group release        let a client see group membership
  group impersonation  grant or revoke a group's ability to act as another user
  role grant           give a person or an application an administrative role in one organisation
  role list            who holds which role in an organisation
  role revoke          take a role away; the holder's next request is refused
  admin-token create   mint a scoped, revocable admin API token
  admin-token list     show admin tokens, their scopes and when each was last used
  admin-token revoke   revoke one immediately, with no restart
  webauthn policy      which authenticators an organisation accepts, and what to ask of them
  webauthn show        the organisation's passkey policy
  duo set              configure the organisation's Duo application
  duo show             the organisation's Duo application
  duo enroll           give a person the Duo username they sign in with there

clients:
  client create                    register an OAuth client
  client set-keys                  switch a client to private_key_jwt with its public JWKS
  client set-encryption            encrypt an ID token, userinfo or a response to the client's key
  client set-tls                   authenticate a client by TLS certificate (RFC 8705)
  client set-dpop                  require a DPoP proof on every token request
  client set-pkce                  whether its authorization requests must carry PKCE
  client set-par                   refuse an authorization request not pushed first
  client set-signed-requests       refuse an authorization request that is not signed
  client set-state                 refuse an authorization request with no state
  client set-id-token-claims       whether the claims its scopes release are in its ID tokens too
  client set-logout                post-logout redirects and front- and back-channel logout
  client set-lifetimes             token lifetimes, and how long consent lasts
  client name                      the client's name in another language (-locale), or not (-remove)
  client set-alg                   what signs the client's ID and access tokens and responses
  client set-issuer-alias          mint the client's tokens under a legacy issuer
  client set-admin-api             let the client obtain tokens for the Admin API
  client set-first-party           skip the consent screen for a client that is yours
  client set-roles-claim           the claim a client's tokens carry a person's roles in it under
  client set-login-ui              the page of its own a client signs people in on, over JSON
  client set-token-format          a client's access tokens as JWTs, or opaque handles to introspect
  client set-subject-type          name people to a client by their id, or by one only its sector knows
  client set-profile               hold a client to the FAPI 2.0 Security Profile
  client set-acr                   the assurance every sign-in to the client must reach
  client set-grants                set which grant types a client may use
  client set-exchange              grant RFC 8693 token exchange, for itself and audiences
  client set-exchange-containment  exchange only tokens the client holds or is the audience of
  client id-jag-allow              let a client have an ID-JAG for another authorization server
  client id-jag-audiences          the authorization servers a client may have one for
  client id-jag-forget             stop issuing them for one
  client set-hybrid                permit hybrid response types
  client set-claims-redirects      where UMA claims gathering may return a requesting party
  client set-ciba                  the CIBA delivery mode: poll, ping or push
  client set-assertion-issuers     which issuers' assertions a client may exchange
  registration enable              turn on dynamic client registration (RFC 7591)
  registration token               mint an initial access token for registration
  registration revoke              stop a registration token before it is spent
  rar register                     register an RFC 9396 authorization details type
  rar allow                        let a client request a registered type
  rar list                         show registered types and which clients may use them
  resource add                     a resource the organisation's tokens may be audienced to
  resource list                    the organisation's RFC 8707 resources
  resource remove                  stop issuing tokens for a resource

verifiable credentials:
  credential define        define a credential this issuer can mint (SD-JWT VC)
  credential list          show the credential configurations this issuer publishes
  credential requests      what wallets have asked for and is waiting on a decision
  credential decide        approve or deny a waiting request
  credential offer         mint an OID4VCI Credential Offer a wallet can redeem
  credential trust-root    trust a CA for x5c key proofs
  credential untrust-root  stop trusting a CA for x5c key proofs
  credential roots         the CAs x5c key proofs may verify to
  credential encryption-key  make a new key for wallets to encrypt to
  credential encryption-policy  show or set the issuer's wallet encryption requirements
  credential issued        what has been issued and can be revoked
  credential revoke        take back one credential, or all a person holds
  attester add           trust a Client Attester's public keys
  attester list            the trusted Client Attesters
  external-factor add      register a service an external_factor stage may ask
  external-factor list     the registered services
  external-factor remove   forget one, refused while the sign-in flow names it

keys and audit:
  keys list         show signing keys, their state and when each may advance
  keys rotate       advance the rotation one safe step (run it again later)
  keys retire       remove passive keys nothing can still be verifying against
  keys rewrap-root  re-seal every stored secret under a new root key
  audit verify      say whether the audit chain verifies, or an archive file does
  audit checkpoint  anchor the audit chain, signed by whoever runs it
  audit archive     move entries before a date into a file that verifies alone
  export audit      write the audit trail as CSV, with its chain verified
  export org        write an organisation's configuration as the file plan and apply read

federation in:
  idp add                   register an external sign-in provider (Google, GitHub, ...)
  idp list                  show external sign-in providers
  idp check                 probe a provider's discovery document and keys
  idp refresh-saml          read a SAML upstream's metadata again
  idp saml-key              make, retire or list this deployment's keys toward a SAML upstream
  idp saml-use              say whether a SAML upstream gets signed requests and must encrypt
  idp disable               take an upstream provider out of service
  idp enable                put an upstream provider back in service
  idp assertions            allow or refuse RFC 7523 assertions from a provider
  idp add-issuer            register a key-publishing issuer for the jwt-bearer grant
  idp vp-issuer             say whose credentials a wallet sign-in believes, with their keys
  idp vp-cross-device       let a wallet sign-in's wallet be on another device, confirmed by email
  idp vp-dc-api             let a wallet sign-in ask through the browser's Digital Credentials API
  idp vp-iaca               replace the IACA certificates an mdoc wallet sign-in believes
  idp link                  make an upstream subject act as a person
  idp unlink                detach an upstream subject from its person
  idp links                 a provider's subjects and the people they act as
  idp trust-mfa             which upstream amr and acr values count as multi-factor
  idp store-tokens          keep what a provider hands over, for applications to call it
  idp domains               the address domains a provider signs in
  idp logout                sign out at the provider too, at its end_session_endpoint
  idp forward               what a sign-in here passes on to the provider
  idp group-map             say a provider's group grants a local one
  idp group-claim           which claim a provider's groups arrive in
  idp auth                  how this engine proves itself at a provider's token endpoint
  idp verified-email        whether to believe a provider's email_verified, and require it
  idp attribute-map         route a provider's claim into a local attribute
  idp apple-secret          mint the client secret Apple requires
  saml add-sp               register a SAML service provider
  saml refresh-sp           read a service provider's metadata again
  saml list                 show registered SAML service providers
  saml signing              what a service provider is sent signed, and how long it lasts
  saml nameid               take a service provider's NameID from an attribute
  saml idp-initiated        let a sign-in to a service provider start from the portal
  saml soap-logout          tell a service provider of a logout with no browser
  saml wsfed-token          which SAML a WS-Federation application's token is in
  saml org-endpoint         have a service provider answer at its organisation's endpoints
  saml attribute-release    which local attribute a SAML attribute carries
  saml group-release        which groups a service provider is told of
  scim-source add           register an inbound SCIM source and mint its token
  scim-source list          the inbound SCIM sources
  scim-source disable       refuse an inbound source's token
  scim-source enable        accept an inbound source's token again
  dir add                   register an LDAP, Entra ID or Google Workspace directory
  dir list                  each directory source and what its last sync did
  dir set                   a source's state, missing-people rule and deactivation ceiling
  dir group-map             which local group a directory group grants
  dir sync                  reconcile users from a directory (preview unless -apply)
  dir test                  read a directory as a sync would and say where it stopped
  kerberos check            will this keytab work (no database needed)
  kerberos principals       the principals a realm holds
  kerberos sync             import a realm's principals as people
  kerberos add-realm        give an organisation a realm and its keytab, by host
  kerberos list-realms      show an organisation's realms
  kerberos remove-realm     forget a realm and its keytab
  import keycloak           import users, groups and clients from a Keycloak realm export
  import authentik          import users, groups and providers from an authentik dumpdata export
  import zitadel            import an organisation's users and roles from a Zitadel export
  import auth0              import people from an Auth0 bulk user export (JSON)
  import okta               import people from what Okta's users API lists
  import entra              import people from Entra ID's user download (CSV) or Graph's JSON
  import shadow             an account for each /etc/shadow entry with a password
  import pskc               give the tokens in a vendor's PSKC file to their holders
  migration-source add      where pending people's passwords are verified at first sign-in
  migration-source enable   start sending pending passwords to the source
  migration-source disable  stop sending pending passwords to the source
  migration-source show     the source, and how the cutover is going
  migration-source remove   delete the migration source
  migration-source test     ask the source about one account, naming the step that failed

federation out:
  scim add                register a SCIM provisioning target
  scim list               show provisioning targets
  scim sync               converge targets on this directory (preview unless -apply)
  scim verify             read each target back and report anyone still active
  scim authorize          sign in at a target that takes the authorization code grant
  scim enable             put a target back in service
  scim disable            take a target out of service, keeping its links
  scim scope              limit a target to the members of these groups
  scim provision-group    create a group at a target and own it there
  scim deprovision-group  delete a group this deployment made at a target
  provision add           register a native provisioning target
  ssf add-stream          register a Shared Signals receiver for CAEP events
  ssf list                show Shared Signals receivers
  ssf set-status          enable, pause or disable a receiver's stream
  ssf add-source          accept Shared Signals from a transmitter
  ssf poll-source         pull a transmitter's events (RFC 8936) rather than wait for them
  ssf received            what transmitters sent, most recent first
  events subscribe        subscribe a URL to an organisation's events
  events list             the organisation's event subscriptions
  events remove           delete a subscription
  events rotate           print a new signing secret for a subscription
  events enable           switch a subscription back on
  events test             send a subscription a test delivery

authorization and federation:
  authz set-model      store an authorization model once its own tests pass
  authz show-model     print the authorization model in force
  authz test           check a model file and run its tests, with no database
  authz grant          grant a relation, for good or for -expires-in
  authz revoke         revoke a relation
  authz delegate       let another organisation hand out relations on this one's objects
  authz delegations    the delegations an organisation is either side of
  authz undelegate     take a delegation away, and what was handed out under it
  authz check          answer an authorization question, with the reason
  authz list           the relations a subject holds, or that are held on an object
  authz expand         who may do something to an object
  uma settings         offer, or stop offering, resource-owner intervention on refused UMA requests
  uma requests         UMA requests waiting for a resource owner to decide
  uma approve          grant a relation and let a submitted UMA request through
  uma deny             close a submitted UMA request without granting anything
  federation enable    join an OpenID Federation: generate an Entity Statement key
                       and publish /.well-known/openid-federation
  federation show      print the Entity Configuration this instance publishes
  federation add-subordinate     speak for an entity, with the keys it gave you
  federation subordinates        who this instance speaks for
  federation remove-subordinate  stop speaking for one
  federation add-anchor          take a Trust Anchor's word for relying parties
  federation anchors             whose word this instance takes
  federation remove-anchor       stop, and delete the clients it admitted
  client-metadata allow   let client_id URLs under a prefix sign people in
  client-metadata rules   whose client_id URLs this instance fetches
  client-metadata forget  stop, and delete the clients a rule admitted
  trust-mark issue    issue an OpenID Federation Trust Mark to an entity
  trust-mark revoke    withdraw a Trust Mark this entity issued
  trust-mark list      Trust Marks this entity issues and holds
  trust-mark accept    publish a Trust Mark somebody granted this entity
  trust-mark drop      stop publishing a Trust Mark
  trust-mark delegate  authorise another entity to issue a Trust Mark type we own
  trust-mark issuers   set trust_mark_issuers (Trust Anchor only)
  trust-mark owners    set trust_mark_owners (Trust Anchor only)

extension providers:
  provider add     register a provider for a hook, failing open or closed
  provider list    what is registered, and whether anything consults each hook
  provider claims  which claims a token hook may add
  provider rotate  print a new signing secret for a provider
  provider test    call a provider with a request naming nobody, and say what came back
  provider remove  remove a provider; decisions are made locally again

outposts and remote access:
  outpost create         register an LDAP, RADIUS, proxy or desktop outpost
  outpost list           the organisation's outposts and when each last called
  outpost run            run an LDAP or RADIUS outpost, which holds no database credentials
  outpost disable        refuse an outpost's token
  outpost enable         accept an outpost's token again
  outpost rotate         give an outpost a new token, and stop the old one
  outpost remove         delete an outpost and its token
  outpost search-group   whose members may search the directory through an LDAP outpost
  radius add-client      register a network device permitted to send Access-Requests
  radius list            show registered RADIUS clients
  radius disable-client  refuse a RADIUS device
  radius enable-client   accept a RADIUS device again
  radius authorize       place a group's members on a VLAN or give them a Filter-Id
  proxy check            prove a forward-auth deployment actually protects the app
  proxy add-host         protect an application with forward auth
  proxy release          the groups a protected application hears of, and a signed identity
  proxy rules            what happens on one path of a protected application
  proxy cookie           where a protected application's proxy cookie lives
  proxy list             the protected hosts
  proxy disable-host     stop protecting a host, keeping it
  proxy enable-host      protect a host again
  proxy remove-host      remove a protected host
  rac add                register a remote-access connection (RDP, VNC or SSH)
  rac list               the remote-access connections
  rac disable            take a connection out of service
  rac enable             put a connection back in service
  rac set-parameters     replace a connection's guacd parameters
  rac limits             how many may hold a connection, and for how long

policy, prompts and branding:
  policy test     check a policy file (no database needed -- for CI)
  policy graph    draw a policy file's decisions
  policy apply    install a policy file
  policy show     print the policy in force
  flow test       check a sign-in flow file (no database needed -- for CI)
  flow paths      list every journey a flow admits, and what produces each
  flow apply      install a sign-in flow file
  flow show       print the built-in flows, as a file to start from
  prompt set      define or reword an interstitial prompt
  prompt list     the organisation's prompts and how many answered each
  prompt enable   ask a prompt again
  prompt disable  stop asking a prompt, keeping its answers
  brand set       an instance's or an organisation's name, logo, support link and colours
  brand show      the brand set on an instance or an organisation
  brand remove    take a brand off an instance or an organisation
  brand check     would this palette be readable (no database needed)
  message set     reword one message for an organisation, in one language
  message list    the messages an organisation has reworded
  message remove  return one message to the catalogue's wording
  theme eject     write the built-in HTML pages out so they can be edited
  theme check     validate a theme directory; non-zero if anything is refused
  theme list      which page is built-in and which is overridden
  i18n list       the languages the sign-in pages can be rendered in
  i18n status     every message a loaded language is missing
  i18n keys       every message key the pages use

testing:
  logout-test     prove back-channel logout ends a relying party's session

env:
  SIGNARI_ROOT_KEY        base64 of 32 random bytes; wraps stored private key material
  SIGNARI_ROOT_KEY_FILE   or a file holding it, readable by this user alone
  SIGNARI_ADDR            where serve listens when -addr is not given (default :8080)
  SIGNARI_ALLOW_HTTP      1 permits HTTP beyond loopback behind a trusted TLS proxy

help:
  signari help <command>    what one command does and the flags it takes
  signari completion bash   a completion script (or zsh)
  every command takes -dsn (or SIGNARI_DSN) and -timeout; https://signari.dev/docs/cli describes them all
`

func run(args []string) (err error) {
	if len(args) == 0 {
		return usage()
	}
	// Before any command runs, because import, sync and serve all reach
	// destinations an operator named, and a malformed list must stop the
	// process rather than leave the private network closed or wide open.
	if err := safedial.AllowPrivate(os.Getenv("SIGNARI_OUTBOUND_ALLOW_PRIVATE")); err != nil {
		return err
	}
	// The same moment for the same reason: a bundle that was set and cannot be
	// read would otherwise leave every internal destination failing with an
	// unknown-authority error that names nothing.
	if err := safedial.TrustBundle(os.Getenv("SIGNARI_CA_BUNDLE")); err != nil {
		return err
	}

	fs := flag.NewFlagSet("signari", flag.ContinueOnError)
	dsn := fs.String("dsn", os.Getenv("SIGNARI_DSN"), "PostgreSQL connection string")
	to := fs.Int("to", 0, "stop at this version (0 = latest)")
	lockTimeout := fs.Duration("lock-timeout", 10*time.Second,
		"how long a migration statement may wait for a lock before it fails, so a migration "+
			"queued behind a long transaction does not hold every query on that table (0 = no bound)")
	statementTimeout := fs.Duration("statement-timeout", 0,
		"how long a migration statement may run (0 = no bound: an index on a large table takes what it takes)")
	timeout := fs.Duration("timeout", 0,
		"how long the command may run before it is cancelled (0 = no limit); unset, 60s for a "+
			"command that edits configuration and no limit for one whose work grows with the data")
	outputFormat := fs.String("o", "text", "what a listing prints: text, or json for a script")
	adminURL := fs.String("admin-url", "",
		"the Admin API's address (or SIGNARI_ADMIN_URL for `signari api`): the command makes its change "+
			"through the API, as the token in SIGNARI_ADMIN_TOKEN or -token-file, rather than the database")
	tokenFile := fs.String("token-file", "", "a file holding the admin token to present, instead of SIGNARI_ADMIN_TOKEN")
	apiData := fs.String("data", "", "`signari api`: the request body, as JSON, @file, or - for standard input")
	ifMatch := fs.String("if-match", "", "`signari api`: the configuration version the change must be made against")
	issuer := fs.String("issuer", "", "issuer URL, e.g. https://id.example.com")
	name := fs.String("name", "", "instance display name")
	addr := fs.String("addr", ":8080", "listen address for `serve`, or SIGNARI_ADDR; `setup`: the one it writes "+
		"to the env file, 127.0.0.1:8080 unless given")
	tlsCert := fs.String("tls-cert", os.Getenv("SIGNARI_TLS_CERT"), "PEM certificate chain; enables HTTPS. "+
		"`setup`: the one it writes to the env file, checked against the issuer's host")
	tlsKey := fs.String("tls-key", os.Getenv("SIGNARI_TLS_KEY"), "PEM private key; `setup`: the certificate's")
	adminAddr := fs.String("admin-addr", os.Getenv("SIGNARI_ADMIN_ADDR"), "listen address for the admin API (empty = disabled)")
	// The admin API served plaintext until this existed, which put a bearer token
	// carrying every write privilege on the wire in clear. TLS is now the default
	// and plaintext has to be asked for by name.
	//
	// Fail closed rather than warn: a warning in a log nobody reads is how the
	// previous behaviour survived. The escape hatch is real, because binding to
	// loopback behind a trusted terminator is a legitimate deployment -- it just
	// should not be what somebody gets by forgetting.
	adminInsecure := fs.Bool("admin-insecure", os.Getenv("SIGNARI_ADMIN_INSECURE") == "1",
		"serve the admin API over plaintext HTTP (requires no -tls-cert; only safe on loopback behind a trusted terminator)")
	// Refused unless asked for by name, as -admin-insecure is: a superuser or a
	// BYPASSRLS role hands a compromised engine powers over the database server
	// it never needs, and serving as one is what every quick start here did
	// until November 2026.
	allowRLSBypass := fs.Bool("allow-rls-bypass", os.Getenv("SIGNARI_ALLOW_RLS_BYPASS") == "1",
		"`serve`: start even when the database role (SIGNARI_DSN's, or SIGNARI_READ_DSN's) is a superuser, has "+
			"BYPASSRLS or may SET ROLE to one, powers over the database server the engine never needs (or "+
			"SIGNARI_ALLOW_RLS_BYPASS=1); serve as signari_engine instead")
	email := fs.String("email", "", "user email")
	password := fs.String("password", "", "user password")
	clientID := fs.String("client-id", "", "OAuth client_id (settable verbatim, for migration)")
	redirect := fs.String("redirect", "", "registered redirect_uri (exact match); `scim authorize`: where the "+
		"target sends you back, a free loopback port when not given")
	public := fs.Bool("public", false, "register a public client (PKCE, no secret)")
	// Defaults to true, matching the column default, because PKCE is required for
	// every client by RFC 9700 and OAuth 2.1. The flag exists because the OIDC
	// Basic profile -- the one the certification plan of that name exercises --
	// predates that rule and sends no challenge, so a deployment seeking Basic OP
	// certification needs a client that permits it. Without the flag the only way
	// to set the column was an UPDATE by hand.
	requirePKCE := fs.Bool("require-pkce", true,
		"refuse an authorization request from this client that carries no PKCE challenge")
	file := fs.String("file", "", "path to a realm export (import), or an audit archive (audit verify)")
	installID := fs.String("install-id", "", "`import authentik`: the installation ID authentik derived "+
		"persistent NameIDs and passkey user handles from")
	importVia := fs.String("via", "", "`import auth0`, `import okta`, `import entra`: the slug of the provider "+
		"registered here that is that service itself; every person is linked to it by their identifier there")
	auditHead := fs.String("head", "", "a signed audit head kept outside the database, or @file holding one (audit verify)")
	orgID := fs.String("org", "", "organisation uuid to import into")
	dryRun := fs.Bool("dry-run", false, "report what would be imported, retired, set up or removed, and change nothing")
	alg := fs.String("alg", "", "restrict `keys rotate` to one algorithm, publishing its first key if it has none "+
		"(default: all in use); `client set-alg`: what signs the client's tokens, one the instance holds a key for")
	rsaBits := fs.Int("rsa-bits", 0, "`keys rotate -alg`: the size of the RSA key published, 2048, 3072 or 4096 "+
		"(default: the size of the key it replaces)")
	clientAccessAlg := fs.String("access-alg", "", "`client set-alg`: what signs the client's access tokens alone; "+
		"empty goes back to what signs its ID tokens")
	clientResponseAlg := fs.String("response-alg", "", "`client set-alg`: what signs the client's authorization "+
		"responses, holding it to asking for them signed; empty lets go of both")
	clientUserinfoAlg := fs.String("userinfo-alg", "", "`client set-alg`: what signs the client's userinfo "+
		"responses; empty goes back to JSON")
	clientIntrospectionAlg := fs.String("introspection-alg", "", "`client set-alg`: what signs an introspection "+
		"answer the client asks for as a JWT; empty goes back to RS256")
	tokenFormat := fs.String("token-format", "jwt", "`client set-token-format`: jwt, or opaque for a handle a "+
		"resource server introspects")
	securityProfile := fs.String("security-profile", "none", "`client set-profile`: none, fapi2 to hold the "+
		"client to the FAPI 2.0 Security Profile, or fapi2-message-signing for that and signed requests and responses")
	subjectType := fs.String("subject-type", "public", "`client set-subject-type`: public, or pairwise for a "+
		"subject that means nothing outside the client's sector")
	sector := fs.String("sector", "", "`client set-subject-type`: the host name of the clients that share a "+
		"pairwise subject (default: the one it has, or the host of its redirect URIs when they have only one)")
	promoteNow := fs.Bool("now", false, "promote without waiting for the publication dwell -- key compromise only")
	allowAssertions := fs.Bool("allow-assertions", false, "`idp assertions`: let this provider's JWTs be exchanged for tokens (RFC 7523)")
	jwksURL := fs.String("jwks-url", "", "`idp add-issuer`: URL publishing the issuer's signing keys")
	assertionIssuers := fs.String("issuers", "",
		"`client set-assertion-issuers`: comma-separated provider slugs, or empty to permit none")
	eraseSubject := fs.String("subject-id", "", "`erase subject`, `export subject`: the subject's uuid")
	eraseConfirm := fs.String("confirm", "",
		"`erase subject`: repeat the subject uuid to confirm; erasure cannot be undone. "+
			"`restore finalize`: repeat the database's name; it signs everybody out. "+
			"`instance org-delete`: the code its first run printed. "+
			"`uninstall`: the code its first run printed, or the sentence it gave for deleting the root key "+
			"and keeping the database")
	eraseDeactivate := fs.Bool("deactivate", false,
		"`erase subject`: also deactivate the account, required when it is still active")
	appURL := fs.String("app", "", "protected application URL, as the browser reaches it (proxy check)")
	origin := fs.String("origin", "", "the application's own address, to test the bypass (proxy check)")
	probePath := fs.String("path", "", "extra path to probe, repeatable as a comma-separated list (proxy check)")
	insecure := fs.Bool("insecure", false, "skip certificate verification (internal CA or self-signed only)")
	entityID := fs.String("entity-id", "", "the service provider's SAML EntityID, or a federation subordinate's Entity Identifier")
	metadataSource := fs.String("metadata", "", "a SAML partner's metadata: a file, or an https URL")
	metadataSigner := fs.String("metadata-signer", "", "path to the certificate that metadata must be signed with (PEM)")
	metadataUnsigned := fs.Bool("metadata-unsigned", false,
		"take metadata with no signature check, on the strength of where it came from")
	metadataEncrypt := fs.Bool("metadata-encrypt", false,
		"`saml add-sp`: encrypt assertions to the key the provider's metadata offers")
	acsURL := fs.String("acs", "", "AssertionConsumerService URL, matched exactly (https only)")
	artifactACS := fs.String("artifact-acs", "", "AssertionConsumerService URLs that take the response by artifact, separated by commas")
	ecpACS := fs.String("ecp-acs", "", "PAOS AssertionConsumerService URLs, for ECP sign-ins, separated by commas")
	artifactResolution := fs.String("artifact-resolution", "",
		"where the provider resolves the artifacts it sends requests by: index=https URL, separated by commas")
	nameIDFormat := fs.String("nameid-format", "persistent", "persistent (pairwise), emailAddress or transient")
	sloURL := fs.String("slo", "", "the provider's SingleLogoutService URL (https)")
	spCert := fs.String("sp-cert", "", "path to the provider's signing certificate (PEM), required for single logout")
	wantSignedReq := fs.Bool("want-signed-requests", false,
		"require this provider to sign its AuthnRequests (needs -sp-cert)")
	sloBinding := fs.String("slo-binding", "HTTP-Redirect",
		"binding for the single logout endpoint: HTTP-Redirect, HTTP-POST or HTTP-Artifact")
	duoClientID := fs.String("duo-client-id", "", "Duo integration key (20 characters)")
	ssfCritical := fs.String("critical-subject-members", "",
		"comma-separated subject member names this transmitter marks Critical (SSF 1.0 section 3.6)")
	factorAMR := fs.String("amr", "", "comma-separated amr values an external factor may claim (external-factor add)")
	attesterJWKS := fs.String("attester-jwks", "", "path to a JWKS file holding the client attester's PUBLIC keys")
	duoSecret := fs.String("duo-secret", "", "Duo secret key (40 characters)")
	duoAPIHost := fs.String("duo-api-host", "", "api-XXXXXXXX.duosecurity.com")
	duoFailOpen := fs.Bool("duo-fail-open", false,
		"sign users in WITHOUT a second factor when Duo is unreachable")
	duoUsername := fs.String("duo-username", "", "the username this person has in Duo")
	testUsername := fs.String("username", "", "`migration-source test`: the account the source is asked "+
		"about; its password is read from standard input")
	srcSSOURL := fs.String("sso-url", "", "upstream SAML SSO URL (idp add -kind saml)")
	srcUnsolicited := fs.Bool("allow-unsolicited", false,
		"accept IdP-initiated sign-in, which cannot be tied to a request this browser made")
	srcForceAuthn := fs.Bool("force-authn", false,
		"ask the upstream to re-authenticate rather than reuse its session")
	srcSkew := fs.Int("skew", 30, "clock tolerance in seconds, at most 300")
	ldapURL := fs.String("ldap-url", "", "ldap:// or ldaps:// URL of the directory")
	ldapBindDN := fs.String("ldap-bind-dn", "", "DN to bind as when reading")
	ldapPassword := fs.String("ldap-password", "", "password for the bind DN (prefer -ldap-password-file)")
	ldapPasswordFile := fs.String("ldap-password-file", "", "private file holding the LDAP bind password on one line")
	ldapBaseDN := fs.String("ldap-base-dn", "", "base DN to search under")
	ldapFlavour := fs.String("ldap-flavour", "openldap", "openldap, ad or freeipa")
	ldapStartTLS := fs.Bool("ldap-start-tls", true, "upgrade a plaintext connection with StartTLS")
	ldapCA := fs.String("ldap-ca", "", "PEM file of roots that verify the directory server")
	fetchGroups := fs.Bool("fetch-groups", false,
		"fetch each person's group memberships, so mapped groups are reconciled (dir add, dir set)")
	groupAttribute := fs.String("group-attribute", "",
		"the LDAP attribute listing a person's groups; empty reads memberOf (dir add, dir set)")
	attributeMap := fs.String("attribute-map", "",
		"LDAP attributes to read: remote=local,... a local name is a declared attribute, email or name; empty clears it (dir set)")
	syncInterval := fs.Int("sync-interval", 0, "seconds between scheduled syncs, 300 to 604800; 0 stops them (dir set)")
	dirDomain := fs.String("domain", "", "Google Workspace domain; `import shadow`: the domain each account's address is made with")
	dirImpersonate := fs.String("impersonate", "", "administrator the service account acts as")
	dirTenant := fs.String("tenant", "", "Entra tenant id (read from the credential file)")
	dirFilter := fs.String("filter", "", "user filter: LDAP search filter, Google query or Entra OData")
	outFile := fs.String("out", "", "write to this file instead of stdout")
	echPublicName := fs.String("public-name", "",
		"`ech new`: the DNS name sent in the clear in place of the one asked for; the server needs a certificate for it")
	echConfigID := fs.Int("config-id", -1, "`ech new`: 0 to 255, the id clients name this key by; random when not given")
	doctorJSON := fs.Bool("json", false, "`doctor`: print the report as JSON, for a script; `setup`, `uninstall`: "+
		"one JSON result line on stdout, the progress on stderr, and no questions")
	// `signari setup` (setup.go). Its database connection is a superuser's,
	// once, never -dsn's: that is the engine's own, which setup makes.
	superuserDSN := fs.String("superuser-dsn", "", "`setup`, `uninstall`: a URL for a PostgreSQL superuser, "+
		"used once and never stored, with no password in it (PGPASSWORD, or -superuser-dsn-file); found on "+
		"this machine when not given")
	superuserDSNFile := fs.String("superuser-dsn-file", "", "`setup`: a file holding that URL, which may carry "+
		"the password, so it is in no process list or shell history")
	setupDatabase := fs.String("database", "", "`setup`: the database to set up, made when missing (default signari)")
	setupRootKeyFile := fs.String("root-key-file", "", "`setup`: where the root key is, or is generated, never "+
		"overwritten (default /etc/signari/root.key for root, else root.key under $XDG_CONFIG_HOME/signari/, "+
		"failing that ~/.config/signari/)")
	setupEnvFile := fs.String("env-file", "", "`setup`: the env file serve starts from, written 0600 (default "+
		"signari.env beside the root key's default)")
	setupYes := fs.Bool("yes", false, "`setup`: ask nothing and take the defaults; a needed answer with none is "+
		"an error naming its flag. Also when there is no terminal, or CI is set. `uninstall`: remove what it "+
		"lists without asking; the root key and the database still need -confirm")
	setupCheckOnly := fs.Bool("check", false, "`setup`: say what is set up and what is missing, and change "+
		"nothing; exits 0 when complete, 2 when not, 1 when it cannot tell")
	printRootKey := fs.Bool("print-root-key", false, "`setup`: print the root key in the summary, to copy "+
		"it off this machine; never printed otherwise")
	setupTLS := fs.String("tls", "", "`setup`, for an https:// issuer: who ends TLS, proxy (one in front, Signari "+
		"on loopback), files (Signari serves HTTPS itself, with -tls-cert and -tls-key) or none; worked out "+
		"from what listens on 443 and 80 and from Let's Encrypt's certificates when not given")
	setupTrustedProxies := fs.String("trusted-proxies", "", "`setup -tls proxy`: the proxies whose "+
		"X-Forwarded-For it believes, written as SIGNARI_TRUSTED_PROXIES (default 127.0.0.1,::1)")
	setupCompose := fs.String("compose", "", "`setup`: write a compose project that runs Signari and its own "+
		"PostgreSQL in containers to this directory, instead of setting up this machine; with -check, check "+
		"one. `uninstall`: the project to remove, by the manifest in it")
	setupImage := fs.String("image", "", "`setup -compose`: the engine image the project runs (default the "+
		"one install.sh --docker builds, signari:<release>)")
	uninstallDeleteKey := fs.Bool("delete-root-key", false, "`uninstall`: delete the root key setup made too, confirmed; "+
		"without it nothing sealed in the database opens again")
	uninstallDropDB := fs.Bool("drop-database", false, "`uninstall`: drop the database setup made too, confirmed, "+
		"and the roles migration 0001 made once no other database uses them")
	setupLogFile := fs.String("log-file", "", "`setup`: the log each run appends to, 0600 and holding no secret "+
		"(default /var/log/signari/setup.log for root, else setup.log under $XDG_STATE_HOME/signari/, failing "+
		"that ~/.local/state/signari/)")
	fromDay := fs.String("from", "", "export from this date, YYYY-MM-DD (inclusive)")
	toDay := fs.String("until", "", "export up to this date, YYYY-MM-DD (exclusive)")
	regOpen := fs.Bool("open", false, "allow registration with no initial access token")
	regMax := fs.Int("max-clients", 100, "ceiling on dynamically registered clients")
	regConfidential := fs.Bool("allow-confidential", false,
		"let a dynamic registrant asking for a token_endpoint_auth_method other than none be given "+
			"a client secret (registration enable); off, every registered client is public")
	regUses := fs.Int("uses", 0, "how many clients this token may create (0 = unlimited)")
	ssfEndpoint := fs.String("endpoint", "", "https URL to push Security Event Tokens to")
	ssfToken := fs.String("receiver-token", "", "bearer token the Shared Signals receiver issued us (optional)")
	ssfEvents := fs.String("events", "",
		"comma-separated event types: those an SSF receiver asked for, or those an events subscription receives")
	ssfPoll := fs.Bool("poll", false, "create a poll stream (RFC 8936): the receiver pulls from /ssf/poll instead of us pushing")
	providerURL := fs.String("provider-url", "", "https endpoint of the extension service to call")
	providerHook := fs.String("hook", "", "which decision it extends ("+providerHookList()+")")
	providerMode := fs.String("mode", "", "what happens when it cannot be reached: fail_closed or fail_open. REQUIRED -- there is no default")
	providerTimeout := fs.Duration("provider-timeout", 2*time.Second, "how long to wait for it (max 5s)")
	providerPosition := fs.Int("position", 0, "when a provider is asked among its hook's, lowest first")
	radiusNet := fs.String("network", "", "CIDR the RADIUS device sends from, e.g. 10.0.0.0/24")
	radiusSecret := fs.String("secret", "", "shared secret configured on the RADIUS device (prefer -secret-file)")
	radiusSecretFile := fs.String("secret-file", "", "private file holding the RADIUS device's shared secret on one line")
	tokenScopes := fs.String("scopes", "",
		"comma-separated admin token scopes, e.g. users:write,clients:write, or what a resource's metadata offers (resource add)")
	roleName := fs.String("role", "", "an administrative role: org-owner, user-manager, app-manager or auditor")
	tokensPerMinute := fs.Int("tokens-per-minute", 0,
		"`instance org-budgets`: tokens the organisation's clients may be issued a minute (0 restores the default)")
	signInsPerMinute := fs.Int("sign-ins-per-minute", 0,
		"`instance org-budgets`: sign-ins the organisation's pages may take a minute (0 restores the default)")
	bindingID := fs.String("binding", "", "a role binding's uuid, from `signari role list`")
	tokenExpires := fs.Duration("expires-in", 0,
		"how long an admin token or a granted relation stays valid, e.g. 2160h for 90 days (0 = never)")
	tokenID := fs.String("token-id", "", "admin token uuid to revoke, or a registration token's (registration revoke)")
	tlsSubjectDN := fs.String("tls-subject-dn", "", "certificate subject DN that must match (RFC 4514)")
	tlsSANDNS := fs.String("tls-san-dns", "", "certificate dNSName that must match")
	tlsSANURI := fs.String("tls-san-uri", "", "certificate URI SAN that must match")
	tlsSANIP := fs.String("tls-san-ip", "", "certificate iPAddress SAN that must match (RFC 8705)")
	tlsSANEmail := fs.String("tls-san-email", "", "certificate rfc822Name SAN that must match (RFC 8705)")
	tlsBound := fs.Bool("tls-bound-tokens", false, "issue certificate-bound access tokens (RFC 8705)")
	dpopBound := fs.Bool("dpop-bound", false, "RFC 9449 §5.2: refuse token requests from this client that carry no DPoP proof")
	exchangeAudMatch := fs.Bool("exchange-audience-match", false, "RFC 8693: only exchange subject tokens this client holds or is named in the audience of")
	mayExchange := fs.Bool("may-exchange", true, "`client set-exchange`: grant token exchange (false withdraws it)")
	accessTTL := fs.Duration("access-ttl", 0,
		"`client set-lifetimes`: access-token lifetime, 1m to 1h; it is also how long a revoked token keeps working")
	refreshTTL := fs.Duration("refresh-ttl", 0, "`client set-lifetimes`: refresh-token lifetime, 5m to 8760h")
	refreshGrace := fs.Duration("refresh-grace", 0,
		"`client set-lifetimes`: how long after a rotation the old refresh token may be retried once, 0s to 30s")
	consentTTL := fs.String("consent-ttl", "",
		"`client set-lifetimes`: how long a person's consent lasts before they are asked again, 1h to 87600h, "+
			"or never")
	issuerAlias := fs.String("alias", "",
		"`instance add-alias` / `retire-alias`: a legacy issuer URL this instance also claims; "+
			"`client set-issuer-alias`: the alias to mint the client's tokens under (empty clears)")
	aliasRetire := fs.String("retire-after", "",
		"`instance add-alias`: when the alias stops being accepted, YYYY-MM-DD or RFC 3339 "+
			"(`retire-alias`: default now)")
	requireState := fs.Bool("require-state", true,
		"`client set-state`: refuse an authorization request with no state (false lifts it)")
	inIDToken := fs.Bool("in-id-token", true,
		"`client set-id-token-claims`: put the claims the client's scopes release in its ID tokens as well as "+
			"userinfo (false keeps them to userinfo, but for those its claims parameter asks of the ID token)")
	requirePAR := fs.Bool("require-par", true,
		"`client set-par`: refuse any authorization the client did not push first (false lifts it)")
	requireSigned := fs.Bool("require-signed", true,
		"`client set-signed-requests`: refuse an authorization that is not a signed request object (false lifts it)")
	firstParty := fs.Bool("first-party", true,
		"`client set-first-party`: skip the consent screen for this client (false restores it)")
	adminAPI := fs.Bool("admin-api", true,
		"`client set-admin-api`: let this client obtain tokens for the Admin API, which act with their holder's roles (false withdraws it)")
	minimumACR := fs.String("minimum-acr", "",
		"`client set-acr`: the weakest authentication the client accepts: 1 (a single factor), 2 "+
			"(multi-factor), 3 (multi-factor with a passkey or security key) or 4 (with a key bound to its device)")
	postLogoutRedirects := fs.String("post-logout-redirects", "",
		"`client set-logout`: comma-separated URIs a relying party may name as post_logout_redirect_uri (empty clears)")
	frontchannelURI := fs.String("frontchannel-uri", "",
		"`client set-logout`: https URI loaded in a frame at sign-out, OpenID front-channel logout (empty clears)")
	frontchannelSID := fs.Bool("frontchannel-sid", true,
		"`client set-logout`: add iss and sid to the front-channel logout URI (the stored default)")
	backchannelURI := fs.String("backchannel-uri", "",
		"`client set-logout`: https URI a logout token is posted to at sign-out, OpenID back-channel "+
			"logout (empty clears; left alone when not given)")
	backchannelSID := fs.Bool("backchannel-sid", true,
		"`client set-logout`: put the session's sid in the logout token (left alone when not given)")
	idJAGAudience := fs.String("audience", "", "the issuer identifier of another authorization server (client id-jag-allow, forget)")
	idJAGRemoteClient := fs.String("remote-client-id", "", "what that server calls this client (client id-jag-allow)")
	idJAGResources := fs.String("resources", "", "resources a grant may name there, comma separated (client id-jag-allow)")
	exchangeAudiences := fs.String("exchange-audiences", "",
		"`client set-exchange`: comma-separated audiences this client may exchange tokens for, besides itself")
	promptFile := fs.String("prompt-file", "", "YAML defining a sign-in prompt")
	configFile := fs.String("f", "", "declarative configuration file")
	prune := fs.Bool("prune", false,
		"delete anything the file does not mention. Off by default: a missing "+
			"line should not take down an application")
	keytabPath := fs.String("keytab", "", "path to the service keytab")
	krbRealm := fs.String("realm", "", "Kerberos realm, e.g. EXAMPLE.COM")
	krbAdmin := fs.String("admin-principal", "",
		"administrative principal kadmin authenticates as, e.g. signari/admin@EXAMPLE.COM")
	krbSPN := fs.String("spn", "", "service principal, e.g. HTTP/auth.example.com")
	krbStripRealm := fs.Bool("strip-realm", false, "`kerberos add-realm`: match people by the name before the @")
	krbTrust := fs.String("trust-realms", "", "`kerberos add-realm`: comma-separated other realms whose people may sign in")
	krbCreate := fs.Bool("create-accounts", false, "`kerberos add-realm`: make an account for a good ticket with none")
	krbAdopt := fs.Bool("adopt-existing", false,
		"`kerberos sync`: mark people already here with no password and no finished migration pending too")
	credsFile := fs.String("credentials", "",
		"path to the Google service account JSON or Entra client credentials")
	targetDomain := fs.String("target-domain", "",
		"domain new accounts are created under")
	appleTeam := fs.String("apple-team", "", "Apple team id (ten characters)")
	appleKeyID := fs.String("apple-key-id", "", "id of the .p8 key")
	appleKeyFile := fs.String("apple-key", "", "path to the .p8 private key")
	rpURL := fs.String("rp-url", "", "the relying party's backchannel_logout_uri")
	subject := fs.String("subject", "", "a sub: the one to name in the logout token, or the upstream subject `idp link` attaches to a person")
	sidFlag := fs.String("sid", "", "sid to name in the logout token")
	reviewBy := fs.String("review-by", "",
		"YYYY-MM-DD when the hybrid exemption should be revisited")
	outpostCore := fs.String("core", "", "URL of the Signari engine this outpost asks")
	outpostToken := fs.String("outpost-token", "", "outpost token from `signari outpost create`")
	outpostKind := fs.String("kind-outpost", "", "ldap, radius or proxy")
	outpostSearchGroup := fs.String("search-group", "",
		"`outpost create` / `outpost search-group`: group whose members may search the whole "+
			"directory through this LDAP outpost (empty: each person sees only their own entry)")
	// Plaintext asked for by name, as -admin-insecure is: an LDAP outpost
	// without -tls-cert refuses to start rather than take passwords in clear.
	outpostLDAPInsecure := fs.Bool("ldap-insecure", os.Getenv("SIGNARI_OUTPOST_LDAP_INSECURE") == "1",
		"`outpost run`: serve LDAP without TLS (only behind a TLS terminator on loopback)")
	outpostRADIUSClients := fs.String("radius-clients", "",
		"`outpost run`: a file of `name network secret` lines, the devices a RADIUS outpost answers")
	subURL := fs.String("url", "", "https endpoint events are POSTed to, or a provider's end_session_endpoint")
	samlVersion := fs.String("saml-version", "", "`saml wsfed-token`: 2.0, or 1.1 for a relying party that reads nothing newer")
	resourceURI := fs.String("resource", "", "an RFC 8707 resource indicator: the absolute URI a resource server is known by")
	srcIssuer := fs.String("source-issuer", "", "the transmitter's issuer")
	srcJWKS := fs.String("source-jwks", "", "the transmitter's JWKS URI (https)")
	srcAudience := fs.String("source-audience", "", "what the transmitter puts in aud for us")
	modelFile := fs.String("model-file", "", "authorization model, YAML")
	fedJWKSFile := fs.String("jwks-file", "", "the keys a subordinate or anchor gave you, as a JWK Set (federation add-subordinate, add-anchor)")
	keysFromMetadata := fs.Bool("keys-from-metadata", false, "believe the issuer with the keys its JWT VC Issuer Metadata publishes, read for each presentation (idp vp-issuer)")
	fedTrustMarks := fs.String("trust-marks", "", "`federation add-anchor`: Trust Mark types a relying party must hold, comma separated")
	metadataPrefix := fs.String("url-prefix", "", "an https URL ending in /, which a client_id is under (client-metadata allow, forget)")
	fedPolicyFile := fs.String("metadata-policy-file", "", "what this entity requires of a subordinate's metadata (federation add-subordinate)")
	fedMaxPath := fs.Int("max-path-length", 0, "how many Intermediates may stand below a subordinate (federation add-subordinate)")
	fedIntermediate := fs.Bool("intermediate", false, "the subordinate has subordinates of its own (federation add-subordinate)")
	authorityHints := fs.String("authority-hints", "",
		"comma-separated Entity Identifiers of this entity's Immediate Superiors "+
			"(federation enable). Leave empty only for a Trust Anchor with no superiors")
	orgName := fs.String("organization-name", "", "organisation name published in the Entity Configuration")
	trustAnchorHints := fs.String("trust-anchor-hints", "",
		"comma-separated Entity Identifiers of the Trust Anchors this entity trusts, published as "+
			"trust_anchor_hints (federation enable); kept when not given, empty clears")
	federationContacts := fs.String("federation-contacts", "",
		"comma-separated contacts published in the federation_entity metadata (federation enable); "+
			"kept when not given, empty clears")
	entityLifetime := fs.Duration("entity-lifetime", 24*time.Hour,
		"how long the Entity Configuration is valid, 5m to 168h (federation enable); kept when not given")
	// Every trust-mark flag carries the prefix. Names like -sub and -type would
	// collide with flags this binary already registers, and Go's flag package
	// panics on a duplicate registration -- which breaks EVERY command, not just
	// the new one. (It has happened here before; TestNoTwoFlagsShareAName exists
	// because of it.)
	tmType := fs.String("trust-mark-type", "",
		"Trust Mark type identifier, a URL that is collision-resistant across federations (section 7.1)")
	tmSubject := fs.String("trust-mark-sub", "",
		"Entity Identifier the Trust Mark is issued to")
	tmLifetime := fs.Duration("trust-mark-lifetime", 0,
		"how long the Trust Mark is valid. Zero issues one with no exp, which section 7.1 permits and which readers can only re-check at the status endpoint")
	tmLogo := fs.String("trust-mark-logo", "", "https URL of a logo for the Trust Mark")
	tmRef := fs.String("trust-mark-ref", "",
		"https URL of human-readable information about the issuance")
	tmFile := fs.String("trust-mark-file", "",
		"file containing a Trust Mark JWT (trust-mark accept), or a JSON claim document (trust-mark issuers/owners)")
	tmIssuer := fs.String("trust-mark-issuer", "",
		"Entity Identifier of the Trust Mark issuer (trust-mark drop)")
	tmDelegate := fs.String("trust-mark-delegate", "",
		"Entity Identifier being authorised to issue on this owner's behalf")
	tmDelegation := fs.String("trust-mark-delegation", "",
		"file containing a Trust Mark Delegation JWT to embed in the issued mark")
	tmReason := fs.String("trust-mark-reason", "", "why the Trust Mark is being revoked")
	themeDir := fs.String("theme-dir", "",
		"directory of .html page overrides. Defaults to SIGNARI_THEME_DIR")
	themeOnly := fs.String("theme-page", "", "eject only this page")
	themeForce := fs.Bool("theme-force", false, "overwrite files that already exist (theme eject)")
	umaIntervention := fs.Bool("owner-intervention", false,
		"record refused UMA requests for a resource owner to decide (UMA 2.0 section 3.3.6 request_submitted). Off means a refusal is final")
	umaPoll := fs.Duration("poll-interval", 30*time.Second,
		"how often a client should poll a submitted UMA request, 5s to 1h")
	umaRequestID := fs.String("uma-request", "", "identifier from `signari uma requests`")
	claimsRedirects := fs.String("claims-redirect-uris", "",
		"comma-separated https URIs a requesting party may be returned to after claims gathering (UMA 2.0 section 3.3.2). Empty registers none, which refuses claims gathering for this client")
	homepageURI := fs.String("homepage-uri", "", "homepage published in the Entity Configuration")
	relSubject := fs.String("principal", "", "type:id, e.g. user:alice@example.com")
	relRelation := fs.String("relation", "", "e.g. editor")
	relObject := fs.String("object", "", "type:id, e.g. document:42")
	relRelations := fs.String("relations", "", "comma-separated, what a delegation hands out (authz delegate)")
	granteeOrg := fs.String("grantee-org", "", "the organisation a delegation lets hand them out (authz delegate)")
	delegationID := fs.String("delegation", "", "the id `authz delegations` prints (authz undelegate)")
	relAction := fs.String("action", "", "e.g. write")
	subEvents := fs.String("event-types", "", "comma-separated event types, or empty for all")
	inviteGroups := fs.String("groups", "", "comma-separated groups the new account joins, or a protected host may hear of")
	proxyCookieScope := fs.String("cookie", "", "`proxy cookie`: own, deployment, or the parent domain to set it for")
	signedIdentity := fs.String("signed-identity", "", "on or off: give a protected host a signed statement of who it is")
	inviteTTL := fs.Duration("expires", 7*24*time.Hour, "how long the invitation lasts")
	inviteID := fs.String("invitation", "", "`invite revoke`: the invitation's id, from `invite list`")
	inviteSend := fs.Bool("send", false, "`invite create`: mail the link to -email instead of printing it")
	signupDomains := fs.String("domains", "",
		"comma-separated email domains permitted to self-sign-up")
	signupVerify := fs.Bool("verify-email", true,
		"`signup enable`: a new account proves its address with a code before its first sign-in; "+
			"-verify-email=false lets it in on an address nobody has proved")
	signupApproval := fs.Bool("require-approval", false,
		"`signup enable`: a new account waits, pending, for an administrator to approve it")
	brandName := fs.String("brand-name", "", "product name shown on sign-in pages")
	brandLogo := fs.String("brand-logo", "", "https URL of the logo shown above the sign-in form")
	brandSupport := fs.String("brand-support", "", "https URL offered when someone cannot get in")
	brandPrimary := fs.String("brand-primary", "", "button and link colour, hex")
	brandOnPrimary := fs.String("brand-on-primary", "", "text colour ON buttons, hex")
	brandBackground := fs.String("brand-background", "", "page background, hex")
	brandText := fs.String("brand-text", "", "page text colour, hex")
	launchURL := fs.String("launch-url", "",
		"where the application portal sends a user (the app's own login URL). "+
			"Without it the app is listed but cannot be opened")
	logoURL := fs.String("logo-url", "", "https URL of the application's logo, for the portal")
	portalHidden := fs.Bool("portal-hidden", false,
		"keep this client off the application portal")
	spEncCert := fs.String("sp-encryption-cert", "",
		"path to the provider's ENCRYPTION certificate (PEM); assertions are encrypted to it")
	spKeyTransport := fs.String("sp-key-transport", "rsa-oaep-mgf1p",
		"RSA key transport for encrypted assertions: rsa-oaep-mgf1p (universal) or "+
			"rsa-oaep-sha256 (required under FIPS; check the provider supports it)")
	slug := fs.String("slug", "", "short name used in /login/with/<slug>")
	kind := fs.String("kind", "oidc", strings.Join(kindNamesForHelp(), ", "))
	extClientID := fs.String("client-id-ext", "", "client id issued by the external provider")
	extSecret := fs.String("client-secret", "", "client secret issued by the external provider")
	idpAuthMethod := fs.String("method", "", "how to sign in to the provider's token endpoint: client_secret_post, "+
		"client_secret_basic, private_key_jwt or tls_client_auth")
	idpClientKeyFile := fs.String("client-key-file", "", "PEM private key for private_key_jwt or tls_client_auth, "+
		"or the key a wallet sign-in signs its requests with")
	idpClientCertFile := fs.String("client-cert-file", "", "PEM certificate of that key; for a wallet sign-in its whole "+
		"chain, leaf first")
	vpPrefix := fs.String("client-id-prefix", "", "`idp add -kind oid4vp`: how wallets know this verifier, "+
		"x509_san_dns, x509_hash or redirect_uri")
	vpWallet := fs.String("wallet-url", "openid4vp://", "`idp add -kind oid4vp`: where the browser is sent with the "+
		"request, openid4vp:// or a wallet's https link")
	vpSubject := fs.String("subject-claim", "", "`idp add -kind oid4vp`: the credential claim that identifies a "+
		"person within its issuer, a name or a JSON path such as [\"address\",\"country\"]")
	vpEmail := fs.String("email-claim", "", "`idp add -kind oid4vp`: the claim holding the address, if any")
	vpName := fs.String("name-claim", "", "`idp add -kind oid4vp`: the claim holding the name, if any")
	vpResponseMode := fs.String("response-mode", "direct_post", "`idp add -kind oid4vp`: direct_post, or "+
		"direct_post.jwt for the answer encrypted to a key of each request's own")
	vpCrossDevice := fs.Bool("cross-device", false, "`idp add -kind oid4vp`: let the wallet be on another device "+
		"too, by a code to scan, finished only by a code emailed to the linked account (a signed prefix only)")
	vpDCAPI := fs.Bool("dc-api", false, "`idp add -kind oid4vp`: ask through the browser's Digital Credentials "+
		"API too, the answer bound to this origin")
	vpDocType := fs.String("doctype", "", "`idp add -kind oid4vp -credential-format mso_mdoc`: the mdoc document "+
		"type asked for, org.iso.18013.5.1.mDL for a driving licence")
	allowSignup := fs.Bool("allow-signup", true, "let this provider create new accounts")
	allowLinking := fs.Bool("allow-linking", true, "let users add this provider to an existing account")
	oauth2Authorize := fs.String("authorize-url", "", "`idp add -kind oauth2`: the provider's authorization endpoint")
	oauth2Token := fs.String("token-url", "", "`idp add -kind oauth2`: the provider's token endpoint")
	oauth2Userinfo := fs.String("userinfo-url", "", "`idp add -kind oauth2`: where its access token says who somebody is")
	oauth2Scopes := fs.String("idp-scopes", "", "`idp add -kind oauth2`: comma-separated scopes the provider is asked for")
	oauth2Subject := fs.String("userinfo-subject", "", "`idp add -kind oauth2`: the path to a person's stable id, "+
		"default sub")
	oauth2Email := fs.String("userinfo-email", "", "`idp add -kind oauth2`: the path to their address, default email")
	oauth2Verified := fs.String("userinfo-email-verified", "", "`idp add -kind oauth2`: the path to a JSON true saying "+
		"the address is confirmed, needed to trust one")
	oauth2Name := fs.String("userinfo-name", "", "`idp add -kind oauth2`: the path to their name, default name")
	samlKeyPurpose := fs.String("purpose", "", "idp saml-key: what the new key is for: signing or encryption")
	samlKeyRetire := fs.String("retire", "", "idp saml-key: the id of the key to retire")
	samlSignRequests := fs.Bool("sign-requests", false, "idp saml-use: sign the requests sent to this upstream")
	samlRequireEncryption := fs.Bool("require-encryption", false, "idp saml-use: refuse an assertion from this upstream that is not encrypted")
	trustEmail := fs.Bool("trust-email-verification", false, "generic OIDC only: believe this provider's email_verified claim")
	requireVerified := fs.Bool("require-verified-email", true,
		"`idp verified-email`: a new account through the provider needs an address it verified and is believed about")
	baseURL := fs.String("base-url", "", "SCIM base URL of the target application")
	scimToken := fs.String("token", "", "bearer token the SCIM target issued, or with -oauth-token-url the client secret")
	oauthTokenURL := fs.String("oauth-token-url", "", "where the SCIM target issues tokens by the client credentials grant")
	oauthClientID := fs.String("oauth-client-id", "", "the client id for -oauth-token-url")
	oauthScope := fs.String("oauth-scope", "", "the scope to ask -oauth-token-url for")
	oauthClientAuth := fs.String("oauth-client-auth", "",
		"how the client authenticates at -oauth-token-url: client_secret_basic (the default) or client_secret_post")
	oauthAuthorizeURL := fs.String("oauth-authorize-url", "",
		"where somebody signs in at the SCIM target, for the authorization code grant with -oauth-token-url's client")
	compatibility := fs.String("compatibility", "",
		"comma-separated, what the SCIM target needs: no-patch, no-filter, typed-members")
	onDeactivate := fs.String("on-deactivate", "deactivate", "deactivate, delete or nothing")
	recreateMissing := fs.Bool("recreate-missing", false,
		"give somebody a new account at the target when the one linked to them is gone from it")
	dryRun2 := fs.Bool("scim-dry-run", false, "register the target in dry-run mode: record, never send")
	groupName := fs.String("group", "", "group name")
	memberEmail := fs.String("email-member", "", "member's email or username")
	removeMember := fs.Bool("remove", false, "remove the member instead of adding (group member), "+
		"or take the group out instead of putting it in (group nest)")
	parentGroup := fs.String("in", "", "the group -group is put inside (group nest)")
	racProtocol := fs.String("protocol", "rdp", "rdp, vnc or ssh")
	racHost := fs.String("host", "", "hostname: of the machine (rac), or of the protected "+
		"application, with its port if not 443 (proxy add-host and friends)")
	racPort := fs.Int("port", 0, "port (defaults to the protocol's)")
	racUser := fs.String("login", "", "username on the remote machine; left out, the viewer asks for it")
	racPasswordFile := fs.String("password-file", "",
		"a file holding the password on the remote machine; left out, the viewer asks for it (rac add)")
	racKeyFile := fs.String("private-key-file", "", "a file holding a PEM private key, for an ssh connection (rac add)")
	racPassphraseFile := fs.String("passphrase-file", "", "a file holding that key's passphrase (rac add)")
	racRecording := fs.String("recording-path", "", "where guacd writes session recordings")
	idpForward := fs.String("forward", "",
		"comma-separated: prompt, login_hint, acr_values; none tells the provider nothing (idp forward)")
	samlRelayState := fs.String("relay-state", "",
		"what goes with a response nobody asked for, usually the page to land on (saml idp-initiated)")
	declaredBy := fs.String("by", "", "who is declaring an audit checkpoint")
	reason := fs.String("reason", "",
		"why an audit checkpoint is being declared, or why a stream's status changed (ssf set-status)")
	policyFile := fs.String("policy-file", "", "path to a policy file")
	flowFile := fs.String("flow-file", "", "path to a sign-in flow file")
	flowName := fs.String("flow", "", "which flow in the file (default: every one)")
	jwksPath := fs.String("jwks", "", "file containing the client's PUBLIC JWKS")
	keepAuth := fs.Bool("keep-auth", false, "`client set-keys`: keep how the client authenticates, the keys being "+
		"for what it signs and what is encrypted to it")
	encryptFor := fs.String("for", "", "`client set-encryption`: what is encrypted, id_token, userinfo, authorization "+
		"or introspection")
	contentEnc := fs.String("enc", "", "`client set-encryption`: the content encryption (default "+
		tokens.DefaultContentEncryption+")")
	onlyGroups := fs.String("only", "", "comma-separated groups to release (default: all)")
	scimForce := fs.Bool("force", false, "confirm a bulk removal for one scim sync with -org, -slug and -apply")
	apply := fs.Bool("apply", false, "actually make changes (scim sync defaults to a preview)")
	grantTypes := fs.String("grant-types", "",
		"comma-separated grant types this client may use, replacing what it has: "+
			strings.Join(knownGrantTypes, ", "))
	credFormat := fs.String("credential-format", "", "dc+sd-jwt, the default, or jwt_vc_json, a W3C credential "+
		"disclosed whole (credential define); dc+sd-jwt or mso_mdoc, an ISO mdoc, for what a wallet sign-in asks for "+
		"(idp add -kind oid4vp)")
	credVCT := fs.String("vct", "", "SD-JWT VC type identifier, a collision-resistant name (credential define)")
	credAlways := fs.String("always", "",
		"comma-separated claims every verifier sees, whatever the holder chooses")
	credSelective := fs.String("selective", "",
		"comma-separated claims the holder reveals one at a time")
	credLifetime := fs.Duration("valid-for", 0,
		"how long an issued credential is valid (0 = no exp claim)")
	rarType := fs.String("type", "", "authorization details type identifier (rar)")
	rarFields := fs.String("fields", "",
		"comma-separated common data fields this type uses: "+
			"locations, actions, datatypes, identifier, privileges")
	rarRequired := fs.String("required", "",
		"comma-separated subset of -fields that must be present")
	rarDesc := fs.String("describe", "",
		"a description for operators: what a type authorises (rar register), or who an attester is (attester add)")
	credConfigs := fs.String("credential-configuration", "",
		"comma-separated credential_configuration_id values, as they appear in the "+
			"Credential Issuer's metadata (credential offer)")
	credEncryption := fs.String("credential-encryption", "",
		"`credential encryption-policy`: optional, request or both. Omit to read the current policy")
	credIssuer := fs.String("credential-issuer", "",
		"the Credential Issuer identifier the wallet fetches metadata from. "+
			"Defaults to -issuer, which is right only when this deployment is both")
	credTxCode := fs.Bool("tx-code", false,
		"require a Transaction Code, delivered to the holder by another channel. "+
			"Defends against somebody photographing the QR code over their shoulder")
	credTxLength := fs.Int("tx-code-length", 6, "digits in the generated transaction code")
	credByReference := fs.Bool("by-reference", false,
		"`credential offer`: keep the offer here and print a short address to it, for a QR code")
	credAuthorizationCode := fs.Bool("authorization-code", false,
		"`credential offer`: have the holder sign in to take the offer up, rather than handing the wallet a code")
	credTTL := fs.Duration("offer-expires", 5*time.Minute,
		"how long the pre-authorized code lasts. Short by design: section 3.5 says "+
			"it MUST be short lived, and it is redeemed within seconds of being scanned")
	credRootCert := fs.String("root-cert", "",
		"PEM file of a CA an OID4VCI key proof's x5c chain may verify to (credential trust-root), "+
			"of the CAs a believed issuer's credentials carry their x5c chain to (idp vp-issuer), "+
			"or of the IACA certificates an mdoc's document signer leads to (idp add -credential-format mso_mdoc, "+
			"idp vp-iaca)")
	idpMFAAMR := fs.String("upstream-amr", "",
		"comma-separated amr values in a provider's ID token that count as multi-factor (idp trust-mfa)")
	idpMFAACR := fs.String("upstream-acr", "",
		"comma-separated acr values in a provider's ID token that count as multi-factor (idp trust-mfa)")
	idpStoreTokens := fs.Bool("store-tokens", true, "`idp store-tokens`: keep what the provider hands over; "+
		"false removes everything kept")
	migrationTokenEndpoint := fs.String("token-endpoint", "",
		"the old provider's https token endpoint, whose password grant verifies a migrating user "+
			"(migration-source add -kind oidc_password)")
	migrationScope := fs.String("migration-scope", "openid",
		"the scope asked for in the old provider's password grant (migration-source add)")
	bindDNTemplate := fs.String("bind-dn-template", "",
		"the DN a migrating user binds as, with {username} once, e.g. uid={username},ou=people,dc=example,dc=com "+
			"(migration-source add -kind ldap)")
	streamStatus := fs.String("status", "",
		"a Shared Signals stream's status: enabled, paused or disabled (ssf set-status); "+
			"an organisation's: active or suspended (instance org-status)")
	racParams := fs.String("rac-params", "",
		"comma-separated name=value guacd parameters for a remote-access connection, e.g. "+
			"security=nla,ignore-cert=true; empty clears them (rac set-parameters)")
	racMaxConnections := fs.Int("max-connections", 0, "how many may hold it at once, 0 for no limit (rac limits)")
	racMaxDuration := fs.Duration("max-duration", 0, "how long one session may last, 0 for no limit (rac limits)")
	credRequireAttestation := fs.Bool("require-key-attestation", false,
		"issue this credential only to a key a trusted attester vouches for (credential define)")
	credDeferred := fs.Bool("deferred", false, "hold each request for this credential for a decision (credential define)")
	credWalletInitiated := fs.Bool("wallet-initiated", false,
		"let anybody signed in ask for this credential from a wallet, with no offer naming them (credential define)")
	credRevocable := fs.Bool("revocable", false,
		"give each credential a place in a status list, so that it can be revoked (credential define)")
	credIssued := fs.String("credential", "", "the id `credential issued` shows (credential revoke)")
	credRequest := fs.String("request", "", "the id `credential requests` shows (credential decide)")
	credDecision := fs.String("decision", "", "approve or deny (credential decide)")
	localeTag := fs.String("locale", "",
		"BCP 47 language tag for this person's security notices, e.g. de or pt-BR. "+
			"Empty clears it, which returns them to the deployment default. "+
			"For a message, the language it is reworded in; for client name, the language of the name")
	messageKey := fs.String("message-key", "", "the message to reword; `signari i18n keys` prints every key (message set|remove)")
	messageText := fs.String("message-text", "", "what it says instead, as plain text (message set)")
	attestation := fs.String("attestation", "none",
		"WebAuthn attestation conveyance: none, indirect, direct or enterprise. "+
			"Anything but none is required before -aaguids means anything")
	aaguids := fs.String("aaguids", "",
		"comma-separated authenticator model identifiers (AAGUIDs, as uuids) this "+
			"organisation accepts. Empty accepts every authenticator")
	refuseCloned := fs.Bool("refuse-cloned", true,
		"`webauthn policy`: refuse a passkey whose signature counter did not advance, the sign "+
			"of a copied authenticator (false records it and signs the person in)")
	userVerification := fs.String("user-verification", "required",
		"`webauthn policy`: at a passkey sign-in, required (a PIN or biometric; the sign-in is "+
			"multi-factor) or preferred (a key without one signs in, single-factor)")
	residentKey := fs.String("resident-key", "required",
		"`webauthn policy`: at registration, required (usernameless sign-in), preferred or discouraged")
	attachment := fs.String("attachment", "",
		"`webauthn policy`: the kind of authenticator the browser offers at registration: "+
			"platform, cross-platform, or empty for any")
	webauthnAlgs := fs.String("algorithms", "",
		"`webauthn policy`: the signature algorithms offered at registration, in preference "+
			"order, from ES256, ES384, ES512, RS256, RS384, RS512, PS256, PS384, PS512, EdDSA "+
			"(empty offers all of them, in that order)")
	ceremonyTimeout := fs.Duration("ceremony-timeout", 5*time.Minute,
		"`webauthn policy`: how long the browser waits for the authenticator and the challenge "+
			"is held, 30s to 5m")
	webauthnHints := fs.String("hints", "",
		"`webauthn policy`: comma-separated hints for the browser: security-key, client-device, hybrid")
	upstreamClaim := fs.String("claim", "",
		"claim name as the upstream provider spells it, e.g. department")
	localAttribute := fs.String("attribute", "",
		"name of the local user attribute the claim lands in (declared with the Admin API's PUT /admin/organizations/{orgID}/attributes)")
	mapOverwrite := fs.Bool("overwrite", false,
		"let a sign-in replace a value already stored. Off by default: it makes the "+
			"upstream provider the system of record for that attribute")
	mapMaxLength := fs.Int("max-length", 256,
		"longest accepted value; longer is refused rather than truncated")
	remoteGroup := fs.String("remote-group", "",
		"group name or DN exactly as the directory reports it")
	radiusVLAN := fs.Int("vlan", 0, "VLAN id (1-4094) this group's members are placed on; 0 sets none")
	radiusFilterID := fs.String("filter-id", "",
		"RADIUS Filter-Id: the name of a filter list already configured on the device")
	radiusPriority := fs.Int("priority", 0,
		"which row wins when somebody is in several authorised groups; highest first")
	radiusSessionTimeout := fs.Int("session-timeout", 0, "RADIUS Session-Timeout, in seconds; 0 sets none")
	radiusClass := fs.String("radius-class", "", "RADIUS Class, which the device echoes in accounting")
	radiusVendor := fs.String("vendor-attributes", "", "vendor-specific RADIUS attributes, comma-separated "+
		"`vendor:type=value`, by the numbers the device documents")
	providerClaims := fs.String("claims", "",
		"comma-separated claim names this token hook may add. A hook can add nothing "+
			"that is not listed here, whatever it returns")
	tokenClients := fs.String("clients", "",
		"comma-separated client ids this admin token may act on; empty means every client in its organisation")
	tokenAttributes := fs.String("attributes", "",
		"comma-separated user attributes this admin token may read, set or release; empty means every attribute "+
			"in its organisation")
	cibaDelivery := fs.String("delivery", "poll",
		"CIBA token delivery mode: poll, ping or push. ping and push have this issuer "+
			"POST to a URL the client supplies, which is why they are set here and not "+
			"through dynamic registration")
	cibaNotifyURL := fs.String("notification-endpoint", "",
		"https URL a ping or push delivers to (CIBA Core 1.0 section 7.3)")
	grantPower := fs.Bool("grant", false,
		"grant the capability instead of revoking it")
	sessionMax := fs.Int("max-sessions", 0,
		"most concurrent sign-in sessions one person may hold; 0 is unlimited")
	sessionBehaviour := fs.String("when-exceeded", "deny",
		"what happens at the limit: deny the new sign-in, or evict_oldest to end the "+
			"least recently authenticated session and let the new one through")
	passwordBinds := fs.String("binds", "",
		"allow, or refuse_when_mfa: whether LDAP binds, RADIUS PAP and outposts, which carry "+
			"only a password, may sign in somebody the sign-in flow would ask for a second factor")
	calibrateTarget := fs.Duration("target", 250*time.Millisecond,
		"`passwords calibrate`: how long one password hash should take on this host")
	totpAlgorithm := fs.String("totp-algorithm", "SHA1",
		"`instance totp-policy`: the hash new authenticator apps are enrolled with; `user assign-otp`: "+
			"the token's. SHA1, SHA256 or SHA512")
	totpDigits := fs.Int("totp-digits", 6, "`instance totp-policy` / `user assign-otp`: digits per code, 6 or 8")
	totpPeriod := fs.Duration("totp-period", 30*time.Second,
		"`instance totp-policy` / `user assign-otp`: how long a time-based code lasts, 30s or 60s")
	pskcKeyFile := fs.String("key-file", "", "the key a vendor sent for a PSKC file, in hex (import pskc)")
	pskcAssignments := fs.String("assignments", "", "a CSV of serial,person,code[,next-code] (import pskc)")
	seedFile := fs.String("seed-file", "",
		"`user assign-otp`: a file holding the token's seed, as base32 or hex (from the vendor's seed "+
			"list); read from a file so it never appears in a process list or shell history")
	hotp := fs.Bool("hotp", false, "`user assign-otp`: the token is counter-based (HOTP), not time-based")
	yubicoOTP := fs.Bool("yubico", false,
		"`user assign-otp`: the token is a YubiKey's Yubico OTP slot; -seed-file holds its private ID and AES key "+
			"in hex, and -code is an OTP it types now")
	otpCode := fs.String("code", "", "`user assign-otp`: the code the token shows now, proving the seed is its own")
	otpNextCode := fs.String("next-code", "",
		"`user assign-otp -hotp`: the code after -code, so a wrong seed cannot match one code by chance")
	factorKind := fs.String("factor", "",
		"`user remove-factor`: totp, email_otp, sms_otp, duo, webauthn or recovery")
	factorID := fs.String("factor-id", "",
		"`user remove-factor`: which passkey (its id from GET /admin/users/{id}/factors), "+
			"when the person holds several")
	linkExpires := fs.Duration("link-expires", 0,
		"`user passkey-link`: how long the emailed link works, 1m to 168h (default 24h)")
	smsNumbers := fs.String("sms-numbers", "",
		"`instance sms-numbers`: stored, or hashed to keep only a keyed hash of each SMS number, "+
			"which the person retypes to be sent a code")
	freeAttempts := fs.Int("free-attempts", 0,
		"`instance login-throttle`: wrong passwords for one account before the sign-in delay begins, 1 to 20")
	maxLoginDelay := fs.Duration("max-delay", 0,
		"`instance login-throttle`: the longest the sign-in delay grows to, 1m to 24h")
	mailFrom := fs.String("mail-from", "", "`instance mail-sender`: the address this organisation's mail comes from")
	mailFromName := fs.String("mail-from-name", "", "`instance mail-sender`: the name shown beside that address")
	dkimSelector := fs.String("dkim-selector", "",
		"`instance mail-sender`: the DKIM selector your mail provider signs with, so the key can be checked")
	clearMailSender := fs.Bool("clear", false,
		"`instance mail-sender`: take the organisation's mail back to the deployment's sender")
	rememberDays := fs.Int("days", -1,
		"`instance remember-device`: days a device a person chooses to remember after a second "+
			"factor is not asked for one again, 1 to 90; 0 turns it off")
	reauthWindow := fs.Duration("window", 0,
		"`instance reauth-window`: how recently a session must have been signed in to change "+
			"the account from /account, 1m to 24h (default 10m)")
	sessionLifetime := fs.Duration("lifetime", 0,
		"`instance session-lifetime`: how long a session lasts from sign-in, 5m to 720h (default 12h); "+
			"omit to keep the current one")
	sessionIdle := fs.Duration("idle", -1,
		"`instance session-lifetime`: how long a session lasts unused, 5m to the lifetime, or 0 for "+
			"no limit; omit to keep the current one")
	offlineLifetime := fs.Duration("offline", -1,
		"`instance session-lifetime`: how long a grant of offline_access lasts from when it is given, 1h to "+
			"8760h (default 720h), or 0 to end it with its session; omit to keep the current one")
	persistentSessions := fs.String("persistent", "",
		"`instance session-lifetime`: on or off, whether the sign-in page offers \"stay signed in on this "+
			"device\", a session cookie that outlasts the browser; omit to keep the current setting")
	newDeviceNotice := fs.String("notice", "",
		"`instance new-device-notice`: on or off, whether a sign-in from a new device is mailed to the person")
	setEnabled := fs.Bool("enabled", true, "whether the object is in service")
	onMissing := fs.String("on-missing", "",
		"what a directory sync does with somebody the directory no longer returns: "+
			"report (name them and change nothing) or deactivate")
	maxDeactivate := fs.Int("max-deactivate", -1,
		"percentage of an organisation a single sync may deactivate before the whole "+
			"plan is refused. The guard against a bad fetch reading as 'everybody left'")
	signAssertions := fs.Bool("sign-assertions", true, "sign the SAML assertion")
	signResponses := fs.Bool("sign-responses", false, "sign the SAML response envelope")
	assertionLifetime := fs.Int("assertion-lifetime", 0,
		"seconds a SAML assertion stays valid, 30 to 3600; 0 leaves it unchanged")
	signatureAlg := fs.String("signature-alg", "",
		"what a SAML provider is signed with: rsa-sha256 (the active RS256 key) or "+
			"ecdsa-sha256 (the active ES256 key); empty leaves it unchanged")
	samlAttrName := fs.String("attribute-name", "",
		"the SAML attribute name group membership is released under (saml group-release)")
	rpID := fs.String("rp-id", "",
		"WebAuthn Relying Party ID: a bare domain, no scheme, port or path. Passkeys "+
			"are unavailable until this is set, and it can never be widened afterwards")
	relatedOrigins := fs.String("related-origins", "",
		"`instance related-origins`: comma-separated web origins (https://host[:port]) a passkey "+
			"under the RP ID may also be used from; empty clears them")

	cmd := args[0]
	rest := args[1:]
	switch cmd {
	case "help":
		return commandHelp(os.Stdout, fs, rest)
	case "-h", "-help", "--help":
		return commandHelp(os.Stdout, fs, rest)
	case "completion":
		return printCompletion(os.Stdout, rest)
	case "api":
		return apiCommand(fs, rest, apiData, ifMatch, adminURL, tokenFile, timeout)
	}
	if twoWordCommands[cmd] {
		switch {
		case len(rest) > 0 && (rest[0] == "-h" || rest[0] == "-help" || rest[0] == "--help"):
			return commandHelp(os.Stdout, fs, []string{cmd})
		case len(rest) == 0 || strings.HasPrefix(rest[0], "-"):
			_ = commandHelp(os.Stderr, fs, []string{cmd})
			return usageError{fmt.Errorf("no command given: signari %s takes one of the commands above", cmd)}
		}
		cmd, rest = cmd+" "+rest[0], rest[1:]
	}
	// The command's own flags, over the values defined above (commandflags.go).
	cfs, err := commandFlagSet(fs, cmd)
	if err != nil {
		return err
	}
	if err := cfs.Parse(rest); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printCommandHelp(os.Stdout, cmd, cfs)
			return nil
		}
		return usageError{fmt.Errorf("%w; `signari help %s` lists the flags it takes", err, cmd)}
	}
	// Parsing stops at the first word that is not a flag, so whatever followed
	// it would be ignored without a word: `user create -email a junk -org b`
	// creating a user in no organisation.
	if cfs.NArg() > 0 {
		return usageError{fmt.Errorf("signari %s takes flags only, and %q is not one", cmd, cfs.Arg(0))}
	}
	fs = cfs
	timeoutGiven := false
	fs.Visit(func(f *flag.Flag) { timeoutGiven = timeoutGiven || f.Name == "timeout" })
	if *timeout < 0 {
		return fmt.Errorf("-timeout must not be negative; 0 means no limit")
	}
	runFor := commandTimeout(cmd, *timeout, timeoutGiven)
	// `policy test` needs no database either: checking a file before it is
	// deployed is something you do in CI, where there is no database to reach.
	// Both run without a database: checking a file before it is deployed, and
	// drawing one, are things you do in CI where there is no database to reach.
	switch cmd {
	case "policy test":
		return policyTest(*policyFile)
	case "ech new":
		return echNew(os.Stdout, *echPublicName, *outFile, *echConfigID)
	case "policy graph":
		return policyGraph(*policyFile, *outFile)
	case "authz test":
		return authzTest(*modelFile)
	// The flow commands read a file and nothing else, for the same reason: a
	// flow that would not load must fail in CI, not on the next restart.
	case "flow test":
		return flowTest(*flowFile)
	case "flow paths":
		return flowPaths(*flowFile, *flowName)
	case "flow show":
		return flowShow()
	// Measures this host, so it runs where the engine will, and needs no
	// database.
	case "passwords calibrate":
		return passwordsCalibrate(os.Stdout, *calibrateTarget)
	// What this binary is, answerable on a machine with no database: a
	// release script checks the pin with it before tagging.
	case "version":
		return printVersion(os.Stdout, *outputFormat)
	// The theme commands read files and nothing else. Dispatched here, before a
	// DSN is required, because validating a theme is something you do in CI --
	// where there is no database to reach and no reason to need one.
	case "theme check":
		return themeCheck(*themeDir)
	case "theme eject":
		return themeEject(*themeDir, *themeOnly, *themeForce)
	case "theme list":
		return themeList(*themeDir)
	// Same reasoning as the theme commands: files only, no database, so a
	// pipeline can refuse a half-translated catalogue before it is deployed.
	case "i18n list":
		return i18nList(*themeDir)
	case "i18n status":
		return i18nStatus(*themeDir)
	case "i18n keys":
		return i18nKeys(*themeDir)
	// `setup` makes the engine's connection rather than being given one: it
	// reaches PostgreSQL as a superuser, once, and writes signari_engine's DSN
	// to the env file (setup.go).
	case "setup":
		given, args := map[string]bool{}, map[string]string{}
		fs.Visit(func(f *flag.Flag) { given[f.Name], args[f.Name] = true, f.Value.String() })
		sctx, scancel := commandContext(runFor)
		defer scancel()
		return setupCmd(sctx, os.Stdout, os.Stderr, thisHost(), setupFlags{issuer: *issuer, email: *email,
			superuserDSN: *superuserDSN, superuserDSNFile: *superuserDSNFile, database: *setupDatabase,
			addr: *addr, rootKeyFile: *setupRootKeyFile, envFile: *setupEnvFile, yes: *setupYes,
			dryRun: *dryRun, check: *setupCheckOnly, json: *doctorJSON, printRootKey: *printRootKey,
			logFile: *setupLogFile, tls: *setupTLS, tlsCert: *tlsCert, tlsKey: *tlsKey,
			trustedProxies: *setupTrustedProxies, compose: *setupCompose, image: *setupImage, given: given,
			args: args})
	// For a container's healthcheck: the engine's image has no shell or curl.
	case "healthcheck":
		addrGiven := false
		fs.Visit(func(f *flag.Flag) { addrGiven = addrGiven || f.Name == "addr" })
		hctx, hcancel := commandContext(runFor)
		defer hcancel()
		return healthcheck(hctx, os.Stdout, serveAddr(*addr, addrGiven, os.Getenv), *tlsCert)
	// `uninstall` removes what the installer and setup recorded making
	// (uninstall.go), reaching PostgreSQL as setup does only to drop the
	// database it was asked to.
	case "uninstall":
		uctx, ucancel := commandContext(runFor)
		defer ucancel()
		return uninstallCmd(uctx, os.Stdout, os.Stderr, thisHost(), uninstallFlags{dryRun: *dryRun, yes: *setupYes,
			json: *doctorJSON, deleteRootKey: *uninstallDeleteKey, dropDatabase: *uninstallDropDB, confirm: *eraseConfirm,
			superuserDSN: *superuserDSN, superuserDSNFile: *superuserDSNFile, compose: *setupCompose})
	}

	// `outpost run` is the whole point of an outpost: it holds NO database
	// credentials. Dispatched before the DSN is required, because requiring one
	// would defeat the feature entirely.
	if cmd == "outpost run" {
		return outpostRun(*outpostCore, *outpostToken, *outpostKind, *addr, *ldapBaseDN,
			*tlsCert, *tlsKey, *outpostLDAPInsecure, *outpostRADIUSClients)
	}

	// `kerberos check` needs no database. It answers "will this keytab work",
	// which is a question about files and clocks, and it must be runnable on the
	// machine that will serve SPNEGO before anything else is configured.
	if cmd == "kerberos check" {
		return kerberosCheck(*keytabPath, *krbRealm, *krbSPN)
	}
	// `kerberos principals` needs no database either: it asks the realm what it
	// holds, which is a question worth answering before deciding to sync it.
	if cmd == "kerberos principals" {
		pctx, pcancel := commandContext(runFor)
		defer pcancel()
		return kerberosPrincipals(pctx, *krbRealm, *krbAdmin, *keytabPath)
	}

	// An audit archive is checked from the file alone, on whatever machine
	// holds it, which is the point of writing one.
	if cmd == "audit verify" {
		if *file != "" {
			return auditVerifyFile(*file)
		}
	}

	// `brand check` needs no database: it answers "would this palette be
	// readable", which is arithmetic, and an operator should be able to try
	// colours before committing to them.
	if cmd == "brand check" {
		return brandCheck(*brandPrimary, *brandOnPrimary, *brandBackground, *brandText)
	}

	// `proxy check` deliberately runs BEFORE the database is required. It is a
	// black-box prober: it must be runnable from a laptop, from CI, or from
	// outside the network entirely -- which is where an attacker sits, and
	// therefore the only place the answer is meaningful. Needing the database
	// would confine it to the one host where the result matters least.
	if cmd == "proxy check" {
		pctx, pcancel := commandContext(runFor)
		defer pcancel()
		return proxyCheck(pctx, *appURL, *issuer, *origin, *probePath, *insecure)
	}

	// The endpoint mode (endpoint.go): given -admin-url, these make their change
	// through the Admin API and need no database. Only the flag switches it, so
	// a SIGNARI_ADMIN_URL set for `signari api` sends nothing else there.
	switch cmd {
	case "user create":
		if *adminURL != "" {
			return withAPI(*adminURL, *tokenFile, runFor, func(ctx context.Context, c *apiClient) error {
				return endpointUserCreate(ctx, c, *orgID, *email, *password)
			})
		}
	case "group create":
		if *adminURL != "" {
			return withAPI(*adminURL, *tokenFile, runFor, func(ctx context.Context, c *apiClient) error {
				return endpointGroupCreate(ctx, c, *orgID, *groupName, *name)
			})
		}
	case "admin-token create":
		if *adminURL != "" {
			expiresGiven := false
			fs.Visit(func(f *flag.Flag) { expiresGiven = expiresGiven || f.Name == "expires-in" })
			return withAPI(*adminURL, *tokenFile, runFor, func(ctx context.Context, c *apiClient) error {
				return endpointTokenCreate(ctx, c, *name, *orgID, *tokenScopes, *tokenExpires, expiresGiven,
					*tokenClients, *inviteGroups, *tokenAttributes)
			})
		}
	case "admin-token list":
		if *adminURL != "" {
			return withAPI(*adminURL, *tokenFile, runFor, endpointTokenList)
		}
	case "admin-token revoke":
		if *adminURL != "" {
			return withAPI(*adminURL, *tokenFile, runFor, func(ctx context.Context, c *apiClient) error {
				return endpointTokenRevoke(ctx, c, *tokenID)
			})
		}
	case "role list":
		if *adminURL != "" {
			return withAPI(*adminURL, *tokenFile, runFor, func(ctx context.Context, c *apiClient) error {
				return endpointRoleList(ctx, c, *orgID)
			})
		}
	case "role revoke":
		if *adminURL != "" {
			return withAPI(*adminURL, *tokenFile, runFor, func(ctx context.Context, c *apiClient) error {
				return endpointRoleRevoke(ctx, c, *orgID, *bindingID)
			})
		}
	}

	if *dsn == "" {
		return fmt.Errorf("no -dsn given and SIGNARI_DSN is unset")
	}

	ctx, cancel := commandContext(runFor)
	defer cancel()

	conn, err := connectDB(ctx, *dsn)
	if err != nil {
		return fmt.Errorf("connecting: %w", err)
	}
	defer func() { _ = conn.Close(ctx) }()

	// Every write this session makes is an administrator's edit, so it moves
	// core.config_version in its own transaction (migration 0139's trigger
	// reads this). Session-level, on this connection only: `serve` opens its
	// own pool, whose request-path writes are not edits and must not bump.
	if cmd != "serve" {
		if _, err := conn.Exec(ctx, `SELECT set_config('signari.cli_write', 'on', false)`); err != nil {
			return fmt.Errorf("marking this session as the operator CLI: %w", err)
		}
		// And every command that changed something leaves an audit record:
		// one naming the command and the flags it was given, written once it
		// has succeeded, unless it wrote its own (migration 0140). About 115
		// commands wrote and audited nothing, and a list of the ones that must
		// is a list the next command is missing from.
		defer func() {
			if err != nil {
				return
			}
			var given []string
			fs.Visit(func(f *flag.Flag) { given = append(given, f.Name) })
			// Not under the command's deadline: a command that committed a
			// moment before it expired is still recorded.
			rctx, rcancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer rcancel()
			if _, rerr := store.RecordCLICommand(rctx, conn, cmd, given, *orgID, *clientID, cliOperator()); rerr != nil {
				err = fmt.Errorf("the command succeeded and its audit record could not be written: %w", rerr)
			}
		}()
	}

	switch cmd {
	case "migrate bootstrap":
		return up(ctx, conn, migrate.TierBootstrap, *to, migrationOptions(*lockTimeout, *statementTimeout))
	case "migrate up":
		return up(ctx, conn, migrate.TierCore, *to, migrationOptions(*lockTimeout, *statementTimeout))
	case "migrate all":
		// One command so the container image needs no shell to chain two.
		// The runtime image is distroless -- there is no /bin/sh to fall back on,
		// and adding one to a security product to save a CLI verb is a bad trade.
		opts := migrationOptions(*lockTimeout, *statementTimeout)
		if err := up(ctx, conn, migrate.TierBootstrap, *to, opts); err != nil {
			return err
		}
		return up(ctx, conn, migrate.TierCore, *to, opts)
	case "migrate status":
		return status(ctx, conn, *outputFormat)
	case "migrate fingerprint":
		return printFingerprint(ctx, conn)
	case "doctor":
		return doctorCmd(ctx, conn, *issuer, *doctorJSON)
	case "verify":
		if err := migrate.Verify(ctx, conn); err != nil {
			return err
		}
		fmt.Println("schema ok")
		return nil
	case "instance create":
		return instanceCreate(ctx, conn, *issuer, *name)
	case "user create":
		return userCreate(ctx, conn, *orgID, *email, *password)
	case "user locale":
		return userLocale(ctx, conn, *orgID, *email, *localeTag)
	case "user remove-factor":
		return userRemoveFactor(ctx, conn, *orgID, *email, *factorKind, *factorID)
	case "user unlock":
		return userUnlock(ctx, conn, *orgID, *email)
	case "user approve":
		return userApprove(ctx, conn, *orgID, *email)
	case "user passkey-link":
		return userPasskeyLink(ctx, conn, *orgID, *email, *linkExpires)
	case "instance login-throttle":
		return instanceLoginThrottle(ctx, conn, *orgID, *freeAttempts, *maxLoginDelay)
	case "instance mail-sender":
		return instanceMailSender(ctx, conn, *orgID, *mailFrom, *mailFromName, *dkimSelector, *clearMailSender)
	case "instance sms-numbers":
		return instanceSMSNumbers(ctx, conn, *orgID, *smsNumbers)
	case "instance totp-policy":
		return instanceTOTPPolicy(ctx, conn, *orgID, mfa.Params{Algorithm: mfa.Algorithm(*totpAlgorithm),
			Digits: *totpDigits, Period: *totpPeriod})
	case "user assign-otp":
		if *yubicoOTP {
			if *hotp || *otpNextCode != "" {
				return fmt.Errorf("-yubico is proved by one OTP: not with -hotp or -next-code")
			}
			return userAssignYubico(ctx, conn, *orgID, *email, *seedFile, *otpCode)
		}
		return userAssignOTP(ctx, conn, *orgID, *email, *seedFile, *hotp, mfa.Params{
			Algorithm: mfa.Algorithm(*totpAlgorithm), Digits: *totpDigits, Period: *totpPeriod},
			*otpCode, *otpNextCode)
	case "client set-ciba":
		return clientSetCIBA(ctx, conn, *clientID, *cibaDelivery, *cibaNotifyURL)
	case "group impersonation":
		return groupImpersonation(ctx, conn, *orgID, *groupName, *grantPower)
	case "instance add-alias":
		return instanceAddAlias(ctx, conn, *issuerAlias, *aliasRetire)
	case "instance retire-alias":
		return instanceRetireAlias(ctx, conn, *issuerAlias, *aliasRetire)
	case "instance aliases":
		return instanceAliases(ctx, conn, *outputFormat)
	case "instance session-limit":
		return instanceSessionLimit(ctx, conn, *orgID, *sessionMax, *sessionBehaviour)
	case "instance password-binds":
		return instancePasswordBinds(ctx, conn, *orgID, *passwordBinds)
	case "instance reauth-window":
		return instanceReauthWindow(ctx, conn, *orgID, *reauthWindow)
	case "instance session-lifetime":
		return instanceSessionLifetime(ctx, conn, *orgID, *sessionLifetime, *sessionIdle, *offlineLifetime,
			*persistentSessions)
	case "instance remember-device":
		return instanceRememberDevice(ctx, conn, *orgID, *rememberDays)
	case "instance new-device-notice":
		return instanceNewDeviceNotice(ctx, conn, *orgID, *newDeviceNotice)
	case "instance org-status":
		return instanceOrgStatus(ctx, conn, *orgID, *streamStatus)
	case "instance org-delete":
		return instanceOrgDelete(ctx, conn, *orgID, *eraseConfirm)
	case "instance org-budgets":
		tokensGiven, signInsGiven := false, false
		fs.Visit(func(f *flag.Flag) {
			tokensGiven = tokensGiven || f.Name == "tokens-per-minute"
			signInsGiven = signInsGiven || f.Name == "sign-ins-per-minute"
		})
		return instanceOrgBudgets(ctx, conn, *orgID, *tokensPerMinute, *signInsPerMinute, tokensGiven, signInsGiven)
	case "webauthn policy":
		algs, err := webauthnAlgorithms(*webauthnAlgs)
		if err != nil {
			return err
		}
		if *ceremonyTimeout%time.Second != 0 {
			return fmt.Errorf("-ceremony-timeout is held in whole seconds, not %s", *ceremonyTimeout)
		}
		return webauthnPolicySet(ctx, conn, *orgID, store.WebAuthnPolicy{
			Conveyance: *attestation, AllowedAAGUIDs: strings.Split(*aaguids, ","), RefuseCloned: *refuseCloned,
			UserVerification: *userVerification, ResidentKey: *residentKey, Attachment: *attachment,
			Algorithms: algs, TimeoutSeconds: int(*ceremonyTimeout / time.Second),
			Hints: splitList(*webauthnHints)})
	case "webauthn show":
		return webauthnPolicyShow(ctx, conn)
	case "client set-tls":
		return clientSetTLS(ctx, conn, *clientID, *tlsSubjectDN, *tlsSANDNS, *tlsSANURI,
			*tlsSANIP, *tlsSANEmail, *spCert, *tlsBound)
	case "erase subject":
		return eraseSubjectCmd(ctx, conn, *eraseSubject, *eraseConfirm, *eraseDeactivate)
	case "restore finalize":
		return restoreFinalize(ctx, conn, *eraseConfirm)
	case "client set-assertion-issuers":
		return clientSetAssertionIssuers(ctx, conn, *clientID, *assertionIssuers)
	case "client set-exchange-containment":
		return clientSetExchangeContainment(ctx, conn, *clientID, *exchangeAudMatch)
	case "client id-jag-allow":
		return clientIDJAGAllow(ctx, conn, *clientID, *idJAGAudience, *idJAGRemoteClient, *idJAGResources, *tokenScopes, *alg)
	case "client id-jag-audiences":
		return clientIDJAGAudiences(ctx, conn, *clientID, *outputFormat)
	case "client id-jag-forget":
		return clientIDJAGForget(ctx, conn, *clientID, *idJAGAudience)
	case "client set-exchange":
		return clientSetExchange(ctx, conn, *clientID, *mayExchange, *exchangeAudiences)
	case "client set-logout":
		// The back channel only when asked: dynamic registration sets it too,
		// and a run about the front channel must not clear it.
		var backchannel *string
		var backchannelSession *bool
		// Not a switch: the dispatch's `case` labels are read as command names.
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "backchannel-uri" {
				backchannel = backchannelURI
			}
			if f.Name == "backchannel-sid" {
				backchannelSession = backchannelSID
			}
		})
		return clientSetLogout(ctx, conn, *clientID, *postLogoutRedirects, *frontchannelURI, *frontchannelSID,
			backchannel, backchannelSession)
	case "client set-lifetimes":
		var grace *time.Duration
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "refresh-grace" {
				grace = refreshGrace
			}
		})
		return clientSetLifetimes(ctx, conn, *clientID, *accessTTL, *refreshTTL, grace, *consentTTL)
	case "client name":
		return clientLocalizedName(ctx, conn, *clientID, *localeTag, *name, *removeMember)
	case "client set-alg":
		var accessAlg, responseAlg, userinfoAlg, introspectionAlg *string
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "access-alg" {
				accessAlg = clientAccessAlg
			}
			if f.Name == "response-alg" {
				responseAlg = clientResponseAlg
			}
			if f.Name == "userinfo-alg" {
				userinfoAlg = clientUserinfoAlg
			}
			if f.Name == "introspection-alg" {
				introspectionAlg = clientIntrospectionAlg
			}
		})
		return clientSetAlg(ctx, conn, *clientID, *alg, accessAlg, responseAlg, userinfoAlg, introspectionAlg)
	case "client set-issuer-alias":
		return clientSetSwitch(ctx, conn, *clientID, store.ClientSettings{IssuerAlias: issuerAlias},
			map[bool]string{true: "tokens are minted under this instance's own issuer",
				false: "tokens are minted under " + *issuerAlias}[*issuerAlias == ""])
	case "client set-par":
		return clientSetSwitch(ctx, conn, *clientID, store.ClientSettings{RequirePAR: requirePAR},
			map[bool]string{true: "authorization must be pushed first (RFC 9126)",
				false: "authorization may start without pushing"}[*requirePAR])
	case "client set-signed-requests":
		return clientSetSwitch(ctx, conn, *clientID, store.ClientSettings{RequireSignedRequest: requireSigned},
			map[bool]string{true: "authorization must be a signed request object (RFC 9101)",
				false: "authorization may be unsigned"}[*requireSigned])
	case "client set-state":
		return clientSetSwitch(ctx, conn, *clientID, store.ClientSettings{RequireState: requireState},
			map[bool]string{true: "an authorization request must carry state",
				false: "state is the client's own choice"}[*requireState])
	case "client set-id-token-claims":
		return clientSetSwitch(ctx, conn, *clientID, store.ClientSettings{ScopeClaimsInIDToken: inIDToken},
			map[bool]string{true: "the claims its scopes release are in its ID tokens and at userinfo",
				false: "the claims its scopes release are at userinfo, and in its ID tokens only when asked for there"}[*inIDToken])
	case "client set-admin-api":
		return clientSetAdminAPI(ctx, conn, *clientID, *adminAPI)
	case "client set-token-format":
		return clientSetSwitch(ctx, conn, *clientID, store.ClientSettings{AccessTokenFormat: tokenFormat},
			"its access tokens are "+*tokenFormat+" from the next one issued")
	case "client set-profile":
		return clientSetSwitch(ctx, conn, *clientID, store.ClientSettings{SecurityProfile: securityProfile},
			"held to the "+*securityProfile+" security profile")
	case "client set-subject-type":
		return clientSetSwitch(ctx, conn, *clientID, store.ClientSettings{SubjectType: subjectType, Sector: sector},
			"its tokens name people as "+*subjectType+" subjects from the next one issued, and it will not "+
				"recognise anybody it knew by the old ones")
	case "client set-roles-claim":
		said := "its tokens carry no roles"
		if *upstreamClaim != "" {
			said = "its tokens carry a person's roles in " + *upstreamClaim
		}
		return clientSetSwitch(ctx, conn, *clientID, store.ClientSettings{RolesClaim: upstreamClaim}, said)
	case "client set-login-ui":
		said := "a sign-in for it uses this server's page"
		if *subURL != "" {
			said = "a sign-in for it goes to " + *subURL + ", and may be walked over JSON"
		}
		return clientSetSwitch(ctx, conn, *clientID, store.ClientSettings{LoginUI: subURL}, said)
	case "client set-first-party":
		return clientSetSwitch(ctx, conn, *clientID, store.ClientSettings{FirstParty: firstParty},
			map[bool]string{true: "first-party: the consent screen is skipped",
				false: "the consent screen is shown"}[*firstParty])
	case "client set-acr":
		if *minimumACR == "" {
			return fmt.Errorf("give -minimum-acr 1, 2, 3 or 4")
		}
		return clientSetSwitch(ctx, conn, *clientID, store.ClientSettings{MinimumACR: minimumACR},
			map[string]string{
				"1": "a single factor is accepted unless the client asks for more",
				"2": "multi-factor is required, at sign-in, at every approval and at every refresh; " +
					"a session with a single factor is asked for another",
				"3": "a passkey or security key is required, at sign-in, at every approval and at every " +
					"refresh: multi-factor that includes one, which a relaying page cannot obtain",
				"4": "a security key bound to its device is required, at sign-in, at every approval and " +
					"at every refresh; a synced passkey does not reach it",
			}[*minimumACR])
	case "client set-dpop":
		return clientSetDPoP(ctx, conn, *clientID, *dpopBound)
	case "client set-pkce":
		return clientSetPKCE(ctx, conn, *clientID, *requirePKCE)
	case "client set-hybrid":
		return clientSetHybrid(ctx, conn, *clientID, *reviewBy)
	case "client set-keys":
		return clientSetKeys(ctx, conn, *clientID, *jwksPath, *keepAuth)
	case "client set-encryption":
		var algGiven, encGiven bool
		fs.Visit(func(f *flag.Flag) {
			algGiven = algGiven || f.Name == "alg"
			encGiven = encGiven || f.Name == "enc"
		})
		return clientSetEncryption(ctx, conn, *clientID, *encryptFor, *alg, *contentEnc, algGiven, encGiven)
	case "client set-grants":
		return clientSetGrants(ctx, conn, *clientID, *grantTypes)
	case "client create":
		return clientCreate(ctx, conn, *orgID, *clientID, *name, *redirect, *public,
			*launchURL, *logoURL, *portalHidden, *requirePKCE)
	case "bootstrap":
		return bootstrap(ctx, conn, *issuer, *name, *slug, *email)
	case "serve":
		addrGiven := false
		fs.Visit(func(f *flag.Flag) { addrGiven = addrGiven || f.Name == "addr" })
		return serve(conn, serveAddr(*addr, addrGiven, os.Getenv), *tlsCert, *tlsKey, *adminAddr, *adminInsecure,
			*allowRLSBypass)
	case "janitor once":
		return janitorOnce(ctx, conn)
	case "import authentik":
		return importAuthentik(ctx, conn, *file, *orgID, *installID, !*apply)
	case "import keycloak":
		return importKeycloak(ctx, conn, *file, *orgID, *dryRun)
	case "import zitadel":
		return importZitadel(ctx, conn, *file, *orgID, *dryRun)
	case "import auth0":
		return importHostedService(ctx, conn, "auth0", *file, *orgID, *importVia, *dryRun)
	case "import okta":
		return importHostedService(ctx, conn, "okta", *file, *orgID, *importVia, *dryRun)
	case "import entra":
		return importHostedService(ctx, conn, "entra", *file, *orgID, *importVia, *dryRun)
	case "import shadow":
		return importShadow(ctx, conn, *file, *orgID, *dirDomain, !*apply)
	case "import pskc":
		return importPSKC(ctx, conn, *orgID, *file, *pskcKeyFile, *pskcAssignments, !*apply)
	case "dir add":
		bindPassword := *ldapPassword
		if flagGiven(fs, "ldap-password-file") {
			if flagGiven(fs, "ldap-password") {
				return usageError{errors.New("choose either -ldap-password-file or -ldap-password")}
			}
			if *kind != "ldap" || strings.TrimSpace(*ldapBindDN) == "" {
				return usageError{errors.New("-ldap-password-file requires -kind ldap and -ldap-bind-dn")}
			}
			bindPassword, err = readPrivateLine(*ldapPasswordFile, "-ldap-password-file")
			if err != nil {
				return err
			}
		}
		return dirAdd(ctx, conn, *orgID, *kind, *slug, *name, *file, *dirDomain,
			*dirImpersonate, *dirTenant, *dirFilter, *ldapURL, *ldapBindDN,
			bindPassword, *ldapBaseDN, *ldapFlavour, *ldapCA, *ldapStartTLS, *fetchGroups, *groupAttribute)
	case "dir sync":
		return dirSync(ctx, conn, *orgID, *slug, *apply)
	case "dir test":
		return dirTest(ctx, conn, *orgID, *slug)
	case "dir group-map":
		return dirGroupMap(ctx, conn, *orgID, *slug, *remoteGroup, *groupName, *removeMember)
	case "dir set":
		return dirSet(ctx, conn, *orgID, *slug, *onMissing, *maxDeactivate, fs, *setEnabled, *dryRun,
			*fetchGroups, *groupAttribute, *attributeMap, *syncInterval)
	case "dir list":
		return dirList(ctx, conn, *orgID, *outputFormat)
	case "rac add":
		credentials, err := racCredentials(*racUser, *racPasswordFile, *racKeyFile, *racPassphraseFile)
		if err != nil {
			return err
		}
		return racAdd(ctx, conn, *orgID, *slug, *name, *racProtocol, *racHost,
			*racPort, credentials, *groupName, *racRecording)
	case "rac list":
		return racList(ctx, conn, *outputFormat)
	case "rac disable":
		return racSetEnabled(ctx, conn, *orgID, *slug, false)
	case "rac enable":
		return racSetEnabled(ctx, conn, *orgID, *slug, true)
	case "rac set-parameters":
		return racSetParameters(ctx, conn, *orgID, *slug, *racParams)
	case "rac limits":
		var limit *int
		var longest *time.Duration
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "max-connections" {
				limit = racMaxConnections
			}
			if f.Name == "max-duration" {
				longest = racMaxDuration
			}
		})
		return racLimits(ctx, conn, *orgID, *slug, limit, longest)
	case "audit checkpoint":
		return auditCheckpoint(ctx, conn, *orgID, *declaredBy, *reason)
	case "audit verify":
		return auditVerify(ctx, conn, *auditHead)
	case "audit archive":
		return auditArchive(ctx, conn, *toDay, *outFile, *declaredBy)
	case "export audit":
		return exportAudit(ctx, conn, *orgID, *fromDay, *toDay, *outFile)
	case "export subject":
		return exportSubjectCmd(ctx, conn, *eraseSubject, *outFile)
	case "export org":
		return exportOrgCmd(ctx, conn, *orgID, *outFile)
	case "registration enable":
		return registrationEnable(ctx, conn, *orgID, *regOpen, *regMax, *tokenScopes, *regConfidential)
	case "registration token":
		return registrationToken(ctx, conn, *orgID, *name, *regUses, *tokenExpires)
	case "registration revoke":
		return registrationRevoke(ctx, conn, *orgID, *name, *tokenID)
	case "ssf add-source":
		return ssfAddSource(ctx, conn, *orgID, *name, *srcIssuer, *srcJWKS,
			*srcAudience, *ssfEvents, *ssfCritical)
	case "ssf poll-source":
		return ssfPollSource(ctx, conn, *orgID, *srcIssuer, *subURL, *clientID, *removeMember)
	case "ssf received":
		return ssfReceived(ctx, conn, *orgID, *outputFormat)
	case "ssf add-stream":
		return ssfAddStream(ctx, conn, *orgID, *clientID, *ssfEndpoint, *ssfToken, *ssfEvents, *ssfPoll)
	case "ssf list":
		return ssfListStreams(ctx, conn, *outputFormat)
	case "migration-source add":
		return migrationSourceAdd(ctx, conn, *orgID, *kind, *name, *migrationTokenEndpoint, *ldapURL,
			*extClientID, *extSecret, *migrationScope, *bindDNTemplate, *ldapStartTLS, *ldapCA, *krbRealm)
	case "migration-source enable":
		return migrationSourceSetEnabled(ctx, conn, *orgID, true)
	case "migration-source disable":
		return migrationSourceSetEnabled(ctx, conn, *orgID, false)
	case "migration-source show":
		return migrationSourceShow(ctx, conn, *orgID)
	case "migration-source test":
		return migrationSourceTest(ctx, conn, *orgID, *testUsername)
	case "migration-source remove":
		return migrationSourceRemove(ctx, conn, *orgID)
	case "ssf set-status":
		return ssfSetStatus(ctx, conn, *orgID, *clientID, *streamStatus, *reason)
	case "provider add":
		return providerAdd(ctx, conn, *orgID, *providerHook, *name, *providerURL,
			*providerMode, *providerTimeout, *providerPosition)
	case "provider list":
		return providerList(ctx, conn, *orgID, *outputFormat)
	case "provider remove":
		return providerRemove(ctx, conn, *orgID, *providerHook, *name)
	case "provider rotate":
		return providerRotate(ctx, conn, *orgID, *providerHook, *name)
	case "provider test":
		return providerTest(ctx, conn, *orgID, *providerHook, *name)
	case "provider claims":
		return providerClaimsSet(ctx, conn, *orgID, *providerHook, *name, *providerClaims)
	case "radius add-client":
		if flagGiven(fs, "secret-file") && flagGiven(fs, "secret") {
			return usageError{errors.New("choose either -secret-file or -secret")}
		}
		return radiusAddClient(ctx, conn, *orgID, *name, *radiusNet, *radiusSecret, *radiusSecretFile)
	case "radius disable-client":
		return radiusSetClientEnabled(ctx, conn, *orgID, *name, false)
	case "radius enable-client":
		return radiusSetClientEnabled(ctx, conn, *orgID, *name, true)
	case "radius list":
		return radiusListClients(ctx, conn, *outputFormat)
	case "radius authorize":
		return radiusAuthorize(ctx, conn, *orgID, *groupName, *radiusVLAN, *radiusFilterID, *radiusPriority,
			*radiusSessionTimeout, *radiusClass, *radiusVendor, *removeMember)
	case "proxy add-host":
		return proxyAddHost(ctx, conn, *orgID, *racHost)
	case "proxy list":
		return proxyListHosts(ctx, conn, *outputFormat)
	case "proxy disable-host":
		return proxySetHostEnabled(ctx, conn, *orgID, *racHost, false)
	case "proxy enable-host":
		return proxySetHostEnabled(ctx, conn, *orgID, *racHost, true)
	case "proxy remove-host":
		return proxyRemoveHost(ctx, conn, *orgID, *racHost)
	case "proxy rules":
		return proxyRules(ctx, conn, *orgID, *racHost, *file)
	case "proxy cookie":
		return proxyCookie(ctx, conn, *orgID, *racHost, *proxyCookieScope)
	case "proxy release":
		groupsGiven := false
		fs.Visit(func(f *flag.Flag) { groupsGiven = groupsGiven || f.Name == "groups" })
		return proxyRelease(ctx, conn, *orgID, *racHost, *inviteGroups, *signedIdentity, groupsGiven)
	case "admin-token create":
		// Whether -expires-in was given, since unset is ninety days and an
		// explicit 0 is never; the flag is shared with registration
		// tokens, whose default it is not.
		expiresGiven := false
		fs.Visit(func(f *flag.Flag) { expiresGiven = expiresGiven || f.Name == "expires-in" })
		return adminTokenCreate(ctx, conn, *name, *orgID, *tokenScopes, *tokenExpires, expiresGiven,
			*tokenClients, *inviteGroups, *tokenAttributes)
	case "admin-token list":
		return adminTokenList(ctx, conn, *outputFormat)
	case "admin-token revoke":
		return adminTokenRevoke(ctx, conn, *tokenID)
	case "role grant":
		return roleGrant(ctx, conn, *orgID, *email, *clientID, *roleName, *groupName)
	case "role list":
		return roleList(ctx, conn, *orgID, *outputFormat)
	case "role revoke":
		return roleRevoke(ctx, conn, *orgID, *bindingID)
	case "keys list":
		return keysList(ctx, conn, *outputFormat)
	case "keys rotate":
		return keysRotate(ctx, conn, *alg, *rsaBits, *promoteNow)
	case "keys retire":
		return keysRetire(ctx, conn, *dryRun)
	case "keys rewrap-root":
		return keysRewrapRoot(ctx, conn, *dryRun)
	case "saml add-sp":
		if *metadataSource != "" {
			return samlAddSPFromMetadata(ctx, conn, *orgID, *entityID, *name, namedOnly(fs, "nameid-format", *nameIDFormat),
				*acsURL, *sloURL, *spCert, *spEncCert, *spKeyTransport, *wantSignedReq, metadataFlags{
					source: *metadataSource, signerPath: *metadataSigner, unsigned: *metadataUnsigned, encrypt: *metadataEncrypt})
		}
		resolution, err := parseArtifactResolution(*artifactResolution)
		if err != nil {
			return err
		}
		return samlAddSP(ctx, conn, *orgID, *entityID, *name, *acsURL, *nameIDFormat, *sloURL,
			*spCert, *wantSignedReq, *sloBinding, *spEncCert, *spKeyTransport, splitList(*artifactACS),
			splitList(*ecpACS), resolution)
	case "saml refresh-sp":
		return samlRefreshSP(ctx, conn, *orgID, *entityID, metadataFlags{source: *metadataSource, signerPath: *metadataSigner,
			unsigned: *metadataUnsigned}, *dryRun)
	case "idp refresh-saml":
		return idpRefreshSAML(ctx, conn, *slug, metadataFlags{source: *metadataSource, signerPath: *metadataSigner,
			unsigned: *metadataUnsigned}, *dryRun)
	case "idp saml-key":
		return idpSAMLKey(ctx, conn, *slug, *samlKeyPurpose, *samlKeyRetire)
	case "idp saml-use":
		given := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
		var signing, encryption *bool
		if given["sign-requests"] {
			signing = samlSignRequests
		}
		if given["require-encryption"] {
			encryption = samlRequireEncryption
		}
		return idpSAMLUse(ctx, conn, *slug, signing, encryption)
	case "logout-test":
		return logoutTest(ctx, conn, *rpURL, *clientID, *issuer, *subject, *sidFlag)
	case "federation enable":
		given := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
		var anchors, contacts *string
		var lifetime *time.Duration
		if given["trust-anchor-hints"] {
			anchors = trustAnchorHints
		}
		if given["federation-contacts"] {
			contacts = federationContacts
		}
		if given["entity-lifetime"] {
			lifetime = entityLifetime
		}
		return federationEnable(ctx, conn, *authorityHints, *orgName, *homepageURI, anchors, contacts, lifetime)
	case "rar register":
		return rarRegister(ctx, conn, *orgID, *rarType, *rarFields, *rarRequired, *rarDesc)
	case "rar allow":
		return rarAllow(ctx, conn, *clientID, *rarType)
	case "rar list":
		return rarList(ctx, conn, *outputFormat)
	case "credential define":
		given := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
		var requireAttestation, deferred, walletInitiated, revocable *bool
		if given["require-key-attestation"] {
			requireAttestation = credRequireAttestation
		}
		if given["deferred"] {
			deferred = credDeferred
		}
		if given["wallet-initiated"] {
			walletInitiated = credWalletInitiated
		}
		if given["revocable"] {
			revocable = credRevocable
		}
		return credentialDefine(ctx, conn, *orgID, *credConfigs, *credFormat, *credVCT,
			*credAlways, *credSelective, *credLifetime, *brandName, requireAttestation, deferred, walletInitiated, revocable)
	case "credential issued":
		return credentialIssued(ctx, conn, *orgID, *email, *outputFormat)
	case "credential revoke":
		return credentialRevoke(ctx, conn, *orgID, *credIssued, *email)
	case "credential list":
		return credentialList(ctx, conn, *outputFormat)
	case "credential requests":
		return credentialRequests(ctx, conn, *orgID, *outputFormat)
	case "credential decide":
		return credentialDecide(ctx, conn, *orgID, *credRequest, *credDecision)
	case "credential trust-root":
		return credentialTrustRoot(ctx, conn, *orgID, *name, *credRootCert)
	case "credential roots":
		return credentialRoots(ctx, conn, *outputFormat)
	case "credential untrust-root":
		return credentialUntrustRoot(ctx, conn, *orgID, *name)
	case "credential encryption-key":
		return credentialEncryptionKey(ctx, conn)
	case "credential encryption-policy":
		var change bool
		fs.Visit(func(f *flag.Flag) { change = change || f.Name == "credential-encryption" })
		return credentialPolicy(ctx, conn, *credEncryption, change)
	case "resource add":
		return resourceAdd(ctx, conn, *orgID, *resourceURI, *name, *tokenScopes)
	case "resource list":
		return resourceList(ctx, conn, *orgID, *outputFormat)
	case "resource remove":
		return resourceRemove(ctx, conn, *orgID, *resourceURI)
	case "credential offer":
		return credentialOffer(ctx, conn, *orgID, *email, *clientID, *credConfigs,
			*credIssuer, *issuer, *credTxCode, *credTxLength, *credTTL, *credByReference, *credAuthorizationCode)
	case "federation show":
		return federationShow(ctx, conn)
	case "federation add-subordinate":
		given := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
		var maxPath *int
		if given["max-path-length"] {
			maxPath = fedMaxPath
		}
		return federationAddSubordinate(ctx, conn, *entityID, *fedJWKSFile, *fedPolicyFile, maxPath, *fedIntermediate)
	case "federation add-anchor":
		return federationAddAnchor(ctx, conn, *entityID, *orgID, *fedJWKSFile, *fedTrustMarks)
	case "federation anchors":
		return federationAnchors(ctx, conn, *outputFormat)
	case "federation remove-anchor":
		return federationRemoveAnchor(ctx, conn, *entityID)
	case "client-metadata allow":
		return clientMetadataAllow(ctx, conn, *metadataPrefix, *orgID, *tokenScopes)
	case "client-metadata rules":
		return clientMetadataRules(ctx, conn, *outputFormat)
	case "client-metadata forget":
		return clientMetadataForget(ctx, conn, *metadataPrefix)
	case "federation subordinates":
		return federationSubordinates(ctx, conn, *outputFormat)
	case "federation remove-subordinate":
		return federationRemoveSubordinate(ctx, conn, *entityID)
	case "trust-mark issue":
		return trustMarkIssue(ctx, conn, *tmType, *tmSubject, *tmLogo, *tmRef,
			*tmDelegation, *tmLifetime)
	case "trust-mark revoke":
		return trustMarkRevoke(ctx, conn, *tmType, *tmSubject, *tmReason)
	case "trust-mark list":
		return trustMarkList(ctx, conn, *outputFormat)
	case "trust-mark accept":
		return trustMarkAccept(ctx, conn, *tmFile)
	case "trust-mark drop":
		return trustMarkDrop(ctx, conn, *tmType, *tmIssuer)
	case "trust-mark delegate":
		return trustMarkDelegate(ctx, conn, *tmType, *tmDelegate, *tmRef, *tmLifetime)
	case "trust-mark issuers":
		return trustMarkIssuers(ctx, conn, *tmFile)
	case "trust-mark owners":
		return trustMarkOwners(ctx, conn, *tmFile)
	case "uma settings":
		return umaSettings(ctx, conn, *orgID, *umaIntervention, *umaPoll)
	case "uma requests":
		return umaRequests(ctx, conn, *orgID, *outputFormat)
	case "uma approve":
		return umaApprove(ctx, conn, *umaRequestID, *relRelation, *tokenExpires)
	case "uma deny":
		return umaDeny(ctx, conn, *umaRequestID)
	case "client set-claims-redirects":
		return clientSetClaimsRedirects(ctx, conn, *clientID, *claimsRedirects)
	case "authz set-model":
		return authzModelSet(ctx, conn, *orgID, *modelFile)
	case "authz show-model":
		return authzModelShow(ctx, conn, *orgID)
	case "authz grant":
		return authzGrant(ctx, conn, *orgID, *relSubject, *relRelation, *relObject, *tokenExpires)
	case "authz revoke":
		return authzRevoke(ctx, conn, *orgID, *relSubject, *relRelation, *relObject)
	case "authz delegate":
		return authzDelegate(ctx, conn, *orgID, *granteeOrg, *relObject, *relRelations)
	case "authz delegations":
		return authzDelegations(ctx, conn, *orgID)
	case "authz undelegate":
		return authzUndelegate(ctx, conn, *orgID, *delegationID)
	case "authz check":
		return authzCheck(ctx, conn, *orgID, *relSubject, *relAction, *relObject)
	case "authz list":
		return authzList(ctx, conn, *orgID, *relSubject, *relObject, *outputFormat)
	case "authz expand":
		return authzExpand(ctx, conn, *orgID, *relAction, *relObject, *outputFormat)
	case "events subscribe":
		// -events is the name docs/events.md has always given, and it was the
		// SSF flag here: a subscription made as documented ignored its list and
		// received every event in the organisation. -event-types, the flag
		// this read, still works; the two disagreeing is refused.
		types := *subEvents
		if *ssfEvents != "" {
			if types != "" && types != *ssfEvents {
				return fmt.Errorf("-events and -event-types name different lists; give one")
			}
			types = *ssfEvents
		}
		return eventsSubscribe(ctx, conn, *orgID, *name, *subURL, types)
	case "events list":
		return eventsList(ctx, conn, *orgID, *outputFormat)
	case "events remove":
		return eventsChange(ctx, conn, *orgID, *name, "remove")
	case "events rotate":
		return eventsChange(ctx, conn, *orgID, *name, "rotate")
	case "events enable":
		return eventsChange(ctx, conn, *orgID, *name, "enable")
	case "events test":
		return eventsChange(ctx, conn, *orgID, *name, "test")
	case "outpost create":
		return outpostCreate(ctx, conn, *orgID, *name, *outpostKind, *outpostSearchGroup)
	case "outpost search-group":
		return outpostSetSearchGroup(ctx, conn, *orgID, *name, *outpostSearchGroup)
	case "outpost list":
		return outpostList(ctx, conn, *orgID, *outputFormat)
	case "outpost disable":
		return outpostSetEnabled(ctx, conn, *orgID, *name, false)
	case "outpost enable":
		return outpostSetEnabled(ctx, conn, *orgID, *name, true)
	case "outpost rotate":
		return outpostRotate(ctx, conn, *orgID, *name)
	case "outpost remove":
		return outpostRemove(ctx, conn, *orgID, *name)
	case "invite create":
		return inviteCreate(ctx, conn, *orgID, *email, *inviteGroups, *inviteTTL, *issuer, *inviteSend)
	case "invite list":
		return inviteList(ctx, conn, *orgID, *outputFormat)
	case "invite revoke":
		return inviteRevoke(ctx, conn, *orgID, *inviteID)
	case "signup enable":
		return signupEnable(ctx, conn, *orgID, *signupDomains, *inviteGroups, *signupVerify, *signupApproval)
	case "signup disable":
		return signupDisable(ctx, conn, *orgID)
	case "signup show":
		return signupShow(ctx, conn, *orgID)
	case "kerberos sync":
		return kerberosSync(ctx, conn, *orgID, *krbRealm, *krbAdmin, *keytabPath, *apply, *krbAdopt)
	case "kerberos add-realm":
		var trusted []string
		if *krbTrust != "" {
			trusted = strings.Split(*krbTrust, ",")
		}
		return kerberosAddRealm(ctx, conn, *orgID, *krbRealm, *racHost, *krbSPN, *keytabPath, *krbStripRealm, trusted, *krbCreate)
	case "kerberos list-realms":
		return kerberosListRealms(ctx, conn, *orgID, *outputFormat)
	case "kerberos remove-realm":
		return kerberosRemoveRealm(ctx, conn, *orgID, *krbRealm)
	case "prompt set":
		return promptSet(ctx, conn, *orgID, *slug, *promptFile)
	case "prompt list":
		return promptList(ctx, conn, *orgID, *outputFormat)
	case "prompt disable":
		return promptSetEnabled(ctx, conn, *orgID, *slug, false)
	case "prompt enable":
		return promptSetEnabled(ctx, conn, *orgID, *slug, true)
	case "plan":
		return configPlan(ctx, conn, *orgID, *configFile, *prune, false)
	case "apply":
		return configPlan(ctx, conn, *orgID, *configFile, *prune, true)
	case "brand set":
		return brandSet(ctx, conn, *issuer, *orgID, *brandName, *brandLogo, *brandSupport,
			*brandPrimary, *brandOnPrimary, *brandBackground, *brandText)
	case "brand show":
		return brandShow(ctx, conn, *issuer, *orgID)
	case "brand remove":
		return brandRemove(ctx, conn, *issuer, *orgID)
	case "message set":
		return messageSet(ctx, conn, *orgID, *localeTag, *messageKey, *messageText)
	case "message list":
		return messageList(ctx, conn, *orgID)
	case "message remove":
		return messageRemove(ctx, conn, *orgID, *localeTag, *messageKey)
	case "saml attribute-release":
		return samlAttributeRelease(ctx, conn, *orgID, *entityID, *upstreamClaim, *localAttribute, *removeMember)
	case "saml signing":
		given := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
		var assertions, responses *bool
		if given["sign-assertions"] {
			assertions = signAssertions
		}
		if given["sign-responses"] {
			responses = signResponses
		}
		return samlSigning(ctx, conn, *orgID, *entityID, assertions, responses, *assertionLifetime, *signatureAlg)
	case "saml nameid":
		return samlNameID(ctx, conn, *orgID, *entityID, *localAttribute)
	case "saml soap-logout":
		return samlSOAPLogout(ctx, conn, *orgID, *entityID, *subURL)
	case "saml wsfed-token":
		return samlWSFedToken(ctx, conn, *orgID, *entityID, *samlVersion)
	case "saml org-endpoint":
		return samlOrgEndpoint(ctx, conn, *orgID, *entityID, *removeMember)
	case "saml idp-initiated":
		var relayState *string
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "relay-state" {
				relayState = samlRelayState
			}
		})
		return samlIdPInitiated(ctx, conn, *orgID, *entityID, !*removeMember, relayState)
	case "saml group-release":
		return samlGroupRelease(ctx, conn, *orgID, *entityID, *samlAttrName, *onlyGroups, *removeMember)
	case "idp verified-email":
		given := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
		var emailTrust, emailRequired *bool
		if given["trust-email-verification"] {
			emailTrust = trustEmail
		}
		if given["require-verified-email"] {
			emailRequired = requireVerified
		}
		return idpVerifiedEmail(ctx, conn, *slug, emailTrust, emailRequired)
	case "idp domains":
		return idpDomainsSet(ctx, conn, *slug, *signupDomains)
	case "idp logout":
		return idpLogoutSet(ctx, conn, *slug, *subURL)
	case "idp forward":
		return idpForwardSet(ctx, conn, *slug, *idpForward)
	case "idp group-map":
		return idpGroupMap(ctx, conn, *slug, *remoteGroup, *groupName, *removeMember)
	case "idp group-claim":
		return idpGroupClaimSet(ctx, conn, *slug, *upstreamClaim)
	case "idp auth":
		return idpTokenAuthSet(ctx, conn, *slug, *idpAuthMethod, *idpClientKeyFile, *idpClientCertFile)
	case "idp trust-mfa":
		return idpTrustMFA(ctx, conn, *slug, *idpMFAAMR, *idpMFAACR)
	case "idp store-tokens":
		return idpStoreTokensSet(ctx, conn, *slug, *idpStoreTokens)
	case "idp disable":
		return idpSetEnabled(ctx, conn, *slug, false)
	case "idp enable":
		return idpSetEnabled(ctx, conn, *slug, true)
	case "idp vp-issuer":
		return idpVPIssuer(ctx, conn, *slug, *issuer, *fedJWKSFile, *keysFromMetadata, *credRootCert, *removeMember)
	case "idp vp-cross-device":
		return idpVPCrossDevice(ctx, conn, *slug, !*removeMember)
	case "idp vp-dc-api":
		return idpVPDCAPI(ctx, conn, *slug, !*removeMember)
	case "idp vp-iaca":
		return idpVPIACA(ctx, conn, *slug, *credRootCert)
	case "idp link":
		return idpLink(ctx, conn, *slug, *subject, *email)
	case "idp unlink":
		return idpUnlink(ctx, conn, *slug, *subject)
	case "idp links":
		return idpLinks(ctx, conn, *slug, *outputFormat)
	case "instance webauthn":
		return instanceWebAuthn(ctx, conn, *issuer, *rpID, *name)
	case "instance related-origins":
		return instanceRelatedOrigins(ctx, conn, *issuer, splitList(*relatedOrigins))
	case "scim enable":
		return scimSetEnabled(ctx, conn, *orgID, *slug, true)
	case "scim disable":
		return scimSetEnabled(ctx, conn, *orgID, *slug, false)
	case "saml list":
		return samlListSPs(ctx, conn, *outputFormat)
	case "idp add":
		if *kind == "oid4vp" {
			return idpAddVP(ctx, conn, *orgID, *slug, *name, *allowSignup, *allowLinking, *trustEmail,
				store.VPSpec{Prefix: *vpPrefix, WalletURL: *vpWallet, ResponseMode: *vpResponseMode,
					VCTValues: splitList(*credVCT), SubjectClaim: *vpSubject, EmailClaim: *vpEmail, NameClaim: *vpName,
					CrossDevice: *vpCrossDevice, DCAPI: *vpDCAPI, Format: *credFormat, DocType: *vpDocType},
				*idpClientKeyFile, *idpClientCertFile, *credRootCert)
		}
		nameID := *nameIDFormat
		if *metadataSource != "" {
			nameID = namedOnly(fs, "nameid-format", nameID)
		}
		return idpAdd(ctx, conn, *orgID, *slug, *name, *kind, *extClientID, *extSecret,
			*issuer, *allowSignup, *allowLinking, *trustEmail,
			*entityID, *srcSSOURL, *spCert, nameID,
			*srcUnsolicited, *srcForceAuthn, *srcSkew, metadataFlags{source: *metadataSource, signerPath: *metadataSigner,
				unsigned: *metadataUnsigned}, store.IdentityProviderSpec{
				AuthorizeURL: *oauth2Authorize, TokenURL: *oauth2Token, UserinfoURL: *oauth2Userinfo,
				Scopes: strings.FieldsFunc(*oauth2Scopes, func(r rune) bool { return r == ',' || r == ' ' }),
				Userinfo: federation.UserinfoClaims{Subject: *oauth2Subject, Email: *oauth2Email,
					EmailVerified: *oauth2Verified, Name: *oauth2Name}})
	case "idp apple-secret":
		return idpAppleSecret(ctx, conn, *slug, *appleTeam, *appleKeyID, *appleKeyFile)
	case "idp list":
		return idpList(ctx, conn, *outputFormat)
	case "idp check":
		return idpCheck(ctx, conn, *slug)
	case "idp assertions":
		return idpAssertions(ctx, conn, *slug, *allowAssertions)
	case "idp add-issuer":
		return idpAddIssuer(ctx, conn, *orgID, *slug, *name, *issuer, *jwksURL)
	case "idp attribute-map":
		return idpAttributeMap(ctx, conn, *slug, *upstreamClaim, *localAttribute,
			*mapOverwrite, *mapMaxLength, *removeMember)
	case "scim add":
		return scimAdd(ctx, conn, *orgID, *slug, *name, *baseURL, *scimToken, *onDeactivate, *dryRun2, *recreateMissing,
			*oauthTokenURL, *oauthClientID, *oauthScope, *oauthClientAuth, *oauthAuthorizeURL, *compatibility)
	case "scim authorize":
		return scimAuthorize(ctx, conn, *orgID, *slug, *redirect, os.Stdin, os.Stdout)
	case "provision add":
		return provisionAdd(ctx, conn, *orgID, *slug, *name, *outpostKind,
			*credsFile, *dirImpersonate, *targetDomain, *onDeactivate, *dryRun2, *recreateMissing)
	case "duo set":
		return duoSet(ctx, conn, *orgID, *duoClientID, *duoSecret, *duoAPIHost, *duoFailOpen)
	case "duo enroll":
		return duoEnroll(ctx, conn, *orgID, *email, *duoUsername)
	case "duo show":
		return duoShow(ctx, conn)
	case "attester add":
		return attesterAdd(ctx, conn, *orgID, *name, *attesterJWKS, *rarDesc)
	case "attester list":
		return attesterList(ctx, conn, *outputFormat)
	case "external-factor add":
		return externalFactorAdd(ctx, conn, *orgID, *name, *subURL, *issuer, *jwksPath, *factorAMR)
	case "external-factor list":
		return externalFactorList(ctx, conn, *orgID, *outputFormat)
	case "external-factor remove":
		return externalFactorRemove(ctx, conn, *orgID, *name)
	case "scim-source add":
		return scimSourceAdd(ctx, conn, *orgID, *slug, *name, *onDeactivate)
	case "scim-source list":
		return scimSourceList(ctx, conn, *outputFormat)
	case "scim-source disable":
		return scimSourceSetEnabled(ctx, conn, *orgID, *slug, false)
	case "scim-source enable":
		return scimSourceSetEnabled(ctx, conn, *orgID, *slug, true)
	case "scim list":
		return scimList(ctx, conn, *outputFormat)
	case "scim sync":
		return scimSync(ctx, conn, *orgID, *slug, *apply, *scimForce)
	case "scim verify":
		return scimVerify(ctx, conn, *orgID, *slug)
	case "scim scope":
		return scimScope(ctx, conn, *orgID, *slug, *groupName)
	case "scim provision-group":
		return scimProvisionGroup(ctx, conn, *orgID, *slug, *groupName)
	case "scim deprovision-group":
		return scimDeprovisionGroup(ctx, conn, *orgID, *slug, *groupName)
	case "group create":
		return groupCreate(ctx, conn, *orgID, *groupName, *name)
	case "group member":
		return groupMember(ctx, conn, *orgID, *groupName, *memberEmail, *removeMember)
	case "group nest":
		return groupNest(ctx, conn, *orgID, *groupName, *parentGroup, *removeMember)
	case "group release":
		return groupRelease(ctx, conn, *orgID, *clientID, *onlyGroups)
	case "group list":
		return groupList(ctx, conn, *outputFormat)
	case "policy apply":
		return policyApply(ctx, conn, *orgID, *policyFile)
	case "flow apply":
		return flowApply(ctx, conn, *orgID, *flowFile)
	case "policy show":
		return policyShow(ctx, conn, *orgID)
	default:
		return usage()
	}
}

// janitorOnce runs a single maintenance pass and reports it.
//
// `serve` already runs the janitor, so this exists for the cases where that is
// not what you want: a one-shot after an incident, a cron in a deployment that
// runs the engine read-only, or simply seeing what a pass would do. It takes the
// same advisory lock, so running it against a live cluster is safe.
func janitorOnce(ctx context.Context, conn *pgx.Conn) error {
	log, err := logging.New(os.Stderr, os.Getenv)
	if err != nil {
		return err
	}

	pool, err := openPool(ctx, conn, "")
	if err != nil {
		return fmt.Errorf("creating connection pool: %w", err)
	}
	defer pool.Close()

	keep, err := retentionFromEnv(os.Getenv)
	if err != nil {
		return err
	}
	janitor.SetRetention(keep)
	st, err := janitor.RunOnce(ctx, pool, log)
	if err != nil {
		return err
	}
	if st.Skipped {
		fmt.Println("janitor: another node holds the lock; nothing done")
		return nil
	}

	fmt.Printf("janitor: swept %d expired session(s), purged %d code(s)\n",
		st.SessionsSwept, st.CodesPurged)
	for _, table := range store.RetentionTables {
		if n := st.Retained[table]; n > 0 {
			fmt.Printf("janitor: deleted %d row(s) from %s that nothing reads any more\n", n, table)
		}
	}
	if len(st.Parked) == 0 {
		return nil
	}
	// Printed to stdout as well as logged: this is the output an operator ran the
	// command to see.
	fmt.Printf("\n%d relying part%s were never told a session ended:\n",
		len(st.Parked), map[bool]string{true: "y", false: "ies"}[len(st.Parked) == 1])
	for _, p := range st.Parked {
		fmt.Printf("  - %s\n", p)
	}
	return nil
}

// loadInstanceKeys is the shared preamble of the keys commands.
func loadInstanceKeys(ctx context.Context, conn *pgx.Conn) (instanceID string, set *keys.Set, root *keys.RootKey, err error) {
	root, err = rootKey()
	if err != nil {
		return "", nil, nil, err
	}
	// The instance SIGNARI_ISSUER names, or the only one, as `serve` chooses.
	// This took the oldest whatever was named, so with two instances `keys
	// rotate` rotated another issuer's keys.
	instanceID, _, err = selectInstance(ctx, conn, os.Getenv("SIGNARI_ISSUER"))
	if err != nil {
		return "", nil, nil, err
	}
	set, err = keys.LoadSet(ctx, conn, instanceID, root)
	if err != nil {
		return "", nil, nil, fmt.Errorf("loading signing keys: %w", err)
	}
	return instanceID, set, root, nil
}

func keysList(ctx context.Context, conn *pgx.Conn, format string) error {
	out, err := newOutput(format)
	if err != nil {
		return err
	}
	instanceID, set, _, err := loadInstanceKeys(ctx, conn)
	if err != nil {
		return err
	}

	// Retired keys are not in the set and so are not listed. That is the same
	// answer the JWKS gives, which is the point of listing at all: this command
	// should show what relying parties can see.
	dwell, _, err := keys.RequiredPassiveDwell(ctx, conn, instanceID)
	if err != nil {
		return err
	}

	if out.text() {
		fmt.Printf("%-24s %-8s %-8s %-13s %-22s %s\n", "KID", "ALG", "STATE", "HELD IN", "PUBLISHED", "NOTE")
	}
	for _, k := range set.Keys() {
		note := ""
		switch k.State() {
		case keys.StateNext:
			if ok, wait := set.CanPromote(k); ok {
				note = "ready to promote"
			} else {
				note = fmt.Sprintf("promotable in %s", wait.Round(time.Minute))
			}
		case keys.StatePassive:
			if ok, wait := set.CanRetire(k, dwell); ok {
				note = "ready to retire"
			} else if k.DemotedAt().IsZero() {
				note = "no demotion time recorded; will not retire"
			} else {
				note = fmt.Sprintf("retirable in %s", wait.Round(time.Minute))
			}
		}
		out.add(map[string]any{"kid": k.KID(), "alg": k.Algorithm(), "state": k.State(),
			"held_in": keys.HeldIn(k), "published_at": k.PublishedAt().UTC(), "note": note})
		if out.text() {
			fmt.Printf("%-24s %-8s %-8s %-13s %-22s %s\n",
				k.KID(), k.Algorithm(), k.State(), keys.HeldIn(k),
				k.PublishedAt().UTC().Format(time.RFC3339), note)
		}
	}
	return out.flush()
}

// keysRotate advances the rotation by exactly one safe step, per algorithm.
//
// Rotation is a process, not a button, and the CLI is shaped to say so. Each run
// does whichever step is legal now:
//
//	no `next` key      -> generate one. It is published in the JWKS immediately
//	                      and cannot sign anything.
//	`next` not ripe     -> report how long remains, change nothing.
//	`next` ripe         -> promote it to active and demote the old active to
//	                      passive, in one transaction.
//
// The dwell between step one and step three is the entire safety property. A
// relying party that cached the JWKS before the new key existed will reject
// everything the new key signs, and plenty of them refresh only at boot. Signing
// with a key nobody has fetched is how a routine rotation becomes an outage --
// so the wait is enforced rather than documented.
func keysRotate(ctx context.Context, conn *pgx.Conn, only string, rsaBits int, promoteNow bool) error {
	instanceID, _, root, err := loadInstanceKeys(ctx, conn)
	if err != nil {
		return err
	}

	// keys.Rotate takes the rotation's advisory lock before it writes; the Admin
	// API's rotation takes the version's row and then that lock (beginEdit).
	tx, err := beginEdit(ctx, conn)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// The step the Admin API shares.
	steps, err := keys.Rotate(ctx, tx, instanceID, root, keys.Algorithm(only), rsaBits, promoteNow, "cli")
	if err != nil {
		return err
	}
	for _, s := range steps {
		switch {
		case s.Published != "":
			fmt.Printf("%s: published %s as `next`. Run `signari keys rotate` again after %s to promote it.\n",
				s.Algorithm, s.Published, keys.MinPublishBeforeActive)
		case s.Promoted == "":
			fmt.Printf("%s: the next key is published but not promotable for another %s. Nothing changed.\n",
				s.Algorithm, s.Wait.Round(time.Minute))
		default:
			if s.Forced {
				// Deliberately loud. Right for a compromised key, where signing
				// with it is worse than some relying parties failing verification
				// until their JWKS cache expires, and wrong for anything else.
				fmt.Fprintf(os.Stderr, "WARNING: promoted %s %s before its publication wait was over. Relying "+
					"parties whose JWKS cache predates this key will REJECT its signatures until they refresh.\n",
					s.Algorithm, s.Promoted)
			}
			if s.Demoted != "" {
				fmt.Printf("%s: demoted %s to passive (still published, so existing tokens verify).\n",
					s.Algorithm, s.Demoted)
			}
			fmt.Printf("%s: promoted %s to active. It signs from the next key refresh.\n", s.Algorithm, s.Promoted)
		}
	}
	return tx.Commit(ctx)
}

// keysRewrapRoot re-seals every root-wrapped secret under a new root key.
//
// # The dry run is the important part
//
// `-dry-run` does the ENTIRE job — opens every blob with the old key, re-seals
// each with the new one, writes them all — and then rolls back. That is the only
// way to learn whether a rotation would succeed without betting the deployment
// on finding out. A dry run that merely counted rows would prove nothing about
// the one thing that can go wrong, which is a blob the current key cannot open.
//
// # Why the old key comes from the environment and the new one is separate
//
// SIGNARI_ROOT_KEY stays what it is: the key this deployment is running on. The
// replacement is SIGNARI_NEW_ROOT_KEY. Overloading one variable would mean the
// command could not tell "rotate to this" from "this is already the key", and
// the failure mode of guessing wrong is a database nothing opens.
//
// After a successful run, SIGNARI_ROOT_KEY must be set to the new value
// everywhere before any node restarts. A node that comes up holding the old key
// finds every row wrapped under a ref it does not have, and refuses to start --
// which is the designed outcome, not a bug: `LoadSet` compares `key_ref` against
// the configured key and says so, rather than failing later inside a signature.
//
// # Online, with the deployment running
//
// When the nodes already seal with the new key and accept the old one
// (SIGNARI_ROOT_KEY=new, SIGNARI_ACCEPTED_ROOT_KEY=old; keys/keyring.go), this
// moves what is left under the accepted key to the root key, with nothing
// stopped. It refuses while any running node says it seals with another key,
// since that node would go on sealing rows under the key being retired.
func keysRewrapRoot(ctx context.Context, conn *pgx.Conn, dryRun bool) error {
	current, err := rootKey()
	if err != nil {
		return err
	}
	stopped := os.Getenv("SIGNARI_NEW_ROOT_KEY") != "" || os.Getenv("SIGNARI_NEW_ROOT_KEY_FILE") != ""
	var old, next *keys.RootKey
	switch {
	case stopped && current.Accepted() != nil:
		return fmt.Errorf("SIGNARI_NEW_ROOT_KEY and SIGNARI_ACCEPTED_ROOT_KEY are both set. The " +
			"first rotates a stopped deployment to a new key; the second finishes an online " +
			"rotation the nodes are already part of (\"Rotating the root key\" in docs/configuration.md " +
			"has both). Set one")
	case stopped:
		old = current
		next, err = keys.LoadRootKey(os.Getenv,
			"SIGNARI_NEW_ROOT_KEY", "SIGNARI_NEW_ROOT_KEY_FILE", "SIGNARI_NEW_ROOT_KEY_REF")
		if err != nil {
			return fmt.Errorf("the new root key: %w\nand set SIGNARI_NEW_ROOT_KEY_REF to a name "+
				"distinct from the current one", err)
		}
		if running, err := keys.NodesNotSealingWith(ctx, conn, next); err == nil && len(running) > 0 {
			fmt.Fprintf(os.Stderr, "warning: these nodes are running and will open nothing once this "+
				"commits, until each is restarted on the new key:\n  %s\n", strings.Join(running, "\n  "))
		}
	case current.Accepted() != nil:
		old, next = current.Accepted(), current
		lagging, err := keys.NodesNotSealingWith(ctx, conn, next)
		if err != nil {
			return err
		}
		if len(lagging) > 0 {
			return fmt.Errorf("not rotating: these connections are from nodes that do not seal with "+
				"the root key %q, and would go on sealing rows under %q after it:\n  %s\n"+
				"Restart each with SIGNARI_ROOT_KEY set to the new key and SIGNARI_ACCEPTED_ROOT_KEY "+
				"to the old one first. A node of a release before this cannot say which key it "+
				"seals with; upgrade it", next.Ref(), old.Ref(), strings.Join(lagging, "\n  "))
		}
	default:
		return fmt.Errorf("nothing to rotate to. With the deployment running: restart every node " +
			"with SIGNARI_ROOT_KEY set to the new key and SIGNARI_ACCEPTED_ROOT_KEY to the old one, " +
			"then run this with the same. Stopped: set SIGNARI_NEW_ROOT_KEY to the new key. " +
			"\"Rotating the root key\" in docs/configuration.md has both")
	}

	// Every sealed row is read FOR UPDATE before it is written (beginEdit).
	tx, err := beginEdit(ctx, conn)
	if err != nil {
		return err
	}
	// Rolled back on every path that does not explicitly commit, including a
	// panic. A half-rotated database is not a degraded state, it is one no
	// single key opens.
	defer func() { _ = tx.Rollback(ctx) }()

	reports, err := keys.RewrapRoot(ctx, tx, old, next)
	if err != nil {
		return err
	}

	var total, skipped int
	for _, r := range reports {
		total += r.Rows
		skipped += r.Skipped
		if r.Rows > 0 || r.Skipped > 0 {
			line := fmt.Sprintf("  %-40s %d re-wrapped", r.Table+"."+r.Column, r.Rows)
			if r.Skipped > 0 {
				line += fmt.Sprintf(", %d already under the new key", r.Skipped)
			}
			fmt.Println(line)
		}
	}

	// What the rotation COVERS, not only what it happened to touch.
	//
	// The loop above prints a line per column that had rows, so a column holding
	// no secrets today prints nothing -- and "no line" reads identically to "not
	// covered". After a root-key rotation that distinction is the whole question:
	// a column left behind is a secret that no key opens once the old one is
	// destroyed, and the operator finds out at the restore test, or later.
	covered := keys.RootSealedColumns()
	fmt.Printf("\n  covers %d sealed column(s): %s\n",
		len(covered), strings.Join(covered, ", "))
	fields := keys.RootSealedFields()
	fmt.Printf("  and %d sealed value(s) inside JSON: %s\n",
		len(fields), strings.Join(fields, ", "))

	if dryRun {
		fmt.Printf("\nDRY RUN: %d secrets would be re-wrapped from %q to %q. Nothing written.\n",
			total, old.Ref(), next.Ref())
		return nil
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("committing the rotation: %w", err)
	}
	fmt.Printf("\n%d secrets re-wrapped from %q to %q.\n", total, old.Ref(), next.Ref())
	if !stopped {
		fmt.Println("\nNothing is sealed under the old key now. Remove SIGNARI_ACCEPTED_ROOT_KEY from")
		fmt.Println("every node at its next restart. Keep a copy of the old key until a restore")
		fmt.Println("test has passed: a backup taken before this run still needs it.")
		return nil
	}
	fmt.Println("\nSet SIGNARI_ROOT_KEY to the new value on EVERY node before any of them")
	fmt.Println("restarts. A node holding the old key will refuse to start rather than")
	fmt.Println("serve with keys it cannot open. Keep the old key until every node has")
	fmt.Println("been restarted on the new one and a restore test has passed.")
	return nil
}

// keysRetire removes passive keys that nothing can still be verifying against,
// the last step of the rotation machine. Without it passive keys stayed in the
// JWKS forever, so the published set grew with every rotation.
//
// There is deliberately no `-now`. `keys rotate -now` exists because signing with
// a compromised key is worse than some relying parties failing verification for a
// few hours, and the operator sees that failure immediately. Retiring early
// inverts both halves: it does not stop a compromised key being used -- demotion
// already did that -- and the damage lands on tokens already in the field,
// failing at verifiers this deployment does not run, weeks later. There is no
// emergency that early retirement solves, so the flag would only ever be a way to
// cause the problem the dwell exists to prevent.
func keysRetire(ctx context.Context, conn *pgx.Conn, dryRun bool) error {
	instanceID, set, root, err := loadInstanceKeys(ctx, conn)
	if err != nil {
		return err
	}

	dwell, why, err := keys.RequiredPassiveDwell(ctx, conn, instanceID)
	if err != nil {
		return err
	}
	fmt.Printf("Passive keys must stay published for %s (%s).\n", dwell, why)

	// Which passive keys may go, by the rule the Admin API shares.
	var eligible int
	passive := keys.PassiveKeys(set, dwell)
	for _, r := range passive {
		k := r.Key
		switch {
		case r.Undated:
			fmt.Printf("%s (%s): passive but has no demotion time recorded; not retiring it.\n",
				k.KID(), k.Algorithm())
		case r.Wait > 0:
			fmt.Printf("%s (%s): retirable in %s.\n", k.KID(), k.Algorithm(), r.Wait.Round(time.Minute))
		case dryRun:
			eligible++
			fmt.Printf("%s (%s): would be retired (demoted %s).\n",
				k.KID(), k.Algorithm(), k.DemotedAt().UTC().Format(time.RFC3339))
		default:
			eligible++
		}
	}
	if len(passive) == 0 {
		fmt.Println("No passive keys. Nothing to retire.")
		return nil
	}
	if eligible == 0 {
		return nil
	}
	if dryRun {
		fmt.Printf("Dry run: %d key(s) would leave the JWKS. Nothing changed.\n", eligible)
		return nil
	}

	tx, err := beginEdit(ctx, conn) // the rotation's advisory lock comes before the write
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	retired, err := keys.RetireDue(ctx, tx, instanceID, root, "cli")
	if err != nil {
		return err
	}
	for _, k := range retired {
		fmt.Printf("%s (%s): retired. It leaves the JWKS at the next key refresh.\n", k.KID(), k.Algorithm())
	}
	return tx.Commit(ctx)
}

// rootKey reads the wrapping key for private key material. It is deliberately
// required rather than defaulted: a generated-on-boot root key would silently
// make every restart invalidate every stored signing key.
//
// With the key it also accepts during an online rotation, when one is
// configured.
func rootKey() (*keys.RootKey, error) {
	return keys.LoadRootKeyring(os.Getenv)
}

func instanceCreate(ctx context.Context, conn *pgx.Conn, issuer, name string) error {
	if issuer == "" {
		return fmt.Errorf("-issuer is required")
	}
	root, err := rootKey()
	if err != nil {
		return err
	}
	return instanceCreateWith(ctx, conn, root, os.Stdout, issuer, name)
}

// instanceCreateWith is instanceCreate under the root key given, reporting to
// w, for bootstrap and setup.
func instanceCreateWith(ctx context.Context, conn *pgx.Conn, root *keys.RootKey, w io.Writer, issuer, name string) error {
	if name == "" {
		name = issuer
	}
	var id string
	err := conn.QueryRow(ctx, `
		INSERT INTO core.instances (issuer, display_name) VALUES ($1, $2)
		ON CONFLICT (issuer) DO UPDATE SET display_name = EXCLUDED.display_name
		RETURNING id::text`, issuer, name).Scan(&id)
	if err != nil {
		return fmt.Errorf("creating instance: %w", err)
	}
	fmt.Fprintf(w, "instance %s\n  issuer %s\n", id, issuer)

	// ES256 as the default for new clients, RS256 always available as the
	// universal floor that every relying-party library can verify.
	created, err := keys.Ensure(ctx, conn, id, root, keys.ES256, keys.RS256)
	if err != nil {
		return fmt.Errorf("ensuring signing keys: %w", err)
	}
	for _, k := range created {
		fmt.Fprintf(w, "  generated %s key %s (%s)\n", k.Algorithm(), k.KID(), k.State())
	}
	if len(created) == 0 {
		fmt.Fprintln(w, "  signing keys already present")
	}
	return nil
}

// serveAddr is where serve listens: -addr when it was given, else SIGNARI_ADDR
// when that is set, else -addr's default. The variable is what lets the env
// file `signari setup` writes hold everything serve needs, so that the unit and
// the shell start it the same way; given, the flag still wins, as the image's
// own `serve -addr 0.0.0.0:8080` relies on.
func serveAddr(flagValue string, given bool, getenv func(string) string) string {
	if v := getenv("SIGNARI_ADDR"); v != "" && !given {
		return v
	}
	return flagValue
}

// rlsBypassGate refuses to serve as a privileged database role, unless
// allowed by name, and then says so once, loudly. The same answer as `signari
// doctor`'s database finding, from the same query. Its name is the flag's.
//
// Not because row-level security would bind the engine otherwise: it reads
// every organisation by design (core.is_engine(), migration 0018). Because a
// superuser, a BYPASSRLS role, or a role that may SET ROLE to either hands a
// compromised engine, or one SQL injection, powers the engine never needs:
// running programs and reading files on the database server (COPY ... PROGRAM,
// pg_read_server_files), changing its configuration (ALTER SYSTEM), every
// database on the cluster and the console's admin schema. setting names the
// connection for the message: SIGNARI_DSN, or SIGNARI_READ_DSN's pool.
func rlsBypassGate(ctx context.Context, conn *pgx.Conn, setting string, allow bool, log *slog.Logger) error {
	session, current, err := doctor.ConnectionRoles(ctx, conn)
	if err != nil {
		return fmt.Errorf("reading which role %s signs in as: %w", setting, err)
	}
	role, privileged := doctor.PrivilegedRole(session, current)
	switch {
	case !privileged:
		return nil
	case allow:
		log.Warn("SERVING AS A PRIVILEGED DATABASE ROLE: "+setting+" signs in as, acts as or may become "+
			role.Name+", "+role.Kind()+", which hands a compromised engine powers it never needs over the "+
			"database server. -allow-rls-bypass or SIGNARI_ALLOW_RLS_BYPASS=1 asked for this; serve as "+
			"signari_engine instead.", "role", role.Name, "setting", setting)
		return nil
	}
	return fmt.Errorf("not serving: %s signs in as, acts as or may become %s, %s, which would hand a "+
		"compromised engine, or one SQL injection, powers it never needs: running programs and reading files on "+
		"the database server, changing its configuration, and reaching every database on the cluster. Serve as "+
		"signari_engine, with no role it may SET ROLE to: `signari setup` arranges it against this database and "+
		"writes SIGNARI_DSN for it, and docs/upgrading.md says how by hand. To serve this way regardless, give "+
		"-allow-rls-bypass or set SIGNARI_ALLOW_RLS_BYPASS=1", setting, role.Name, role.Kind())
}

// readPoolGate holds SIGNARI_READ_DSN, the Admin API's read replica, to what
// rlsBypassGate holds SIGNARI_DSN to: it is a second way into the same data,
// and a superuser there is as much a superuser as on the primary.
func readPoolGate(ctx context.Context, readDSN string, allow bool, log *slog.Logger) error {
	cfg, err := pgx.ParseConfig(readDSN)
	if err != nil {
		return fmt.Errorf("SIGNARI_READ_DSN: %w", err)
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return fmt.Errorf("SIGNARI_READ_DSN: %w", err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	return rlsBypassGate(ctx, conn, "SIGNARI_READ_DSN", allow, log)
}

func serve(conn *pgx.Conn, addr, tlsCert, tlsKey, adminAddr string, adminInsecure, allowRLSBypass bool) error {
	// Check before starting any worker or secondary listener.
	var err error
	addr, err = publicListener(addr, tlsCert, tlsKey, os.Getenv("SIGNARI_ALLOW_HTTP"))
	if err != nil {
		return err
	}
	// Cancelled on SIGINT or SIGTERM, which is what an orchestrator sends before
	// it eventually kills the process. Everything started below hangs off this
	// context, so the signal reaches the background workers as well as the
	// listeners -- the outbox and janitor loops stop taking new work instead of
	// being terminated mid-transaction.
	ctx, stopSignals := signal.NotifyContext(context.Background(),
		os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	log, err := logging.New(os.Stderr, os.Getenv)
	if err != nil {
		return err
	}
	// Spans to a collector, when one is named. Before the servers are
	// built, because the middleware is only installed while tracing is on, and
	// stopped last, so the spans of the final requests are sent.
	stopTracing, err := tracing.Setup(os.Getenv, version, safedial.Roots(), log)
	if err != nil {
		return err
	}
	defer stopTracing()

	// The startup gate. A drifted or half-migrated database must fail here, at
	// boot, with a clear message -- not at 3am inside a query.
	if err := migrate.Verify(ctx, conn); err != nil {
		return err
	}
	// And as a role with no power over the database server it does not need,
	// on both of its connections: the Admin API's read replica, when it has
	// one, is checked here, before anything else is started, as the primary is.
	if err := rlsBypassGate(ctx, conn, "SIGNARI_DSN", allowRLSBypass, log); err != nil {
		return err
	}
	if readDSN := os.Getenv("SIGNARI_READ_DSN"); readDSN != "" && adminAddr != "" {
		if err := readPoolGate(ctx, readDSN, allowRLSBypass, log); err != nil {
			return err
		}
	}
	// And under GODEBUG=fips140=only, nothing configured that the module would
	// refuse by panicking a request.
	if err := fipsPreflight(ctx, conn, os.Getenv, fips140.Enforced()); err != nil {
		return err
	}
	// The password hash's cost and pepper, as set or not at all: hashing at
	// the floor because a value was mistyped is a weaker store nobody chose.
	if err := passwords.SharedConfigError(); err != nil {
		return fmt.Errorf("not serving: %w", err)
	}

	root, err := rootKey()
	if err != nil {
		return err
	}

	// Which instance to serve.
	//
	// Previously "the oldest one", which is fine with exactly one and silently
	// wrong with more than one -- the server comes up claiming an issuer nobody
	// intended, and every token it mints is audienced to the wrong deployment.
	// It is the kind of failure that looks like a client misconfiguration.
	//
	// So: name it explicitly, or be told what the choices are.
	instanceID, issuer, err := selectInstance(ctx, conn, os.Getenv("SIGNARI_ISSUER"))
	if err != nil {
		return err
	}
	// And any others named to be served beside it, each its own issuer behind
	// its own host, with its own keys. The first is the primary: it
	// answers a host no issuer names, and signs what belongs to no instance.
	extra, err := additionalInstances(ctx, conn, os.Getenv("SIGNARI_ADDITIONAL_ISSUERS"), issuer)
	if err != nil {
		return err
	}
	served := append([]servedInstance{{id: instanceID, issuer: issuer}}, extra...)
	credentialChains, err := credentialSigningChains(os.Getenv("SIGNARI_CREDENTIAL_SIGNING_CHAINS"), served)
	if err != nil {
		return fmt.Errorf("SIGNARI_CREDENTIAL_SIGNING_CHAINS: %w", err)
	}
	for i := range served {
		if served[i].keys, err = keys.LoadSet(ctx, conn, served[i].id, root); err != nil {
			return fmt.Errorf("loading signing keys for %s: %w", served[i].issuer, err)
		}
	}
	set := served[0].keys

	// Both pools say which root key this node seals with, so a rotation can
	// see every running node.
	pool, err := openPool(ctx, conn, root.PoolTag())
	if err != nil {
		return fmt.Errorf("creating connection pool: %w", err)
	}
	defer pool.Close()
	// The background workers draw on a pool of their own, so neither a burst
	// of requests nor a long sweep can starve the other.
	workerPool, err := openWorkerPool(ctx, conn, root.PoolTag())
	if err != nil {
		return fmt.Errorf("creating the workers' connection pool: %w", err)
	}
	defer workerPool.Close()

	// Re-read them while serving. Without this the set was fixed at startup,
	// which meant a rotation reached no relying party until every instance was
	// restarted -- and the publish-then-promote design that makes rotation safe
	// never actually published anything. Through the pool, which replaces a
	// connection a failover killed; the startup connection never came back.
	// One for each instance served, as each has its own keys.
	//
	// Unattended rotation, when a period is given. Off by default: a
	// deployment that has never rotated should choose to start, not find new
	// keys in its JWKS after an upgrade.
	rotateEvery, err := keyRotationPeriod(os.Getenv("SIGNARI_KEY_ROTATION_PERIOD"))
	if err != nil {
		return err
	}
	for i := range served {
		keyRefresher := &keys.Refresher{DB: workerPool, InstanceID: served[i].id, Root: root,
			Live: served[i].keys, Interval: keys.KeyRefreshInterval, Log: log}
		served[i].refresher = keyRefresher
		go keyRefresher.Run(ctx)
		go (&keys.Rotator{DB: workerPool, InstanceID: served[i].id, Root: root, Every: rotateEvery,
			Interval: time.Hour, Log: log}).Run(ctx)
	}

	// Mail is optional to START but never optional to HAVE: without SMTP the log
	// driver keeps account recovery working locally and warns on every send, which
	// is better than a deployment that looks configured and silently sends nothing.
	mailer := buildMailer(log)

	insecureIssuer := os.Getenv("SIGNARI_INSECURE_ISSUER") == "1"
	if insecureIssuer {
		log.Warn("SIGNARI_INSECURE_ISSUER is set: the issuer may be plaintext HTTP. " +
			"Every token, code and client secret in the flow crosses the network readable. " +
			"This must never be set outside local testing.")
	}

	// Legacy issuer aliases are read per request by the server (acceptedIssuers),
	// not here: read once at startup, a newly registered alias was refused until
	// a restart and a retired one honoured until one.

	// The SMS gateway. A configuration error is FATAL rather than a fallback to
	// no SMS: a deployment that named a gateway has stated an intention, and
	// quietly ignoring a typo is how a second factor turns out to have been
	// undeliverable for a month.
	texter, err := sms.NewFromEnv(os.Getenv)
	if err != nil {
		return fmt.Errorf("configuring the SMS gateway: %w", err)
	}
	if texter != nil {
		log.Info("SMS second factor available", "gateway", texter.Describe())
	}
	smsVerifier, err := sms.NewVerifierFromEnv(os.Getenv)
	if err != nil {
		return fmt.Errorf("configuring the SMS verification service: %w", err)
	}
	if smsVerifier != nil {
		log.Info("SMS second factor available; codes are made, sent and checked by the "+
			"verification service, and account notices go by email only", "service", smsVerifier.Describe())
	}
	smsPolicy, err := sms.PolicyFromEnv(os.Getenv)
	if err != nil {
		return fmt.Errorf("configuring SMS limits: %w", err)
	}
	if (texter != nil || smsVerifier != nil) && !smsPolicy.Restricted() {
		// Not fatal: the daily ceilings still cap the bill. Said once at start,
		// because a gateway open to every country is how SMS pumping begins.
		log.Warn("SMS is enabled with no SIGNARI_SMS_ALLOWED_PREFIXES, so a number in any " +
			"country, including high-cost ranges, can be enrolled and sent codes")
	}

	// Consecutive wrong codes before a second factor is switched off. Fatal when
	// malformed or out of range, like the SMS gateway above: a deployment that
	// asked for a stricter limit and silently got the default has a weaker
	// control than it believes.
	failureLimit := 0
	if v := os.Getenv("SIGNARI_MFA_FAILURE_LIMIT"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("SIGNARI_MFA_FAILURE_LIMIT is not a number: %q", v)
		}
		failureLimit = n
	}
	failureLimit, err = store.FactorFailureLimit(failureLimit)
	if err != nil {
		return fmt.Errorf("SIGNARI_MFA_FAILURE_LIMIT: %w", err)
	}

	// The client address behind a reverse proxy. Fatal when inconsistent, for
	// the same reason as the limit above: a deployment that named its proxies
	// wrongly and started anyway would share one rate-limit bucket among every
	// client while believing it did not.
	proxied, err := proxyProtocolListeners()
	if err != nil {
		return err
	}
	if len(proxied) > 0 && strings.TrimSpace(os.Getenv("SIGNARI_TRUSTED_PROXIES")) == "" {
		return fmt.Errorf("SIGNARI_PROXY_PROTOCOL needs SIGNARI_TRUSTED_PROXIES: a PROXY header " +
			"is read only from a balancer you named, never from whoever connects")
	}
	ips, err := clientip.ParseFor(os.Getenv("SIGNARI_CLIENT_IP_SOURCE"),
		os.Getenv("SIGNARI_TRUSTED_PROXIES"), len(proxied) > 0)
	if err != nil {
		return err
	}
	pst, perr := postureFromEnv()
	if perr != nil {
		return perr
	}
	accessLog := false
	switch v := os.Getenv("SIGNARI_ACCESS_LOG"); v {
	case "", "0":
	case "1":
		accessLog = true
	default:
		return fmt.Errorf("SIGNARI_ACCESS_LOG=%q: want 1 or 0", v)
	}

	// One server for each instance, configured alike but for its issuer, its
	// keys and its id; HostRouter below chooses between them.
	servers := make([]*httpapi.Server, 0, len(served))
	byInstance := map[string]*httpapi.Server{}
	for _, inst := range served {
		srv, err := httpapi.New(oidc.Config{
			Issuer:              inst.issuer,
			ProxyCookieDomain:   os.Getenv("SIGNARI_PROXY_COOKIE_DOMAIN"),
			Keys:                inst.keys,
			Root:                root,
			AllowInsecureIssuer: insecureIssuer,
		}, pool, log, mailer, texter)
		if err != nil {
			return err
		}
		// The authorities that may issue client certificates, for RFC 8705.
		// Supplied here because this is where TLS is configured; nil is a valid
		// answer and means tls_client_auth is refused.
		srv.SetClientCAs(clientCAPool())
		srv.SetRelease(version)
		// Which instance's clients, sessions and accounts it serves: every
		// lookup without a token asks.
		srv.SetInstance(inst.id)
		if chains := credentialChains[inst.issuer]; chains != nil {
			if err := srv.SetCredentialSigningChains(chains); err != nil {
				return fmt.Errorf("credential signing for %s: %w", inst.issuer, err)
			}
		}
		// Needed to unseal personal user attributes for operator-defined claims.
		srv.SetRootKey(root)
		srv.SetDPoPNonces(os.Getenv("SIGNARI_DPOP_NONCE") == "1")
		srv.SetWalletSessionRefresh(os.Getenv("SIGNARI_WALLET_SESSION_REFRESH") == "1")
		decisionLog, err := httpapi.ParseDecisionLogRate(os.Getenv("SIGNARI_AUTHZ_DECISION_LOG"))
		if err != nil {
			return err
		}
		srv.SetDecisionLogRate(decisionLog)
		srv.SetFactorFailureLimit(failureLimit)
		srv.SetSMSPolicy(smsPolicy)
		srv.SetSMSVerifier(smsVerifier)
		srv.SetClientIPResolver(ips)
		// An instance that can no longer refresh its signing keys keeps signing
		// with the last ones it saw. After MaxMissedRefreshes in a row it
		// leaves the load balancer rather than go on doing that unnoticed.
		srv.AddReadinessCheck("signing_keys", inst.refresher.Healthy)

		// OpenID Federation keys, loaded only if this instance has any.
		//
		// A deployment that is not in a federation has none, and that is the
		// ordinary case: SetFederationKeys(nil) leaves the configuration endpoint
		// unregistered rather than serving an Entity Configuration nobody asked for.
		if fedSet, ferr := keys.LoadSetFor(ctx, conn, inst.id, keys.PurposeFederation, root); ferr == nil &&
			len(fedSet.JWKS().Keys) > 0 {
			srv.SetFederationKeys(fedSet)
			log.Info("openid federation enabled", "issuer", inst.issuer, "keys", len(fedSet.JWKS().Keys))
		}
		srv.SetPosture(pst)
		srv.SetAccessLog(accessLog)
		servers = append(servers, srv)
		byInstance[inst.id] = srv
	}
	srv := servers[0]

	// The outbox worker is a SINGLETON: running it on every node would deliver
	// each logout notice once per node. It claims rows FOR UPDATE SKIP LOCKED so
	// a second worker started by mistake divides the work rather than duplicating
	// it, but the intent is one.
	workerCtx, stopWorker := context.WithCancel(context.Background())
	defer stopWorker()
	// Every audited event fans out to event subscriptions, in the transaction
	// that wrote it. Installed once, here, so no code path can record an event
	// without it being publishable.
	audit.SetPublisher(store.AuditPublisher)

	worker := outbox.New(workerPool, set, issuer, root, log)
	// Each message signed as its client's instance, and one for an instance
	// this process does not serve left for a process that does.
	for _, inst := range served {
		worker.AddInstance(inst.id, inst.keys, inst.issuer)
	}
	// Notices to account holders the Admin API and the CLI queued, told through
	// the channels, and with the links, of the server of the holder's instance.
	worker.SetAccountNotifier(accountNotifier(workerPool, byInstance))
	go worker.Run(workerCtx, 2*time.Second)

	// The janitor is likewise a singleton, but it enforces that itself with an
	// advisory lock rather than by convention -- so it is safe to start on every
	// node, and there is no separate unit an operator can forget to deploy. The
	// jobs it runs are the ones whose absence is invisible until it matters:
	// relying parties never told a session ended, and a table that only grows.
	keep, err := retentionFromEnv(os.Getenv)
	if err != nil {
		return err
	}
	janitor.SetRetention(keep)
	// The janitor also signs the audit chain's head: the chain alone is
	// unkeyed, and anyone who can write it can recompute it.
	headInterval, err := audit.HeadInterval(os.Getenv)
	if err != nil {
		return err
	}
	janitor.SetHeadSigner(auditHeadSigner(set, issuer, headInterval))
	go janitor.Run(workerCtx, workerPool, log, janitor.DefaultInterval)
	go (&directory.Scheduler{DB: workerPool, Root: root, Interval: time.Minute, Log: log}).Run(workerCtx)
	for _, srv := range servers {
		go srv.RunSSFPolls(workerCtx)
	}

	// Audit streaming to a logically separate system (ASVS V16.4.3), off unless a
	// destination is configured. Forwarding authentication events off the box is a
	// data-residency decision, so it happens only when an operator names where.
	auditStreaming := false
	if sink, serr := auditsink.NewFromEnv(os.Getenv, log); serr != nil {
		return fmt.Errorf("audit streaming: %w", serr)
	} else if sink != nil {
		auditStreaming = true
		go auditsink.NewPump(workerPool, sink, log).Run(workerCtx, 10*time.Second)
	}

	// Authenticator model resolution (AAGUID -> "YubiKey 5 NFC"), off unless a
	// FIDO metadata source is configured. Display only, so a nil resolver is a
	// silent fall-back to passkey nicknames rather than a startup failure; when
	// present it refreshes in the background like the other singletons.
	models := fidomds.NewFromEnv(os.Getenv, log)
	srv.SetAuthenticatorModels(models)
	if models != nil {
		go models.Run(workerCtx, fidomds.DefaultRefresh)
	}

	// The metrics engine, built here rather than beside its listener below so
	// the admin API, which starts first, can be counted too. Built only when it
	// will be served: instrumenting a process nobody can scrape is work done for
	// nothing, and the nil case keeps the middleware out of both routers.
	metricsAddr := os.Getenv("SIGNARI_METRICS_ADDR")
	var met *metrics.Engine
	if metricsAddr != "" {
		met = metrics.NewEngine()
		var hooks []string
		for _, h := range provider.AllHooks() {
			hooks = append(hooks, string(h))
		}
		met.DeclareProviderHooks(hooks)
		provider.SetObserver(func(h provider.Hook, outcome string) {
			met.Providers.Inc(string(h), outcome)
		})
		for _, table := range store.RetentionTables {
			metrics.RegisterRetentionTable(table)
		}
		janitor.SetRetentionObserver(func(table string, n int) { met.Retained.Add(float64(n), table) })
	}

	// The admin API listens on its OWN address, and is off unless one is given.
	// It is the write surface for the entire identity provider; exposing it on
	// the same public listener as the protocol endpoints would put it one
	// misconfigured route away from the internet. Bind it to a private interface.
	if adminAddr != "" {
		adminToken := os.Getenv("SIGNARI_ADMIN_TOKEN")
		adminSrv, err := adminapi.New(pool, log, adminToken)
		if err != nil {
			return fmt.Errorf("admin API: %w", err)
		}
		adminSrv.SetMetrics(met)
		adminSrv.SetRelease(version)
		if readDSN := os.Getenv("SIGNARI_READ_DSN"); readDSN != "" {
			rcfg, rerr := pgxpool.ParseConfig(readDSN)
			if rerr != nil {
				return fmt.Errorf("SIGNARI_READ_DSN: %w", rerr)
			}
			rcfg.ConnConfig.Tracer = tracing.DB{}
			replica, rerr := pgxpool.NewWithConfig(ctx, rcfg)
			if rerr != nil {
				return fmt.Errorf("SIGNARI_READ_DSN: %w", rerr)
			}
			defer replica.Close()
			adminSrv.SetReadReplica(replica)
		}
		// Personal user attributes are sealed under the subject's key, so the
		// attribute routes need the key that unwraps subject keys. Without it
		// they are not registered at all.
		adminSrv.SetRootKey(root)
		// This deployment's own access tokens for the Admin API's audience,
		// from a designated application, act with their holder's roles,
		// verified against the key set of the instance that signed them, the
		// one its protocol endpoints use.
		for _, inst := range served {
			adminSrv.AcceptAccessTokens(inst.id, inst.keys, inst.issuer)
		}

		// Refused at startup, not warned about at runtime.
		//
		// Every request to this listener carries a bearer token that can create a
		// client, reset a password or erase a subject. Serving that in clear is
		// not a degraded mode, it is a credential disclosure on every call, and
		// the operator who would notice a log line is not the one who needs the
		// message.
		if tlsCert == "" && !adminInsecure {
			return fmt.Errorf("the admin API will not serve plaintext: pass -tls-cert " +
				"and -tls-key, or -admin-insecure if it is bound to loopback behind a " +
				"terminator you control")
		}
		adminTLS, err := adminClientAuth(os.Getenv("SIGNARI_ADMIN_CLIENT_CA"), tlsCert)
		if err != nil {
			return err
		}

		go func() {
			scheme := "https"
			if tlsCert == "" {
				scheme = "http"
			}
			log.Info("admin API listening", "addr", adminAddr, "scheme", scheme)
			// The same read and write bounds as the public listener: a slow
			// body here holds a goroutine just the same, and no admin call
			// takes longer than a minute to answer.
			ah := &http.Server{
				Addr:              adminAddr,
				Handler:           adminSrv.Routes(),
				TLSConfig:         adminTLS,
				ReadHeaderTimeout: httpapi.PublicReadHeaderTimeout,
				ReadTimeout:       httpapi.PublicReadTimeout,
				WriteTimeout:      httpapi.PublicWriteTimeout,
				IdleTimeout:       httpapi.PublicIdleTimeout,
			}
			// Shut down with the rest of the process rather than being killed
			// with it. An admin write is a transaction that bumps the config
			// version; losing one halfway is a durable write whose caller never
			// learned whether it happened.
			go func() {
				<-ctx.Done()
				sctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout())
				defer cancel()
				if err := ah.Shutdown(sctx); err != nil {
					log.Error("admin API shutdown", "err", err)
				}
			}()
			var err error
			if tlsCert != "" {
				err = ah.ListenAndServeTLS(tlsCert, tlsKey)
			} else {
				err = ah.ListenAndServe()
			}
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("admin API stopped", "err", err)
			}
		}()
	}

	// The LDAP shim, for applications that can only authenticate by binding to a
	// directory. Off unless an address is given: it is a second authentication
	// surface, and one nobody asked for should not be listening.
	if ldapAddr := os.Getenv("SIGNARI_LDAP_ADDR"); ldapAddr != "" {
		// ONE organisation per listener, and it is named explicitly.
		//
		// LDAP has no way to express which tenant a bind belongs to -- the DN is
		// the only input, and it is chosen by the client. Serving several
		// organisations from one port would mean inferring the tenant from
		// attacker-controlled data, and inferring it wrong means binding somebody
		// against another organisation's directory.
		//
		// So: stated, not derived. The single-organisation case is filled in
		// automatically because there is nothing to be ambiguous about.
		ldapOrgID := os.Getenv("SIGNARI_LDAP_ORG_ID")
		if ldapOrgID == "" {
			var n int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM core.organizations`).Scan(&n); err != nil {
				return fmt.Errorf("counting organisations for the LDAP listener: %w", err)
			}
			if n != 1 {
				return fmt.Errorf("SIGNARI_LDAP_ORG_ID is not set and this database holds "+
					"%d organisations. An LDAP listener serves exactly one, and which one "+
					"cannot be inferred from a bind DN the client chose", n)
			}
			if err := pool.QueryRow(ctx, `SELECT id::text FROM core.organizations`).Scan(&ldapOrgID); err != nil {
				return fmt.Errorf("resolving the organisation for the LDAP listener: %w", err)
			}
		}
		baseDN := os.Getenv("SIGNARI_LDAP_BASE_DN")
		if baseDN == "" {
			return fmt.Errorf("SIGNARI_LDAP_ADDR is set but SIGNARI_LDAP_BASE_DN is not; " +
				"the base DN is what every bind DN must sit under and there is no safe default")
		}
		ldapHasher := passwords.Shared()
		// SIGNARI_LDAP_WRITE_GROUP names who may Add, Modify, Delete and Modify
		// DN. Empty means nobody, and the directory stays read-only exactly as it
		// was -- see internal/ldapd/write.go for why that is two decisions rather
		// than one.
		ldapWriteGroup := os.Getenv("SIGNARI_LDAP_WRITE_GROUP")
		ldapSrv := ldapd.New(ldapd.Config{
			BaseDN:   baseDN,
			UserAttr: envOr("SIGNARI_LDAP_USER_ATTR", "uid"),
			// Anonymous search stays off unless asked for: it publishes a user
			// directory to anyone who can reach the port.
			AllowAnonymousSearch: os.Getenv("SIGNARI_LDAP_ANONYMOUS_SEARCH") == "1",
			WriteGroup:           ldapWriteGroup,
			// Who may search beyond their own entry. Empty means nobody.
			SearchGroup:  os.Getenv("SIGNARI_LDAP_SEARCH_GROUP"),
			POSIX:        os.Getenv("SIGNARI_LDAP_POSIX") == "1",
			HomeTemplate: envOr("SIGNARI_LDAP_POSIX_HOME", "/home/{username}"),
			LoginShell:   envOr("SIGNARI_LDAP_POSIX_SHELL", "/bin/bash"),
		}, httpapi.NewLDAPAuthenticator(pool, ldapHasher, ldapOrgID, log).
			WithMFAGate(srv.BindDemandsMFA).WithCodes(srv.BindCodeOK), log)

		if ldapWriteGroup != "" {
			ldapSrv = ldapSrv.WithWriter(httpapi.NewLDAPWriter(pool, ldapHasher,
				passwords.PolicyFromEnv(), ldapOrgID, log))
			// Said out loud at startup, at Warn. This turns a read-only bind shim
			// into something that can create accounts and set passwords, and the
			// only other evidence an operator has is one environment variable they
			// may not have set themselves.
			log.Warn("LDAP writes are ENABLED",
				"write_group", ldapWriteGroup,
				"note", "members of this group may add, modify, rename and DELETE "+
					"directory entries, and may set any password")
		}

		// Plaintext asked for by name, as the admin listener and the LDAP outpost
		// ask for it, and refused otherwise. Every simple bind carries a password,
		// and a warning was the whole of the protection: a deployment whose TLS
		// is terminated in front of the engine starts it with no certificate,
		// which is the case the warning was written for, and the line went to a
		// log nobody reads while passwords crossed the network in clear.
		ldapInsecure := os.Getenv("SIGNARI_LDAP_INSECURE") == "1"
		if tlsCert == "" && !ldapInsecure {
			return fmt.Errorf("the LDAP listener will not take passwords in clear: pass " +
				"-tls-cert and -tls-key, or set SIGNARI_LDAP_INSECURE=1 if it is bound to " +
				"loopback behind a TLS terminator you control")
		}
		ln, err := net.Listen("tcp", ldapAddr)
		if err != nil {
			return fmt.Errorf("LDAP listener: %w", err)
		}
		// Below TLS, where a balancer puts it: the header precedes the handshake.
		ln = withProxyProtocol(ln, proxied["ldap"], ips)
		if tlsCert == "" {
			log.Warn("LDAP is listening WITHOUT TLS, as SIGNARI_LDAP_INSECURE asks: every " +
				"bind sends a password in the clear to whatever reaches this address")
		} else {
			cert, cerr := tls.LoadX509KeyPair(tlsCert, tlsKey)
			if cerr != nil {
				return fmt.Errorf("LDAP TLS: %w", cerr)
			}
			ln = tls.NewListener(ln, &tls.Config{
				Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12,
			})
		}
		go func() {
			log.Info("LDAP listening", "addr", ldapAddr, "base_dn", baseDN, "tls", tlsCert != "")
			if err := ldapSrv.Serve(ctx, ln); err != nil {
				log.Error("LDAP stopped", "err", err)
			}
		}()
	}

	// # RADIUS
	//
	// This listener did not exist. internal/radius was complete, tested against
	// CVE-2024-3596, and imported by nothing -- so `signari serve` had no way to
	// answer an Access-Request, while the roadmap recorded RADIUS as done. Every
	// test passed throughout, because tests prove a package behaves and say
	// nothing about whether anything calls it.
	if radiusAddr := os.Getenv("SIGNARI_RADIUS_ADDR"); radiusAddr != "" {
		radiusOrgID := os.Getenv("SIGNARI_RADIUS_ORG_ID")
		if radiusOrgID == "" {
			var n int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM core.organizations`).Scan(&n); err != nil {
				return fmt.Errorf("counting organisations for the RADIUS listener: %w", err)
			}
			if n != 1 {
				return fmt.Errorf("SIGNARI_RADIUS_ORG_ID is not set and this database holds "+
					"%d organisations. A RADIUS listener serves exactly one, and a user "+
					"name arriving from a switch does not say which", n)
			}
			if err := pool.QueryRow(ctx, `SELECT id::text FROM core.organizations`).Scan(&radiusOrgID); err != nil {
				return fmt.Errorf("resolving the organisation for the RADIUS listener: %w", err)
			}
		}

		root, rerr := rootKey()
		if rerr != nil {
			return fmt.Errorf("RADIUS shared secrets are sealed with the root key: %w", rerr)
		}
		clients, cerr := loadRADIUSClients(ctx, pool, radiusOrgID, root)
		if cerr != nil {
			return cerr
		}

		// radius.New refuses an empty client list, and that refusal is the point:
		// a server that trusts everybody is an authentication oracle for the whole
		// network. Surfaced here with the command that fixes it rather than as a
		// bare error from a package the operator has never heard of.
		// EAP-TLS, when the deployment has configured a server certificate and
		// the authorities that issue supplicant certificates. Absent, the
		// listener answers password requests only and refuses EAP outright
		// rather than offering something weaker.
		eapCfg, eerr := eapTLSFromEnv(pool, radiusOrgID)
		if eerr != nil {
			return fmt.Errorf("configuring EAP-TLS: %w", eerr)
		}
		tunnelCfg, terr := eapTunnelsFromEnv()
		if terr != nil {
			return fmt.Errorf("configuring EAP-TTLS and PEAP: %w", terr)
		}

		radiusAuth := httpapi.NewRADIUSAuthenticator(pool,
			passwords.Shared(), radiusOrgID, log).
			WithMFAGate(srv.BindDemandsMFA).WithCodes(srv.BindCodeOK)
		radiusSrv, rerr2 := radius.New(radius.Config{Clients: clients, EAPTLS: eapCfg, EAPTunnels: tunnelCfg,
			Workers: 2 * passwords.Shared().Concurrency()}, radiusAuth, log)
		if rerr2 != nil {
			return fmt.Errorf("%w -- register one with `signari radius add-client`", rerr2)
		}
		// Network authorisation: a VLAN and a filter name per group, and nothing
		// about the person. A deployment that has configured none sees an
		// Access-Accept identical to what it always sent.
		radiusSrv.SetAuthorizer(radiusAuth)

		// Re-read the devices while serving. Without this, disabling an access
		// point did nothing until a restart: the listener kept answering a
		// device whose access had been revoked.
		go func() {
			t := time.NewTicker(time.Minute)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					next, lerr := loadRADIUSClients(ctx, pool, radiusOrgID, root)
					if lerr != nil {
						log.Error("reloading RADIUS clients", "err", lerr)
						continue
					}
					if rerr := radiusSrv.ReplaceClients(next); rerr != nil {
						log.Error("refusing a RADIUS client reload", "err", rerr)
					}
				}
			}
		}()

		pc, perr := net.ListenPacket("udp", radiusAddr)
		if perr != nil {
			return fmt.Errorf("RADIUS listener: %w", perr)
		}
		go func() {
			log.Info("RADIUS listening", "addr", radiusAddr, "clients", len(clients),
				"org_id", radiusOrgID, "eap_tls", eapCfg != nil)
			if err := radiusSrv.Serve(ctx, pc); err != nil {
				log.Error("RADIUS stopped", "err", err)
			}
		}()
	}

	// Metrics.
	//
	// On its own listener, off unless an address is given, exactly like the admin
	// API. Serving them from the public listener would publish request rates,
	// error rates and sign-in failure counts to anybody who can reach the sign-in
	// page -- which is, for an identity provider, the whole internet. Those are
	// not secrets individually and together they are a map of the deployment:
	// when it is busiest, when it is degraded, and whether an attack is working.
	//
	// A separate address also means the usual advice ("bind it to the internal
	// network") is something an operator can actually follow, rather than being
	// told to put a path exception in a proxy.
	if met != nil {
		// Sign-ins and authentication failures are counted off the audit
		// trail, which every sign-in path already writes to.
		audit.SetObserver(func(e audit.Event) { met.ObserveAudit(e) })

		// Pool saturation, read at scrape time rather than sampled.
		//
		// This is the gauge that answers "why is everything slow" for an engine
		// that is not CPU-bound: every request path here takes a connection, and
		// a handler that holds one while waiting for a second deadlocks the pool
		// under concurrency rather than erroring. Acquired sitting at the
		// maximum with latency climbing is that failure, and it is invisible
		// from request counters alone.
		//
		// A function, not a copied number: the pool already knows, and copying
		// it on a timer would introduce a second source of truth that is wrong
		// between ticks.
		met.Registry.NewGauge("signari_db_pool_connections_total",
			"Connections the database pool currently holds, idle and in use.",
			func() float64 { return float64(pool.Stat().TotalConns()) })
		met.Registry.NewGauge("signari_db_pool_connections_acquired",
			"Connections currently checked out by a request.",
			func() float64 { return float64(pool.Stat().AcquiredConns()) })
		met.Registry.NewGauge("signari_db_pool_connections_max",
			"The pool's ceiling, so headroom can be computed without knowing the config.",
			func() float64 { return float64(pool.Stat().MaxConns()) })
		// The password hasher's saturation: in flight against its slot count.
		// One process-wide hasher, so these describe every sign-in path at once.
		met.Registry.NewGauge("signari_password_hashes_in_flight",
			"Password hashes running or waiting for a slot.",
			func() float64 { return float64(passwords.Shared().InFlight()) })
		met.Registry.NewGauge("signari_password_hash_slots",
			"How many password hashes may run at once.",
			func() float64 { return float64(passwords.Shared().Concurrency()) })
		// The worst of the instances served: any one at five fails readiness.
		met.Registry.NewGauge("signari_key_refresh_failures",
			"Signing-key refreshes that have failed in a row; readiness fails at five.",
			func() float64 {
				var worst int64
				for _, inst := range served {
					worst = max(worst, inst.refresher.Missed())
				}
				return float64(worst)
			})
		registerOperationalGauges(met.Registry, workerPool, set, auditStreaming)

		for _, s := range servers {
			s.SetMetrics(met)
		}
		go func() {
			mm := http.NewServeMux()
			mm.Handle("GET /metrics", met.Handler())
			mh := &http.Server{
				Addr:              metricsAddr,
				Handler:           mm,
				ReadHeaderTimeout: httpapi.PublicReadHeaderTimeout,
				ReadTimeout:       httpapi.PublicReadTimeout,
				WriteTimeout:      httpapi.PublicWriteTimeout,
				IdleTimeout:       httpapi.PublicIdleTimeout,
			}
			go func() {
				<-ctx.Done()
				sctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout())
				defer cancel()
				_ = mh.Shutdown(sctx)
			}()
			log.Info("metrics listening", "addr", metricsAddr)
			if err := mh.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("metrics listener stopped", "err", err)
			}
		}()
	}

	// Read, write, header and idle timeouts: see httpapi.NewPublicServer.
	// Each request to the server of the instance whose issuer names its host;
	// with one instance, that one's routes as they always were.
	handlers := make([]http.Handler, len(servers))
	for i, s := range servers {
		handlers[i] = s.Routes()
	}
	routes, err := httpapi.HostRouter(servers, handlers)
	if err != nil {
		return err
	}
	for _, inst := range served[1:] {
		log.Info("also serving", "issuer", inst.issuer, "algs", inst.keys.Algorithms())
	}
	h := httpapi.NewPublicServer(addr, routes)
	if os.Getenv("SIGNARI_H2C") == "1" {
		httpapi.AllowH2C(h)
	}

	// Ordered shutdown. The sequence is the whole point, and getting it wrong is
	// invisible until a deploy drops requests:
	//
	//  1. Mark the node NOT READY. `/readyz` starts answering 503 while the
	//     listener is still accepting, so a load balancer has a window to take
	//     this node out of rotation.
	//  2. Wait out that window. Shutting down immediately means the socket
	//     closes before anything upstream has noticed, and every request routed
	//     here in the meantime is refused -- the drain window becomes the error
	//     window. This is the step people leave out.
	//  3. Stop accepting and let in-flight requests finish, bounded.
	//
	// A signing operation or a token exchange interrupted at step 3 is a client
	// that gets a connection reset for a request the database may already have
	// committed, which is the ambiguity refresh-token rotation exists to avoid
	// creating.
	go func() {
		<-ctx.Done()
		log.Info("shutting down", "drain", shutdownDrain(), "timeout", shutdownTimeout())
		for _, s := range servers {
			s.BeginDraining()
		}

		// Never drain for longer than the whole budget. A deployment that sets
		// the drain above the timeout means to wait a long time, not to spend
		// the entire grace period unready and then be SIGKILLed mid-request.
		drain := shutdownDrain()
		if drain > shutdownTimeout() {
			drain = shutdownTimeout()
		}
		time.Sleep(drain)

		sctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout())
		defer cancel()
		if err := h.Shutdown(sctx); err != nil {
			// Reported, not swallowed: this is the difference between "every
			// request finished" and "the timeout expired and some did not".
			log.Error("shutdown did not complete cleanly", "err", err)
		}
	}()

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("HTTP listener: %w", err)
	}
	ln = withProxyProtocol(ln, proxied["http"], ips)

	// Encrypted Client Hello keys, newest first (internal/ech). Read before either
	// branch: keys named for a listener with no certificate are a mistake to stop
	// on, not a setting to drop, since the operator believes the name is hidden.
	var echPaths []string
	for _, p := range strings.Split(os.Getenv("SIGNARI_TLS_ECH_KEYS"), ",") {
		if p = strings.TrimSpace(p); p != "" {
			echPaths = append(echPaths, p)
		}
	}
	if len(echPaths) > 0 && (tlsCert == "" || tlsKey == "") {
		_ = ln.Close()
		return fmt.Errorf("SIGNARI_TLS_ECH_KEYS is set and the listener has no -tls-cert: " +
			"Encrypted Client Hello is part of TLS, so there would be nothing to encrypt it in")
	}

	if tlsCert == "" {
		log.Info("serving over plaintext HTTP", "addr", addr, "issuer", issuer,
			"algs", set.Algorithms())
		log.Warn("no TLS configured: browsers will refuse to store the __Host- session " +
			"cookie over plaintext on any host except localhost, so sign-in will silently " +
			"fail to persist. Supply -tls-cert and -tls-key outside local testing.")
		if err := h.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}

	// TLS 1.2 floor. 1.0 and 1.1 are deprecated and their cipher suites are not
	// worth the compatibility they buy for a service whose whole job is secrets.
	h.TLSConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Request a certificate; verify nothing here.
		//
		// RequireAndVerifyClientCert would demand one from browsers and take the
		// sign-in surface down. VerifyClientCertIfGiven looks right and is worse:
		// with a CA pool it kills self-signed clients during the handshake, and
		// with NO pool it rejects every offered certificate outright -- which
		// breaks self_signed_tls_client_auth, the method that exists because
		// there is no CA.
		//
		// So the chain check moves into clientauth.VerifyClientCertificate, where
		// it can depend on which method the client actually registered. Both
		// methods then work on one listener.
		ClientAuth: tls.RequestClientCert,
		// Go picks sane defaults for TLS 1.3; this constrains 1.2 to suites with
		// forward secrecy and AEAD only.
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
		},
	}
	// Encrypted Client Hello (ASVS V12.1.5): the name a client asks for travels
	// encrypted, with the public name of the key's configuration in the clear in
	// its place. TLS 1.3 only, then: ECH is a TLS 1.3 mechanism (RFC 9849,
	// specs/rfc9849.txt:643-645), and crypto/tls refuses keys on a listener that
	// would take less.
	if len(echPaths) > 0 {
		keys, configs, err := ech.Load(echPaths)
		if err != nil {
			return err
		}
		h.TLSConfig.MinVersion = tls.VersionTLS13
		h.TLSConfig.EncryptedClientHelloKeys = keys
		published, err := ech.MarshalConfigList(keys[0].Config)
		if err != nil {
			return err
		}
		log.Info("Encrypted Client Hello on; the listener takes TLS 1.3 only",
			"keys", len(keys), "config_id", configs[0].ID, "public_name", configs[0].PublicName,
			"ech_config_list", base64.StdEncoding.EncodeToString(published))
	}
	log.Info("serving over HTTPS", "addr", addr, "issuer", issuer, "algs", set.Algorithms())
	if err := h.ServeTLS(ln, tlsCert, tlsKey); err != nil &&
		!errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// proxyProtocolListeners reads SIGNARI_PROXY_PROTOCOL: the listeners whose
// trusted peers must open every connection with a PROXY v2 header.
func proxyProtocolListeners() (map[string]bool, error) {
	out := map[string]bool{}
	for _, v := range strings.Split(os.Getenv("SIGNARI_PROXY_PROTOCOL"), ",") {
		switch v = strings.ToLower(strings.TrimSpace(v)); v {
		case "":
		case "http", "ldap":
			out[v] = true
		default:
			return nil, fmt.Errorf("SIGNARI_PROXY_PROTOCOL: %q is not a listener; name http, ldap or both", v)
		}
	}
	return out, nil
}

// withProxyProtocol puts a PROXY v2 reader in front of ln when that listener
// is behind a TCP balancer. See internal/proxyproto.
func withProxyProtocol(ln net.Listener, on bool, ips *clientip.Resolver) net.Listener {
	if !on {
		return ln
	}
	return &proxyproto.Listener{Listener: ln, Trusted: ips.Trusts}
}

// shutdownDrain is how long to keep serving after being told to stop.
//
// The default is five seconds because that is longer than the interval of every
// common readiness probe, which is what the window exists to outlast: the node
// must be observed unready by whatever routes to it before it stops listening.
// Zero disables the wait, which is right for a local run and wrong behind a load
// balancer.
func shutdownDrain() time.Duration {
	return durationEnv("SIGNARI_SHUTDOWN_DRAIN", 5*time.Second)
}

// shutdownTimeout bounds how long in-flight requests may take to finish.
//
// Twenty seconds by default: long enough for a slow token exchange or an
// outbound back-channel logout, short enough to stay inside the grace period an
// orchestrator allows before it sends SIGKILL. Set it under that grace period,
// never above -- a timeout longer than the one that kills you is a timeout that
// never runs.
func shutdownTimeout() time.Duration {
	return durationEnv("SIGNARI_SHUTDOWN_TIMEOUT", 20*time.Second)
}

// durationEnv reads a Go duration, falling back rather than failing.
//
// A malformed value is logged and ignored. This is read on the shutdown path,
// where refusing to start over a typo in a timeout would be a worse outcome than
// using the default -- and where returning an error has nowhere to go.
func durationEnv(name string, fallback time.Duration) time.Duration {
	raw := os.Getenv(name)
	if raw == "" {
		return fallback
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		slog.Warn("ignoring a malformed duration", "var", name, "value", raw,
			"using", fallback)
		return fallback
	}
	return d
}

// migrationOptions bounds what a migration may wait for, and says when it is
// waiting for another `migrate` to finish.
func migrationOptions(lock, statement time.Duration) migrate.Options {
	return migrate.Options{LockTimeout: lock, StatementTimeout: statement, Waiting: func() {
		fmt.Println("another migrate is running against this database; waiting for it to finish")
	}}
}

func up(ctx context.Context, conn *pgx.Conn, tier migrate.Tier, to int, opts migrate.Options) error {
	applied, err := migrate.Up(ctx, conn, tier, to, opts)
	// Report what did land even when a later migration fails -- knowing where it
	// stopped is the difference between a five-minute fix and a restore.
	for _, m := range applied {
		fmt.Printf("applied %04d_%s\n", m.Version, m.Name)
	}
	if err != nil {
		return err
	}
	if len(applied) == 0 {
		fmt.Println("nothing to apply")
		// A rollback runs the previous release's migrate job against the
		// database the newer one left; say what that means rather than
		// leaving `serve` to be the first to.
		all, lerr := migrate.Load()
		current, aerr := migrate.Applied(ctx, conn)
		if lerr == nil && aerr == nil && current > all[len(all)-1].Version {
			fmt.Printf("the database is at %d, ahead of this binary (%d); `signari verify` says "+
				"whether this binary may serve it\n", current, all[len(all)-1].Version)
		}
	}
	return nil
}

// printFingerprint writes the live schema digest and nothing else.
//
// # Why this exists separately from `migrate status`
//
// It is for a build script, and a build script cannot parse prose. `migrate
// status` prints the version, the pending list and the fingerprint in a layout
// meant for a person; anything capturing the digest from it would be one cosmetic
// change away from pinning a binary to the string "pending" -- and the failure
// would be a fingerprint mismatch at every boot, which reads as schema drift
// rather than as a broken build.
//
// One value, no label, no trailing prose. `$(signari migrate fingerprint)` is the
// whole contract.
func printFingerprint(ctx context.Context, conn *pgx.Conn) error {
	fp, err := migrate.Fingerprint(ctx, conn)
	if err != nil {
		return err
	}
	fmt.Println(fp)
	return nil
}

func status(ctx context.Context, conn *pgx.Conn, format string) error {
	out, err := newOutput(format)
	if err != nil {
		return err
	}
	all, err := migrate.Load()
	if err != nil {
		return err
	}
	current, err := migrate.Applied(ctx, conn)
	if err != nil {
		return err
	}
	var pending []migrate.Migration
	for _, m := range all {
		if m.Version > current {
			pending = append(pending, m)
		}
	}
	tierOf := func(m migrate.Migration) string {
		if m.Tier() == migrate.TierBootstrap {
			return "bootstrap (superuser)"
		}
		return "core"
	}
	report := map[string]any{"database_version": current, "binary_expects": all[len(all)-1].Version}

	if out.text() {
		fmt.Printf("database version : %d\n", current)
		fmt.Printf("binary expects   : %d\n", all[len(all)-1].Version)
	}

	if current > 0 {
		fp, err := migrate.Fingerprint(ctx, conn)
		if err != nil {
			return err
		}
		report["fingerprint"] = fp
		c, err := migrate.CompareLedger(ctx, conn)
		if err != nil {
			return err
		}
		earliest, err := migrate.EarliestCompatible(ctx, conn)
		if err != nil {
			return err
		}
		report["oldest_binary"] = earliest
		switch {
		case c.Drifted():
			report["ledger"] = map[string]any{"state": "differs", "version": c.Version, "recorded": c.Recorded}
		case c.Comparable:
			report["ledger"] = map[string]any{"state": "matches", "version": c.Version}
		default:
			report["ledger"] = map[string]any{"state": "not compared", "reason": c.Reason}
		}
		if out.text() {
			fmt.Printf("live fingerprint : %s\n", fp)
			switch {
			case c.Drifted():
				fmt.Printf("ledger           : DIFFERS -- migration %d recorded %s; the schema has been changed by hand since\n",
					c.Version, c.Recorded)
			case c.Comparable:
				fmt.Printf("ledger           : matches what migration %d recorded\n", c.Version)
			default:
				fmt.Printf("ledger           : not compared -- %s\n", c.Reason)
			}
			if earliest < current {
				fmt.Printf("oldest binary    : %d -- the migrations since are compatible with it, "+
					"so it may serve this database\n", earliest)
			} else {
				fmt.Printf("oldest binary    : %d -- no earlier binary may serve this database\n", earliest)
			}
		}
	}

	if !out.text() {
		list := make([]map[string]any, 0, len(pending))
		for _, m := range pending {
			list = append(list, map[string]any{"version": m.Version, "name": m.Name, "tier": tierOf(m)})
		}
		report["pending"] = list
		return out.value(report)
	}
	if len(pending) == 0 {
		fmt.Println("pending          : none")
		return nil
	}
	fmt.Println("pending          :")
	for _, m := range pending {
		fmt.Printf("  %04d_%-24s %s\n", m.Version, m.Name, tierOf(m))
	}
	return nil
}

// errSlugTaken explains a refused identity provider slug. Unique across the
// deployment, not per organisation (0129): the slug is the sign-in URL, and the
// URL names no organisation.
func errSlugTaken(slug string) error {
	return fmt.Errorf("the slug %q is already taken by an identity provider in this deployment. "+
		"Slugs are unique across organisations because they are the sign-in URL "+
		"(/login/with/%s), which names no organisation; choose another, such as %q",
		slug, slug, slug+"-"+"yourorg")
}

// resolveOrg is the organisation a command acts in: the one -org names, or,
// when it names none, the only one there is. With several it refuses rather
// than choose. `user create` and `client create` used to take the oldest
// organisation whatever -org said, so a person or an application meant for a
// second tenant was created in the first, where the tenant it was meant for
// could not see it and the one that could see it never asked for it.
func resolveOrg(ctx context.Context, conn *pgx.Conn, given string) (string, error) {
	if given != "" {
		id, ok := store.CanonicalUUID(given)
		if !ok {
			return "", fmt.Errorf("-org %q is not an organisation id (a uuid)", given)
		}
		var exists bool
		if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM core.organizations WHERE id = $1::uuid)`,
			id).Scan(&exists); err != nil {
			return "", err
		}
		if !exists {
			return "", fmt.Errorf("no organisation %s", id)
		}
		return id, nil
	}
	var n int
	var first []string
	if err := conn.QueryRow(ctx, `
		SELECT count(*), COALESCE((SELECT array_agg(slug) FROM (SELECT slug FROM core.organizations
		                           ORDER BY created_at LIMIT 5) s), '{}')
		  FROM core.organizations`).Scan(&n, &first); err != nil {
		return "", err
	}
	if n > 1 {
		named := strings.Join(first, ", ")
		if n > len(first) {
			named += fmt.Sprintf(" and %d more", n-len(first))
		}
		return "", fmt.Errorf("this database holds %d organisations (%s); give -org, "+
			"since creating in the wrong one is not visible from the right one", n, named)
	}
	return firstOrg(ctx, conn)
}

// firstOrg returns the only organisation, creating a default one if the instance
// has none. Development convenience; the admin API owns this in production.
func firstOrg(ctx context.Context, conn *pgx.Conn) (string, error) {
	var orgID string
	err := conn.QueryRow(ctx, `SELECT id::text FROM core.organizations ORDER BY created_at LIMIT 1`).Scan(&orgID)
	if err == nil {
		return orgID, nil
	}
	var instanceID string
	if err := conn.QueryRow(ctx,
		`SELECT id::text FROM core.instances ORDER BY created_at LIMIT 1`).Scan(&instanceID); err != nil {
		return "", fmt.Errorf("no instance -- run `signari instance create` first: %w", err)
	}
	if err := conn.QueryRow(ctx, `
		INSERT INTO core.organizations (instance_id, slug, display_name)
		VALUES ($1, 'default', 'Default') RETURNING id::text`, instanceID).Scan(&orgID); err != nil {
		return "", err
	}
	return orgID, nil
}

func userCreate(ctx context.Context, conn *pgx.Conn, givenOrg, email, password string) error {
	if email == "" || password == "" {
		return fmt.Errorf("-email and -password are both required")
	}
	orgID, err := resolveOrg(ctx, conn, givenOrg)
	if err != nil {
		return err
	}

	// 64 random bytes, stable for the life of the account. This is the WebAuthn
	// user handle and it must never be the email or a sequential id: it is sent
	// to authenticators and stored on the user's device essentially forever.
	handle := make([]byte, 64)
	if _, err := io.ReadFull(rand.Reader, handle); err != nil {
		return err
	}

	if err := passwords.SharedConfigError(); err != nil {
		return err
	}
	hasher := passwords.Shared()
	// The same gate the web paths use. The CLI creates the FIRST user of a
	// deployment -- the account with the most access and the longest life -- so
	// it is the last place a weaker rule belongs.
	if _, perr := passwords.PolicyFromEnv().Check(ctx, password, email, nil, hasher); perr != nil {
		return perr
	}
	hash, err := hasher.Hash(ctx, password)
	if err != nil {
		return err
	}

	var userID string
	if err := conn.QueryRow(ctx, `
		INSERT INTO core.users (org_id, user_handle, email)
		VALUES ($1, $2, $3) RETURNING id::text`, orgID, handle, email).Scan(&userID); err != nil {
		return fmt.Errorf("creating user: %w", err)
	}
	if _, err := conn.Exec(ctx, `
		INSERT INTO core.password_credentials (user_id, org_id, hash, algorithm)
		VALUES ($1, $2, $3, $4)`, userID, orgID, hash, passwords.AlgorithmOf(hash)); err != nil {
		return fmt.Errorf("storing credential: %w", err)
	}
	fmt.Printf("user %s\n  email %s\n", userID, email)
	return nil
}

func clientCreate(ctx context.Context, conn *pgx.Conn, givenOrg, clientID, name, redirect string,
	public bool, launchURL, logoURL string, portalHidden, requirePKCE bool) error {

	if err := clients.ValidateClientID(clientID); err != nil && clientID != "" {
		return err
	}
	if clientID == "" || redirect == "" {
		return fmt.Errorf("-client-id and -redirect are both required")
	}
	// The rule the Admin API and `client set-pkce` already apply, and the CHECK
	// in 0137 now backs. This command alone let a public client be created
	// without PKCE.
	if public && !requirePKCE {
		return fmt.Errorf("a public client must require PKCE: it holds no secret, so the " +
			"challenge is the only proof the code reached the application that asked for " +
			"it. Drop -require-pkce=false, or register a confidential client")
	}
	// Checked before it reaches the database. A redirect URI carrying a
	// response parameter is a trap for whichever relying party reads the first
	// occurrence -- see internal/clients/redirect.go.
	if err := clients.ValidateRedirectURI(redirect); err != nil {
		return err
	}
	// Checked here as well as by the CHECK constraint, so the message names the
	// flag rather than the column.
	if launchURL != "" && !strings.HasPrefix(launchURL, "https://") &&
		!strings.HasPrefix(launchURL, "http://localhost") &&
		!strings.HasPrefix(launchURL, "http://127.0.0.1") {
		return fmt.Errorf("-launch-url must be https (or localhost for development): "+
			"a portal tile is a link users are invited to trust, and %q is not", launchURL)
	}
	if logoURL != "" && !strings.HasPrefix(logoURL, "https://") {
		return fmt.Errorf("-logo-url must be https: %q would make every portal "+
			"visit a mixed-content warning", logoURL)
	}
	if portalHidden && launchURL != "" {
		return fmt.Errorf("-portal-hidden and -launch-url contradict each other: " +
			"the launch URL exists only for the portal this flag removes it from")
	}
	// The display name is what a user reads on the consent screen while deciding
	// whether to trust an application. The first version accepted -name and
	// inserted the client id in its place, so every client ever created asked
	// for access under a name like "a7f3-crm-prod". Falling back to the id is
	// right when nothing was given; ignoring what was given is not.
	if name == "" {
		name = clientID
	}
	orgID, err := resolveOrg(ctx, conn, givenOrg)
	if err != nil {
		return err
	}

	kind, secret, secretHash := "public", "", ""
	if !public {
		kind = "confidential"
		b := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, b); err != nil {
			return err
		}
		secret = base64.RawURLEncoding.EncodeToString(b)
		hasher := passwords.Shared()
		// Ours are 256 bits of random data, so entropy is the property that
		// protects them -- not the cost of the hash. See internal/clients.
		if fast, ok := clients.HashSecret(secret); ok {
			secretHash = fast
		} else if secretHash, err = hasher.Hash(ctx, secret); err != nil {
			return err
		}
	}

	// client_id is settable verbatim so an existing relying party's configuration
	// does not have to change during a migration.
	if _, err := conn.Exec(ctx, `
		INSERT INTO core.clients (client_id, org_id, display_name, client_type,
		                          client_secret_hash, scopes,
		                          initiate_login_uri, logo_uri, portal_hidden,
		                          require_pkce, token_endpoint_auth_method)
		VALUES ($1, $2, $3, $4, NULLIF($5, ''),
		        ARRAY['openid','profile','email','offline_access'],
		        NULLIF($6,''), NULLIF($7,''), $8, $9,
		        CASE WHEN $4 = 'public' THEN 'none' ELSE 'client_secret_post' END)`,
		clientID, orgID, name, kind, secretHash,
		launchURL, logoURL, portalHidden, requirePKCE); err != nil {
		return fmt.Errorf("creating client: %w", err)
	}
	if _, err := conn.Exec(ctx,
		`INSERT INTO core.client_redirect_uris (client_id, redirect_uri) VALUES ($1, $2)`,
		clientID, redirect); err != nil {
		return fmt.Errorf("registering redirect_uri: %w", err)
	}

	fmt.Printf("client %s (%s)\n  redirect_uri %s\n", clientID, kind, redirect)
	if secret != "" {
		fmt.Printf("  client_secret %s\n  (shown once)\n", secret)
	}
	return nil
}

// buildMailer returns an SMTP sender when configured, or the logging driver.
func buildMailer(log *slog.Logger) mail.Sender {
	host := os.Getenv("SIGNARI_SMTP_HOST")
	from := os.Getenv("SIGNARI_MAIL_FROM")
	if host == "" || from == "" {
		log.Warn("no SMTP configured (SIGNARI_SMTP_HOST, SIGNARI_MAIL_FROM): " +
			"account recovery emails will be written to this log instead of sent")
		return mail.NewLogSender(log, "noreply@invalid")
	}
	port := 587
	if p := os.Getenv("SIGNARI_SMTP_PORT"); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			port = n
		}
	}
	return &mail.SMTPSender{
		Host: host, Port: port,
		Username: os.Getenv("SIGNARI_SMTP_USERNAME"),
		Password: os.Getenv("SIGNARI_SMTP_PASSWORD"),
		FromAddr: from,
		FromName: os.Getenv("SIGNARI_MAIL_FROM_NAME"),
	}
}

// importKeycloak reads a realm export and creates the equivalent users and
// clients.
//
// One transaction, and a --dry-run that changes nothing: an import is run
// against a production directory by someone who wants to know what it will do
// before it does it, and refusing them that is how imports get run blind.
func importKeycloak(ctx context.Context, conn *pgx.Conn, path, orgID string, dryRun bool) error {
	if path == "" || orgID == "" {
		return fmt.Errorf("-file and -org are both required")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	realm, err := importer.Parse(f)
	if err != nil {
		return err
	}

	// OTP seeds and personal attributes are sealed under each person's key;
	// without the root key they are left behind, and named.
	root, err := rootKeyIfGiven()
	if err != nil {
		return err
	}
	tx, err := beginImport(ctx, conn)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// A dry run is the import itself, rolled back, so what it reports is what
	// the import would do.
	res, err := importer.ImportWith(ctx, tx, orgID, realm,
		importer.Options{Hasher: passwords.Shared(), Root: root})
	if err != nil {
		return err
	}

	if dryRun {
		fmt.Printf("DRY RUN -- nothing was written.\n")
	} else if err := tx.Commit(ctx); err != nil {
		return err
	}

	fmt.Printf("realm %q\n", realm.Realm)
	printImportReport(res, "Keycloak's own")
	if !dryRun && res.UsersCreated+res.UsersUpdated > 0 {
		fmt.Printf("\nImported users are marked migration_state=pending and keep their Keycloak\n" +
			"password hash. Each one is upgraded to Argon2id on their first sign-in.\n")
	}
	return nil
}

// beginImport opens the one transaction an import runs in. A prepared statement
// settles on one plan after a few uses, which here is while the table is at its
// smallest, and nothing replaces that plan before the commit. On a new deployment
// that table has no statistics and the plan reads the whole organisation for each
// person, so each doubling of an import took near four times as long.
// Planned every time, a statement sees the table as it has grown.
//
// And the version's row first (beginEdit): an import sets people's attributes
// through store.SetUserAttribute, which locks the person's key and attribute
// rows with a read before it writes, and rather than prove of every importer
// that some write always comes before, the row is taken before anything else.
func beginImport(ctx context.Context, conn *pgx.Conn) (pgx.Tx, error) {
	tx, err := beginEdit(ctx, conn)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `SET LOCAL plan_cache_mode = force_custom_plan`); err != nil {
		_ = tx.Rollback(ctx)
		return nil, err
	}
	return tx, nil
}

// selectInstance resolves which instance this process serves.
//
// With one instance, no configuration is needed. With several, refusing to guess
// is the whole point: starting up under the wrong issuer produces tokens every
// relying party rejects, and the error surfaces at the client rather than here.
func selectInstance(ctx context.Context, conn *pgx.Conn, want string) (id, issuer string, err error) {
	if want != "" {
		err = conn.QueryRow(ctx,
			`SELECT id::text, issuer FROM core.instances WHERE issuer = $1`, want).Scan(&id, &issuer)
		if err != nil {
			return "", "", fmt.Errorf("no instance with issuer %q -- create it with "+
				"`signari instance create -issuer %s`: %w", want, want, err)
		}
		return id, issuer, nil
	}

	rows, err := conn.Query(ctx,
		`SELECT id::text, issuer FROM core.instances ORDER BY created_at`)
	if err != nil {
		return "", "", err
	}
	defer rows.Close()

	type inst struct{ id, issuer string }
	var found []inst
	for rows.Next() {
		var i inst
		if err := rows.Scan(&i.id, &i.issuer); err != nil {
			return "", "", err
		}
		found = append(found, i)
	}
	// A read that failed after one row would look like a deployment with one
	// instance, and the command would act on it whichever was meant.
	if err := rows.Err(); err != nil {
		return "", "", err
	}

	switch len(found) {
	case 0:
		return "", "", fmt.Errorf("no instance found -- run `signari instance create -issuer …` first")
	case 1:
		return found[0].id, found[0].issuer, nil
	default:
		// Capped. A development database accumulates test instances, and printing
		// three hundred of them turns an actionable error into a wall of text
		// nobody reads.
		const show = 10
		var b strings.Builder
		for i, in := range found {
			if i == show {
				fmt.Fprintf(&b, "\n  ... and %d more", len(found)-show)
				break
			}
			fmt.Fprintf(&b, "\n  %s", in.issuer)
		}
		return "", "", fmt.Errorf("this database has %d instances; set SIGNARI_ISSUER to name "+
			"the one to serve. Available:%s", len(found), b.String())
	}
}

// proxyCheck probes a forward-auth deployment and prints what answered.
//
// Exit status is the point of the command: non-zero when anything served
// content to an anonymous request, so it can sit in CI or a deployment script
// and FAIL the deploy. A report nobody reads changes nothing; a failing exit
// code stops the release.
func proxyCheck(ctx context.Context, app, issuer, origin, extraPaths string, insecure bool) error {
	if app == "" {
		return fmt.Errorf("give -app, the protected application URL as the browser " +
			"reaches it, e.g. -app https://n8n.example.com")
	}
	var paths []string
	for _, p := range strings.Split(extraPaths, ",") {
		if p = strings.TrimSpace(p); p != "" {
			if !strings.HasPrefix(p, "/") {
				p = "/" + p
			}
			paths = append(paths, p)
		}
	}

	rep, err := proxycheck.Run(ctx, proxycheck.Options{
		BaseURL: app, Issuer: issuer, Origin: origin, Paths: paths, Insecure: insecure,
	})
	if err != nil {
		return err
	}

	fmt.Printf("\n  forward-auth check: %s\n\n", app)
	label := map[proxycheck.Status]string{
		proxycheck.Protected: "  ok  ",
		proxycheck.Exposed:   " OPEN ",
		proxycheck.Absent:    "  --  ",
		proxycheck.Unknown:   "  ??  ",
		proxycheck.Stranded:  "STUCK ",
	}
	for _, r := range rep.Results {
		fmt.Printf("  [%s] %-34s %s\n", label[r.Status], r.Probe, r.Detail)
		if r.Fix != "" {
			fmt.Printf("           -> %s\n", wrap(r.Fix, 66, "              "))
		}
	}

	open := rep.Exposed()
	fmt.Printf("\n  %d probes, %d open\n", len(rep.Results), len(open))

	// Never render a verdict on a host that never answered. A mistyped URL
	// otherwise produces a page of "could not tell" and a clean-looking summary,
	// which is the most dangerous output this command could produce.
	if !rep.Reached {
		fmt.Printf("\n  Nothing answered at %s, so nothing here was tested.\n"+
			"  Check the URL, and that this machine can reach it.\n\n", app)
		return fmt.Errorf("the application never answered; this run proves nothing")
	}

	if len(open) > 0 {
		// Named plainly, and named ACCURATELY -- an origin bypass is a different
		// sentence from an unprotected path, and an operator acts on the words.
		fmt.Printf("\n  %s\n\n", summarise(open))
		return fmt.Errorf("%d of %d probes reached the application unauthenticated",
			len(open), len(rep.Results))
	}
	// Nothing open, and nobody can sign in either: a separate sentence, since
	// the fix is the proxy's verify address, or how it routes /.signari/, rather
	// than a hole in it.
	if stuck := rep.Stranded(); len(stuck) > 0 {
		fmt.Printf("\n  Nothing is exposed, but a browser never reaches the sign-in page.\n\n")
		return fmt.Errorf("browsers are stopped or sent round before they reach the sign-in page")
	}
	fmt.Printf("\n  No probe reached the application unauthenticated.\n" +
		"  That is evidence, not a guarantee: it covers the paths and methods\n" +
		"  listed above, from where this ran.\n\n")
	return nil
}

// summarise says what was actually found, rather than one sentence stretched
// over every kind of finding.
func summarise(open []proxycheck.Result) string {
	var paths, methods, other int
	for _, r := range open {
		switch {
		case strings.HasPrefix(r.Probe, "unauthenticated GET"):
			paths++
		case strings.HasPrefix(r.Probe, "unauthenticated "):
			methods++
		default:
			other++
		}
	}
	var parts []string
	if paths > 0 {
		parts = append(parts, fmt.Sprintf("%d path(s) served content to an anonymous request", paths))
	}
	if methods > 0 {
		parts = append(parts, fmt.Sprintf("%d method(s) bypassed authentication", methods))
	}
	for _, r := range open {
		if strings.Contains(r.Probe, "direct-to-origin") {
			parts = append(parts, "the application answers directly, so the proxy is optional")
		}
		if strings.Contains(r.Probe, "header injection") {
			parts = append(parts, "a forged identity header was accepted")
		}
	}
	return "Found: " + strings.Join(parts, "; ") + "."
}

// wrap reflows a fix so a long sentence stays readable in a terminal.
func wrap(s string, width int, indent string) string {
	var out strings.Builder
	col := 0
	for _, w := range strings.Fields(s) {
		if col > 0 && col+len(w)+1 > width {
			out.WriteString("\n" + indent)
			col = 0
		} else if col > 0 {
			out.WriteString(" ")
			col++
		}
		out.WriteString(w)
		col += len(w)
	}
	return out.String()
}

// registerSP writes a checked registration.
func registerSP(ctx context.Context, conn *pgx.Conn, orgID string, spec store.SAMLProviderSpec) error {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	id, err := store.AddSAMLProvider(ctx, tx, orgID, spec)
	if err != nil {
		if errors.Is(err, store.ErrSAMLEntityTaken) {
			return fmt.Errorf("this organisation already has a service provider with entity id %q", spec.EntityID)
		}
		return err
	}
	onOrg, err := store.SAMLOnOrgEndpoint(ctx, tx, id)
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if onOrg {
		fmt.Println("Another organisation holds this entity id at the deployment's endpoints, so this")
		fmt.Println("one answers at its own: give the provider the metadata from /saml/org/<slug>/metadata.")
	}
	return nil
}

// samlAddSP registers a service provider.
//
// The validation here is the same as the authorization endpoint applies to a
// redirect_uri, and for the same reason: the ACS URL is where a signed assertion
// for a real user gets delivered. Checking it at REGISTRATION means a mistake
// surfaces now, with a message about the registration, rather than during
// someone else's integration as an unexplained refusal.
func samlAddSP(ctx context.Context, conn *pgx.Conn, orgID, entityID, name, acs, nameIDFormat,
	slo, certPath string, wantSignedRequests bool, sloBinding, encCertPath,
	keyTransport string, artifactACS, ecpACS []string, resolution []saml.IndexedEndpoint) error {
	switch {
	case orgID == "":
		return fmt.Errorf("give -org, the organisation uuid this service provider belongs to")
	case entityID == "":
		return fmt.Errorf("give -entity-id, the service provider's EntityID")
	case acs == "":
		return fmt.Errorf("give -acs, the AssertionConsumerService URL assertions are POSTed to")
	}
	spec := store.SAMLProviderSpec{EntityID: entityID, Name: name, ACSURL: acs, NameIDFormat: nameIDFormat,
		SLOURL: slo, SLOBinding: sloBinding, KeyTransport: keyTransport, WantSignedRequests: wantSignedRequests,
		ArtifactACSURLs: artifactACS, ECPACSURLs: ecpACS, ArtifactResolution: resolution}
	// The SIGNING certificate, which verifies its requests, and the ENCRYPTION
	// one, a different key, which assertions are encrypted to; the store
	// checks both (store.SAMLProviderSpec.Validate).
	if certPath != "" {
		b, err := os.ReadFile(certPath)
		if err != nil {
			return fmt.Errorf("reading the service provider certificate: %w", err)
		}
		spec.SigningCertPEM = string(b)
	}
	if encCertPath != "" {
		b, err := os.ReadFile(encCertPath)
		if err != nil {
			return fmt.Errorf("reading the service provider encryption certificate: %w", err)
		}
		spec.EncryptionCertPEM = string(b)
	}
	if err := spec.Validate(); err != nil {
		return err
	}
	name, nameIDFormat, sloBinding = spec.Name, spec.NameIDFormat, spec.SLOBinding
	encCertPEM := spec.EncryptionCertPEM
	if err := registerSP(ctx, conn, orgID, spec); err != nil {
		return err
	}

	fmt.Printf("registered %s\n  entity id : %s\n  ACS       : %s\n  NameID    : %s\n",
		name, entityID, acs, nameIDFormat)
	if nameIDFormat == "persistent" {
		fmt.Println("\n  The NameID is pairwise: this service provider sees an opaque identifier\n" +
			"  that no other provider can correlate, and it survives an email change.")
	}
	if encCertPEM != "" {
		fmt.Println("  assertion : encrypted to the certificate given (AES-256-GCM,\n" +
			"              RSA-OAEP key transport)")
	}
	if wantSignedRequests {
		fmt.Println("  requests  : must be signed -- an unsigned AuthnRequest from this\n" +
			"              provider is refused, on both bindings")
	}
	if slo != "" {
		fmt.Printf("  logout    : %s on %s (signature verified against the certificate given)\n",
			slo, sloBinding)
	} else {
		fmt.Println("  logout    : not configured -- single logout is unavailable for this provider")
	}
	fmt.Println("\n  Point the service provider at /saml/metadata to import the certificate.")
	return nil
}

// samlListSPs shows what is registered.
func samlListSPs(ctx context.Context, conn *pgx.Conn, format string) error {
	out, err := newOutput(format)
	if err != nil {
		return err
	}
	rows, err := conn.Query(ctx, `
		SELECT p.entity_id, p.display_name, p.name_id_format, p.enabled, p.idp_initiated, p.wsfed_saml_version,
		       COALESCE(string_agg(a.url, ', ' ORDER BY a.url), '(none)')
		FROM core.saml_providers p
		LEFT JOIN core.saml_acs_urls a ON a.provider_id = p.id
		GROUP BY p.id, p.entity_id, p.display_name, p.name_id_format, p.enabled
		ORDER BY p.display_name`)
	if err != nil {
		return err
	}
	defer rows.Close()

	if out.text() {
		fmt.Printf("%-38s %-12s %-8s %-7s %-6s %s\n", "ENTITY ID", "NAMEID", "ENABLED", "PORTAL", "WSFED", "ACS")
	}
	var n int
	for rows.Next() {
		var entity, name, nameID, wsfed, acs string
		var enabled, idpInitiated bool
		if err := rows.Scan(&entity, &name, &nameID, &enabled, &idpInitiated, &wsfed, &acs); err != nil {
			return err
		}
		n++
		out.add(map[string]any{"entity_id": entity, "name": name, "name_id_format": nameID, "enabled": enabled,
			"idp_initiated": idpInitiated, "wsfed_saml_version": wsfed, "acs": acs})
		if out.text() {
			fmt.Printf("%-38s %-12s %-8t %-7t %-6s %s\n", truncateMiddle(entity, 38), nameID, enabled, idpInitiated, wsfed, acs)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if n == 0 && out.text() {
		fmt.Println("(none registered -- add one with `signari saml add-sp`)")
	}
	return out.flush()
}

func truncateMiddle(s string, n int) string {
	if len(s) <= n {
		return s
	}
	half := (n - 3) / 2
	return s[:half] + "..." + s[len(s)-half:]
}

// idpAdd registers an external identity provider.
func idpAdd(ctx context.Context, conn *pgx.Conn, orgID, slug, name, kind, clientID, secret,
	issuer string, allowSignup, allowLinking, trustEmail bool,
	samlEntityID, samlSSOURL, samlCertPath, samlNameID string,
	samlUnsolicited, samlForceAuthn bool, samlSkew int, meta metadataFlags,
	oauth2 store.IdentityProviderSpec) error {

	switch {
	case orgID == "":
		return fmt.Errorf("give -org, the organisation uuid this provider belongs to")
	case slug == "":
		return fmt.Errorf("give -slug, the short name used in the URL /login/with/<slug>")
	case clientID == "" && kind != "saml":
		return fmt.Errorf("give -client-id-ext, issued by the provider")
	}

	// A SAML upstream has no client ID, no scopes and no discovery document. It
	// shares the linking rules with the OAuth kinds and nothing else, so it
	// takes its own path here and rejoins them at the same table.
	if kind == "saml" {
		return idpAddSAML(ctx, conn, orgID, slug, name, samlEntityID, samlSSOURL,
			samlCertPath, samlNameID, allowSignup, allowLinking, trustEmail,
			samlUnsolicited, samlForceAuthn, samlSkew, meta)
	}
	if meta.source != "" {
		return fmt.Errorf("-metadata is for a SAML upstream, -kind saml")
	}

	if kind == "oidc" && issuer == "" {
		return fmt.Errorf("a generic OIDC provider needs -issuer, so its endpoints " +
			"and signing keys can be discovered")
	}
	if trustEmail && kind != "oidc" && kind != "oauth2" {
		return fmt.Errorf("-trust-email-verification is for a generic provider: a %s provider's "+
			"email_verified is believed or not as that provider is known to behave", kind)
	}
	spec := store.IdentityProviderSpec{Slug: slug, Name: name, Kind: kind, ClientID: clientID,
		ClientSecret: secret, Issuer: issuer, AllowSignup: allowSignup, AllowLinking: allowLinking,
		TrustEmailVerification: trustEmail, AuthorizeURL: oauth2.AuthorizeURL, TokenURL: oauth2.TokenURL,
		UserinfoURL: oauth2.UserinfoURL, Scopes: oauth2.Scopes, Userinfo: oauth2.Userinfo}
	if err := spec.Validate(); err != nil {
		return err
	}
	preset, err := federation.PresetFor(federation.Kind(kind))
	if err != nil {
		return err
	}
	// A generic provider is discovered NOW, so a wrong issuer fails in front of
	// the person who typed it rather than at somebody's first sign-in. The
	// engine reaches these endpoints through safedial at sign-in, so discovery
	// does too: an internal issuer fails here, with the setting that allows it,
	// instead of at the first sign-in.
	if _, err := spec.Resolve(ctx, safedial.Client(15*time.Second)); err != nil {
		return err
	}
	if kind == "oidc" {
		fmt.Printf("discovered %s\n  authorize : %s\n  token     : %s\n  jwks      : %s\n\n",
			issuer, spec.AuthorizeURL, spec.TokenURL, spec.JWKSURL)
	}

	var root *keys.RootKey
	if secret != "" {
		if root, err = rootKey(); err != nil {
			return err
		}
	}
	if _, err := store.AddIdentityProvider(ctx, conn, root, orgID, spec); err != nil {
		if errors.Is(err, store.ErrIdPSlugTaken) {
			return errSlugTaken(slug)
		}
		return err
	}

	fmt.Printf("registered %s (%s)\n", spec.Name, kind)
	fmt.Printf("  sign-in URL  : /login/with/%s\n", slug)
	fmt.Printf("  callback URL : <issuer>/login/callback/%s\n", slug)
	fmt.Print("     register that callback with the provider, exactly as written\n")
	fmt.Printf("  scopes       : %s\n", strings.Join(preset.Scopes, " "))

	// The email-verification policy is the part an operator most needs told,
	// because it decides whether sign-up works at all and there is no way to
	// discover it from the provider's own console.
	fmt.Print("\n  Email verification: ")
	switch {
	case preset.TrustsEmailVerification && preset.EmailNeedsSeparateCheck:
		fmt.Printf("established by an extra check.\n    %s\n", preset.Note)
	case preset.TrustsEmailVerification:
		fmt.Printf("trusted as returned.\n    %s\n", preset.Note)
	case kind == "oidc" && trustEmail:
		fmt.Print("trusted, because you passed -trust-email-verification.\n" +
			"    Signari cannot check that claim for an unknown provider. If this one\n" +
			"    does not actually verify addresses, anyone who can register there\n" +
			"    with somebody else's address can create an account here as them.\n")
	default:
		fmt.Printf("NOT trusted.\n    %s\n", preset.Note)
		fmt.Print("    This provider can link to existing accounts but cannot create\n" +
			"    new ones until verification can be established.\n")
	}
	fmt.Printf("\n  Accounts are matched on the provider's subject identifier only.\n"+
		"  A matching email address never links an account -- the user signs in\n"+
		"  locally first and adds the provider from /account/link/%s.\n", slug)
	return nil
}

// idpCheck asks a provider what a sign-in would rely on. It exits non-zero when
// something is wrong, so a deployment can check one.
func idpCheck(ctx context.Context, conn *pgx.Conn, slug string) error {
	if slug == "" {
		return fmt.Errorf("give -slug")
	}
	root, err := rootKey()
	if err != nil {
		return err
	}
	pool, err := openPool(ctx, conn, root.PoolTag())
	if err != nil {
		return err
	}
	defer pool.Close()
	p, err := store.LoadIdentityProvider(ctx, pool, root, slug)
	if errors.Is(err, store.ErrProviderUnknown) {
		return fmt.Errorf("%w; `signari idp list` shows the registered ones", err)
	}
	if err != nil {
		return err
	}
	r := p.Check(ctx, safedial.Client(15*time.Second))
	if !r.OK {
		return fmt.Errorf("%s failed: %s", r.Step, r.Detail)
	}
	if r.Detail != "" {
		fmt.Printf("  %s\n", r.Detail)
		return nil
	}
	fmt.Printf("  discovery and %d signing keys read.\n", r.Keys)
	if r.EndSession != "" {
		fmt.Printf("  it publishes %s for `signari idp logout`.\n", r.EndSession)
	}
	fmt.Println()
	fmt.Println("  That proves the provider is where it is said to be. Only a sign-in shows the")
	fmt.Println("  client id and secret are right.")
	return nil
}

// idpList shows configured providers.
func idpList(ctx context.Context, conn *pgx.Conn, format string) error {
	out, err := newOutput(format)
	if err != nil {
		return err
	}
	rows, err := conn.Query(ctx, `
		SELECT slug, display_name, kind, allow_signup, allow_linking, enabled,
		       allow_jwt_bearer,
		       (SELECT count(*) FROM core.federated_identities f WHERE f.provider_id = p.id)
		FROM core.identity_providers p ORDER BY slug`)
	if err != nil {
		return err
	}
	defer rows.Close()

	if out.text() {
		fmt.Printf("%-14s %-12s %-8s %-8s %-8s %-10s %s\n",
			"SLUG", "KIND", "SIGNUP", "LINKING", "ENABLED", "ASSERTIONS", "LINKED ACCOUNTS")
	}
	var n int
	for rows.Next() {
		var slug, name, kind string
		var signup, linking, enabled, assertions bool
		var linked int
		if err := rows.Scan(&slug, &name, &kind, &signup, &linking, &enabled,
			&assertions, &linked); err != nil {
			return err
		}
		n++
		out.add(map[string]any{"slug": slug, "name": name, "kind": kind, "allow_signup": signup,
			"allow_linking": linking, "enabled": enabled, "allow_assertions": assertions, "linked": linked})
		if out.text() {
			fmt.Printf("%-14s %-12s %-8t %-8t %-8t %-10t %d\n",
				slug, kind, signup, linking, enabled, assertions, linked)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if n == 0 && out.text() {
		fmt.Println("(none registered -- add one with `signari idp add`)")
	}
	return out.flush()
}

// eraseSubjectCmd crypto-shreds a subject.
//
// # The confirmation carries information on purpose
//
// It is not a -yes or a -force. The operator has to repeat the subject uuid, so
// the confirmation cannot be satisfied by muscle memory or by a flag pasted from
// a runbook -- the thing being confirmed is WHICH subject, and that is the only
// mistake this command can make that nobody can undo.
//
// The account's email address is printed before the destruction, for the same
// reason: a prompt that cannot say whose data is at stake is a prompt people
// learn to answer without reading.
func eraseSubjectCmd(ctx context.Context, conn *pgx.Conn, subjectID, confirm string, deactivate bool) error {
	if subjectID == "" {
		return fmt.Errorf("-subject-id is required (the subject uuid to erase)")
	}
	if confirm == "" {
		// Shown, not just refused. An operator who has to go and find the syntax
		// reads it; one who is told "add -confirm" pastes it.
		return fmt.Errorf("erasure is permanent and cannot be undone. To proceed, "+
			"repeat the subject:\n  signari erase subject -subject-id %s -confirm %s",
			subjectID, subjectID)
	}
	if confirm != subjectID {
		return fmt.Errorf("-confirm does not match -subject-id, so this would have erased "+
			"a different subject than the one confirmed:\n  -subject-id %s\n  -confirm %s",
			subjectID, confirm)
	}

	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	rep, err := store.EraseSubject(ctx, tx, subjectID, deactivate)
	switch {
	case errors.Is(err, store.ErrSubjectUnknown):
		return fmt.Errorf("%s has neither a subject key nor an account. Nothing was erased; "+
			"check the identifier", subjectID)
	case errors.Is(err, store.ErrAlreadyErased):
		// Not an error worth failing on in principle, but worth saying: an
		// operator repeating an erasure wants to know it already happened rather
		// than to be told "done" twice.
		return fmt.Errorf("%s was already erased. The earlier erasure stands; "+
			"nothing changed", subjectID)
	case errors.Is(err, store.ErrSubjectStillActive):
		return fmt.Errorf("%s (%s) is still active.\n\n"+
			"Erasing a person removes their account, signing them out everywhere. "+
			"An active one is not ended by omission.\n\n"+
			"Either deactivate it first, or say so here:\n"+
			"  signari erase subject -subject-id %s -confirm %s -deactivate",
			subjectID, describeAccount(rep), subjectID, subjectID)
	case err != nil:
		return err
	}

	if err := tx.Commit(ctx); err != nil {
		return err
	}

	fmt.Printf("erased %s%s\n", subjectID, func() string {
		if rep.Email != "" {
			return " (" + rep.Email + ")"
		}
		return ""
	}())
	if rep.KeyHeld {
		fmt.Printf("  their data-encryption key is destroyed; everything sealed with it\n" +
			"  is permanently unreadable, including from backups\n")
	} else {
		fmt.Printf("  they never held a data-encryption key; none can be made for them now\n")
	}
	if rep.TOTPCredentials > 0 {
		fmt.Printf("  %d TOTP credential(s) are now unreadable\n", rep.TOTPCredentials)
	}
	if rep.AccountDeleted {
		fmt.Printf("  the account and everything keyed by it are removed, in the same transaction;\n"+
			"  %d session(s) ended, %d application(s) told\n", rep.SessionsEnded, rep.NoticesQueued)
	} else {
		fmt.Printf("  no account exists for this subject; the key outlived it, which is\n" +
			"  why erasure is keyed on the subject rather than on the account\n")
	}
	fmt.Printf("  the subject_keys row survives with erased_at set: it is the evidence\n" +
		"  that the erasure happened and when\n")
	return nil
}

// describeAccount names an account for an error message without printing more
// than is needed to identify it.
func describeAccount(rep *store.ErasureReport) string {
	if rep == nil || rep.Email == "" {
		return "no email on record"
	}
	return rep.Email
}

// clientSetAssertionIssuers pairs a client with the issuers it may use.
//
// # Why this exists separately from registering the grant
//
// Registering a client for `urn:ietf:params:oauth:grant-type:jwt-bearer` says it
// may use the grant. It does not say WHOSE assertions it may use, and in an
// organisation that trusts more than one issuer those are different questions: a
// client that exists to let one CI pipeline reach one API should not be able to
// spend a Kubernetes pod's service-account token because both issuers happen to
// be configured in the same organisation.
//
// An empty list permits NOTHING, which is why this command exists at all -- a
// client registered for the grant and paired with nobody cannot use it, and that
// is the intended default for every client that predates this.
func clientSetAssertionIssuers(ctx context.Context, conn *pgx.Conn, clientID, list string) error {
	if clientID == "" {
		return fmt.Errorf("-client-id is required")
	}

	// Each slug checked against the providers of the client's organisation, and
	// the list stored empty rather than NULL when cleared, by
	// store.SetClientAssertionIssuers, which the Admin API shares.
	slugs := splitList(list)
	notes, err := store.SetClientAssertionIssuers(ctx, conn, clientID, slugs)
	if errors.Is(err, store.ErrClientNotFound) {
		return fmt.Errorf("no client %q", clientID)
	}
	if err != nil {
		return fmt.Errorf("%w; `signari idp list` shows the registered ones", err)
	}
	// Reported, not refused. The operator may legitimately be pairing ahead of
	// enabling, and refusing would force them to do it in an order the tool chose.
	for _, n := range notes {
		if n.NotAllow {
			fmt.Printf("NOTE: %s does not accept assertions yet. Allow it with:\n"+
				"  signari idp assertions -slug %s -allow-assertions\n", n.Slug, n.Slug)
		}
		if n.Disabled {
			fmt.Printf("NOTE: %s is disabled, so nothing from it will be accepted.\n", n.Slug)
		}
	}

	if len(slugs) == 0 {
		fmt.Printf("%s may no longer exchange assertions from any issuer.\n", clientID)
		return nil
	}
	fmt.Printf("%s may exchange assertions from: %s\n", clientID, strings.Join(slugs, ", "))
	return nil
}

// idpAddIssuer registers an issuer that only publishes signing keys.
//
// # Why this is not `idp add`
//
// `idp add` discovers a generic OIDC provider and refuses one whose discovery
// document names no authorization or token endpoint. That is correct for
// interactive sign-in, and it makes the most important class of RFC 7523 issuer
// impossible to register:
//
//	$ signari idp add -kind oidc -issuer https://token.actions.githubusercontent.com
//	signari: discovering ...: the discovery document names no authorization or
//	         token endpoint
//
// GitHub Actions, Kubernetes service-account issuers and SPIFFE bundles have no
// such endpoints and never will. They publish a JWKS. There is nothing to
// redirect a browser to.
//
// So they get their own command, exactly as an upstream SAML provider does, and
// the row it writes can never become a sign-in option: the schema refuses
// allow_signup and allow_linking on this kind, and the loader the interactive
// path uses refuses the kind outright.
func idpAddIssuer(ctx context.Context, conn *pgx.Conn, orgID, slug, name, issuer, jwks string) error {
	switch {
	case orgID == "":
		return fmt.Errorf("give -org, the organisation uuid this issuer belongs to")
	case slug == "":
		return fmt.Errorf("give -slug, a short name for this issuer")
	case issuer == "":
		return fmt.Errorf("give -issuer, the exact value assertions carry in `iss`")
	case jwks == "":
		return fmt.Errorf("give -jwks-url, the URL publishing this issuer's signing keys")
	}
	spec := store.IdentityProviderSpec{Slug: slug, Name: name, Kind: "assertion", Issuer: issuer, JWKSURL: jwks}
	if err := spec.Validate(); err != nil {
		return err
	}

	// Fetched now, so a wrong URL fails in front of the person who typed it
	// rather than at the first grant -- the same reason `idp add` discovers
	// immediately. A trust anchor whose keys cannot be read is not a trust
	// anchor, it is a provider that refuses everything for a reason nobody can
	// see from the outside.
	n, err := spec.Resolve(ctx, safedial.Client(15*time.Second))
	if err != nil {
		return err
	}
	fmt.Printf("read %d key(s) from %s\n", n, jwks)

	if _, err := store.AddIdentityProvider(ctx, conn, nil, orgID, spec); err != nil {
		if errors.Is(err, store.ErrIdPSlugTaken) {
			return errSlugTaken(slug)
		}
		return fmt.Errorf("registering the issuer: %w", err)
	}

	fmt.Printf("registered %s as an assertion issuer for %s\n", slug, issuer)
	// Off, and said out loud. Registering trust and granting it are two
	// decisions, and this command only makes the first.
	fmt.Printf("\nAssertions from it are NOT yet accepted. To allow them:\n"+
		"  signari idp assertions -slug %s -allow-assertions\n", slug)
	fmt.Printf("\nEach assertion's `sub` must also be linked to a local account before\n" +
		"it can mint anything.\n")
	return nil
}

// idpAssertions turns the RFC 7523 jwt-bearer grant on or off for one provider.
//
// Separate from `idp add` because it is a separate decision. Registering a
// provider says a person may sign in through it in a browser. This says any JWT
// that provider signs, presented by a client with nobody present, mints our
// tokens for the linked account -- which is a great deal more power, and an
// operator who set up "sign in with Google" did not ask for it.
//
// So it is off until somebody runs this, and the confirmation says what was
// granted rather than just "ok".
func idpAssertions(ctx context.Context, conn *pgx.Conn, slug string, allow bool) error {
	if slug == "" {
		return fmt.Errorf("-slug is required")
	}
	if err := idpChange(ctx, conn, slug, store.IdentityProviderChange{AllowAssertions: &allow}); err != nil {
		return err
	}
	var issuer, jwks string
	var enabled bool
	if err := conn.QueryRow(ctx, `SELECT COALESCE(issuer,''), COALESCE(jwks_url,''), enabled
		FROM core.identity_providers WHERE slug = $1`, slug).Scan(&issuer, &jwks, &enabled); err != nil {
		return err
	}

	if !allow {
		fmt.Printf("%s: assertions refused. Its JWTs can no longer be exchanged for tokens.\n", slug)
		return nil
	}

	fmt.Printf("%s: assertions allowed. JWTs it signs may now be exchanged for our tokens\n"+
		"  by any client registered for the jwt-bearer grant, on behalf of the local\n"+
		"  account each assertion's subject is linked to.\n", slug)

	// Two conditions that make the switch inert, reported rather than left for
	// somebody to discover through a grant that silently never works.
	if !enabled {
		fmt.Printf("  NOTE: %s is currently disabled, so nothing will be accepted from it\n"+
			"  until it is enabled.\n", slug)
	}
	if jwks == "" {
		// For a named kind the JWKS URL comes from the preset, so an empty column
		// is only a problem for generic OIDC providers.
		var kind string
		if err := conn.QueryRow(ctx,
			`SELECT kind FROM core.identity_providers WHERE slug = $1`, slug).Scan(&kind); err == nil &&
			kind == "oidc" {
			fmt.Printf("  WARNING: %s has no jwks_url, so no assertion from it can be\n"+
				"  verified and every attempt will be refused.\n", slug)
		}
	}
	if issuer == "" {
		var kind string
		if err := conn.QueryRow(ctx,
			`SELECT kind FROM core.identity_providers WHERE slug = $1`, slug).Scan(&kind); err == nil &&
			kind == "oidc" {
			fmt.Printf("  WARNING: %s has no issuer configured, so no assertion can be\n"+
				"  matched to it.\n", slug)
		}
	}
	return nil
}

// scimHTTPClient builds the client used to reach SCIM targets.
//
// SIGNARI_SCIM_CA_BUNDLE adds a certificate authority to the trust store for
// these requests. Internal provisioning targets frequently sit behind a private
// CA, and the alternative operators reach for is disabling verification
// entirely -- so a narrow, explicit way to trust the right CA is offered
// instead of a flag that trusts everything.
//
// It ADDS to the system pool rather than replacing it, so configuring an
// internal CA does not silently stop public targets from verifying. The one
// client the Admin API's SCIM routes use too (provision.HTTPClient).
func scimHTTPClient() (*http.Client, error) { return provision.HTTPClient() }

// scimAdd registers a provisioning target.
func scimAdd(ctx context.Context, conn *pgx.Conn, orgID, slug, name, baseURL, token,
	onDeactivate string, dryRun, recreateMissing bool,
	oauthTokenURL, oauthClientID, oauthScope, oauthClientAuth, oauthAuthorizeURL, compatibility string) error {

	switch {
	case orgID == "":
		return fmt.Errorf("give -org, the organisation uuid")
	case slug == "":
		return fmt.Errorf("give -slug, a short name for this target")
	case baseURL == "":
		return fmt.Errorf("give -base-url, the target's SCIM base URL, e.g. " +
			"https://api.slack.com/scim/v2")
	case token == "":
		return fmt.Errorf("give -token, the bearer token the target issued, or with -oauth-token-url the client secret")
	}
	spec := provision.TargetSpec{Kind: "scim", Slug: slug, Name: name, BaseURL: baseURL, Token: token,
		OnDeactivate: onDeactivate, DryRun: dryRun, RecreateMissing: recreateMissing,
		OAuthTokenURL: oauthTokenURL, OAuthClientID: oauthClientID, OAuthScope: oauthScope,
		OAuthClientAuth: oauthClientAuth, OAuthAuthorizeURL: oauthAuthorizeURL, Compatibility: splitList(compatibility)}
	if err := spec.Validate(); err != nil {
		return err
	}
	name = spec.Name
	root, err := rootKey()
	if err != nil {
		return err
	}
	if err := provision.AddTarget(ctx, conn, root, orgID, spec); err != nil {
		if errors.Is(err, provision.ErrTargetExists) {
			return fmt.Errorf("a target named %q is already registered", slug)
		}
		return err
	}

	fmt.Printf("registered %s\n  base URL      : %s\n  on deactivate : %s\n  dry run       : %t\n",
		name, baseURL, onDeactivate, dryRun)
	if spec.OAuthAuthorizeURL != "" {
		fmt.Println("\n  It takes the authorization code grant: sign in at it with `signari scim authorize`")
		fmt.Println("  before the first sync, which until then has no token to send.")
	}
	fmt.Println("\n  Nothing is sent until you run `signari scim sync`.")
	fmt.Println("  Run `signari scim verify` afterwards: it reads the target's actual state")
	fmt.Println("  back, which is the only way to know a deactivation really happened.")
	return nil
}

// scimVerify reconciles what each target holds against what it should hold.
//
// The command that makes deprovisioning checkable. Everything else records what
// we MEANT; this asks the target.
func scimVerify(ctx context.Context, conn *pgx.Conn, orgID, only string) error {
	root, err := rootKey()
	if err != nil {
		return err
	}
	targets, err := store.LoadSCIMTargets(ctx, conn, root, orgID, only)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		fmt.Println("no enabled provisioning targets (add one with `signari scim add`)")
		return nil
	}

	hc, err := scimHTTPClient()
	if err != nil {
		return err
	}
	return verifyTargets(ctx, conn, targets, hc)
}

func verifyTargets(ctx context.Context, conn *pgx.Conn, targets []scim.Target, hc *http.Client) error {
	var criticals, unreachable, unknown, findings, checked int
	for _, t := range targets {
		desired, err := store.SCIMDesiredState(ctx, conn, t)
		if err != nil {
			return err
		}
		var expected []scim.Expected
		for _, d := range desired {
			if d.RemoteID == "" {
				continue // never provisioned; sync's job, not verify's
			}
			expected = append(expected, scim.Expected{
				UserID: d.UserID, RemoteID: d.RemoteID, UserName: d.UserName,
				Active: d.Active, Synced: d.Synced,
			})
		}

		rep := provision.Verify(ctx, t, hc, expected)

		fmt.Printf("\n  %s\n", rep.Summary())
		if rep.Unreachable {
			unreachable++
			continue
		}
		for _, f := range rep.Findings {
			fmt.Printf("    [%-8s] %-28s %s\n", f.Severity, f.UserName, f.Summary)
			if f.Severity != scim.Info {
				fmt.Printf("               -> %s\n", wrap(f.Fix, 62, "                  "))
			}
		}
		criticals += len(rep.CriticalFindings())
		unknown += rep.Unknown
		checked += rep.Checked
		findings += len(rep.Findings)
	}

	fmt.Println()
	switch {
	case criticals > 0:
		// Non-zero exit, so this can gate a deploy or run from cron and be noticed.
		return fmt.Errorf("%d user(s) retain access at a target after being deactivated here",
			criticals)
	case unreachable > 0:
		return fmt.Errorf("%d target(s) could not be reached, so their state is unknown",
			unreachable)
	case unknown > 0:
		return fmt.Errorf("%d linked account(s) have unknown status", unknown)
	case findings > 0:
		fmt.Printf("  %d finding(s), no linked account due for deactivation was reported active.\n", findings)
	case checked == 0:
		fmt.Println("  No linked accounts to check.")
	default:
		fmt.Println("  All checked account links agree with this directory.")
	}
	return nil
}

// scimSync converges each target on the desired state.
func scimSync(ctx context.Context, conn *pgx.Conn, orgID, only string, apply, force bool) error {
	if force && (!apply || orgID == "" || only == "") {
		return fmt.Errorf("-force requires -org, -slug and -apply for a single target")
	}
	root, err := rootKey()
	if err != nil {
		return err
	}
	targets, err := store.LoadSCIMTargets(ctx, conn, root, orgID, only)
	if err != nil {
		return err
	}

	previewed, failures := 0, 0
	for _, t := range targets {
		hc, err := scimHTTPClient()
		if err != nil {
			return err
		}
		// The same pass the Admin API's sync runs (provision.Sync).
		r, err := provision.Sync(ctx, conn, t, hc, provision.SyncOptions{Apply: apply, Force: force})
		if errors.Is(err, provision.ErrBulkRemoval) {
			return fmt.Errorf("target %s: %w. Review the preview before using -force with -org, -slug and -apply", t.Slug, err)
		}
		if r.RemovalWarning != "" {
			fmt.Printf("  %s: %s. Review the scope before using -force with -org, -slug and -apply.\n", t.Slug, r.RemovalWarning)
		}
		for _, f := range r.Failures {
			fmt.Printf("    %s\n", f)
		}
		failures += r.Failed
		for _, g := range r.Groups {
			if g.Unreadable != "" {
				failures++
				fmt.Printf("  %s: group %q could not be read (%s); skipped\n", t.Slug, g.Name, g.Unreadable)
				continue
			}
			fmt.Printf("  %s: group %q -- %d to add, %d to remove\n", t.Slug, g.Name, g.Add, g.Remove)
		}
		if err != nil {
			return err
		}
		verb := "would"
		if apply && !r.DryRun {
			verb = "did"
		}
		fmt.Printf("  %s: %s create %d (%d recreated), deactivate %d, delete %d, failed %d\n",
			t.Slug, verb, r.Created, r.Recreated, r.Deactivated, r.Deleted, r.Failed)
		if r.DryRun && apply {
			fmt.Printf("  %s is in dry-run mode, so nothing was sent to it. `dry_run: false` "+
				"for it in the configuration file, then `signari apply`, lets it be written to.\n", t.Slug)
			previewed++
		}
	}

	if failures > 0 {
		return fmt.Errorf("%d provisioning check(s) or changes failed, review the target before retrying", failures)
	}
	if !apply {
		fmt.Println("\n  Nothing was sent. Re-run with -apply to make these changes.")
		return nil
	}
	if previewed == len(targets) {
		return nil
	}
	fmt.Println("\n  Run `signari scim verify` to confirm the targets agree.")
	return nil
}

// scimList shows configured targets.
func scimList(ctx context.Context, conn *pgx.Conn, format string) error {
	out, err := newOutput(format)
	if err != nil {
		return err
	}
	rows, err := conn.Query(ctx, `
		SELECT t.slug, t.display_name, t.base_url, t.on_deactivate, t.dry_run, t.enabled,
		       (SELECT count(*) FROM core.scim_links l WHERE l.target_id = t.id),
		       (SELECT count(*) FROM core.scim_links l WHERE l.target_id = t.id AND NOT l.should_be_active),
		       t.oauth_authorize_url IS NOT NULL, t.oauth_authorized_at
		FROM core.scim_targets t ORDER BY t.slug`)
	if err != nil {
		return err
	}
	defer rows.Close()

	if out.text() {
		fmt.Printf("%-12s %-38s %-12s %-8s %s\n", "SLUG", "BASE URL", "ON DEACTIVATE", "LINKED", "SHOULD BE GONE")
	}
	var n int
	for rows.Next() {
		var slug, name, base, onDeact string
		var dry, enabled, authorizationCode bool
		var linked, inactive int
		var authorizedAt *time.Time
		if err := rows.Scan(&slug, &name, &base, &onDeact, &dry, &enabled, &linked, &inactive,
			&authorizationCode, &authorizedAt); err != nil {
			return err
		}
		n++
		row := map[string]any{"slug": slug, "name": name, "base_url": base, "on_deactivate": onDeact,
			"dry_run": dry, "enabled": enabled, "linked": linked, "should_be_gone": inactive}
		if authorizationCode {
			row["authorized_at"] = authorizedAt
		}
		out.add(row)
		if out.text() {
			fmt.Printf("%-12s %-38s %-12s %-8d %d\n", slug, truncateMiddle(base, 38), onDeact, linked, inactive)
			switch {
			case authorizationCode && authorizedAt == nil:
				fmt.Println("             not authorized: nothing syncs until `signari scim authorize` has been run")
			case authorizationCode:
				fmt.Printf("             authorized %s\n", authorizedAt.UTC().Format(time.RFC3339))
			}
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if n == 0 && out.text() {
		fmt.Println("(none registered -- add one with `signari scim add`)")
	}
	return out.flush()
}

// envOr reads an environment variable with a fallback.
func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// groupCreate adds a group.
func groupCreate(ctx context.Context, conn *pgx.Conn, orgID, name, displayName string) error {
	if orgID == "" || name == "" {
		return fmt.Errorf("give -org and -group")
	}
	if _, err := store.CreateGroup(ctx, conn, orgID, name, displayName, ""); err != nil {
		if strings.Contains(err.Error(), "groups_name_shape") {
			return fmt.Errorf("%q is not a usable group name. It travels through JSON "+
				"arrays, SAML attribute values and LDAP filters, so it must be letters, "+
				"digits, dot, underscore or hyphen only", name)
		}
		if strings.Contains(err.Error(), "duplicate key") {
			return fmt.Errorf("a group named %q already exists in that organisation", name)
		}
		return err
	}
	fmt.Printf("created group %s\n", name)
	fmt.Println("\n  No client sees this group until you release it:")
	fmt.Println("    signari group release -org <uuid> -client-id <id>")
	fmt.Println("  Group membership is authorization data, so release is an allow-list.")
	return nil
}

// groupMember adds or removes a member.
func groupMember(ctx context.Context, conn *pgx.Conn, orgID, name, email string, remove bool) error {
	if orgID == "" || name == "" || email == "" {
		return fmt.Errorf("give -org, -group and -email-member")
	}
	var userID string
	if err := conn.QueryRow(ctx,
		`SELECT id::text FROM core.users WHERE org_id = $1::uuid
		   AND (email_fold = lower($2) OR username_fold = lower($2))`,
		orgID, email).Scan(&userID); err != nil {
		return fmt.Errorf("no user %q in that organisation", email)
	}

	if remove {
		removed, err := store.RemoveGroupMember(ctx, conn, orgID, name, userID)
		if err != nil {
			return err
		}
		if !removed {
			fmt.Printf("%s was not in %s; nothing to do\n", email, name)
			return nil
		}
		fmt.Printf("removed %s from %s\n", email, name)
		// The honest caveat. Access tokens already issued keep their claims until
		// they expire, and saying so is the difference between an operator who
		// knows to revoke the session and one who assumes the removal was instant.
		fmt.Println("\n  Tokens ALREADY ISSUED still carry this group until they expire.")
		fmt.Println("  New tokens will not: membership is read at issuance, not cached.")
		fmt.Println("  To cut it off now, end their sessions:")
		fmt.Println("    PATCH /admin/users/<id> {\"active\": false}  (then re-activate)")
		return nil
	}

	if err := store.AddGroupMember(ctx, conn, orgID, name, userID, ""); err != nil {
		return err
	}
	fmt.Printf("added %s to %s\n", email, name)
	return nil
}

// clientLocalizedName gives a client its name in one language, RFC 7591's
// client_name#<locale>, shown to a person who asks for that language; with remove it takes
// that one away. Its other names are kept.
func clientLocalizedName(ctx context.Context, conn *pgx.Conn, clientID, locale, name string, remove bool) error {
	if clientID == "" || locale == "" || (name == "" && !remove) {
		return fmt.Errorf("give -client-id, -locale and -name, or -remove")
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var orgID string
	if err := tx.QueryRow(ctx, `SELECT org_id::text FROM core.clients WHERE client_id = $1`, clientID).Scan(&orgID); err != nil {
		return fmt.Errorf("no client %q", clientID)
	}
	names, err := store.ClientNames(ctx, tx, clientID)
	if err != nil {
		return err
	}
	// One name a tag, compared without regard to case: the new spelling replaces any.
	had := false
	for tag := range names {
		if strings.EqualFold(tag, locale) {
			delete(names, tag)
			had = true
		}
	}
	if remove && !had {
		fmt.Printf("%s has no name in %s; nothing to do\n", clientID, locale)
		return nil
	}
	if !remove {
		names[locale] = name
	}
	if err := store.SetClientNames(ctx, tx, orgID, clientID, names); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if remove {
		fmt.Printf("%s no longer has a name in %s; a person asking for it sees the untagged name\n", clientID, locale)
		return nil
	}
	fmt.Printf("%s is named %q to a person asking for %s\n", clientID, store.CleanClientName(name), locale)
	return nil
}

// groupNest puts the group named name inside the one named in, so everybody in it is in
// that one and every group above it, or with remove takes it out. A loop is
// refused by the database, whoever writes it.
func groupNest(ctx context.Context, conn *pgx.Conn, orgID, name, in string, remove bool) error {
	if orgID == "" || name == "" || in == "" {
		return fmt.Errorf("give -org, -group and -in")
	}
	groupID, err := store.GroupIDNamed(ctx, conn, orgID, name)
	if err != nil {
		return err
	}
	parentID, err := store.GroupIDNamed(ctx, conn, orgID, in)
	if err != nil {
		return err
	}
	for n, id := range map[string]string{name: groupID, in: parentID} {
		if id == "" {
			return fmt.Errorf("no group named %q in that organisation", n)
		}
	}
	if remove {
		removed, err := store.UnnestGroup(ctx, conn, orgID, groupID, parentID)
		if err != nil {
			return err
		}
		if !removed {
			fmt.Printf("%s was not inside %s; nothing to do\n", name, in)
			return nil
		}
		fmt.Printf("took %s out of %s\n", name, in)
		fmt.Printf("\n  Whoever was in %s only through %s is out of it, and of every group above it,\n", in, name)
		fmt.Println("  from their next token. Tokens ALREADY ISSUED keep their claims until they expire.")
		return nil
	}
	var wasPrivileged bool
	if err := conn.QueryRow(ctx, `SELECT core.group_may_impersonate($1::uuid)`, groupID).Scan(&wasPrivileged); err != nil {
		return err
	}
	added, err := store.NestGroup(ctx, conn, orgID, groupID, parentID, "")
	if errors.Is(err, store.ErrNestingLoop) {
		return fmt.Errorf("%s cannot go inside %s: %w", name, in, err)
	}
	if err != nil {
		return err
	}
	if !added {
		fmt.Printf("%s is already inside %s; nothing to do\n", name, in)
		return nil
	}
	var members int
	if err := conn.QueryRow(ctx, `SELECT count(DISTINCT m.user_id) FROM core.groups_below($1::uuid) b
		JOIN core.group_members m ON m.group_id = b.group_id`, groupID).Scan(&members); err != nil {
		return err
	}
	fmt.Printf("put %s inside %s: its %d member(s) are now in %s and every group above it\n",
		name, in, members, in)
	var privileged bool
	if err := conn.QueryRow(ctx, `SELECT core.group_may_impersonate($1::uuid)`, groupID).Scan(&privileged); err != nil {
		return err
	}
	if privileged && !wasPrivileged {
		fmt.Printf("\n  A group above %s may impersonate, so every one of them can now act as\n", name)
		fmt.Println("  any other person in the organisation. Take it out with -remove if that was not meant.")
	}
	return nil
}

// groupRelease permits a client to see group membership.
func groupRelease(ctx context.Context, conn *pgx.Conn, orgID, clientID, only string) error {
	if orgID == "" || clientID == "" {
		return fmt.Errorf("give -org and -client-id")
	}
	var onlyGroups []string
	for _, g := range strings.Split(only, ",") {
		if g = strings.TrimSpace(g); g != "" {
			onlyGroups = append(onlyGroups, g)
		}
	}
	if err := store.ReleaseGroupsToClient(ctx, conn, orgID, clientID, onlyGroups); err != nil {
		return err
	}
	if len(onlyGroups) == 0 {
		fmt.Printf("%s may now see ALL group membership\n", clientID)
	} else {
		fmt.Printf("%s may now see only: %s\n", clientID, strings.Join(onlyGroups, ", "))
	}
	fmt.Println("\n  The client must also request the `groups` scope. Both gates apply:")
	fmt.Println("  the scope is asked for by the client, the release is decided by you.")
	return nil
}

// groupList shows groups, their sizes, and the groups each is inside. members is
// everybody in the group, through the groups inside it too, and
// direct_members those put in it by name.
func groupList(ctx context.Context, conn *pgx.Conn, format string) error {
	out, err := newOutput(format)
	if err != nil {
		return err
	}
	rows, err := conn.Query(ctx, `
		SELECT g.name, g.display_name, g.org_id::text,
		       (SELECT count(DISTINCT m.user_id) FROM core.groups_below(g.id) b
		          JOIN core.group_members m ON m.group_id = b.group_id),
		       (SELECT count(*) FROM core.group_members m WHERE m.group_id = g.id),
		       COALESCE((SELECT array_agg(p.name ORDER BY p.name) FROM core.group_parents n
		                   JOIN core.groups p ON p.id = n.parent_id WHERE n.group_id = g.id), '{}')
		FROM core.groups g ORDER BY g.name`)
	if err != nil {
		return err
	}
	defer rows.Close()
	if out.text() {
		fmt.Printf("%-24s %-28s %-8s %s\n", "NAME", "DISPLAY NAME", "MEMBERS", "IN")
	}
	var n int
	for rows.Next() {
		var name, disp, org string
		var members, direct int
		var in []string
		if err := rows.Scan(&name, &disp, &org, &members, &direct, &in); err != nil {
			return err
		}
		n++
		out.add(map[string]any{"name": name, "display_name": disp, "org_id": org, "members": members,
			"direct_members": direct, "in": in})
		if out.text() {
			fmt.Printf("%-24s %-28s %-8d %s\n", name, disp, members, strings.Join(in, ", "))
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if n == 0 && out.text() {
		fmt.Println("(none -- create one with `signari group create`)")
	}
	return out.flush()
}

// clientSetKeys configures a client for private_key_jwt.
func clientSetKeys(ctx context.Context, conn *pgx.Conn, clientID, jwksPath string, keepAuth bool) error {
	if clientID == "" || jwksPath == "" {
		return fmt.Errorf("give -client-id and -jwks (a file containing the client's PUBLIC JWKS)")
	}
	raw, err := os.ReadFile(jwksPath)
	if err != nil {
		return fmt.Errorf("reading %s: %w", jwksPath, err)
	}

	// Parsed and checked by store.SetClientKeys, which the Admin API shares,
	// rather than at first use: a key set that turns out to be unusable
	// at somebody's first token request is a much worse discovery.
	set := store.SetClientKeys
	if keepAuth {
		set = store.SetClientMessageKeys
	}
	n, err := set(ctx, conn, clientID, raw)
	if errors.Is(err, store.ErrClientNotFound) {
		return fmt.Errorf("no client with id %q", clientID)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", jwksPath, err)
	}
	if keepAuth {
		fmt.Printf("%s holds %d key(s), and authenticates as it did\n", clientID, n)
		return nil
	}

	fmt.Printf("%s now authenticates with private_key_jwt (%d key(s))\n", clientID, n)
	// The secret is dropped, not kept. Leaving it would let an attacker who
	// obtained it keep authenticating -- the exact thing this change retires.
	fmt.Println("\n  The client secret has been REMOVED. It would otherwise remain a")
	fmt.Println("  working credential, which is what moving to keys was meant to end.")
	return nil
}

// clientSetEncryption has something sent to a client encrypted to a key it registered.
// -alg "" stops, and -enc alone means nothing, as JARM §3 says of its own.
func clientSetEncryption(ctx context.Context, conn *pgx.Conn, clientID, what, alg, enc string,
	algGiven, encGiven bool) error {
	if clientID == "" || !algGiven {
		return fmt.Errorf("give -client-id, -for, and -alg (%s, or empty to stop)",
			strings.Join(tokens.EncryptionAlgorithms, ", "))
	}
	var settings store.ClientSettings
	algOf, encOf := &settings.IDTokenEncryptedAlg, &settings.IDTokenEncryptedEnc
	switch what {
	case "id_token":
	case "userinfo":
		algOf, encOf = &settings.UserinfoEncryptedAlg, &settings.UserinfoEncryptedEnc
	case "authorization":
		algOf, encOf = &settings.AuthorizationEncryptedAlg, &settings.AuthorizationEncryptedEnc
	case "introspection":
		algOf, encOf = &settings.IntrospectionEncryptedAlg, &settings.IntrospectionEncryptedEnc
	default:
		return fmt.Errorf("give -for, one of id_token, userinfo, authorization or introspection")
	}
	*algOf = &alg
	if encGiven {
		*encOf = &enc
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := store.SetClientSettings(ctx, tx, clientID, settings); err != nil {
		if errors.Is(err, store.ErrClientNotFound) {
			return fmt.Errorf("no client %q", clientID)
		}
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if alg == "" {
		fmt.Printf("%s: %s is no longer encrypted\n", clientID, what)
		return nil
	}
	fmt.Printf("%s: %s is encrypted to its key with %s\n", clientID, what, alg)
	return nil
}

// policyTest checks a policy file without deploying it.
//
// The same load path the engine uses, so "it passes here" and "it will load"
// are the same statement rather than two things that drift.
func policyTest(path string) error {
	if path == "" {
		return fmt.Errorf("give -policy-file, the policy file to check")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}
	f, err := policy.Parse(data)
	if err != nil {
		return err
	}
	fmt.Printf("  %s: %s\n", path, f.Summary())
	for _, tc := range f.Tests {
		fmt.Printf("    ok   %s\n", tc.Name)
	}
	fmt.Println("\n  This file will load. Its rules do what its tests say.")
	return nil
}

// flowTest checks a sign-in flow file without deploying it.
//
// The same load path the engine uses, so "it passes here" and "it will load"
// are the same statement. Passing means three things, and the output says all
// three because an operator who only reads "ok" learns the least useful one:
// the file parses, its own test cases hold, and the static safety analysis
// found no journey that issues a session without proving the subject.
func flowTest(path string) error {
	if path == "" {
		return fmt.Errorf("give -flow-file, the flow file to check")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}
	f, err := flow.Parse(data)
	if err != nil {
		return err
	}
	fmt.Printf("\n  %s: %s\n", path, f.Summary())
	for i := range f.Flows {
		fl := &f.Flows[i]
		fmt.Printf("\n  %s (%s)\n", fl.Name, fl.On)
		if !fl.On.Driven() {
			fmt.Printf("    !!   this engine has no %s journey, so nothing consults "+
				"this flow.\n         It parses, its safety rules apply and its tests "+
				"run. Deleting an\n         account is `signari erase subject` and the "+
				"admin API, which are\n         operator actions rather than a sequence "+
				"a subject walks.\n", fl.On)
		}
		for _, tc := range fl.Tests {
			fmt.Printf("    ok   %s\n", tc.Name)
		}
		paths, perr := fl.Paths()
		if perr != nil {
			fmt.Printf("    --   %v\n", perr)
			continue
		}
		fmt.Printf("    %d distinct journeys, every one of them proving the subject\n",
			len(paths))
	}
	fmt.Println("\n  This file will load. Its flows do what its tests say, and none of")
	fmt.Println("  them can issue a session without proving who the subject is.")
	return nil
}

// flowPaths lists every journey a flow admits.
//
// The point of the command: a flow file is read one step at a time and lived
// one journey at a time, and the gap between those two readings is where a
// misconfiguration hides. Enumerating removes the gap -- there is nothing left
// to infer.
func flowPaths(path, only string) error {
	var f *flow.File
	var err error
	if path == "" {
		// No file given: show the built-in flows, which is what a deployment is
		// running if nobody has written their own.
		if f, err = flow.Default(); err != nil {
			return err
		}
		fmt.Printf("\n  the built-in flows (no -flow-file given)\n")
	} else {
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return fmt.Errorf("reading %s: %w", path, rerr)
		}
		if f, err = flow.Parse(data); err != nil {
			return err
		}
		fmt.Printf("\n  %s\n", path)
	}

	shown := 0
	for i := range f.Flows {
		fl := &f.Flows[i]
		if only != "" && fl.Name != only {
			continue
		}
		shown++
		fmt.Printf("\n  %s (%s)\n", fl.Name, fl.On)
		paths, perr := fl.Paths()
		if perr != nil {
			return perr
		}
		for _, p := range paths {
			var when []string
			for _, c := range fl.Conditions() {
				if p.Given[c] {
					when = append(when, c)
				}
			}
			situation := "nothing in particular"
			if len(when) > 0 {
				situation = strings.Join(when, ", ")
			}
			var names []string
			for _, st := range p.Stages {
				names = append(names, string(st))
			}
			fmt.Printf("    %-58s  %s\n", strings.Join(names, " -> "), situation)
		}
	}
	if shown == 0 {
		return fmt.Errorf("no flow named %q in that file", only)
	}
	return nil
}

// flowApply installs a sign-in flow file.
func flowApply(ctx context.Context, conn *pgx.Conn, orgID, path string) error {
	if orgID == "" || path == "" {
		return fmt.Errorf("give -org and -flow-file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}
	// Parsed before it is stored (store.ApplySignInFlow).
	f, err := store.ApplySignInFlow(ctx, conn, orgID, data)
	if err != nil {
		return err
	}
	fmt.Printf("applied %s (%s)\n", path, f.Summary())
	warnUndriven(f)
	// The journeys, not just the count. An operator has just changed how every
	// person in this organisation signs in, and this is the moment to show them
	// what they changed it to.
	for i := range f.Flows {
		fl := &f.Flows[i]
		paths, perr := fl.Paths()
		if perr != nil {
			continue
		}
		fmt.Printf("\n  %s (%s) -- %d journeys\n", fl.Name, fl.On, len(paths))
		for _, pth := range paths {
			var names []string
			for _, st := range pth.Stages {
				names = append(names, string(st))
			}
			fmt.Printf("    %s\n", strings.Join(names, " -> "))
		}
	}
	return nil
}

// flowShow prints the built-in flows verbatim, as a file to start from.
func flowShow() error {
	// Parsed before it is printed, so the command cannot hand somebody a file
	// that would not load if they saved it.
	if _, err := flow.Default(); err != nil {
		return err
	}
	fmt.Print(string(flow.DefaultDocument()))
	return nil
}

// policyApply installs a policy file.
func policyApply(ctx context.Context, conn *pgx.Conn, orgID, path string) error {
	if orgID == "" || path == "" {
		return fmt.Errorf("give -org and -policy-file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}
	// Parsed before it is stored (store.ApplyAccessPolicy): a file that would
	// not load must not reach the database.
	f, err := store.ApplyAccessPolicy(ctx, conn, orgID, data)
	if err != nil {
		return err
	}
	fmt.Printf("applied %s (%s)\n", path, f.Summary())
	return nil
}

// policyShow prints the policy currently in force.
func policyShow(ctx context.Context, conn *pgx.Conn, orgID string) error {
	got, err := store.AccessPolicyOf(ctx, conn, orgID)
	if err != nil {
		return err
	}
	if got.AppliedAt == nil {
		fmt.Println("no policy is in force for that organisation (everything is allowed)")
		return nil
	}
	fmt.Printf("# applied %s\n%s", got.AppliedAt.UTC().Format(time.RFC3339), got.Document)
	return nil
}

// doctorCmd inspects a deployment and reports what is wrong with it.
//
// Exit status is the point: non-zero when anything critical is found, so it can
// gate a deploy or run from cron. A report nobody reads changes nothing.
func doctorCmd(ctx context.Context, conn *pgx.Conn, issuer string, asJSON bool) error {
	if issuer == "" {
		issuer = os.Getenv("SIGNARI_ISSUER")
	}
	if issuer == "" {
		// The issuer serve would use: with SIGNARI_ISSUER unset it serves the only
		// instance there is. Without this, a deployment that never needed the
		// variable was reported as having no issuer, a critical finding that fails
		// whatever deploy the command gates. With several instances, or none, the
		// finding stands: serve would not start either.
		if _, only, err := selectInstance(ctx, conn, ""); err == nil {
			issuer = only
		}
	}
	rep, err := doctor.Inspect(ctx, conn, issuer)
	if err != nil {
		return err
	}
	crit := rep.Count(doctor.Critical)
	if asJSON {
		out, err := rep.JSON()
		if err != nil {
			return err
		}
		fmt.Println(string(out))
		if crit > 0 {
			return fmt.Errorf("%d critical finding(s)", crit)
		}
		return nil
	}

	fmt.Printf("\n  signari doctor\n\n")
	if len(rep.Findings) == 0 {
		fmt.Println("  Nothing to report.")
	}
	for _, f := range rep.Findings {
		fmt.Printf("  [%-8s] %-14s %s\n", f.Severity, f.Area, f.Summary)
		if f.Severity != doctor.Info {
			fmt.Printf("               -> %s\n", wrap(f.Fix, 62, "                  "))
		}
	}

	// What RAN is printed, always. "No findings" and "nothing ran" have looked
	// identical at least three times in this project's own history, and each
	// time the difference mattered.
	fmt.Printf("\n  checked: %s\n", strings.Join(rep.Checked, ", "))

	warn := rep.Count(doctor.Warning)
	fmt.Printf("  %d critical, %d warning, %d info\n\n", crit, warn, rep.Count(doctor.Info))
	if crit > 0 {
		return fmt.Errorf("%d critical finding(s)", crit)
	}
	return nil
}

// adminTokenCreate mints a scoped admin API credential.
//
// The secret is printed once and never stored. Everything about the design
// pushes toward that: the table holds a SHA-256, and there is no command to
// retrieve a token, only to replace one.
func adminTokenCreate(ctx context.Context, conn *pgx.Conn, name, orgID, scopes string,
	expiresIn time.Duration, expiresGiven bool, clients, groups, attributes string) error {

	// Ninety days unless asked; -expires-in 0 is the deliberate way to make
	// one that never expires. Never was the default until October 2026.
	if !expiresGiven {
		expiresIn = 90 * 24 * time.Hour
	}
	if name == "" {
		return fmt.Errorf("give -name; it appears in the audit trail, and \"which token " +
			"was that\" is unanswerable without one")
	}
	var list []string
	for _, sc := range strings.Split(scopes, ",") {
		if sc = strings.TrimSpace(sc); sc != "" {
			list = append(list, sc)
		}
	}
	if len(list) == 0 {
		return fmt.Errorf("give -scopes, comma separated. Known scopes: %s",
			strings.Join(adminapi.KnownScopes, ", "))
	}

	var expires *time.Time
	if expiresIn > 0 {
		t := time.Now().Add(expiresIn)
		expires = &t
	}

	// Object scoping. An empty list means "every object of that kind this token's
	// organisation holds", which is what a token without the flag has always
	// meant -- so adding the columns changes nothing for tokens already minted.
	var clientIDs []string
	for _, c := range strings.Split(clients, ",") {
		if c = strings.TrimSpace(c); c != "" {
			clientIDs = append(clientIDs, c)
		}
	}
	groupIDs, err := resolveGroupIDs(ctx, conn, orgID, groups)
	if err != nil {
		return err
	}
	attributeNames, err := resolveAttributeNames(ctx, conn, orgID, attributes)
	if err != nil {
		return err
	}

	secret, id, err := adminapi.NewNarrowedToken(ctx, conn, name, orgID, list, expires,
		clientIDs, groupIDs, attributeNames)
	if err != nil {
		return err
	}

	fmt.Printf("\n  %s\n\n", secret)
	fmt.Printf("  id     : %s\n  name   : %s\n  scopes : %s\n", id, name, strings.Join(list, ", "))
	if orgID == "" {
		fmt.Println("  org    : every organisation")
	} else {
		fmt.Printf("  org    : %s only\n", orgID)
	}
	if len(clientIDs) > 0 {
		fmt.Printf("  clients: %s only\n", strings.Join(clientIDs, ", "))
	}
	if len(groupIDs) > 0 {
		fmt.Printf("  groups : %d named group(s) only\n", len(groupIDs))
	}
	if len(attributeNames) > 0 {
		fmt.Printf("  attributes: %s only\n", strings.Join(attributeNames, ", "))
	}
	if expires != nil {
		fmt.Printf("  expires: %s\n", expires.Format(time.RFC3339))
	} else {
		fmt.Println("  expires: never, as -expires-in 0 asked; POST /admin/tokens/{id}/rotate replaces it")
	}
	fmt.Println("\n  This is the only time the token is shown. It is stored as a hash,\n" +
		"  so it cannot be recovered -- if it is lost, revoke it and mint another.")
	return nil
}

func adminTokenList(ctx context.Context, conn *pgx.Conn, format string) error {
	out, err := newOutput(format)
	if err != nil {
		return err
	}
	rows, err := conn.Query(ctx, `
		SELECT t.id::text, t.name, COALESCE(o.slug, 'ALL'), t.scopes,
		       t.created_at, t.expires_at, t.revoked_at, t.last_used_at
		FROM core.admin_tokens t
		LEFT JOIN core.organizations o ON o.id = t.org_id
		ORDER BY t.revoked_at NULLS FIRST, t.created_at DESC`)
	if err != nil {
		return err
	}
	defer rows.Close()

	if out.text() {
		fmt.Printf("\n  %-38s %-24s %-12s %s\n", "ID", "NAME", "ORG", "STATE")
	}
	n := 0
	for rows.Next() {
		var id, name, org string
		var scopes []string
		var created time.Time
		var expires, revoked, lastUsed *time.Time
		if err := rows.Scan(&id, &name, &org, &scopes, &created, &expires, &revoked,
			&lastUsed); err != nil {
			return err
		}
		n++

		state := "active"
		switch {
		case revoked != nil:
			state = "revoked"
		case expires != nil && time.Now().After(*expires):
			state = "expired"
		case expires != nil:
			state = "expires " + expires.Format("2006-01-02")
		}
		out.add(map[string]any{"id": id, "name": name, "org": org, "scopes": scopes, "state": state,
			"created_at": created.UTC(), "expires_at": utcPtr(expires), "revoked_at": utcPtr(revoked),
			"last_used_at": utcPtr(lastUsed)})
		if !out.text() {
			continue
		}
		fmt.Printf("  %-38s %-24s %-12s %s\n", id, truncate(name, 24), truncate(org, 12), state)
		used := "never used"
		if lastUsed != nil {
			used = "last used " + lastUsed.Format("2006-01-02 15:04")
		}
		fmt.Printf("  %-38s %s | %s\n", "", strings.Join(scopes, ","), used)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if n == 0 && out.text() {
		fmt.Println("\n  No admin tokens. The API is reachable only with SIGNARI_ADMIN_TOKEN,")
		fmt.Println("  which grants everything in every organisation and cannot be revoked")
		fmt.Println("  without restarting every node.")
	}
	return out.flush()
}

// utcPtr is a time in UTC, or nil for none, for -o json.
func utcPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

func adminTokenRevoke(ctx context.Context, conn *pgx.Conn, id string) error {
	if id == "" {
		return fmt.Errorf("give -token-id (see `signari admin-token list`)")
	}
	tag, err := conn.Exec(ctx, `
		UPDATE core.admin_tokens SET revoked_at = now()
		WHERE id = $1::uuid AND revoked_at IS NULL`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		// Said plainly rather than reported as success. "Revoked" for a token that
		// was never touched is the most dangerous possible false reassurance.
		return fmt.Errorf("no active token with id %s; it does not exist or was already "+
			"revoked -- nothing was changed", id)
	}
	fmt.Printf("revoked %s\n", id)
	fmt.Println("It stops working on the next request. No restart is needed.")
	return nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

// radiusAddClient registers a network device permitted to send Access-Requests.
func radiusAddClient(ctx context.Context, conn *pgx.Conn, orgID, name, network, secret, secretFile string) error {
	switch {
	case orgID == "":
		return fmt.Errorf("give -org, the organisation uuid this device authenticates against")
	case name == "":
		return fmt.Errorf("give -name; it is what appears in the logs when this device asks")
	case network == "":
		return fmt.Errorf("give -network, the CIDR the device sends from, e.g. 10.0.0.0/24")
	}
	if secretFile != "" {
		var err error
		secret, err = readPrivateLine(secretFile, "-secret-file")
		if err != nil {
			return err
		}
	}
	if secret == "" {
		return fmt.Errorf("give -secret-file or -secret for the shared secret configured on the device")
	}
	root, err := rootKey()
	if err != nil {
		return err
	}
	id, stored, err := store.AddRADIUSClient(ctx, conn, root, orgID, name, network, secret)
	if errors.Is(err, store.ErrRADIUSNetworkTaken) {
		return fmt.Errorf("a RADIUS client for %s is already registered in that "+
			"organisation; two entries for one range with different secrets is a "+
			"configuration nobody can reason about", network)
	}
	if err != nil {
		return err
	}

	fmt.Printf("registered %s\n  network : %s\n  id      : %s\n", name, stored, id)
	fmt.Println("\n  Start the listener with SIGNARI_RADIUS_ADDR (and SIGNARI_RADIUS_ORG_ID\n" +
		"  if this database holds more than one organisation).")
	return nil
}

func radiusListClients(ctx context.Context, conn *pgx.Conn, format string) error {
	out, err := newOutput(format)
	if err != nil {
		return err
	}
	rows, err := conn.Query(ctx, `
		SELECT c.name, host(c.network) || '/' || masklen(c.network), c.enabled, o.slug
		FROM core.radius_clients c
		JOIN core.organizations o ON o.id = c.org_id
		ORDER BY o.slug, c.name`)
	if err != nil {
		return err
	}
	defer rows.Close()

	n := 0
	if out.text() {
		fmt.Printf("\n  %-28s %-20s %-10s %s\n", "NAME", "NETWORK", "STATE", "ORG")
	}
	for rows.Next() {
		var name, network, org string
		var enabled bool
		if err := rows.Scan(&name, &network, &enabled, &org); err != nil {
			return err
		}
		n++
		out.add(map[string]any{"name": name, "network": network, "enabled": enabled, "org": org})
		state := "enabled"
		if !enabled {
			state = "disabled"
		}
		if out.text() {
			fmt.Printf("  %-28s %-20s %-10s %s\n", truncate(name, 28), network, state, org)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if !out.text() {
		return out.flush()
	}
	if n == 0 {
		fmt.Println("\n  No RADIUS clients. The listener refuses to start without at least one:")
		fmt.Println("  a server that trusts everybody is an authentication oracle for the")
		fmt.Println("  whole network.")
	}
	return nil
}

// loadRADIUSClients reads and unseals the configured devices for one organisation.
func loadRADIUSClients(ctx context.Context, pool *pgxpool.Pool, orgID string,
	root *keys.RootKey) ([]radius.Client, error) {

	rows, err := pool.Query(ctx, `
		SELECT name, network, secret_enc FROM core.radius_clients
		WHERE org_id = $1::uuid AND enabled`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []radius.Client
	for rows.Next() {
		var name string
		var network netip.Prefix
		var sealed []byte
		if err := rows.Scan(&name, &network, &sealed); err != nil {
			return nil, err
		}
		secret, err := root.Open(sealed, store.SealContextRADIUSSecret)
		if err != nil {
			return nil, fmt.Errorf("unsealing the secret for RADIUS client %q: %w", name, err)
		}
		// Read through the same normalisation as the command that stores it, so
		// a row stored before it -- `::ffff:0.0.0.0/96` -- is not a catch-all
		// that outranks every real range.
		ipnet, err := radius.ClientNetwork(network.String())
		if err != nil {
			return nil, fmt.Errorf("RADIUS client %q has an unusable network: %w", name, err)
		}
		out = append(out, radius.Client{Net: ipnet, Secret: string(secret), Name: name})
	}
	return out, rows.Err()
}

// ssfAddStream registers a Shared Signals receiver.
//
// There was no way to do this at all: the delivery machinery worked and was
// verified, and a stream could only be created by hand-written SQL. A feature
// nobody can configure is one nobody uses.
func ssfAddStream(ctx context.Context, conn *pgx.Conn, orgID, clientID, endpoint,
	token, events string, poll bool) error {

	switch {
	case orgID == "":
		return fmt.Errorf("give -org, the organisation uuid this receiver belongs to")
	case clientID == "":
		return fmt.Errorf("give -client-id, the relying party this stream is for")
	}
	spec := store.StreamSpec{ClientID: clientID, Endpoint: endpoint, ReceiverToken: token, Poll: poll,
		Events: splitList(events)}
	// Refused before the root key is asked for (store.StreamSpec.Validate).
	if err := spec.Validate(); err != nil {
		return err
	}
	list := spec.Events
	var root *keys.RootKey
	if token != "" {
		var err error
		if root, err = rootKey(); err != nil {
			return err
		}
	}
	switch _, err := store.AddStream(ctx, conn, root, orgID, spec); {
	case errors.Is(err, store.ErrStreamExists):
		return fmt.Errorf("client %q already has a stream; one receiver per relying "+
			"party", clientID)
	case errors.Is(err, store.ErrStreamClientElsewhere):
		return fmt.Errorf("that organisation has no client %q; a stream carries events about "+
			"the people who signed in to its client, so it is registered in the client's own "+
			"organisation", clientID)
	case err != nil:
		return err
	}

	if poll {
		fmt.Printf("registered a POLL stream for %s\n  events   : %s\n",
			clientID, strings.Join(list, ", "))
		fmt.Println("\n  The receiver pulls its events from POST /ssf/poll, authenticating\n" +
			"  as this client (HTTP Basic or mutual-TLS), and acknowledges each one\n" +
			"  so it can be dropped from the queue.")
		return nil
	}

	fmt.Printf("registered a stream for %s\n  endpoint : %s\n  events   : %s\n",
		clientID, endpoint, strings.Join(list, ", "))
	if token == "" {
		fmt.Println("\n  No -receiver-token given. Events are still signed, so the receiver can verify\n" +
			"  them -- but if it requires a bearer token, every push will be refused.")
	} else {
		fmt.Println("\n  The token is sealed with the root key and sent as `Authorization:\n" +
			"  Bearer` on each push.")
	}
	return nil
}

func ssfListStreams(ctx context.Context, conn *pgx.Conn, format string) error {
	out, err := newOutput(format)
	if err != nil {
		return err
	}
	rows, err := conn.Query(ctx, `
		SELECT s.id::text, s.client_id, s.delivery_method, COALESCE(s.endpoint_url, ''),
		       s.status, (s.auth_token IS NOT NULL), cardinality(s.events_requested)
		FROM core.ssf_streams s ORDER BY s.client_id`)
	if err != nil {
		return err
	}
	defer rows.Close()

	n := 0
	if out.text() {
		fmt.Printf("\n  %-36s %-24s %-6s %-40s %-10s %s\n", "STREAM", "CLIENT", "MODE", "ENDPOINT", "STATUS", "AUTH")
	}
	for rows.Next() {
		var id, client, method, endpoint, status string
		var hasToken bool
		var events int
		if err := rows.Scan(&id, &client, &method, &endpoint, &status, &hasToken, &events); err != nil {
			return err
		}
		n++
		out.add(map[string]any{"stream_id": id, "client_id": client, "delivery": method, "endpoint": endpoint,
			"status": status, "has_receiver_token": hasToken, "event_types": events})
		if !out.text() {
			continue
		}
		auth := "none"
		if hasToken {
			auth = "bearer"
		}
		if method == "poll" {
			// A poll stream has no endpoint, and the receiver authenticates as its
			// client when it pulls, so "auth" here would only ever be a token that
			// does not apply.
			endpoint, auth = "(pulled from /ssf/poll)", "client"
		}
		fmt.Printf("  %-36s %-24s %-6s %-40s %-10s %s (%d event types)\n",
			id, truncate(client, 24), method, truncate(endpoint, 40), status, auth, events)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if n == 0 && out.text() {
		fmt.Println("\n  No Shared Signals receivers. Register one with `signari ssf add-stream`.")
	}
	return out.flush()
}

// printImportReport prints what an import did. Skipped entries are PRINTED,
// never merely counted: a number tells an operator something went wrong, the
// list tells them who cannot sign in.
func printImportReport(res *importer.Result, builtIns string) {
	fmt.Printf("  users:   %d created, %d updated, %d skipped\n  clients: %d created, %d skipped\n",
		res.UsersCreated, res.UsersUpdated, len(res.UsersSkipped), res.ClientsCreated, len(res.ClientsSkipped))
	fmt.Printf("  groups:  %d created, %d memberships\n  OTP: %d, passkeys: %d, provider links: %d, "+
		"attributes: %d, SAML providers: %d\n", res.GroupsCreated, res.Memberships, res.OTPImported,
		res.PasskeysImported, res.LinksImported, res.AttributesImported, res.SAMLProvidersCreated)
	fmt.Printf("  subjects kept: %d, SAML NameIDs kept: %d\n", res.SubjectsKept, res.NameIDsKept)
	for _, s := range res.UsersSkipped {
		fmt.Printf("  skipped user:   %s\n", s)
	}
	for _, s := range res.ClientsSkipped {
		fmt.Printf("  skipped client: %s\n", s)
	}
	for _, s := range res.Renamed {
		fmt.Printf("  renamed:        %s\n", s)
	}
	// Everything else the export held and this did not carry: the list of
	// what to redo by hand, complete.
	for _, s := range res.Dropped {
		fmt.Printf("  not carried:    %s\n", s)
	}
	if len(res.BuiltIns) > 0 {
		fmt.Printf("  %s, left behind: %s\n", builtIns, strings.Join(res.BuiltIns, ", "))
	}
	if len(res.ClientsNowRequiringPKCE) > 0 {
		fmt.Printf("\nThese confidential clients now require PKCE, as every client here does.\n" +
			"An application that sends no code_challenge is refused at its first sign-in;\n" +
			"for one that cannot send it, run `signari client set-pkce -client-id <id> -require-pkce=false`:\n")
		for _, id := range res.ClientsNowRequiringPKCE {
			fmt.Printf("  %s\n", id)
		}
	}
}

// importHostedService imports the people of Auth0, Okta or Entra ID. None
// of them gives out passwords, so a person comes across with a link, to a provider
// the export names or to the service itself as -via; see internal/importer/hosted.go.
func importHostedService(ctx context.Context, conn *pgx.Conn, service, path, orgID, via string, dryRun bool) error {
	how := map[string]string{
		"auth0": "Export the users from Auth0 as JSON: Import/Export Users in its dashboard, or its\n" +
			"  POST /jobs/users-exports with \"format\": \"json\". A CSV export cannot hold their identities.",
		"okta": "List the users with Okta's users API, GET /api/v1/users, and save each page into one file.",
		"entra": "Download the users in the Microsoft Entra admin center (Users > All users > Download users),\n" +
			"  or list them with Microsoft Graph, naming accountEnabled in $select.",
	}[service]
	if path == "" || orgID == "" {
		return fmt.Errorf("-file and -org are both required.\n\n  %s\n\nNo password comes out of it. With a "+
			"migration source (`signari migration-source add`), people come in pending and it checks each one's "+
			"password at their first sign-in; or register the service as a provider here (`signari idp add`) and "+
			"name it with -via, so people sign in through it", how)
	}
	f, err := os.Open(path) // #nosec G304 -- the operator names the file to import
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	root, err := rootKeyIfGiven()
	if err != nil {
		return err
	}
	tx, err := beginImport(ctx, conn)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	opts := importer.HostedOptions{Options: importer.Options{Root: root}, Via: via}
	var res *importer.Result
	switch service {
	case "auth0":
		exp, perr := importer.ParseAuth0(f)
		if perr != nil {
			return perr
		}
		res, err = importer.ImportAuth0(ctx, tx, orgID, exp, opts)
	case "okta":
		exp, perr := importer.ParseOkta(f)
		if perr != nil {
			return perr
		}
		res, err = importer.ImportOkta(ctx, tx, orgID, exp, opts)
	default:
		exp, perr := importer.ParseEntra(f)
		if perr != nil {
			return perr
		}
		res, err = importer.ImportEntra(ctx, tx, orgID, exp, opts)
	}
	if err != nil {
		return err
	}
	if dryRun {
		fmt.Printf("DRY RUN -- nothing was written.\n")
	} else if err := tx.Commit(ctx); err != nil {
		return err
	}
	printImportReport(res, "the service's own")
	return nil
}

// importZitadel imports one organisation of a Zitadel export.
func importZitadel(ctx context.Context, conn *pgx.Conn, path, orgID string, dryRun bool) error {
	if path == "" || orgID == "" {
		return fmt.Errorf("-file and -org are both required.\n\n" +
			"Export one organisation from Zitadel with its Admin API:\n" +
			"  POST /admin/v1/export {\"org_ids\": [\"<id>\"], \"with_passwords\": true, \"with_otp\": true}")
	}
	f, err := os.Open(path) // #nosec G304 -- the operator names the file to import
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	exp, err := importer.ParseZitadel(f)
	if err != nil {
		return err
	}
	root, err := rootKeyIfGiven()
	if err != nil {
		return err
	}
	tx, err := beginImport(ctx, conn)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	res, err := importer.ImportZitadel(ctx, tx, orgID, exp, importer.Options{Root: root})
	if err != nil {
		return err
	}
	if dryRun {
		fmt.Printf("DRY RUN -- nothing was written.\n")
	} else if err := tx.Commit(ctx); err != nil {
		return err
	}
	fmt.Printf("  password formats found\n")
	formats := make([]string, 0, len(res.HashFormats))
	for format := range res.HashFormats {
		formats = append(formats, format)
	}
	slices.Sort(formats)
	for _, format := range formats {
		fmt.Printf("    %-46s %d\n", format, res.HashFormats[format])
	}
	printImportReport(&res.Result, "Zitadel's own")
	return nil
}

// importAuthentik migrates users and groups from an authentik deployment.
func importAuthentik(ctx context.Context, conn *pgx.Conn, path, orgID, installID string, dryRun bool) error {
	if path == "" || orgID == "" {
		return fmt.Errorf("-file and -org are both required.\n\n"+
			"Export from authentik with:\n"+
			"  ak dumpdata %s > authentik.json", strings.Join(importer.AuthentikModels, " "))
	}
	f, err := os.Open(path) // #nosec G304 -- the operator names the file to import
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	exp, err := importer.ParseAuthentik(f)
	if err != nil {
		return err
	}
	// OTP seeds and personal attributes are sealed under each person's key;
	// without the root key they are left behind, and named.
	root, err := rootKeyIfGiven()
	if err != nil {
		return err
	}
	tx, err := beginImport(ctx, conn)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// A preview is the import itself, rolled back, so what it reports is what
	// the import would do.
	res, err := importer.ImportAuthentik(ctx, tx, orgID, exp,
		importer.Options{Hasher: passwords.Shared(), Root: root, InstallID: installID})
	if err != nil {
		return err
	}

	// The hash census FIRST. "We imported 400 users" means nothing if 380 carry
	// a format nothing here can check -- and that is the number which decides
	// whether this migration needs a password reset or not.
	fmt.Printf("\n  password formats found\n")
	formats := make([]string, 0, len(res.HashFormats))
	for format := range res.HashFormats {
		formats = append(formats, format)
	}
	slices.Sort(formats)
	for _, format := range formats {
		fmt.Printf("    %-46s %d\n", format, res.HashFormats[format])
	}
	fmt.Println()
	printImportReport(&res.Result, "authentik's own")

	if dryRun {
		fmt.Println("\n  PREVIEW -- nothing was written. Re-run with -apply.")
		return nil
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	fmt.Println("\n  Imported. Everyone signs in with the password they already had:\n" +
		"  the Django hash is verified as-is and replaced with Argon2id on first\n" +
		"  successful sign-in. Nobody needs to reset anything.")
	return nil
}

// importShadow imports the accounts of an /etc/shadow file. A preview
// unless -apply.
func importShadow(ctx context.Context, conn *pgx.Conn, path, orgID, domain string, dryRun bool) error {
	if path == "" || orgID == "" {
		return fmt.Errorf("-file and -org are both required; -domain makes each account's address")
	}
	f, err := os.Open(path) // #nosec G304 -- the operator names the file to import
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	entries, err := importer.ParseShadow(f)
	if err != nil {
		return err
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	res, err := importer.ImportShadow(ctx, tx, orgID, entries, domain, dryRun)
	if err != nil {
		return err
	}
	fmt.Printf("\n  password formats found\n")
	for format, n := range res.HashFormats {
		fmt.Printf("    %-46s %d\n", format, n)
	}
	fmt.Printf("\n  users created : %d\n  users updated : %d\n", res.UsersCreated, res.UsersUpdated)
	if len(res.UsersSkipped) > 0 {
		fmt.Printf("\n  skipped (%d):\n", len(res.UsersSkipped))
		for i, s := range res.UsersSkipped {
			if i == 20 {
				fmt.Printf("    ... and %d more\n", len(res.UsersSkipped)-20)
				break
			}
			fmt.Printf("    %s\n", s)
		}
	}
	if dryRun {
		fmt.Println("\n  DRY RUN -- nothing was written. Re-run with -apply.")
		return nil
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	fmt.Println("\n  Imported. Each person signs in with the password they already had: the\n" +
		"  crypt hash is verified as it is and replaced with Argon2id at the first sign-in.")
	return nil
}

// registrationEnable turns dynamic client registration on for an organisation.
func registrationEnable(ctx context.Context, conn *pgx.Conn, orgID string, open bool,
	maxClients int, scopes string, confidential bool) error {

	if orgID == "" {
		return fmt.Errorf("give -org, the organisation to enable registration for")
	}
	list := store.DefaultRegistrationScopes
	if scopes != "" {
		list = nil
		for _, s := range strings.Split(scopes, ",") {
			if s = strings.TrimSpace(s); s != "" {
				list = append(list, s)
			}
		}
	}
	if maxClients <= 0 {
		maxClients = store.DefaultRegistrationCeiling
	}

	// The whole policy is written each time, as the other settings are, so
	// confidential registration is off again unless the flag is repeated: the
	// safe direction for a setting that hands out secrets.
	if err := store.SetRegistrationPolicy(ctx, conn, orgID, store.RegistrationPolicy{Open: open,
		MaxClients: maxClients, AllowedScopes: list, AllowConfidential: confidential}); err != nil {
		return err
	}

	fmt.Printf("dynamic registration enabled\n  scopes  : %s\n  ceiling : %d clients\n",
		strings.Join(list, ", "), maxClients)
	if confidential {
		fmt.Println("  clients : a registrant asking for a secret gets one; the others are public")
	} else {
		fmt.Println("  clients : public only, whatever token_endpoint_auth_method is asked for")
	}
	if open {
		fmt.Println("\n  OPEN: anybody who can reach /oauth2/register may create a client.\n" +
			"  They choose the client_name, and that name appears on a consent screen.\n" +
			"  Prefer `signari registration token` and leave this off unless an\n" +
			"  ecosystem genuinely requires it.")
	} else {
		fmt.Println("\n  Callers need an initial access token: `signari registration token`.")
	}
	return nil
}

// registrationToken mints an initial access token.
func registrationToken(ctx context.Context, conn *pgx.Conn, orgID, name string,
	uses int, expiresIn time.Duration) error {

	if orgID == "" || name == "" {
		return fmt.Errorf("give -org and -name")
	}
	var expires *time.Time
	if expiresIn > 0 {
		t := time.Now().Add(expiresIn)
		expires = &t
	}
	secret, id, err := store.NewRegistrationToken(ctx, conn, orgID, name, uses, expires)
	if err != nil {
		return err
	}

	fmt.Printf("\n  %s\n\n  id   : %s\n  name : %s\n", secret, id, name)
	if uses > 0 {
		fmt.Printf("  uses : %d\n", uses)
	} else {
		fmt.Println("  uses : unlimited -- consider -uses to bound it")
	}
	fmt.Println("\n  Shown once. Callers present it as `Authorization: Bearer` at\n" +
		"  /oauth2/register.")
	return nil
}

// exportAudit writes the audit trail as CSV, with its integrity stated.
func exportAudit(ctx context.Context, conn *pgx.Conn, orgID, from, to, out string) error {
	parseDay := func(s, what string) (time.Time, error) {
		if s == "" {
			return time.Time{}, nil
		}
		t, err := time.Parse("2006-01-02", s)
		if err != nil {
			return time.Time{}, fmt.Errorf("-%s must be YYYY-MM-DD: %w", what, err)
		}
		return t, nil
	}
	fromT, err := parseDay(from, "from")
	if err != nil {
		return err
	}
	toT, err := parseDay(to, "until")
	if err != nil {
		return err
	}
	if !fromT.IsZero() && !toT.IsZero() && !toT.After(fromT) {
		return fmt.Errorf("-until (%s) must be after -from (%s)", to, from)
	}

	w := os.Stdout
	if out != "" {
		f, ferr := os.Create(out)
		if ferr != nil {
			return ferr
		}
		defer func() { _ = f.Close() }()
		w = f
	}

	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	res, err := audit.ExportCSV(ctx, tx, w, audit.ExportOptions{
		OrgID: orgID, From: fromT, To: toT,
	})
	if err != nil {
		return err
	}

	// To stderr, so redirecting stdout to a file still shows the operator what
	// they just produced -- and so the integrity statement can never be mistaken
	// for a row in the data.
	fmt.Fprintf(os.Stderr, "\n  %d rows\n", res.Rows)
	if res.Rows > 0 {
		fmt.Fprintf(os.Stderr, "  first entry hash : %s\n  last entry hash  : %s\n",
			res.FirstHash, res.LastHash)
	}
	if res.ChainVerified && res.Checkpoint != nil {
		// Verified, but only since a declared restart point -- and that has to be
		// stated at least as loudly as the verification itself. An operator who
		// reads "verified" and misses "since" would be citing a document that
		// disclaims the period they care about.
		cp := res.Checkpoint
		fmt.Fprintf(os.Stderr, "\n  Chain verified over %d entries SINCE A CHECKPOINT.\n",
			res.Checked)
		fmt.Fprintf(os.Stderr, "\n  The %d entries before it are NOT asserted by this export.\n",
			cp.SkippedEntries)
		fmt.Fprintf(os.Stderr, "  A checkpoint was declared on %s by %s:\n    %s\n",
			cp.At.Format("2006-01-02"), cp.DeclaredBy, cp.Reason)
		fmt.Fprintln(os.Stderr, "\n  A checkpoint repairs nothing. It records that the earlier chain was\n"+
			"  already broken and that verification restarts here. If you are\n"+
			"  submitting this somewhere that matters, submit the reason with it.")
	} else if res.ChainVerified {
		fmt.Fprintf(os.Stderr, "\n  Chain verified over all %d entries.\n", res.Checked)
		fmt.Fprintln(os.Stderr, "  Every row commits to its predecessor, so this file can be checked\n"+
			"  against the database later: a deleted or altered row breaks the chain\n"+
			"  at its successor, which is why the hashes are a column rather than a\n"+
			"  footnote.")
	} else {
		// Said loudly. An export that carried the appearance of integrity without
		// the fact would be worse than no export at all.
		fmt.Fprintf(os.Stderr, "\n  WARNING: the audit chain is BROKEN at entry %d "+
			"(after checking %d).\n", res.BrokenAt, res.Checked)
		if res.HeadFailure != "" {
			fmt.Fprintf(os.Stderr, "  Its hashes agree with each other but not with a signed head:\n    %s\n",
				res.HeadFailure)
		}
		if res.Checkpoint != nil {
			// Said explicitly, because the operator declared that checkpoint and
			// may otherwise assume this is the same old break they already
			// disclaimed. It is not: this one is after it.
			fmt.Fprintf(os.Stderr, "  This break is AFTER the checkpoint declared on %s, "+
				"so it is\n  NOT covered by that declaration. Something has changed "+
				"since.\n", res.Checkpoint.At.Format("2006-01-02"))
		}
		fmt.Fprintln(os.Stderr, "  This file is still the data as stored, but its integrity cannot be\n"+
			"  asserted. Investigate before submitting it anywhere that matters.")
		return fmt.Errorf("the audit chain did not verify")
	}
	// The newest signed head, so this export can later be held against the
	// chain as it is then: `signari audit verify -head <it>`.
	if res.LatestHead != "" {
		fmt.Fprintf(os.Stderr, "\n  %d signed head(s) checked. The newest, signed %s:\n  %s\n",
			res.HeadsChecked, res.LatestHeadAt.UTC().Format(time.RFC3339), res.LatestHead)
	}
	return nil
}

// clientCAPool loads the authorities that may issue client certificates.
//
// Separate from the server's own chain on purpose. Trusting the system roots
// here would mean any certificate from any public CA could satisfy
// tls_client_auth, which is thousands of issuers rather than the one an operator
// meant.
//
// nil means no pool, which is correct rather than permissive: with no pool the
// TLS layer produces no VerifiedChains, and tls_client_auth is refused. Only
// self_signed_tls_client_auth works, which is exactly right for a deployment
// that has not configured a CA.
func clientCAPool() *x509.CertPool {
	path := os.Getenv("SIGNARI_TLS_CLIENT_CA")
	if path == "" {
		return nil
	}
	pem, err := os.ReadFile(path)
	if err != nil {
		// Not fatal: the server still serves, and mutual-TLS clients fail with a
		// specific error rather than the whole deployment refusing to start over
		// an optional file.
		fmt.Fprintf(os.Stderr, "signari: reading SIGNARI_TLS_CLIENT_CA: %v\n", err)
		return nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		fmt.Fprintf(os.Stderr, "signari: SIGNARI_TLS_CLIENT_CA contained no certificates\n")
		return nil
	}
	return pool
}

// clientSetTLS registers a client for mutual-TLS authentication.
func clientSetTLS(ctx context.Context, conn *pgx.Conn, clientID, subjectDN, sanDNS,
	sanURI, sanIP, sanEmail, certPath string, boundTokens bool) error {

	if clientID == "" {
		return fmt.Errorf("give -client-id")
	}
	set := 0
	for _, v := range []string{subjectDN, sanDNS, sanURI, sanIP, sanEmail, certPath} {
		if v != "" {
			set++
		}
	}
	if set == 0 {
		return fmt.Errorf("give exactly one of -tls-subject-dn, -tls-san-dns, " +
			"-tls-san-uri, -tls-san-ip, -tls-san-email (PKI) or -sp-cert (self-signed)")
	}
	if set > 1 {
		return fmt.Errorf("give exactly ONE matching rule. Several would be an AND " +
			"nobody expects, and any-of is weaker than it looks")
	}

	var thumb []byte
	if certPath != "" {
		b, err := os.ReadFile(certPath)
		if err != nil {
			return err
		}
		if thumb, err = store.CertificateThumbprint(b); err != nil {
			return fmt.Errorf("%s: %w", certPath, err)
		}
	}

	// The rule, exactly one, is store.SetClientTLS's, which the Admin API
	// shares.
	if err := store.SetClientTLS(ctx, conn, clientID, store.ClientTLS{SubjectDN: subjectDN, SANDNS: sanDNS,
		SANURI: sanURI, SANIP: sanIP, SANEmail: sanEmail, Thumbprint: thumb, BoundTokens: boundTokens}); err != nil {
		if errors.Is(err, store.ErrClientNotFound) {
			return fmt.Errorf("no client %q", clientID)
		}
		return err
	}

	method := "tls_client_auth"
	if thumb != nil {
		method = "self_signed_tls_client_auth"
	}
	fmt.Printf("%s now authenticates with %s\n", clientID, method)
	if method == "tls_client_auth" {
		fmt.Println("\n  This needs SIGNARI_TLS_CLIENT_CA set to the authority that issues\n" +
			"  those certificates. Without it the TLS layer verifies no chain and\n" +
			"  the client is refused -- deliberately, since an unverified subject\n" +
			"  string is not an identity.")
	}
	if boundTokens {
		fmt.Println("\n  Access tokens are bound to the certificate (cnf.x5t#S256). A stolen\n" +
			"  token is useless without the private key -- and every caller must now\n" +
			"  present that certificate at the resource server too.")
	}
	return nil
}

// dirAdd registers a directory source.
func dirAdd(ctx context.Context, conn *pgx.Conn, orgID, kind, slug, name, credPath,
	domain, impersonate, tenant, filter, ldapURL, ldapBindDN, ldapPassword,
	ldapBaseDN, ldapFlavour, ldapCAPath string, ldapStartTLS, fetchGroups bool, groupAttr string) error {

	switch {
	case orgID == "" || slug == "":
		return fmt.Errorf("give -org and -slug")
	case groupAttr != "" && kind != "ldap":
		return fmt.Errorf("-group-attribute is for an ldap source; Google and Entra report groups by API")
	case kind != "google" && kind != "entra" && kind != "ldap":
		return fmt.Errorf("-kind must be google, entra or ldap for a directory source "+
			"(got %q; that flag is shared with `idp add`, which uses different values)", kind)
	case credPath == "" && kind != "ldap":
		return fmt.Errorf("give -file: the service account key (google) or credential " +
			"JSON (entra)")
	}

	spec := directory.SourceSpec{Kind: kind, Slug: slug, Name: name, Domain: domain, Impersonate: impersonate,
		Tenant: tenant, Filter: filter, LDAPURL: ldapURL, LDAPBindDN: ldapBindDN, LDAPPassword: ldapPassword,
		LDAPBaseDN: ldapBaseDN, LDAPFlavour: ldapFlavour, LDAPStartTLS: ldapStartTLS,
		FetchGroups: fetchGroups, GroupAttribute: groupAttr}
	if credPath != "" {
		raw, rerr := os.ReadFile(credPath)
		if rerr != nil {
			return rerr
		}
		spec.Credentials = raw
	}
	if ldapCAPath != "" {
		pem, rerr := os.ReadFile(ldapCAPath)
		if rerr != nil {
			return rerr
		}
		spec.LDAPCAPEM = string(pem)
	}
	// Parsed now rather than at first sync (directory.SourceSpec.Validate),
	// so a wrong file is a message here instead of a cron job failing
	// quietly at 3am.
	if err := spec.Validate(); err != nil {
		return err
	}
	name = spec.Name
	root, err := rootKey()
	if err != nil {
		return err
	}
	id, err := directory.AddSource(ctx, conn, root, orgID, spec)
	if errors.Is(err, directory.ErrSourceExists) {
		return fmt.Errorf("a source with slug %q already exists in that organisation", slug)
	}
	if err != nil {
		return err
	}

	fmt.Printf("registered %s (%s)\n  id: %s\n", name, kind, id)
	fmt.Println("\n  It starts in DRY RUN and reports missing users rather than deactivating\n" +
		"  them. Run `signari dir sync -slug " + slug + "` to see what it would do.")
	return nil
}

// dirTest reads a source as a sync would and changes nothing, a disabled source
// too, since finding out before turning it on is the point. It exits non-zero when
// the directory cannot be read, so a deployment can check one.
func dirTest(ctx context.Context, conn *pgx.Conn, givenOrg, slug string) error {
	if slug == "" {
		return fmt.Errorf("give -slug")
	}
	_, orgID, err := oneInOrg(ctx, conn, "directory_sources", "slug = $1", slug, givenOrg, "directory source")
	if err != nil {
		return err
	}
	root, err := rootKey()
	if err != nil {
		return err
	}
	pool, err := openPool(ctx, conn, root.PoolTag())
	if err != nil {
		return err
	}
	defer pool.Close()
	r, err := directory.TestSource(ctx, pool, root, orgID, slug)
	if err != nil {
		return err
	}
	if r.Server != "" {
		fmt.Printf("  answered by %s\n", r.Server)
	}
	if !r.OK {
		return fmt.Errorf("%s failed: %s", r.Step, r.Detail)
	}
	fmt.Printf("  read %d people, each with what a sync tracks them by\n", r.Found)
	fmt.Println("\n  Nothing was changed. `signari dir sync -slug " + slug + "` previews what a sync would do.")
	return nil
}

// dirSync runs one reconciliation.
func dirSync(ctx context.Context, conn *pgx.Conn, givenOrg, slug string, apply bool) error {
	if slug == "" {
		return fmt.Errorf("give -slug")
	}
	_, orgID, err := oneInOrg(ctx, conn, "directory_sources", "slug = $1", slug, givenOrg,
		"directory source")
	if err != nil {
		return err
	}
	root, err := rootKey()
	if err != nil {
		return err
	}
	// Tagged: a sync seals a new person's subject key, so a rotation must see it.
	pool, err := openPool(ctx, conn, root.PoolTag())
	if err != nil {
		return err
	}
	defer pool.Close()

	// The same pass the Admin API's sync runs (directory.Sync).
	r, err := directory.Sync(ctx, pool, root, orgID, slug, apply)
	if r.Plan != "" {
		fmt.Printf("\n  %d users upstream, %d active here\n\n", r.Upstream, r.ActiveBefore)
		fmt.Print(r.Plan)
	}
	if r.Attributes != "" {
		fmt.Printf("\n  Attributes: %s\n", r.Attributes)
	}
	if r.Groups != "" {
		fmt.Printf("\n  Groups: %s\n", r.Groups)
	}
	switch {
	case errors.Is(err, directory.ErrSourceUnknown):
		return fmt.Errorf("no enabled directory source with slug %q", slug)
	case errors.Is(err, directory.ErrSyncRefused):
		// Non-zero: this is the case a cron job must notice.
		return fmt.Errorf("sync refused")
	case err != nil:
		return err
	}
	if !r.Applied {
		fmt.Println("\n  DRY RUN -- nothing was written.")
		if r.DryRunConfigured {
			fmt.Println("  This source is configured dry_run=true. Review the plan before enabling writes.")
			fmt.Println("  Use signari dir set with -dry-run=false for this source first.")
		}
		fmt.Println("  To save changes, run signari dir sync for this source with -apply.")
		return nil
	}
	fmt.Println("\n  Applied.")
	if r.GroupsSkipped {
		fmt.Println("\n  Group mappings are configured but this source does not fetch")
		fmt.Println("  group memberships, so nothing was changed. `signari dir set")
		fmt.Println("  -fetch-groups` turns it on.")
	}
	return nil
}

// postureFromEnv reads how device trust is established.
//
// Returns nil when nothing is configured, which is the common case and means a
// policy asking about a device will simply never be satisfied -- visible, rather
// than silently permissive.
func postureFromEnv() (*posture.Config, error) {
	cfg := &posture.Config{
		ManagedHeader:   envOr("SIGNARI_DEVICE_MANAGED_HEADER", "X-Device-Managed"),
		CompliantHeader: envOr("SIGNARI_DEVICE_COMPLIANT_HEADER", "X-Device-Compliant"),
	}

	if path := os.Getenv("SIGNARI_DEVICE_CA"); path != "" {
		pem, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("reading SIGNARI_DEVICE_CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("SIGNARI_DEVICE_CA contained no certificates")
		}
		cfg.DeviceCAs = pool
	}

	if spec := os.Getenv("SIGNARI_DEVICE_TRUSTED_PROXIES"); spec != "" {
		nets, err := posture.ParseNetworks(spec)
		if err != nil {
			return nil, fmt.Errorf("SIGNARI_DEVICE_TRUSTED_PROXIES: %w", err)
		}
		cfg.TrustedProxies = nets
	}

	// Chrome Enterprise device trust, when a service account is configured.
	//
	// Constructed HERE rather than left as a package nothing builds. A posture
	// source that exists in the tree and is never instantiated is a feature that
	// passes its tests and does nothing in a running deployment -- which is
	// exactly how `internal/radius` came to be complete and unreachable.
	if credsPath := os.Getenv("SIGNARI_CHROME_CREDENTIALS"); credsPath != "" {
		raw, err := os.ReadFile(credsPath)
		if err != nil {
			return nil, fmt.Errorf("reading SIGNARI_CHROME_CREDENTIALS: %w", err)
		}
		creds, err := directory.ParseGoogleCredentials(raw)
		if err != nil {
			return nil, fmt.Errorf("SIGNARI_CHROME_CREDENTIALS: %w", err)
		}
		customer := os.Getenv("SIGNARI_CHROME_CUSTOMER_ID")
		if customer == "" {
			// Without it, a device managed by ANY Google Workspace customer is
			// accepted as managed, which is not a security property. Refused
			// rather than defaulted.
			return nil, fmt.Errorf("SIGNARI_CHROME_CUSTOMER_ID is required with " +
				"Chrome device trust: without it a device managed by any Workspace " +
				"customer counts as managed, which means nothing")
		}
		impersonate := os.Getenv("SIGNARI_CHROME_IMPERSONATE")
		cfg.Chrome = &posture.Chrome{
			CustomerID: customer,
			// Off unless asked for. Google reports `osFirewall` and we decode it,
			// but requiring it by default would refuse every managed fleet that
			// deliberately runs without a host firewall behind a network its own
			// administrators control -- a lockout imposed by this server to enforce
			// a policy nobody set here.
			RequireOSFirewall: os.Getenv("SIGNARI_CHROME_REQUIRE_FIREWALL") == "1",
			Token: func(ctx context.Context) (string, error) {
				return directory.GoogleToken(ctx, creds, impersonate,
					"https://www.googleapis.com/auth/verifiedaccess", nil)
			},
		}
		cfg.ChromeHeader = envOr("SIGNARI_CHROME_HEADER", "X-Verified-Access-Challenge-Response")
	}

	if cfg.DeviceCAs == nil && len(cfg.TrustedProxies) == 0 && cfg.Chrome == nil {
		return nil, nil
	}
	return cfg, nil
}

// idpAddSAML registers an upstream SAML identity provider.
//
// Two rows in one transaction: the identity_providers row that every provider
// has, and the saml_sources row carrying what SAML alone needs. One without the
// other is a provider that cannot be used or a configuration nothing reads, so
// neither is written on its own.
func idpAddSAML(ctx context.Context, conn *pgx.Conn, orgID, slug, name, entityID,
	ssoURL, certPath, nameIDFormat string, allowSignup, allowLinking, trustEmail,
	unsolicited, forceAuthn bool, skew int, meta metadataFlags) error {

	switch {
	case meta.source != "" && (ssoURL != "" || certPath != ""):
		return fmt.Errorf("-metadata says where sign-ins go and which keys are believed; " +
			"-sso-url and -sp-cert would be a second answer")
	case meta.source != "":
	case entityID == "":
		return fmt.Errorf("give -entity-id: the upstream's entity ID, which is matched " +
			"exactly against the Issuer in every assertion")
	case ssoURL == "":
		return fmt.Errorf("give -sso-url: where AuthnRequests are sent")
	case certPath == "":
		return fmt.Errorf("give -sp-cert: the certificate assertions are verified " +
			"against. Without it there is nothing to check a signature with, and an " +
			"unverified assertion is an attacker's choice of user")
	}

	// A SAML assertion carries no email_verified claim: there is no field for
	// one. So the question "is this address verified" has to be answered by the
	// deployment, and the honest answer for an enterprise upstream is yes -- the
	// organisation's own directory authenticated the person and stated their
	// address, which is the entire premise of federating to it.
	//
	// Left false (the OAuth default), a freshly registered SAML source refuses
	// every sign-in with a message about a claim the protocol cannot make. That
	// is a dead feature, and the first deployment to hit it would reasonably
	// conclude the software is broken.
	//
	// The reason this is safe to default on: an address is NEVER used to find or
	// match an account here. It is recorded, displayed, and used for
	// notifications. The takeover vector that makes email trust dangerous
	// elsewhere is closed by internal/federation refusing to match on email at
	// all, under any setting.
	if !trustEmail {
		trustEmail = true
		fmt.Print("note: this source's email addresses are recorded as verified, " +
			"because\n  a SAML assertion has no field to say otherwise. Addresses are " +
			"never used\n  to match accounts, so this affects what is recorded, not who " +
			"can sign in.\n\n")
	}

	// The NameID format, the SSO URL's scheme and the certificate are checked
	// in store.IdentityProviderSpec.Validate, as the Admin API checks them.
	spec := store.IdentityProviderSpec{Slug: slug, Name: name, Kind: "saml", AllowSignup: allowSignup,
		AllowLinking: allowLinking, TrustEmailVerification: trustEmail, EntityID: entityID, SSOURL: ssoURL,
		NameIDFormat: nameIDFormat, AllowUnsolicited: unsolicited, ForceAuthn: forceAuthn, SkewSeconds: skew}
	if meta.source != "" {
		entity, origin, err := meta.read(ctx, entityID, store.SAMLMetadataOrigin{})
		if err != nil {
			return err
		}
		if entity.IdP == nil {
			return fmt.Errorf("the metadata of %q declares no SAML 2.0 identity provider", entity.EntityID)
		}
		spec.ApplyMetadata(entity.EntityID, entity.IdP, origin)
		printMetadataNotes(entity.Notes)
	} else {
		certPEM, err := os.ReadFile(certPath)
		if err != nil {
			return err
		}
		spec.CertPEM = string(certPEM)
	}
	if err := spec.Validate(); err != nil {
		return err
	}

	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := store.AddIdentityProvider(ctx, tx, nil, orgID, spec); err != nil {
		if errors.Is(err, store.ErrIdPSlugTaken) {
			return errSlugTaken(slug)
		}
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}

	fmt.Printf("registered %s (saml source)\n", spec.Name)
	fmt.Printf("  sign-in URL  : /saml/source/%s/start\n", slug)
	fmt.Printf("  ACS URL      : <issuer>/saml/source/%s/acs\n", slug)
	fmt.Printf("  metadata     : <issuer>/saml/source/%s/metadata\n", slug)
	fmt.Print("\n  Give the upstream that metadata URL rather than typing the two\n")
	fmt.Print("  values by hand: a mistyped audience produces an assertion this\n")
	fmt.Print("  engine refuses correctly and unhelpfully.\n")
	if unsolicited {
		fmt.Print("\n  WARNING: unsolicited sign-in is enabled. An assertion arriving\n")
		fmt.Print("  without a matching request cannot be tied to a browser, so a valid\n")
		fmt.Print("  one captured anywhere can be posted here to sign somebody in.\n")
	}
	return nil
}

// scimSourceAdd registers an upstream that may provision users into this engine.
func scimSourceAdd(ctx context.Context, conn *pgx.Conn, orgID, slug, name,
	onDelete string) error {

	switch {
	case orgID == "":
		return fmt.Errorf("give -org, the organisation this upstream provisions into")
	case slug == "":
		return fmt.Errorf("give -slug, a short name for this upstream")
	}
	if name == "" {
		name = slug
	}
	// The flag is shared with `scim add`, where it means the same thing in the
	// other direction. The token is generated, shown once and stored only as
	// a hash (store.AddSCIMSource).
	_, token, err := store.AddSCIMSource(ctx, conn, orgID, slug, name, onDelete)
	switch {
	case errors.Is(err, store.ErrSCIMSourceOnDelete):
		return fmt.Errorf("-on-deactivate must be deactivate or delete (got %q)", onDelete)
	case errors.Is(err, store.ErrSCIMSourceExists):
		return fmt.Errorf("a SCIM source with slug %q already exists in that "+
			"organisation", slug)
	case err != nil:
		return err
	}
	if onDelete == "" {
		onDelete = "deactivate"
	}

	fmt.Printf("registered %s\n", name)
	fmt.Printf("  SCIM base URL : <issuer>/scim/v2\n")
	fmt.Printf("  bearer token  : %s\n\n", token)
	fmt.Print("  That token is shown ONCE and stored only as a hash. It can create\n")
	fmt.Print("  and deactivate every user in this organisation; treat it as a\n")
	fmt.Print("  password. Lost tokens are replaced, not recovered.\n")
	if onDelete == "delete" {
		fmt.Print("\n  WARNING: this source is set to DELETE on deprovisioning, which\n")
		fmt.Print("  destroys the audit history of everybody it removes. The default,\n")
		fmt.Print("  deactivate, keeps that history and looks identical upstream.\n")
	}
	return nil
}

// scimSourceList shows the configured upstreams and when each last called.
func scimSourceList(ctx context.Context, conn *pgx.Conn, format string) error {
	out, err := newOutput(format)
	if err != nil {
		return err
	}
	rows, err := conn.Query(ctx, `
		SELECT s.slug, s.display_name, s.on_delete, s.enabled,
		       COALESCE(to_char(s.last_seen_at, 'YYYY-MM-DD HH24:MI'), 'never'),
		       (SELECT count(*) FROM core.scim_source_links l WHERE l.source_id = s.id)
		FROM core.scim_sources s ORDER BY s.slug`)
	if err != nil {
		return err
	}
	defer rows.Close()

	if out.text() {
		fmt.Printf("%-16s %-22s %-11s %-8s %-17s %s\n",
			"SLUG", "NAME", "ON DELETE", "ENABLED", "LAST SEEN", "USERS")
	}
	for rows.Next() {
		var slug, name, onDelete, lastSeen string
		var enabled bool
		var users int
		if err := rows.Scan(&slug, &name, &onDelete, &enabled, &lastSeen, &users); err != nil {
			return err
		}
		out.add(map[string]any{"slug": slug, "name": name, "on_delete": onDelete, "enabled": enabled,
			"last_seen": lastSeen, "users": users})
		if out.text() {
			fmt.Printf("%-16s %-22s %-11s %-8t %-17s %d\n",
				slug, name, onDelete, enabled, lastSeen, users)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return out.flush()
}

// duoSet stores an organisation's Duo integration.
//
// The keys are checked against Duo itself before they are stored. A
// configuration that cannot authenticate is worth finding out about now rather
// than at somebody's next sign-in, and Duo's health check reports exactly which
// of the three values is wrong.
func duoSet(ctx context.Context, conn *pgx.Conn, orgID, clientID, secret, apiHost string,
	failOpen bool) error {

	if orgID == "" {
		return fmt.Errorf("give -org, the organisation this Duo integration belongs to")
	}
	cfg := &duo.Config{
		ClientID: clientID, ClientSecret: secret, APIHost: apiHost,
		// Not used by the health check, and required by Validate, so a
		// placeholder that is obviously a placeholder.
		RedirectURI: "https://configured-at-runtime.invalid/login/duo/callback",
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	// The same development-only override the engine honours, gated on the same
	// flag. Without it here, `duo set` would check the keys against real Duo
	// while the engine used the stand-in -- two different answers to the same
	// question.
	if base := os.Getenv("SIGNARI_DUO_BASE_URL"); base != "" {
		if err := cfg.SetInsecureBaseURL(base,
			os.Getenv("SIGNARI_INSECURE_ISSUER") == "1"); err != nil {
			return err
		}
		fmt.Printf("using the Duo stand-in at %s (development only)\n", base)
	}

	fmt.Print("checking these keys against Duo... ")
	if err := cfg.HealthCheck(ctx); err != nil {
		fmt.Println("failed")
		return fmt.Errorf("%w\n\n  Nothing has been stored. The three values come from "+
			"one Duo application:\n"+
			"    -duo-client-id   the integration key\n"+
			"    -duo-secret      the secret key\n"+
			"    -duo-api-host    the API hostname", err)
	}
	fmt.Println("ok")

	root, err := rootKey()
	if err != nil {
		return err
	}
	sealed, err := root.Seal([]byte(secret), "duo_secret")
	if err != nil {
		return fmt.Errorf("sealing the Duo secret: %w", err)
	}

	if err := store.SetDuoIntegration(ctx, conn, orgID, clientID, sealed, apiHost, failOpen); err != nil {
		return err
	}

	fmt.Printf("\nDuo configured for %s\n", apiHost)
	fmt.Print("  redirect URI : <issuer>/login/duo/callback\n")
	fmt.Print("     register that in the Duo admin panel, exactly as written\n")
	fmt.Print("\n  Enrol users with `signari duo enroll -email <address> -duo-username <name>`.\n")
	fmt.Print("  Duo identifies people by ITS username, which is often not their email.\n")
	if failOpen {
		fmt.Print("\n  WARNING: fail-open is on. When Duo is unreachable, users sign in\n")
		fmt.Print("  WITHOUT a second factor. An attacker who can stop one person's\n")
		fmt.Print("  traffic reaching Duo has removed their second factor; blocking one\n")
		fmt.Print("  host is not a high bar. Each occurrence is audited as\n")
		fmt.Print("  mfa.duo_unavailable with fail_open=true.\n")
	}
	return nil
}

// duoEnroll maps a local user to their Duo username.
func duoEnroll(ctx context.Context, conn *pgx.Conn, orgID, email, duoUsername string) error {
	switch {
	case email == "":
		return fmt.Errorf("give -email, the local account to enrol")
	case duoUsername == "":
		return fmt.Errorf("give -duo-username: the name this person has IN DUO, which " +
			"is what Duo returns and what the sign-in is checked against. It is " +
			"frequently not their email address")
	}

	// One address may belong to a person in each of several organisations, so
	// the address alone found whichever came back first, and -org then refused
	// it as "a different organisation" while the right person existed.
	userID, foundOrg, err := oneInOrg(ctx, conn, "users", "email_fold = lower($1)", email, orgID,
		"user with address")
	if err != nil {
		return err
	}

	var configured bool
	if err := conn.QueryRow(ctx,
		`SELECT EXISTS(SELECT 1 FROM core.duo_integrations WHERE org_id = $1::uuid AND enabled)`,
		foundOrg).Scan(&configured); err != nil {
		return err
	}
	if !configured {
		return fmt.Errorf("that organisation has no Duo integration; run `signari duo set` " +
			"first, or the enrolment would be a factor nobody can present")
	}

	if err := store.EnrollDuo(ctx, conn, userID, foundOrg, duoUsername); err != nil {
		return err
	}
	fmt.Printf("enrolled %s as %q in Duo\n", email, duoUsername)
	fmt.Print("  Their next sign-in will require a Duo prompt after their password.\n")
	return nil
}

// duoShow lists the configured integrations.
func duoShow(ctx context.Context, conn *pgx.Conn) error {
	rows, err := conn.Query(ctx, `
		SELECT i.org_id::text, i.client_id, i.api_host, i.fail_open, i.enabled,
		       (SELECT count(*) FROM core.duo_enrollments e WHERE e.org_id = i.org_id)
		FROM core.duo_integrations i ORDER BY i.created_at`)
	if err != nil {
		return err
	}
	defer rows.Close()

	fmt.Printf("%-38s %-22s %-36s %-10s %-8s %s\n",
		"ORG", "CLIENT ID", "API HOST", "FAIL OPEN", "ENABLED", "ENROLLED")
	for rows.Next() {
		var org, clientID, host string
		var failOpen, enabled bool
		var enrolled int
		if err := rows.Scan(&org, &clientID, &host, &failOpen, &enabled, &enrolled); err != nil {
			return err
		}
		fmt.Printf("%-38s %-22s %-36s %-10t %-8t %d\n",
			org, clientID, host, failOpen, enabled, enrolled)
	}
	return rows.Err()
}

// eapTunnelsFromEnv turns on EAP-TTLS with PAP inside and PEAP with EAP-GTC inside,
// each when SIGNARI_EAP_TUNNELS names it, with the server certificate EAP-TLS
// uses. Off unless named: they are password methods, and a supplicant that does not
// check this certificate sends the password to whoever answers.
func eapTunnelsFromEnv() (*radius.EAPTunnelConfig, error) {
	named := strings.TrimSpace(os.Getenv("SIGNARI_EAP_TUNNELS"))
	if named == "" {
		return nil, nil
	}
	var cfg radius.EAPTunnelConfig
	for _, m := range strings.Split(named, ",") {
		switch m = strings.ToLower(strings.TrimSpace(m)); m {
		case "ttls":
			cfg.TTLS = true
		case "peap":
			cfg.PEAP = true
		default:
			return nil, fmt.Errorf("SIGNARI_EAP_TUNNELS names %q; the tunnels there are ttls and peap", m)
		}
	}
	certFile, keyFile := os.Getenv("SIGNARI_EAP_TLS_CERT"), os.Getenv("SIGNARI_EAP_TLS_KEY")
	if certFile == "" || keyFile == "" {
		return nil, fmt.Errorf("EAP-TTLS and PEAP need SIGNARI_EAP_TLS_CERT and SIGNARI_EAP_TLS_KEY: the " +
			"certificate is all that proves this server to somebody about to send it their password")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("loading the EAP server certificate: %w", err)
	}
	if leaf, perr := x509.ParseCertificate(cert.Certificate[0]); perr == nil && time.Now().After(leaf.NotAfter) {
		return nil, fmt.Errorf("the EAP server certificate expired on %s", leaf.NotAfter.Format("2006-01-02"))
	}
	cfg.Certificate = cert
	return &cfg, nil
}

// eapTLSFromEnv builds the EAP-TLS configuration, or nil when it is not wanted.
//
// All three settings or none. A partial configuration is refused rather than
// half-applied: a listener with a server certificate and no client CAs would
// complete handshakes with anybody holding any certificate, which is worse than
// no EAP-TLS at all because it looks like it is working.
func eapTLSFromEnv(pool *pgxpool.Pool, orgID string) (*radius.EAPTLSConfig, error) {
	certFile := os.Getenv("SIGNARI_EAP_TLS_CERT")
	keyFile := os.Getenv("SIGNARI_EAP_TLS_KEY")
	caFile := os.Getenv("SIGNARI_EAP_CLIENT_CA")

	if certFile == "" && keyFile == "" && caFile == "" {
		return nil, nil
	}
	// The certificate alone, for EAP-TTLS (SIGNARI_EAP_TUNNELS): no client CA, so
	// no EAP-TLS, rather than a refusal of a configuration that means something.
	if caFile == "" && os.Getenv("SIGNARI_EAP_TUNNELS") != "" {
		return nil, nil
	}
	switch {
	case certFile == "" || keyFile == "":
		return nil, fmt.Errorf("EAP-TLS needs SIGNARI_EAP_TLS_CERT and " +
			"SIGNARI_EAP_TLS_KEY: supplicants verify this certificate, and one they " +
			"do not trust makes every login fail with no message anybody can read")
	case caFile == "":
		return nil, fmt.Errorf("EAP-TLS needs SIGNARI_EAP_CLIENT_CA: without the " +
			"authorities that issue supplicant certificates there is nothing to " +
			"verify one against, and the handshake would admit anybody holding any " +
			"certificate")
	}

	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("loading the EAP-TLS server certificate: %w", err)
	}
	// Checked now rather than at the first association: an expired certificate
	// makes every supplicant refuse the server, and the error they show says
	// nothing useful.
	if leaf, perr := x509.ParseCertificate(cert.Certificate[0]); perr == nil {
		if time.Now().After(leaf.NotAfter) {
			return nil, fmt.Errorf("the EAP-TLS server certificate expired on %s",
				leaf.NotAfter.Format("2006-01-02"))
		}
	}

	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool2 := x509.NewCertPool()
	if !pool2.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s contains no certificates", caFile)
	}

	auth, err := httpapi.NewEAPCertAuthenticator(pool, orgID, os.Getenv("SIGNARI_EAP_IDENTITY_FROM"))
	if err != nil {
		return nil, fmt.Errorf("SIGNARI_EAP_IDENTITY_FROM: %w", err)
	}
	return &radius.EAPTLSConfig{
		Certificate: cert,
		ClientCAs:   pool2,
		Auth:        auth,
	}, nil
}

func policyGraph(path, out string) error {
	if path == "" {
		return fmt.Errorf("give -policy-file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	// Parsed, not just read: Parse runs the file's own tests, so a diagram is
	// only ever drawn for a file that would actually load. Drawing a broken
	// policy would put a picture of something that cannot deploy in front of
	// somebody reviewing it.
	f, err := policy.Parse(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}

	svg := f.SVG()
	if out == "" {
		fmt.Println(svg)
		return nil
	}
	if err := os.WriteFile(out, []byte(svg), 0o644); err != nil {
		return err
	}
	create, deny := 0, 0
	for _, r := range f.Policies {
		if r.Deny {
			deny++
		} else {
			create++
		}
	}
	fmt.Printf("wrote %s\n", out)
	fmt.Printf("  %d rule(s) -- %d restricting, %d denying\n", len(f.Policies), create, deny)
	fmt.Printf("  %d test(s), all passing (a file whose tests fail does not load)\n",
		len(f.Tests))
	return nil
}

// radiusSetClientEnabled revokes or restores a network device's access.
//
// This did not exist. The column did, so an operator could revoke a device by
// editing the database by hand -- and the running listener would carry on
// answering it anyway, because the client list was read once at startup. Two
// halves of the same gap: no way to say it, and no effect if you did.
func radiusSetClientEnabled(ctx context.Context, conn *pgx.Conn, orgID, name string,
	enabled bool) error {

	if name == "" {
		return fmt.Errorf("give -name, the device to change (see `signari radius list`)")
	}
	// A name is not unique at all, not even within an organisation (the table
	// keys on the network), and the update used to change every device of that
	// name in every tenant.
	id, org, err := oneInOrg(ctx, conn, "radius_clients", "name = $1", name, orgID, "RADIUS client")
	if err != nil {
		return err
	}
	if err := store.SetRADIUSClientEnabled(ctx, conn, org, id, enabled); err != nil {
		return err
	}

	if enabled {
		fmt.Printf("enabled %s\n", name)
	} else {
		fmt.Printf("disabled %s\n", name)
	}
	fmt.Print("  Running listeners pick this up within a minute; there is no need\n")
	fmt.Print("  to restart them.\n")
	if !enabled {
		// Said plainly, because it is the question somebody asks next and the
		// answer is not obvious from the command they just ran.
		fmt.Print("\n  This stops the device authenticating. It does NOT end sessions\n")
		fmt.Print("  already established through it -- RADIUS has no way to reach back\n")
		fmt.Print("  into a switch and close them.\n")
	}
	return nil
}

// auditCheckpoint declares a restart point in a chain that is already broken.
//
// It repairs nothing. See internal/audit/checkpoint.go for why that is the
// point rather than a limitation.
func auditCheckpoint(ctx context.Context, conn *pgx.Conn, orgID, by, reason string) error {
	orgID, err := resolveOrg(ctx, conn, orgID)
	if err != nil {
		return err
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	cp, err := audit.DeclareCheckpoint(ctx, tx, orgID, by, reason)
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}

	fmt.Printf("checkpoint declared at audit entry %d\n", cp.EntryID)
	fmt.Printf("  %d earlier entries are no longer asserted by an export\n",
		cp.SkippedEntries)
	fmt.Printf("  declared by : %s\n  reason      : %s\n", cp.DeclaredBy, cp.Reason)
	fmt.Print("\n  Nothing was repaired, moved or removed. Every export that crosses\n")
	fmt.Print("  this point will say so, and will carry that reason with it.\n")
	return nil
}

// racAdd registers a machine somebody may reach through the browser.
func racAdd(ctx context.Context, conn *pgx.Conn, orgID, slug, name, protocol,
	host string, port int, credentials store.RACCredentials, requireGroup, recording string) error {

	orgID, err := resolveOrg(ctx, conn, orgID)
	if err != nil {
		return err
	}
	switch {
	case slug == "":
		return fmt.Errorf("give -slug, the short name used in the URL")
	case host == "":
		return fmt.Errorf("give -host, the machine to connect to")
	}
	if name == "" {
		name = slug
	}

	root, err := rootKey()
	if err != nil {
		return err
	}
	_, err = store.AddRACConnection(ctx, conn, root, orgID, store.RACSpec{Slug: slug, Name: name,
		Protocol: protocol, Host: host, Port: port, RACCredentials: credentials,
		RequireGroup: requireGroup, RecordingPath: recording})
	switch {
	case errors.Is(err, store.ErrRACProtocol):
		return fmt.Errorf("-protocol must be rdp, vnc or ssh (got %q)", protocol)
	case errors.Is(err, store.ErrRACExists):
		return fmt.Errorf("a connection with slug %q already exists in that "+
			"organisation", slug)
	case err != nil:
		return err
	}

	fmt.Printf("registered %s (%s to %s)\n", name, protocol, host)
	fmt.Printf("  connect URL : <issuer>/rac/connect/%s\n", slug)
	if requireGroup == "" {
		// Said out loud. A machine nobody restricted is a machine everybody has,
		// and the default should not be discovered later.
		fmt.Print("\n  WARNING: no -group was given, so ANY signed-in user in this\n")
		fmt.Print("  organisation may reach this machine, subject only to the access\n")
		fmt.Print("  policy. Add one with -group unless that is what you meant.\n")
	} else {
		fmt.Printf("  restricted to group: %s\n", requireGroup)
	}
	if credentials.Password == "" && credentials.PrivateKey == "" {
		fmt.Print("\n  No password or key held: the viewer asks the person opening it.\n")
	}
	if recording == "" {
		fmt.Print("\n  No -recording-path: sessions are not recorded.\n")
	}
	fmt.Print("\n  Set SIGNARI_GUACD_ADDR for the listener to accept connections.\n")
	return nil
}

// racList shows the registered machines.
func racList(ctx context.Context, conn *pgx.Conn, format string) error {
	out, err := newOutput(format)
	if err != nil {
		return err
	}
	rows, err := conn.Query(ctx, `
		SELECT slug, display_name, protocol, hostname, port,
		       COALESCE(require_group, '(anyone)'),
		       recording_path IS NOT NULL, enabled, max_connections, max_duration_seconds
		FROM core.rac_connections ORDER BY display_name`)
	if err != nil {
		return err
	}
	defer rows.Close()

	if out.text() {
		fmt.Printf("%-14s %-22s %-6s %-28s %-14s %-9s %-8s %-8s %s\n",
			"SLUG", "NAME", "PROTO", "TARGET", "GROUP", "RECORDED", "ENABLED", "AT-ONCE", "LONGEST")
	}
	for rows.Next() {
		var slug, name, protocol, host, group string
		var port, maxConnections, maxDuration int
		var recorded, enabled bool
		if err := rows.Scan(&slug, &name, &protocol, &host, &port, &group,
			&recorded, &enabled, &maxConnections, &maxDuration); err != nil {
			return err
		}
		out.add(map[string]any{"slug": slug, "name": name, "protocol": protocol, "host": host, "port": port,
			"group": group, "recorded": recorded, "enabled": enabled, "max_connections": maxConnections,
			"max_duration_seconds": maxDuration})
		if out.text() {
			fmt.Printf("%-14s %-22s %-6s %-28s %-14s %-9t %-8t %-8d %s\n",
				slug, name, protocol, fmt.Sprintf("%s:%d", host, port), group,
				recorded, enabled, maxConnections, time.Duration(maxDuration)*time.Second)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return out.flush()
}

// brandCheck reports whether a palette is readable, without touching anything.
//
// Separate from `brand set` so colours can be tried against the standard before
// they are committed. The arithmetic is the same either way; what differs is
// that this one cannot break a running deployment.
func brandCheck(primary, onPrimary, background, text string) error {
	b := &brand.Brand{Primary: primary, OnPrimary: onPrimary,
		Background: background, Text: text}
	if err := b.Validate(); err != nil {
		return err
	}
	if primary == "" {
		return fmt.Errorf("give the four colours: -brand-primary, -brand-on-primary, " +
			"-brand-background and -brand-text")
	}
	for _, p := range []struct{ a, b, what string }{
		{text, background, "text on the background"},
		{onPrimary, primary, "button text on the button"},
	} {
		r, err := brand.Contrast(p.a, p.b)
		if err != nil {
			return err
		}
		fmt.Printf("  %-28s %5.2f:1  %s\n", p.what, r, verdictFor(r))
	}
	fmt.Println("\nreadable (WCAG 2.1 AA needs 4.5:1 for body text)")
	return nil
}

func verdictFor(r float64) string {
	switch {
	case r >= 7:
		return "comfortable (AAA)"
	case r >= 4.5:
		return "readable (AA)"
	default:
		return "TOO LOW"
	}
}

func brandSet(ctx context.Context, conn *pgx.Conn, issuer, orgID, name, logo, support,
	primary, onPrimary, background, text string) error {

	if issuer == "" && orgID == "" {
		return fmt.Errorf("give -org for one organisation, or -issuer, the issuer URL of the instance to brand")
	}
	b := &brand.Brand{ProductName: name, LogoURL: logo, SupportURL: support,
		Primary: primary, OnPrimary: onPrimary, Background: background, Text: text}
	if err := b.Validate(); err != nil {
		return err
	}

	// The writers the Admin API shares.
	if orgID != "" {
		if err := store.SaveOrgBrand(ctx, conn, orgID, b); err != nil {
			return err
		}
		fmt.Printf("branded organisation %s\n", orgID)
	} else {
		var instanceID string
		if err := conn.QueryRow(ctx,
			`SELECT id::text FROM core.instances WHERE issuer = $1`, issuer).Scan(&instanceID); err != nil {
			return fmt.Errorf("no instance is registered with issuer %q", issuer)
		}
		if err := store.SaveBrand(ctx, conn, instanceID, b); err != nil {
			return err
		}
		fmt.Printf("branded %s\n", issuer)
	}
	if primary != "" {
		r, _ := brand.Contrast(text, background)
		fmt.Printf("  text contrast %.1f:1 (%s)\n", r, verdictFor(r))
	}
	fmt.Println("  takes effect on the next page render; no restart needed")
	return nil
}

func brandShow(ctx context.Context, conn *pgx.Conn, issuer, orgID string) error {
	if issuer == "" && orgID == "" {
		return fmt.Errorf("give -org for one organisation, or -issuer, the issuer URL of the instance")
	}
	var b *brand.Brand
	var err error
	who, otherwise := issuer, "pages use the default appearance"
	if orgID != "" {
		who, otherwise = "organisation "+orgID, "its pages wear its instance's appearance"
		b, err = store.OrgBrandOf(ctx, conn, orgID)
	} else {
		var instanceID string
		err = conn.QueryRow(ctx, `SELECT id::text FROM core.instances WHERE issuer = $1`, issuer).Scan(&instanceID)
		if err == nil {
			b, err = store.BrandOf(ctx, conn, instanceID)
		}
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if b == nil {
		fmt.Printf("%s has no brand set; %s\n", who, otherwise)
		return nil
	}
	show := func(label, v string) {
		if v != "" {
			fmt.Printf("  %-14s %s\n", label, v)
		}
	}
	fmt.Printf("%s\n", who)
	show("name", b.ProductName)
	show("logo", b.LogoURL)
	show("support", b.SupportURL)
	show("primary", b.Primary)
	show("on-primary", b.OnPrimary)
	show("background", b.Background)
	show("text", b.Text)
	return nil
}

func brandRemove(ctx context.Context, conn *pgx.Conn, issuer, orgID string) error {
	if issuer == "" && orgID == "" {
		return fmt.Errorf("give -org for one organisation, or -issuer, the issuer URL of the instance")
	}
	var removed bool
	var err error
	who := issuer
	if orgID != "" {
		who = "organisation " + orgID
		removed, err = store.RemoveOrgBrand(ctx, conn, orgID)
	} else {
		var instanceID string
		if err := conn.QueryRow(ctx,
			`SELECT id::text FROM core.instances WHERE issuer = $1`, issuer).Scan(&instanceID); err != nil {
			return fmt.Errorf("no instance is registered with issuer %q", issuer)
		}
		removed, err = store.RemoveBrand(ctx, conn, instanceID)
	}
	if err != nil {
		return err
	}
	if !removed {
		fmt.Printf("%s had no brand set\n", who)
		return nil
	}
	fmt.Printf("removed the brand of %s; takes effect on the next page render\n", who)
	return nil
}

func messageSet(ctx context.Context, conn *pgx.Conn, orgID, locale, key, text string) error {
	if orgID == "" || locale == "" || key == "" || text == "" {
		return fmt.Errorf("give -org, -locale, -message-key and -message-text")
	}
	// The writer the Admin API shares.
	if err := store.SetOrgMessage(ctx, conn, orgID, store.OrgMessage{Locale: locale, Key: key, Body: text}); err != nil {
		return err
	}
	fmt.Printf("reworded %s in %s; takes effect on the next page render\n", key, locale)
	return nil
}

func messageList(ctx context.Context, conn *pgx.Conn, orgID string) error {
	if orgID == "" {
		return fmt.Errorf("give -org")
	}
	got, err := store.OrgMessages(ctx, conn, orgID)
	if err != nil {
		return err
	}
	if len(got) == 0 {
		fmt.Println("the organisation says what the catalogue says")
		return nil
	}
	for _, m := range got {
		fmt.Printf("%-8s %-32s %s\n", m.Locale, m.Key, m.Body)
	}
	return nil
}

func messageRemove(ctx context.Context, conn *pgx.Conn, orgID, locale, key string) error {
	if orgID == "" || locale == "" || key == "" {
		return fmt.Errorf("give -org, -locale and -message-key")
	}
	removed, err := store.RemoveOrgMessage(ctx, conn, orgID, locale, key)
	if err != nil {
		return err
	}
	if !removed {
		fmt.Printf("%s in %s was not reworded\n", key, locale)
		return nil
	}
	fmt.Printf("%s in %s says what the catalogue says again\n", key, locale)
	return nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	if out == nil {
		return []string{}
	}
	return out
}

// parseArtifactResolution reads `-artifact-resolution 1=https://sp/ars,2=...`: the
// index an artifact names and the address resolving it. The store checks the rest.
func parseArtifactResolution(s string) ([]saml.IndexedEndpoint, error) {
	var out []saml.IndexedEndpoint
	for _, part := range splitList(s) {
		index, url, ok := strings.Cut(part, "=")
		n, err := strconv.Atoi(strings.TrimSpace(index))
		if !ok || err != nil {
			return nil, fmt.Errorf("-artifact-resolution takes index=URL, as 1=https://sp.example.com/ars, not %q", part)
		}
		out = append(out, saml.IndexedEndpoint{Index: n, URL: strings.TrimSpace(url)})
	}
	return out, nil
}

// inviteCreate mints one invitation and prints the link ONCE, or, with send,
// has the engine mail it to the bound address and prints nothing to pass on.
func inviteCreate(ctx context.Context, conn *pgx.Conn, orgID, email, groups string,
	ttl time.Duration, issuer string, send bool) error {

	if orgID == "" {
		return fmt.Errorf("give -org, the organisation the new account joins")
	}
	if send && strings.TrimSpace(email) == "" {
		return fmt.Errorf("-send needs -email: an unbound link goes to whoever is handed it, " +
			"so there is nobody to mail it to")
	}
	if ttl <= 0 || ttl > store.MaxInvitationTTL {
		return fmt.Errorf("-expires must be between a moment and 90 days; an "+
			"invitation that outlives the reason it was sent is a standing way in "+
			"(got %s)", ttl)
	}
	wanted := splitList(groups)
	// Checked now rather than at signup. A group named here that does not exist
	// produces an account with fewer permissions than intended, and nobody finds
	// out until the person cannot reach something.
	for _, g := range wanted {
		var exists bool
		if err := conn.QueryRow(ctx,
			`SELECT true FROM core.groups WHERE org_id = $1::uuid AND name = $2`,
			orgID, g).Scan(&exists); err != nil {
			return fmt.Errorf("no group named %q in that organisation. Create it "+
				"first with `signari group create`, or the invitation would produce "+
				"an account without it and nobody would notice", g)
		}
	}

	// The same writer as the Admin API's (store.NewInvitation), so the two
	// cannot come to disagree about what an invitation is.
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	id, token, _, err := store.NewInvitation(ctx, tx, store.InvitationSpec{
		OrgID: orgID, Email: email, Groups: wanted, TTL: ttl, Send: send,
	})
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if send {
		fmt.Printf("invitation %s\n  mailed to %s by the engine's outbox; expires in %s\n", id,
			strings.ToLower(strings.TrimSpace(email)), ttl)
		if len(wanted) > 0 {
			fmt.Printf("  joins: %s\n", strings.Join(wanted, ", "))
		}
		return nil
	}

	base := issuer
	if base == "" {
		base = os.Getenv("SIGNARI_ISSUER")
	}
	if base == "" {
		base = "https://<your issuer>"
	}
	fmt.Printf("invitation %s\n", id)
	fmt.Printf("  %s/signup?invite=%s\n", strings.TrimRight(base, "/"), token)
	if email != "" {
		fmt.Printf("  only %s may accept it\n", email)
	} else {
		fmt.Println("  anyone holding the link may accept it -- pass -email to bind it")
	}
	if len(wanted) > 0 {
		fmt.Printf("  joins: %s\n", strings.Join(wanted, ", "))
	}
	fmt.Printf("  expires in %s\n", ttl)
	fmt.Println("\nThe link is shown once. It is stored hashed, so it cannot be printed again.")
	return nil
}

func inviteList(ctx context.Context, conn *pgx.Conn, orgID, format string) error {
	out, err := newOutput(format)
	if err != nil {
		return err
	}
	if orgID == "" {
		return fmt.Errorf("give -org")
	}
	rows, err := conn.Query(ctx, `
		SELECT id::text, COALESCE(email,''), grant_groups, expires_at,
		       used_at IS NOT NULL, revoked_at IS NOT NULL, expires_at < now()
		  FROM core.invitations WHERE org_id = $1::uuid
		 ORDER BY created_at DESC LIMIT 50`, orgID)
	if err != nil {
		return err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var id, email string
		var groups []string
		var expires time.Time
		var used, revoked, expired bool
		if err := rows.Scan(&id, &email, &groups, &expires, &used, &revoked, &expired); err != nil {
			return err
		}
		state := "open"
		switch {
		case used:
			state = "used"
		case revoked:
			state = "revoked"
		case expired:
			state = "expired"
		}
		who := email
		if who == "" {
			who = "(anyone with the link)"
		}
		n++
		out.add(map[string]any{"id": id, "state": state, "email": email, "groups": nonNilList(groups),
			"expires_at": expires.UTC()})
		if out.text() {
			// The id, so an open one can be revoked by name (`invite revoke`).
			fmt.Printf("  %s  %-8s %-34s %s\n", id, state, who, strings.Join(groups, ","))
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if n == 0 && out.text() {
		fmt.Println("  no invitations")
	}
	return out.flush()
}

// nonNilList is a list for -o json, empty rather than null for none.
func nonNilList(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

// signupEnable turns on open self-signup for an organisation. verify is
// whether a new account proves its address before its first sign-in (0177);
// approval, whether it waits for an administrator to activate it (0186).
func signupEnable(ctx context.Context, conn *pgx.Conn, orgID, domains, groups string, verify, approval bool) error {
	if orgID == "" {
		return fmt.Errorf("give -org")
	}
	d := splitList(domains)
	if len(d) == 0 {
		return fmt.Errorf("give -domains. Open signup with no domain restriction " +
			"lets anyone on the internet create an account in this organisation, and " +
			"that is not something to enable by leaving a flag off. Pass " +
			"-domains '*' if it is genuinely what you want")
	}
	if len(d) == 1 && d[0] == "*" {
		d = []string{}
	}
	if err := store.SetSignupRule(ctx, conn, store.SignupRule{OrgID: orgID, AllowedDomains: d,
		DefaultGroups: splitList(groups), RequireVerify: verify, RequireApproval: approval}); err != nil {
		return err
	}
	if len(d) == 0 {
		fmt.Println("self-signup enabled for ANY email address")
	} else {
		fmt.Printf("self-signup enabled for: %s\n", strings.Join(d, ", "))
	}
	if g := splitList(groups); len(g) > 0 {
		fmt.Printf("  new accounts join: %s\n", strings.Join(g, ", "))
	}
	printSignupVerify(verify)
	printSignupApproval(approval)
	return nil
}

// printSignupApproval says whether a new account waits for an administrator.
func printSignupApproval(approval bool) {
	if approval {
		fmt.Println("  a new account waits, pending, until an administrator approves it with " +
			"`signari user approve` or the Admin API")
	}
}

// printSignupVerify says what the rule asks of a new account's address.
func printSignupVerify(verify bool) {
	if verify {
		fmt.Println("  a new account proves its address with a code before its first sign-in")
		return
	}
	fmt.Println("  a new account signs in on an address nobody has proved, and its tokens say " +
		"email_verified: false; a domain in the rule is then only what people typed")
}

func signupDisable(ctx context.Context, conn *pgx.Conn, orgID string) error {
	if orgID == "" {
		return fmt.Errorf("give -org")
	}
	was, err := store.RemoveSignupRule(ctx, conn, orgID)
	if err != nil {
		return err
	}
	if !was {
		fmt.Println("self-signup was already off")
		return nil
	}
	fmt.Println("self-signup disabled; only invitations create accounts now")
	return nil
}

func signupShow(ctx context.Context, conn *pgx.Conn, orgID string) error {
	if orgID == "" {
		return fmt.Errorf("give -org")
	}
	var domains, groups []string
	var verify, approval bool
	err := conn.QueryRow(ctx, `
		SELECT allowed_domains, default_groups, require_verified_email, require_approval
		  FROM core.signup_rules WHERE org_id = $1::uuid`, orgID).
		Scan(&domains, &groups, &verify, &approval)
	if err != nil {
		fmt.Println("self-signup is off; accounts are created by invitation or by an administrator")
		return nil
	}
	if len(domains) == 0 {
		fmt.Println("self-signup: ANY email address")
	} else {
		fmt.Printf("self-signup: %s\n", strings.Join(domains, ", "))
	}
	if len(groups) > 0 {
		fmt.Printf("  new accounts join: %s\n", strings.Join(groups, ", "))
	}
	printSignupVerify(verify)
	printSignupApproval(approval)
	return nil
}

// outpostError says a refused outpost write in the command's own terms: a
// search group on an outpost that never searches, or naming no group in the
// organisation, which would read as granted while matching nobody.
func outpostError(err error, name, kind, group string) error {
	switch {
	case errors.Is(err, store.ErrOutpostKind):
		return fmt.Errorf("give -kind-outpost: ldap, radius, proxy, desktop or pdp. The token is "+
			"bound to one protocol, so a leaked token costs that protocol rather "+
			"than all of them (got %q)", kind)
	case errors.Is(err, store.ErrSearchGroupNotLDAP):
		return fmt.Errorf("-search-group: %w", err)
	case errors.Is(err, store.ErrSearchGroupUnknown):
		return fmt.Errorf("no group named %q in that organisation; create it with "+
			"`signari group create` first", group)
	case errors.Is(err, store.ErrOutpostExists):
		return fmt.Errorf("an outpost called %q already exists in that organisation", name)
	case errors.Is(err, store.ErrOutpostUnknown):
		return fmt.Errorf("no outpost called %q in that organisation; `signari outpost list` shows them", name)
	}
	return err
}

// outpostCreate issues a token for a remote protocol server.
func outpostCreate(ctx context.Context, conn *pgx.Conn, orgID, name, kind, searchGroup string) error {
	switch {
	case orgID == "":
		return fmt.Errorf("give -org")
	case name == "":
		return fmt.Errorf("give -name, something that identifies where this outpost runs")
	}
	_, token, err := store.CreateOutpost(ctx, conn, orgID, name, kind, searchGroup)
	if err != nil {
		return outpostError(err, name, kind, searchGroup)
	}

	fmt.Printf("outpost %s (%s)\n\n", name, kind)
	fmt.Printf("  SIGNARI_OUTPOST_TOKEN=%s\n\n", token)
	switch kind {
	case "ldap", "radius":
		fmt.Println("Run it where the protocol is needed, with NO database credentials:")
		fmt.Printf("  signari outpost run -core https://<this engine> \\\n")
		fmt.Printf("    -outpost-token $SIGNARI_OUTPOST_TOKEN -kind-outpost %s \\\n", kind)
		if kind == "ldap" {
			fmt.Printf("    -tls-cert ldap.pem -tls-key ldap-key.pem -ldap-base-dn dc=example,dc=com\n")
		} else {
			fmt.Printf("    -radius-clients devices.conf\n")
		}
	case "desktop":
		fmt.Println("Give it to the credential provider or PAM module; there is nothing to run.")
	case "pdp":
		fmt.Println("Give it to the application that asks the evaluation API; there is nothing to run.")
	default:
		fmt.Println("There is nothing to run: a reverse proxy asks /proxy/verify itself.")
	}
	fmt.Println("\nThe token is shown once. It is stored hashed.")
	fmt.Println("It does this outpost's one job and nothing else: it cannot change anything,")
	fmt.Println("mint a session, or be used for a different protocol.")
	return nil
}

func outpostList(ctx context.Context, conn *pgx.Conn, orgID, format string) error {
	out, err := newOutput(format)
	if err != nil {
		return err
	}
	if orgID == "" {
		return fmt.Errorf("give -org")
	}
	outposts, err := store.Outposts(ctx, conn, orgID)
	if err != nil {
		return err
	}
	now := time.Now()
	for _, o := range outposts {
		state := "enabled"
		switch {
		case !o.Enabled:
			state = "DISABLED"
		case o.Stale(now):
			state = "STALE"
		}
		last := "never called"
		if o.LastSeenAt != nil {
			last = fmt.Sprintf("last seen %s ago from %s", now.Sub(*o.LastSeenAt).Round(time.Second), o.LastSeenIP)
		}
		if o.Version != "" {
			last += ", running " + o.Version
		}
		search := ""
		if o.Kind == "ldap" {
			search = "search: own entry only"
			if o.SearchGroup != "" {
				search = "search: members of " + o.SearchGroup
			}
		}
		out.add(map[string]any{"name": o.Name, "kind": o.Kind, "enabled": o.Enabled, "search_group": o.SearchGroup,
			"last_seen_at": utcPtr(o.LastSeenAt), "last_seen_ip": o.LastSeenIP, "version": o.Version,
			"stale": o.Stale(now)})
		if out.text() {
			fmt.Printf("  %-20s %-7s %-9s %-36s %s\n", o.Name, o.Kind, state, search, last)
		}
	}
	if len(outposts) == 0 && out.text() {
		fmt.Println("  no outposts registered")
	}
	return out.flush()
}

// outpostSetSearchGroup sets or clears whose members may search the whole
// directory through an LDAP outpost. Takes effect on the next request, since
// the core reads it per call; the outpost reads it at start, so restart it too.
func outpostSetSearchGroup(ctx context.Context, conn *pgx.Conn, orgID, name, group string) error {
	if orgID == "" || name == "" {
		return fmt.Errorf("give -org and -name")
	}
	if err := store.SetOutpostSearchGroup(ctx, conn, orgID, name, group); err != nil {
		return outpostError(err, name, "", group)
	}
	if group == "" {
		fmt.Printf("outpost %s: each person sees only their own entry\n", name)
	} else {
		fmt.Printf("outpost %s: members of %s may search the whole directory\n", name, group)
	}
	fmt.Println("The core applies this from its next request. Restart the outpost so it")
	fmt.Println("decides with the same value.")
	return nil
}

// outpostRun serves a protocol against a remote core.
//
// No database handle exists in this process. That is the entire point: the
// machine running this can sit in a DMZ, a branch office or an airgapped
// segment, and a compromise of it does not yield the directory.
func outpostRun(core, token, kind, addr, baseDN, tlsCert, tlsKey string, ldapInsecure bool, radiusClients string) error {
	if kind == "" {
		return fmt.Errorf("give -kind-outpost: ldap or radius")
	}
	if token == "" {
		token = os.Getenv("SIGNARI_OUTPOST_TOKEN")
	}
	client, err := outpost.New(core, token, 10*time.Second)
	if err != nil {
		return err
	}
	client.Identify(version)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// Checked BEFORE a listener opens. An outpost that starts anyway and finds
	// out its token is wrong when the first person tries to log in has turned a
	// configuration error into an outage, and the one who discovers it is a user.
	if err := client.Check(ctx); err != nil {
		return err
	}
	if client.Kind() != kind {
		return fmt.Errorf("this token was issued for a %s outpost, and it is bound to that protocol: "+
			"`signari outpost create` issues one for %s", client.Kind(), kind)
	}
	log, err := logging.New(os.Stderr, os.Getenv)
	if err != nil {
		return err
	}
	log.Info("outpost registered with the core", "name", client.Name(), "kind", kind,
		"core", core)
	// Named and not refused: a core and its outposts are not upgraded in one
	// moment, and this much difference is what a rolling upgrade looks like.
	if theirs := client.CoreVersion(); theirs != "" && version != "" && theirs != version {
		log.Warn("this outpost and its core are different releases", "outpost", version, "core", theirs)
	}
	go client.Heartbeat(ctx, store.OutpostHeartbeat, log)

	switch kind {
	case "ldap":
		if baseDN == "" {
			return fmt.Errorf("give -ldap-base-dn: every bind DN sits under it and " +
				"there is no safe default")
		}
		if addr == ":8080" {
			addr = ":636"
			if ldapInsecure {
				addr = ":389"
			}
		}
		// The search group is the registration's, which the core enforces
		// whatever this process believes. An environment value that says
		// otherwise is named rather than obeyed.
		if env := os.Getenv("SIGNARI_LDAP_SEARCH_GROUP"); env != "" && env != client.SearchGroup() {
			log.Warn("SIGNARI_LDAP_SEARCH_GROUP is ignored on an outpost: the core enforces the "+
				"search group recorded on its registration; set it with `signari outpost search-group`",
				"environment", env, "registration", client.SearchGroup())
		}
		srv := ldapd.New(ldapd.Config{
			BaseDN:       baseDN,
			UserAttr:     envOr("SIGNARI_LDAP_USER_ATTR", "uid"),
			MaxResults:   500,
			ReadTimeout:  30 * time.Second,
			SearchGroup:  client.SearchGroup(),
			POSIX:        os.Getenv("SIGNARI_LDAP_POSIX") == "1",
			HomeTemplate: envOr("SIGNARI_LDAP_POSIX_HOME", "/home/{username}"),
			LoginShell:   envOr("SIGNARI_LDAP_POSIX_SHELL", "/bin/bash"),
		}, client, log)
		ln, err := outpost.ListenLDAP(addr, tlsCert, tlsKey, ldapInsecure)
		if err != nil {
			return err
		}
		if ldapInsecure {
			log.Warn("LDAP outpost is listening WITHOUT TLS, as -ldap-insecure asked: "+
				"every bind sends a password in the clear", "addr", addr)
		}
		log.Info("LDAP outpost listening", "addr", addr, "base_dn", baseDN, "tls", !ldapInsecure)
		return srv.Serve(ctx, ln)
	case "radius":
		return outpostRunRADIUS(ctx, client, addr, radiusClients, log)
	case "desktop":
		return fmt.Errorf("nothing runs a desktop outpost: its token is given to the credential provider or " +
			"PAM module, which asks POST /outpost/desktop itself; see docs/desktop-login.md")
	case "pdp":
		return fmt.Errorf("nothing runs a decision outpost: its token is given to the application that asks " +
			"the evaluation API; see docs/authorization.md")
	default:
		return fmt.Errorf("nothing runs a %s outpost: a reverse proxy anywhere can already ask /proxy/verify, "+
			"which is an HTTP endpoint; see docs/outposts.md", kind)
	}
}

// outpostRunRADIUS answers Access-Requests for the devices in a local file, asking
// the core about each password.
func outpostRunRADIUS(ctx context.Context, client *outpost.Client, addr, clientsFile string, log *slog.Logger) error {
	if clientsFile == "" {
		return fmt.Errorf("give -radius-clients: a file of `name network secret` lines, one for each " +
			"device. A device's secret is not carried by the outpost token; see docs/outposts.md")
	}
	devices, err := outpost.ReadRADIUSClients(clientsFile)
	if err != nil {
		return err
	}
	srv, err := radius.New(radius.Config{Clients: devices}, outpost.RADIUS{Client: client}, log)
	if err != nil {
		return err
	}
	if addr == ":8080" {
		addr = ":1812"
	}
	conn, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	log.Info("RADIUS outpost listening", "addr", addr, "devices", len(devices))
	return srv.Serve(ctx, conn)
}

// clientSetHybrid permits response_type "code id_token" for one client.
func clientSetHybrid(ctx context.Context, conn *pgx.Conn, clientID, reviewBy string) error {
	if clientID == "" {
		return fmt.Errorf("give -client-id")
	}
	if reviewBy == "" {
		return fmt.Errorf("give -review-by, a date when this should be revisited. " +
			"Hybrid exists here for applications being migrated in; an exemption " +
			"with no date on it is a permanent one that nobody decided to make")
	}
	// response_types is updated alongside the flag rather than left to disagree
	// with it, by store.SetClientHybrid, which the Admin API shares.
	if err := store.SetClientHybrid(ctx, conn, clientID, true, reviewBy); err != nil {
		if errors.Is(err, store.ErrClientNotFound) {
			return fmt.Errorf("no client %q", clientID)
		}
		return err
	}
	fmt.Printf("%s may now use response_type \"code id_token\"\n", clientID)
	fmt.Printf("  review by %s\n", reviewBy)
	fmt.Println("  the access token still never crosses the front channel")
	return nil
}

// logoutTest checks a relying party's back-channel logout endpoint.
func logoutTest(ctx context.Context, conn *pgx.Conn, rpURL, clientID, issuer,
	subject, sid string) error {

	if issuer == "" {
		issuer = os.Getenv("SIGNARI_ISSUER")
	}
	if issuer == "" {
		return fmt.Errorf("give -issuer, so the tokens carry the issuer the relying " +
			"party expects")
	}

	_, set, _, err := loadInstanceKeys(ctx, conn)
	if err != nil {
		return err
	}
	// RS256 first: a logout endpoint is exactly the kind of lightly-maintained
	// code path most likely to support only RS256, and testing with a key it
	// cannot verify would report a failure that is ours.
	key, err := set.Active(keys.RS256)
	if err != nil {
		if key, err = set.Active(keys.ES256); err != nil {
			return fmt.Errorf("no active signing key: %w", err)
		}
	}

	results, err := logouttest.Run(ctx, logouttest.Config{
		Endpoint: rpURL, ClientID: clientID, Issuer: issuer,
		Subject: subject, SID: sid,
	}, key)
	if err != nil {
		return err
	}

	fmt.Printf("back-channel logout: %s\n\n", rpURL)
	passed, failed := 0, 0
	for _, r := range results {
		mark := "ok  "
		switch {
		case r.Err != "":
			mark = "??  "
		case r.Passed:
			passed++
		default:
			mark = "FAIL"
			failed++
		}
		detail := fmt.Sprintf("HTTP %d", r.Status)
		if r.Err != "" {
			detail = r.Err
		}
		fmt.Printf("  [%s] %-34s %s\n", mark, r.Name, detail)
		if mark == "FAIL" {
			want := "refuse it"
			if r.WantAccepted {
				want = "accept it"
			}
			fmt.Printf("         expected the endpoint to %s. %s\n", want, r.Why)
		}
	}

	fmt.Printf("\n  %d passed, %d failed\n", passed, failed)
	fmt.Println("\nThis proves the endpoint accepted or refused each token.")
	fmt.Println("It CANNOT prove the session was actually destroyed -- a relying party")
	fmt.Println("that validates correctly and then forgets to delete the session still")
	fmt.Println("passes every check here.")
	if failed > 0 {
		return fmt.Errorf("%d conformance check(s) failed", failed)
	}
	return nil
}

// idpAppleSecret mints Apple's client secret and stores it.
//
// Apple is the only provider whose client secret is a JWT this side signs, and
// it expires within six months. Running this again before then is the whole
// maintenance story; the alternative everyone else lives with is a calendar
// reminder that outlives whoever set it.
func idpAppleSecret(ctx context.Context, conn *pgx.Conn, slug, team, keyID, keyFile string) error {
	if slug == "" {
		return fmt.Errorf("give -slug, the provider to update")
	}
	var clientID, kind string
	if err := conn.QueryRow(ctx,
		`SELECT client_id, kind FROM core.identity_providers WHERE slug = $1`,
		slug).Scan(&clientID, &kind); err != nil {
		return fmt.Errorf("no identity provider with slug %q", slug)
	}
	if kind != string(federation.KindApple) {
		return fmt.Errorf("%q is a %s provider; only Apple uses a signed client secret",
			slug, kind)
	}
	if keyFile == "" {
		return fmt.Errorf("give -apple-key, the path to the .p8 file downloaded from " +
			"the developer portal")
	}
	pemBytes, err := os.ReadFile(keyFile)
	if err != nil {
		return fmt.Errorf("reading the .p8 key: %w", err)
	}

	// Sealed like every other provider secret: the loader opens this column with
	// the root key, so a secret written in clear left the provider unable to load,
	// and a database backup would have held it readable.
	root, err := rootKey()
	if err != nil {
		return fmt.Errorf("sealing the Apple client secret needs the root key: %w", err)
	}
	secret, expiry, err := federation.MintAppleSecret(federation.AppleSecretInput{
		TeamID:        team,
		ClientID:      clientID,
		KeyID:         keyID,
		PrivateKeyPEM: string(pemBytes),
	}, time.Now())
	if err != nil {
		return err
	}
	sealed, err := root.Seal([]byte(secret), "idp_client_secret")
	if err != nil {
		return fmt.Errorf("sealing the Apple client secret: %w", err)
	}
	if _, err := conn.Exec(ctx,
		`UPDATE core.identity_providers SET client_secret = $2, updated_at = now()
		  WHERE slug = $1`, slug, sealed); err != nil {
		return err
	}

	fmt.Printf("minted Apple client secret for %s\n", slug)
	fmt.Printf("  services id : %s\n", clientID)
	fmt.Printf("  expires     : %s (in %d days)\n",
		expiry.Format("2006-01-02"), int(time.Until(expiry).Hours()/24))
	fmt.Println("\nApple caps this at six months. Run this again before it expires;")
	fmt.Println("an expired secret fails as invalid_client, which reads like the")
	fmt.Println("credentials are wrong rather than out of date.")
	return nil
}

// kindNamesForHelp keeps the flag's help text in step with the presets.
func kindNamesForHelp() []string {
	ks := federation.Kinds()
	out := make([]string, 0, len(ks))
	for _, k := range ks {
		out = append(out, string(k))
	}
	return out
}

// provisionAdd registers a Google Workspace or Entra provisioning target.
//
// These are the connectors the comparable product charges for. The
// reconciliation above them is the same one SCIM targets use, which is why
// adding them was a day rather than a quarter.
func provisionAdd(ctx context.Context, conn *pgx.Conn, orgID, slug, name, kind,
	credsFile, impersonate, domain, onDeactivate string, dryRun, recreateMissing bool) error {

	switch {
	case orgID == "":
		return fmt.Errorf("give -org")
	case slug == "":
		return fmt.Errorf("give -slug")
	case credsFile == "":
		return fmt.Errorf("give -credentials, the service account JSON (Google) or " +
			"client credentials (Entra)")
	}
	switch kind {
	case "google":
		if impersonate == "" {
			return fmt.Errorf("give -impersonate: a Google service account with " +
				"domain-wide delegation does nothing without an administrator to act as")
		}
		if domain == "" {
			return fmt.Errorf("give -target-domain, so new accounts are created " +
				"somewhere rather than nowhere")
		}
	case "entra":
	default:
		return fmt.Errorf("give -kind-outpost google or entra (got %q). For a SCIM "+
			"server use `signari scim add`", kind)
	}

	raw, err := os.ReadFile(credsFile)
	if err != nil {
		return fmt.Errorf("reading the credentials: %w", err)
	}
	// Parsed now rather than at first sync (provision.TargetSpec.Validate),
	// so a wrong file is a message here instead of a cron job failing
	// quietly at 3am.
	spec := provision.TargetSpec{Kind: kind, Slug: slug, Name: name, Credentials: raw, Impersonate: impersonate,
		Domain: domain, OnDeactivate: onDeactivate, DryRun: dryRun, RecreateMissing: recreateMissing}
	if err := spec.Validate(); err != nil {
		return err
	}
	onDeactivate = spec.OnDeactivate
	root, err := rootKey()
	if err != nil {
		return err
	}
	if err := provision.AddTarget(ctx, conn, root, orgID, spec); err != nil {
		if errors.Is(err, provision.ErrTargetExists) {
			return fmt.Errorf("a target called %q already exists", slug)
		}
		return err
	}

	fmt.Printf("provisioning target %s (%s)\n", slug, kind)
	if impersonate != "" {
		fmt.Printf("  acting as   %s\n", impersonate)
	}
	if domain != "" {
		fmt.Printf("  domain      %s\n", domain)
	}
	fmt.Printf("  on leave    %s\n", onDeactivate)
	fmt.Println("\nRun `signari scim sync` to see what it would change.")
	fmt.Println("It is a DRY RUN until you pass -apply.")
	return nil
}

// kerberosCheck proves a keytab before a user meets it.
//
// Kerberos fails in ways the error never explains. A wrong service principal, a
// keytab exported at the wrong key version, a clock forty seconds out, an
// encryption type the KDC has disabled -- every one of them reaches the user as
// the browser quietly falling back to a password prompt, and reaches the
// operator as nothing at all.
//
// This is worth more than the authentication it checks.
func kerberosCheck(keytabPath, realm, spn string) error {
	if keytabPath == "" {
		return fmt.Errorf("give -keytab, the service keytab exported from the KDC")
	}
	cfg := kerberos.Config{KeytabPath: keytabPath, Realm: realm, ServicePrincipal: spn}

	kt, err := cfg.Keytab()
	if err != nil {
		return err
	}
	entries := kerberos.Entries(kt)

	fmt.Printf("keytab %s\n", keytabPath)
	fmt.Printf("  %d principal(s)\n\n", len(entries))

	problems := 0
	strong := false
	for _, e := range entries {
		mark := " "
		if kerberos.Weak(e.EncType) {
			mark = "!"
			problems++
		} else {
			strong = true
		}
		fmt.Printf("  %s %-44s kvno %-4d %s\n", mark, e.Principal, e.KVNO,
			kerberos.EncTypeName(e.EncType))
	}

	fmt.Println()
	// Realm registration normalises -realm to upper case. Service principal
	// components and an explicit @REALM on the service name remain exact.
	if !kerberos.MatchesKeytab(kt, spn, strings.ToUpper(realm)) {
		switch {
		case spn == "":
			fmt.Printf("  PROBLEM: no entry in realm %s.\n", strings.ToUpper(realm))
		case realm == "":
			fmt.Printf("  PROBLEM: no entry for %s.\n", spn)
		default:
			fmt.Printf("  PROBLEM: no entry for %s in realm %s.\n", spn, strings.ToUpper(realm))
		}
		fmt.Println("    The browser asks the KDC for a ticket to THIS name. A keytab")
		fmt.Println("    without it authenticates nobody, and the browser falls back to")
		fmt.Println("    a password prompt without saying why.")
		problems++
	}
	if !strong {
		fmt.Println("  PROBLEM: every entry uses an encryption type current KDCs disable.")
		fmt.Println("    Re-export with AES: ktpass ... /crypto AES256-SHA1, or")
		fmt.Println("    ipa-getkeytab without -e rc4-hmac.")
		problems++
	}
	if realm != "" && realm != strings.ToUpper(realm) {
		fmt.Printf("  NOTE: realms are upper case by convention; %q is unusual and\n", realm)
		fmt.Println("    a mismatched case is a common cause of tickets being refused.")
	}

	// The clock. Kerberos refuses a ticket more than five minutes out, and the
	// symptom is indistinguishable from a wrong password.
	fmt.Println()
	fmt.Println("  Clock skew is the other common cause and cannot be checked from here:")
	fmt.Println("    compare `date -u` on this host against the KDC. More than five")
	fmt.Println("    minutes apart and every ticket is refused as though the credentials")
	fmt.Println("    were wrong.")

	if problems > 0 {
		return fmt.Errorf("%d problem(s) would stop SPNEGO working", problems)
	}
	fmt.Println("\n  This keytab looks usable.")
	return nil
}

// configPlan diffs a configuration file against the deployment, and optionally
// applies it.
//
// Plan and apply share this function because they must share the diff. Two code
// paths mean the plan can describe something the apply does not do, which is
// the one failure a plan exists to prevent.
func configPlan(ctx context.Context, conn *pgx.Conn, orgID, path string,
	prune, doApply bool) error {

	if path == "" {
		return fmt.Errorf("give -f, the configuration file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	f, err := config.Parse(raw)
	if err != nil {
		return err
	}
	if orgID == "" {
		orgID = f.Org
	}
	// Resolve local files before holding a database lock.
	if err := f.ResolveSecrets(localSecret(path)); err != nil {
		return err
	}
	root, err := rootKeyIfGiven()
	if err != nil {
		return err
	}
	// A preview reads one snapshot. Apply recomputes the plan after
	// serialising with other configuration writers, as the API does.
	var opts pgx.TxOptions
	if !doApply {
		opts = pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	}
	tx, err := conn.BeginTx(ctx, opts)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if doApply {
		if err := store.LockConfigVersion(ctx, tx); err != nil {
			return err
		}
	}
	if orgID == "" {
		// The only organisation there is, as `user create` and `client create` take
		// it: a first run's file, applied before anybody knows the id bootstrap gave
		// it. Unlike them, none is made when there is none, since a plan writes
		// nothing.
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*), COALESCE(min(id::text), '') FROM core.organizations`).
			Scan(&n, &orgID); err != nil {
			return err
		}
		if n != 1 {
			return fmt.Errorf("give -org, or set `org:` in the file: this database holds %d organisations", n)
		}
	}
	plan, err := config.BuildPlanWith(ctx, tx, orgID, f, prune, config.Options{Root: root})
	if err != nil {
		return err
	}

	fmt.Printf("%s\n\n%s", path, plan.String())
	create, update, del := plan.Counts()
	fmt.Printf("\n  %d to create, %d to update, %d to delete\n", create, update, del)

	if d := plan.Destructive(); len(d) > 0 {
		fmt.Println("\n  These REMOVE things:")
		for _, c := range d {
			fmt.Printf("    - %s %s — %s\n", c.Kind, c.Name, c.Detail)
		}
	}

	if !doApply {
		if plan.Empty() {
			return nil
		}
		fmt.Println("\nNothing was changed. Run `signari apply` to make it so.")
		if !prune {
			fmt.Println("Anything not in the file was left alone; -prune would delete it.")
		}
		// Exit 3, so a pipeline running plan can tell drift from a failure.
		return errDrift
	}

	if plan.Empty() {
		return nil
	}
	if err := config.Apply(ctx, tx, orgID, f, plan); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	fmt.Println("\napplied")
	if len(plan.Minted) > 0 {
		// After the commit, so a secret shown is one that exists.
		fmt.Println("\n  Secrets and tokens minted, shown this once; give each to what it names:")
		for _, m := range plan.Minted {
			fmt.Printf("    %s %s: %s\n", m.Kind, m.Name, m.Secret)
		}
	}
	return nil
}

// promptDef is the YAML shape of a sign-in prompt.
type promptDef struct {
	Slug   string          `yaml:"slug"`
	Title  string          `yaml:"title"`
	Body   string          `yaml:"body"`
	Once   *bool           `yaml:"once"`
	Order  int             `yaml:"order"`
	Fields []prompts.Field `yaml:"fields"`
}

// promptSet defines or replaces a prompt shown during sign-in.
func promptSet(ctx context.Context, conn *pgx.Conn, orgID, slug, path string) error {
	if orgID == "" {
		return fmt.Errorf("give -org")
	}
	if path == "" {
		return fmt.Errorf("give -prompt-file, the YAML defining the prompt")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var d promptDef
	if err := yamlfile.Decode(raw, &d); err != nil {
		return fmt.Errorf("the prompt did not parse: %w", err)
	}
	if slug != "" {
		d.Slug = slug
	}

	once := true
	if d.Once != nil {
		once = *d.Once
	}
	// Validated before it is stored, by the writer the Admin API shares: a
	// prompt that cannot be answered is shown on every sign-in forever, and the
	// person who notices is every user.
	version, asked, err := store.SavePrompt(ctx, conn, orgID, store.PromptDefinition{Slug: d.Slug,
		Title: d.Title, Body: d.Body, Once: once, Order: d.Order, Fields: d.Fields})
	if err != nil {
		return err
	}

	fmt.Printf("prompt %s, version %d\n", d.Slug, version)
	if asked > 0 && once {
		fmt.Printf("  %d person(s) who answered an earlier version will be asked again; their\n"+
			"  earlier answers are kept\n", asked)
	}
	fmt.Printf("  %s\n", d.Title)
	for _, f := range d.Fields {
		req := ""
		if f.Required {
			req = " (required)"
		}
		if f.Attribute != "" {
			req += " -> attribute " + f.Attribute
		}
		fmt.Printf("    %-10s %s%s\n", f.Type, f.Label, req)
	}
	if once {
		fmt.Println("  asked until this version is answered")
	} else {
		fmt.Println("  asked each time sign-in reaches the prompt stage")
	}
	fmt.Println("\nThe built-in sign-in flow asks before creating a session.")
	fmt.Println("For a custom flow, run signari doctor to check for routes that skip the prompt stage.")
	return nil
}

func promptList(ctx context.Context, conn *pgx.Conn, orgID, format string) error {
	out, err := newOutput(format)
	if err != nil {
		return err
	}
	if orgID == "" {
		return fmt.Errorf("give -org")
	}
	// People, not rows: answers are kept per version, so a person who
	// answered three versions has three rows and is one person.
	rows, err := conn.Query(ctx, `
		SELECT p.slug, p.title, p.once, p.enabled, p.version,
		       (SELECT count(DISTINCT r.user_id) FROM core.prompt_responses r
		         WHERE r.prompt_id = p.id AND r.prompt_version = p.version)
		  FROM core.prompts p WHERE p.org_id = $1::uuid
		 ORDER BY p.position, p.slug`, orgID)
	if err != nil {
		return err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var slug, title string
		var once, enabled bool
		var version, answered int
		if err := rows.Scan(&slug, &title, &once, &enabled, &version, &answered); err != nil {
			return err
		}
		n++
		out.add(map[string]any{"slug": slug, "title": title, "version": version, "enabled": enabled,
			"once": once, "answered": answered})
		if !out.text() {
			continue
		}
		title = fmt.Sprintf("%s (v%d)", title, version)
		state := "enabled"
		if !enabled {
			state = "disabled"
		}
		mode := "once"
		if !once {
			mode = "every sign-in"
		}
		fmt.Printf("  %-18s %-30s %-9s %-14s %d answered\n",
			slug, title, state, mode, answered)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if n == 0 && out.text() {
		fmt.Println("  no prompts")
	}
	return out.flush()
}

// kerberosPrincipals lists what the realm holds, without changing anything.
func kerberosPrincipals(ctx context.Context, realm, adminPrincipal, keytabPath string) error {
	a := kerberos.Admin{Realm: realm, Principal: adminPrincipal, KeytabPath: keytabPath}
	names, err := a.Principals(ctx)
	if err != nil {
		return err
	}
	for _, n := range names {
		fmt.Printf("  %s@%s\n", n, strings.ToUpper(realm))
	}
	fmt.Printf("\n  %d principal(s), service and administrative ones excluded\n", len(names))
	return nil
}

// kerberosSync creates accounts for the people in a realm.
//
// A dry run unless -apply, like every other sync here. It never deletes: a
// principal that has gone from the realm is a leaver, and what happens to a
// leaver's account is a policy decision rather than something a listing decides.
//
// Somebody already here is left alone unless adopt: then a person with no password
// here and a migration never begun is marked pending too, so the realm password signs
// them in as a ticket for the same principal already does. A local password
// is never sent to the realm, so its holder is not adopted, and a finished migration
// stays finished.
func kerberosSync(ctx context.Context, conn *pgx.Conn, orgID, realm,
	adminPrincipal, keytabPath string, apply, adopt bool) error {

	if orgID == "" {
		return fmt.Errorf("give -org")
	}
	a := kerberos.Admin{Realm: realm, Principal: adminPrincipal, KeytabPath: keytabPath}
	names, err := a.Principals(ctx)
	if err != nil {
		return err
	}
	return syncRealmPeople(ctx, conn, orgID, realm, names, apply, adopt)
}

// syncRealmPeople is kerberosSync once kadmin has listed the realm's people: what it
// creates and adopts from a list of principals, apart so a test can give it one.
func syncRealmPeople(ctx context.Context, conn *pgx.Conn, orgID, realm string, names []string,
	apply, adopt bool) error {
	cfg := kerberos.Config{Realm: realm}
	created, existing, adopted := 0, 0, 0
	for _, n := range names {
		email, merr := cfg.UsernameFor(n + "@" + strings.ToUpper(realm))
		if merr != nil {
			fmt.Printf("  skipped %s: %v\n", n, merr)
			continue
		}
		var userID string
		var adoptable bool
		if err := conn.QueryRow(ctx, `
			SELECT u.id::text, u.migration_state = 'none'
			       AND NOT EXISTS (SELECT 1 FROM core.password_credentials pc WHERE pc.user_id = u.id)
			  FROM core.users u WHERE u.org_id = $1::uuid AND u.email_fold = lower($2)`,
			orgID, email).Scan(&userID, &adoptable); err == nil {
			existing++
			if !adopt || !adoptable {
				continue
			}
			adopted++
			if !apply {
				fmt.Printf("  would mark %s pending\n", email)
				continue
			}
			if _, err := conn.Exec(ctx, `
				UPDATE core.users SET migration_state = 'pending', updated_at = now()
				 WHERE id = $1::uuid AND migration_state = 'none'
				   AND NOT EXISTS (SELECT 1 FROM core.password_credentials pc WHERE pc.user_id = core.users.id)`,
				userID); err != nil {
				return fmt.Errorf("marking %s pending: %w", email, err)
			}
			fmt.Printf("  marked %s pending\n", email)
			continue
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("looking for %s: %w", email, err)
		}
		created++
		if !apply {
			fmt.Printf("  would create %s\n", email)
			continue
		}
		// No password credential. The account authenticates against the realm --
		// by SPNEGO or by the password backend -- and inventing a local password
		// for it would be a second way in that nobody chose.
		//
		// Pending, which is what has a `kerberos` migration source asked about them.
		if _, err := conn.Exec(ctx, `
			INSERT INTO core.users (org_id, user_handle, email, migration_state)
			VALUES ($1::uuid, decode(repeat(md5(random()::text),4),'hex'), $2, 'pending')
			ON CONFLICT DO NOTHING`, orgID, email); err != nil {
			return fmt.Errorf("creating %s: %w", email, err)
		}
		fmt.Printf("  created %s\n", email)
	}

	fmt.Printf("\n  %d already here, %d to create\n", existing, created)
	if adopt && apply {
		fmt.Printf("  %d of those already here marked pending (-adopt-existing)\n", adopted)
	} else if adopt {
		fmt.Printf("  %d of those already here would be marked pending (-adopt-existing)\n", adopted)
	}
	if !apply && (created > 0 || adopted > 0) {
		fmt.Println("\nNothing was changed. Re-run with -apply.")
	}
	fmt.Println("\nAccounts are created without a local password: they authenticate")
	fmt.Println("against the realm. Nothing is ever deleted here -- what happens to a")
	fmt.Println("leaver is a policy decision, not something a listing should make.")
	return nil
}

// eventsSubscribe registers a subscriber and prints its signing secret once.
func eventsSubscribe(ctx context.Context, conn *pgx.Conn,
	orgID, name, url, events string) error {

	if orgID == "" || name == "" || url == "" {
		return fmt.Errorf("-org, -name and -url are all required")
	}
	root, err := rootKey()
	if err != nil {
		return fmt.Errorf("the signing secret is sealed with the root key: %w", err)
	}
	var types []string
	for _, t := range strings.Split(events, ",") {
		if t = strings.TrimSpace(t); t != "" {
			types = append(types, t)
		}
	}

	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	sub, err := store.CreateSubscription(ctx, tx, root, orgID, name, url, types)
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}

	fmt.Printf("subscription %s\n  url    %s\n", sub.ID, sub.URL)
	if len(types) == 0 {
		fmt.Printf("  events every event in this organisation\n")
	} else {
		fmt.Printf("  events %s\n", strings.Join(types, ", "))
	}
	// Shown ONCE. Stored sealed and never printed again, so a database copy is
	// not a licence to forge events -- an operator who loses it rotates.
	fmt.Printf("\n  signing secret (shown once, store it now):\n    %s\n", sub.Secret)
	fmt.Printf(`
  Verify each delivery:  the Signari-Signature header is t=<unix>,v1=<hex>,
  and v1 is HMAC-SHA256 over "<t>.<raw request body>" with that secret.
  Refuse anything whose t is more than a few minutes old -- the timestamp is
  inside the MAC precisely so that check cannot be bypassed.
`)
	return nil
}

// eventsChange removes, rotates the secret of, re-enables or sends a test
// delivery to the subscription a name picks out. docs/events.md promised the
// first two and neither existed: an operator who lost a secret could only drop
// the row by hand, and a subscription switched off after ten failures stayed off.
func eventsChange(ctx context.Context, conn *pgx.Conn, orgID, name, action string) error {
	if orgID == "" || name == "" {
		return fmt.Errorf("-org and -name are required")
	}
	var root *keys.RootKey
	if action == "rotate" {
		var err error
		if root, err = rootKey(); err != nil {
			return fmt.Errorf("the signing secret is sealed with the root key: %w", err)
		}
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var said string
	switch action {
	case "remove":
		removed, err := store.RemoveSubscription(ctx, tx, orgID, name)
		if err != nil {
			return err
		}
		if !removed {
			return fmt.Errorf("no subscription named %q in this organisation", name)
		}
		said = fmt.Sprintf("removed subscription %q; nothing more is delivered to it\n", name)
	case "rotate":
		secret, err := store.RotateSubscriptionSecret(ctx, tx, root, orgID, name)
		if err != nil {
			return err
		}
		said = fmt.Sprintf("rotated the signing secret of %q; the old one no longer verifies.\n\n"+
			"  signing secret (shown once, store it now):\n    %s\n", name, secret)
	case "enable":
		if err := store.EnableSubscription(ctx, tx, orgID, name); err != nil {
			return err
		}
		said = fmt.Sprintf("enabled %q. Events recorded while it was off are not sent.\n", name)
	case "test":
		id, err := store.SendTestEvent(ctx, tx, orgID, name)
		if err != nil {
			return err
		}
		said = fmt.Sprintf("queued a %s delivery to %q, id %s; `signari events list` shows "+
			"whether it arrived\n", store.TestEventType, name, id)
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	fmt.Print(said)
	return nil
}

// eventsList shows subscriptions and how their deliveries are going.
func eventsList(ctx context.Context, conn *pgx.Conn, orgID, format string) error {
	out, err := newOutput(format)
	if err != nil {
		return err
	}
	if orgID == "" {
		return fmt.Errorf("-org is required")
	}
	rows, err := conn.Query(ctx, `
		SELECT s.display_name, s.url, s.enabled, COALESCE(s.disabled_reason,''),
		       COALESCE(cardinality(s.event_types),0),
		       (SELECT count(*) FROM core.event_deliveries d
		         WHERE d.subscription_id = s.id AND d.delivered_at IS NOT NULL),
		       (SELECT count(*) FROM core.event_deliveries d
		         WHERE d.subscription_id = s.id AND d.delivered_at IS NULL)
		  FROM core.event_subscriptions s
		 WHERE s.org_id = $1::uuid
		 ORDER BY s.created_at`, orgID)
	if err != nil {
		return err
	}
	defer rows.Close()

	found := false
	for rows.Next() {
		var name, url, why string
		var enabled bool
		var types, delivered, outstanding int
		if err := rows.Scan(&name, &url, &enabled, &why, &types, &delivered,
			&outstanding); err != nil {
			return err
		}
		found = true
		out.add(map[string]any{"name": name, "url": url, "enabled": enabled, "disabled_reason": why,
			"event_types": types, "delivered": delivered, "outstanding": outstanding})
		if !out.text() {
			continue
		}
		state := "enabled"
		if !enabled {
			state = "DISABLED"
		}
		scope := "all events"
		if types > 0 {
			scope = fmt.Sprintf("%d event type(s)", types)
		}
		fmt.Printf("%-24s %s\n  %s, %s\n  delivered %d, outstanding %d\n",
			name, url, state, scope, delivered, outstanding)
		if why != "" {
			fmt.Printf("  reason: %s\n", why)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if !found && out.text() {
		fmt.Println("no event subscriptions")
	}
	return out.flush()
}

// authzModelSet parses a model, runs its own tests, and stores it.
func authzModelSet(ctx context.Context, conn *pgx.Conn, orgID, file string) error {
	if orgID == "" || file == "" {
		return fmt.Errorf("-org and -model-file are both required")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	// Parse RUNS the model's tests. A model whose own examples fail does not
	// load, so it cannot be stored and discovered wrong in production.
	m, err := authzen.ParseModel(data)
	if err != nil {
		return err
	}
	if err := store.SaveModel(ctx, conn, orgID, string(data), m, ""); err != nil {
		return err
	}
	types := 0
	actions := 0
	for _, t := range m.Types {
		types++
		actions += len(t.Permissions)
	}
	fmt.Printf("model stored: %d type(s), %d action(s), %d test(s) passed\n",
		types, actions, len(m.Tests))
	return nil
}

// authzTest checks a model file with no database, in CI, by the parse that storing
// it would run: so "it passes here" and "it will load" are the same statement.
func authzTest(path string) error {
	if path == "" {
		return fmt.Errorf("give -model-file, the model to check")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}
	m, err := authzen.ParseModel(data)
	if err != nil {
		return err
	}
	actions := 0
	for _, t := range m.Types {
		actions += len(t.Permissions)
	}
	fmt.Printf("  %s: %d type(s), %d action(s)\n", path, len(m.Types), actions)
	for i, tc := range m.Tests {
		name := tc.Name
		if name == "" {
			name = fmt.Sprintf("test %d", i+1)
		}
		fmt.Printf("    ok   %s\n", name)
	}
	fmt.Println("\n  This file will load. Its permissions do what its tests say.")
	return nil
}

// authzModelShow prints the model as written.
func authzModelShow(ctx context.Context, conn *pgx.Conn, orgID string) error {
	if orgID == "" {
		return fmt.Errorf("-org is required")
	}
	src, err := store.ModelSource(ctx, conn, orgID)
	if err != nil {
		return err
	}
	if src == "" {
		fmt.Println("no authorization model; nothing is permitted")
		return nil
	}
	fmt.Print(src)
	return nil
}

// splitRef parses type:id and says which part is wrong when it will not.
func splitRef(flag, ref string) (typ, id string, err error) {
	typ, id, ok := authzen.ParseRef(ref)
	if !ok {
		return "", "", fmt.Errorf("%s must be type:id (got %q)", flag, ref)
	}
	return typ, id, nil
}

// grantExpiry turns -expires-in into the moment a grant ends; nil for good.
func grantExpiry(expiresIn time.Duration) (*time.Time, error) {
	if expiresIn < 0 {
		return nil, fmt.Errorf("-expires-in must not be negative: a grant that has already ended grants nothing")
	}
	if expiresIn == 0 {
		return nil, nil
	}
	at := time.Now().Add(expiresIn).UTC()
	return &at, nil
}

func authzDelegate(ctx context.Context, conn *pgx.Conn, orgID, grantee, object, relations string) error {
	if orgID == "" || grantee == "" || object == "" || relations == "" {
		return fmt.Errorf("-org, -grantee-org, -object and -relations are all required")
	}
	if orgID == grantee {
		return fmt.Errorf("an organisation already holds what it owns")
	}
	otyp, oid, err := splitRef("-object", object)
	if err != nil {
		return err
	}
	id, err := store.NewRelationDelegation(ctx, conn, store.RelationDelegation{OrgID: orgID, GranteeOrgID: grantee,
		ObjectType: otyp, ObjectID: oid, Relations: splitList(relations)})
	if err != nil {
		return err
	}
	fmt.Printf("delegation %s\n", id)
	return nil
}

func authzDelegations(ctx context.Context, conn *pgx.Conn, orgID string) error {
	if orgID == "" {
		return fmt.Errorf("-org is required")
	}
	got, err := store.RelationDelegationsOf(ctx, conn, orgID)
	if err != nil {
		return err
	}
	if len(got) == 0 {
		fmt.Println("no delegations")
		return nil
	}
	for _, d := range got {
		fmt.Printf("%s  %s:%s  %s  owned by %s, handed out by %s\n", d.ID, d.ObjectType, d.ObjectID,
			strings.Join(d.Relations, ","), d.OrgID, d.GranteeOrgID)
	}
	return nil
}

func authzUndelegate(ctx context.Context, conn *pgx.Conn, orgID, id string) error {
	if orgID == "" || id == "" {
		return fmt.Errorf("-org and -delegation are required")
	}
	d, err := store.RelationDelegationByID(ctx, conn, id)
	if err != nil {
		return err
	}
	if d == nil || d.OrgID != orgID {
		return fmt.Errorf("the organisation that owns the objects has no such delegation")
	}
	if _, err := store.RemoveRelationDelegation(ctx, conn, id); err != nil {
		return err
	}
	fmt.Println("removed, with everything handed out under it")
	return nil
}

func authzGrant(ctx context.Context, conn *pgx.Conn, orgID, subject, relation, object string, expiresIn time.Duration) error {
	if orgID == "" || subject == "" || relation == "" || object == "" {
		return fmt.Errorf("-org, -principal, -relation and -object are all required")
	}
	styp, sid, err := splitRef("-principal", subject)
	if err != nil {
		return err
	}
	otyp, oid, err := splitRef("-object", object)
	if err != nil {
		return err
	}
	expires, err := grantExpiry(expiresIn)
	if err != nil {
		return err
	}
	if err := store.GrantRelation(ctx, conn, orgID, store.Relation{
		SubjectType: styp, SubjectID: sid, Relation: relation,
		ObjectType: otyp, ObjectID: oid, ExpiresAt: expires,
	}, ""); err != nil {
		return err
	}
	if expires != nil {
		fmt.Printf("%s is %s of %s until %s\n", subject, relation, object, expires.Format(time.RFC3339))
		return nil
	}
	fmt.Printf("%s is %s of %s\n", subject, relation, object)
	return nil
}

func authzRevoke(ctx context.Context, conn *pgx.Conn, orgID, subject, relation, object string) error {
	if orgID == "" || subject == "" || relation == "" || object == "" {
		return fmt.Errorf("-org, -principal, -relation and -object are all required")
	}
	styp, sid, err := splitRef("-principal", subject)
	if err != nil {
		return err
	}
	otyp, oid, err := splitRef("-object", object)
	if err != nil {
		return err
	}
	removed, err := store.RevokeRelation(ctx, conn, orgID, store.Relation{
		SubjectType: styp, SubjectID: sid, Relation: relation,
		ObjectType: otyp, ObjectID: oid,
	})
	if err != nil {
		return err
	}
	if !removed {
		// Said, rather than "no longer": a revoke that matched nothing is
		// usually a misspelt reference, and the grant meant is still there.
		fmt.Printf("%s was not %s of %s; nothing was changed\n", subject, relation, object)
		return nil
	}
	fmt.Printf("%s is no longer %s of %s\n", subject, relation, object)
	return nil
}

// authzCheck answers a question from the command line.
//
// The same question the API answers, so an operator debugging "why was this
// refused" gets the reason rather than having to reproduce the HTTP call.
func authzCheck(ctx context.Context, conn *pgx.Conn, orgID, subject, action, object string) error {
	if orgID == "" || subject == "" || action == "" || object == "" {
		return fmt.Errorf("-org, -principal, -action and -object are all required")
	}
	styp, sid, err := splitRef("-principal", subject)
	if err != nil {
		return err
	}
	otyp, oid, err := splitRef("-object", object)
	if err != nil {
		return err
	}
	m, err := store.LoadModel(ctx, conn, orgID)
	if err != nil {
		return err
	}
	if m == nil {
		return fmt.Errorf("this organisation has no authorization model, so nothing " +
			"is permitted -- set one with `signari authz set-model`")
	}
	e, defined, err := store.Explain(ctx, conn, orgID, m, styp, sid, action, otyp, oid)
	if err != nil {
		return err
	}
	if !defined {
		return fmt.Errorf("the model defines no action %q on %s", action, otyp)
	}
	if e.Held == "" {
		fmt.Printf("DENIED  %s may not %s %s\n  %s.%s is granted to: %s\n",
			subject, action, object, otyp, action, strings.Join(e.Relations, ", "))
		if len(e.Groups) > 0 {
			fmt.Printf("  groups considered: %s\n", strings.Join(e.Groups, ", "))
		}
		return nil
	}
	if e.Refused != "" {
		fmt.Printf("DENIED  %s may not %s %s\n  holds %s, but %s\n", subject, action, object, e.Held, e.Refused)
		return nil
	}
	fmt.Printf("ALLOWED %s may %s %s\n  via relation: %s, held by %s\n", subject, action, object, e.Held, e.Via)
	if len(e.Path) > 1 {
		fmt.Printf("  through: %s\n", strings.Join(e.Path, " <- "))
	}
	if c, has := m.ConditionFor(otyp, action); has {
		fmt.Printf("  NOTE: at runtime this also requires %s, which is a property of "+
			"the session and cannot be checked from here\n", c.Condition.Summary())
	}
	return nil
}

// authzListLimit is how many relations a listing shows before saying so.
const authzListLimit = 1000

// authzList prints the live relations of a subject, on an object, or both.
func authzList(ctx context.Context, conn *pgx.Conn, orgID, subject, object, format string) error {
	if orgID == "" {
		return fmt.Errorf("-org is required")
	}
	if subject == "" && object == "" {
		return fmt.Errorf("give -principal, -object or both: an organisation's whole graph is not a listing")
	}
	out, err := newOutput(format)
	if err != nil {
		return err
	}
	var styp, sid, otyp, oid string
	if subject != "" {
		if styp, sid, err = splitRef("-principal", subject); err != nil {
			return err
		}
	}
	if object != "" {
		if otyp, oid, err = splitRef("-object", object); err != nil {
			return err
		}
	}
	rows, more, err := store.ListRelations(ctx, conn, orgID, styp, sid, otyp, oid, authzListLimit)
	if err != nil {
		return err
	}
	for _, r := range rows {
		out.add(map[string]any{"subject": r.Subject, "relation": r.Relation, "object": r.Object,
			"expires_at": utcPtr(r.ExpiresAt)})
		if out.text() {
			until := ""
			if r.ExpiresAt != nil {
				until = " until " + r.ExpiresAt.UTC().Format(time.RFC3339)
			}
			fmt.Printf("%s is %s of %s%s\n", r.Subject, r.Relation, r.Object, until)
		}
	}
	if out.text() && len(rows) == 0 {
		fmt.Println("no relations")
	}
	if out.text() && more {
		fmt.Printf("\nthe first %d; narrow it with -principal and -object\n", authzListLimit)
	}
	return out.flush()
}

// authzExpand says who may do something to an object: each person a decision
// would let through on relations alone, and each subject that is not a person,
// since those hold relations as well and no search of people finds them.
func authzExpand(ctx context.Context, conn *pgx.Conn, orgID, action, object, format string) error {
	if orgID == "" || action == "" || object == "" {
		return fmt.Errorf("-org, -action and -object are all required")
	}
	otyp, oid, err := splitRef("-object", object)
	if err != nil {
		return err
	}
	out, err := newOutput(format)
	if err != nil {
		return err
	}
	m, err := store.LoadModel(ctx, conn, orgID)
	if err != nil {
		return err
	}
	if m == nil {
		return fmt.Errorf("this organisation has no authorization model, so nothing is permitted")
	}
	relations, defined := m.RelationsFor(otyp, action)
	if !defined {
		return fmt.Errorf("the model defines no action %q on %s", action, otyp)
	}
	people, more, err := store.SubjectsWith(ctx, conn, orgID, "user", relations, otyp, oid, authzListLimit, "")
	if err != nil {
		return err
	}
	if out.text() {
		fmt.Printf("%s %s is granted by: %s\n", object, action, strings.Join(relations, ", "))
	}
	for _, p := range people {
		out.add(map[string]any{"subject": "user:" + p})
		if out.text() {
			fmt.Printf("  user:%s\n", p)
		}
	}
	rows, _, err := store.ListRelations(ctx, conn, orgID, "", "", otyp, oid, authzListLimit)
	if err != nil {
		return err
	}
	for _, r := range rows {
		if strings.HasPrefix(r.Subject, "user:") || strings.HasPrefix(r.Subject, "group:") ||
			!slices.Contains(relations, r.Relation) {
			continue
		}
		out.add(map[string]any{"subject": r.Subject})
		if out.text() {
			fmt.Printf("  %s\n", r.Subject)
		}
	}
	if c, has := m.ConditionFor(otyp, action); has && out.text() {
		fmt.Printf("  NOTE: each also needs %s when they ask, which only a session can show\n", c.Condition.Summary())
	}
	if out.text() && more {
		fmt.Printf("\nthe first %d\n", authzListLimit)
	}
	return out.flush()
}

// ssfAddSource registers a transmitter we will accept events from.
func ssfAddSource(ctx context.Context, conn *pgx.Conn, orgID, name, issuer,
	jwksURI, audience, events, criticalMembers string) error {

	switch {
	case orgID == "" || name == "":
		return fmt.Errorf("-org and -name are required")
	case issuer == "":
		return fmt.Errorf("-source-issuer is required: every event must carry " +
			"exactly this in `iss`, and it is what selects the keys to verify against")
	case jwksURI == "":
		return fmt.Errorf("-source-jwks is required: keys come from there, never " +
			"from the token")
	case !strings.HasPrefix(jwksURI, "https://"):
		return fmt.Errorf("-source-jwks must be https")
	case audience == "":
		return fmt.Errorf("-source-audience is required: a token addressed to " +
			"somebody else is not ours to act on, however valid its signature")
	}

	var list []string
	for _, e := range strings.Split(events, ",") {
		if e = strings.TrimSpace(e); e != "" {
			list = append(list, e)
		}
	}
	if len(list) == 0 {
		return fmt.Errorf("-events is required: a source permitted to send nothing "+
			"is not useful, and one permitted to send everything is not what you "+
			"meant. Try -events %s", ssf.EventSessionRevoked)
	}

	var critical []string
	for _, m := range strings.Split(criticalMembers, ",") {
		if m = strings.TrimSpace(m); m != "" {
			critical = append(critical, m)
		}
	}
	if err := store.AddSource(ctx, conn, orgID, name, issuer, jwksURI, audience,
		list, critical); err != nil {
		return err
	}
	fmt.Printf("source %s\n  issuer   %s\n  jwks     %s\n  audience %s\n  events   %s\n",
		name, issuer, jwksURI, audience, strings.Join(list, ", "))
	if len(critical) > 0 {
		// Worth printing, because it is the one setting here that makes this
		// receiver DISCARD events it would otherwise act on.
		fmt.Printf("  critical %s  (events carrying these are discarded unless understood)\n",
			strings.Join(critical, ", "))
	}
	fmt.Printf("\n  Point the transmitter at:  POST <this engine>/ssf/receive\n")
	fmt.Printf("  It needs no credential -- the signature is the credential.\n")
	return nil
}

// ssfPollSource pulls a source's events from its transmitter, or with -remove
// stops. The credential comes on standard input, so it is not in a process list.
func ssfPollSource(ctx context.Context, conn *pgx.Conn, orgID, issuer, url, clientID string, remove bool) error {
	switch {
	case orgID == "" || issuer == "":
		return fmt.Errorf("-org and -source-issuer are required")
	case remove && (url != "" || clientID != ""):
		return fmt.Errorf("-remove stops polling, so it takes no -url or -client-id")
	case remove:
		if err := store.SetSourcePoll(ctx, conn, nil, orgID, issuer, "", "", ""); err != nil {
			return err
		}
		fmt.Printf("no longer polling %s\n", issuer)
		return nil
	case url == "":
		return fmt.Errorf("-url is required: where the transmitter serves its queue")
	}
	if err := safedial.CheckURL(url); err != nil {
		return fmt.Errorf("-url: %w", err)
	}
	root, err := rootKey()
	if err != nil {
		return err
	}
	secret, err := readSecretLine(os.Stdin, "Credential the transmitter issued: ")
	if err != nil {
		return err
	}
	if secret == "" {
		return fmt.Errorf("give the credential on standard input: a transmitter's queue is about real people")
	}
	if err := store.SetSourcePoll(ctx, conn, root, orgID, issuer, url, clientID, secret); err != nil {
		return err
	}
	fmt.Printf("polling %s every 30 seconds, starting now; `signari ssf received` shows how it goes\n", url)
	return nil
}

// ssfReceived shows what sources have sent, and what was done about it.
func ssfReceived(ctx context.Context, conn *pgx.Conn, orgID, format string) error {
	out, err := newOutput(format)
	if err != nil {
		return err
	}
	if orgID == "" {
		return fmt.Errorf("-org is required")
	}
	rows, err := store.RecentReceived(ctx, conn, orgID, 50)
	if err != nil {
		return err
	}
	// Nothing received from a polled source has two causes, and only this line says which.
	sources, err := store.Sources(ctx, conn, orgID)
	if err != nil {
		return err
	}
	if out.text() {
		for _, src := range sources {
			switch {
			case src.PollURL == "":
			case src.LastPollError != "":
				fmt.Printf("polling %s: %s\n", src.PollURL, src.LastPollError)
			case src.LastPolledAt == nil:
				fmt.Printf("polling %s: no turn yet\n", src.PollURL)
			default:
				fmt.Printf("polling %s: last turn %s\n", src.PollURL, src.LastPolledAt.Format("2006-01-02 15:04:05"))
			}
		}
	}
	if !out.text() {
		for _, r := range rows {
			out.add(map[string]any{"received_at": r.ReceivedAt.UTC(), "event_type": r.EventType,
				"action": r.Action, "detail": r.Detail})
		}
		return out.flush()
	}
	if len(rows) == 0 {
		fmt.Println("no events received")
		return nil
	}
	for _, r := range rows {
		short := r.EventType
		if i := strings.LastIndex(short, "/"); i >= 0 {
			short = short[i+1:]
		}
		fmt.Printf("%s  %-18s %-20s %s\n",
			r.ReceivedAt.Format("2006-01-02 15:04:05"), short, r.Action, r.Detail)
	}
	return nil
}

// federationEnable joins this instance to an OpenID Federation.
//
// Two things happen, and neither is reversible by accident: an Entity Statement
// signing key is generated, and a federation_config row is written. From then on
// /.well-known/openid-federation serves a signed statement about this entity.
//
// The key is generated here rather than reusing the protocol keys, because
// OpenID Federation 1.0 §3.1.1 says "These Federation Entity Keys SHOULD NOT be
// used in other protocols". Reusing them would tie two independent trust
// decisions together: a relying party trusting our OIDC key to say who a user
// is, and a federation trusting our federation key to say what this entity is.
//
// federationEnable makes this instance a federation entity. anchors, contacts
// and lifetime are nil when their flag was not given, which keeps what is set:
// they were readable and published and nothing could write them, and a
// re-run to change the homepage must not wipe them.
func federationEnable(ctx context.Context, conn *pgx.Conn, hints, orgName, homepage string,
	anchors, contacts *string, lifetime *time.Duration) error {
	change := store.FederationChange{OrganizationName: orgName, HomepageURI: homepage, Lifetime: lifetime}
	// §3.1.2: authority_hints "MUST NOT be the empty array"; an empty flag
	// is refused by store.EnableFederation rather than written as [].
	for _, h := range strings.Split(hints, ",") {
		if h = strings.TrimSpace(h); h != "" {
			change.AuthorityHints = append(change.AuthorityHints, h)
		}
	}
	if anchors != nil {
		l := splitList(*anchors)
		change.TrustAnchorHints = &l
	}
	if contacts != nil {
		l := splitList(*contacts)
		change.Contacts = &l
	}
	// Refused before anything is loaded, so a mistyped flag says so rather
	// than asking for the root key.
	if err := change.Validate(); errors.Is(err, store.ErrEntityLifetime) {
		return fmt.Errorf("-entity-lifetime: %w", err)
	} else if err != nil {
		return err
	}
	root, err := rootKey()
	if err != nil {
		return err
	}
	instanceID, issuer, err := selectInstance(ctx, conn, os.Getenv("SIGNARI_ISSUER"))
	if err != nil {
		return err
	}

	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	generated, err := store.EnableFederation(ctx, tx, root, instanceID, issuer, change)
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if generated != "" {
		fmt.Printf("generated federation key %s (ES256)\n", generated)
	}
	hintList := change.AuthorityHints

	url, _ := oidfed.ConfigurationURL(issuer)
	fmt.Printf("federation enabled\n  entity id : %s\n  published : %s\n", issuer, url)
	if len(hintList) == 0 {
		fmt.Println("  superiors : none, so this entity is a Trust Anchor")
	} else {
		fmt.Printf("  superiors : %s\n", strings.Join(hintList, ", "))
	}
	fmt.Println("  restart `signari serve` to register the endpoint")
	return nil
}

// federationAddSubordinate speaks for an entity. Its keys come from a file and not
// from asking it: a Subordinate Statement is worth what the operator checked out of band.
func federationAddSubordinate(ctx context.Context, conn *pgx.Conn, entityID, jwksFile, policyFile string,
	maxPath *int, intermediate bool) error {
	if entityID == "" || jwksFile == "" {
		return fmt.Errorf("-entity-id and -jwks-file are required; take the keys from the entity itself, by a " +
			"way that is not the address you are about to vouch for")
	}
	jwks, err := os.ReadFile(jwksFile)
	if err != nil {
		return err
	}
	sub := store.Subordinate{EntityID: entityID, JWKS: jwks, MaxPathLength: maxPath, Intermediate: intermediate}
	if policyFile != "" {
		if sub.MetadataPolicy, err = os.ReadFile(policyFile); err != nil {
			return err
		}
	}
	instanceID, issuer, err := selectInstance(ctx, conn, os.Getenv("SIGNARI_ISSUER"))
	if err != nil {
		return err
	}
	if err := sub.Validate(issuer); err != nil {
		return err
	}
	if err := store.SetSubordinate(ctx, conn, instanceID, sub); err != nil {
		return err
	}
	fmt.Printf("%s speaks for %s from the next request\n", issuer, entityID)
	return nil
}

// federationAddAnchor takes an anchor's word for relying parties, which land in org.
func federationAddAnchor(ctx context.Context, conn *pgx.Conn, entityID, org, jwksFile, marks string) error {
	if entityID == "" || org == "" || jwksFile == "" {
		return fmt.Errorf("-entity-id, -org and -jwks-file are required; take the keys from the anchor in some " +
			"way that is not the address you are about to trust")
	}
	jwks, err := os.ReadFile(jwksFile)
	if err != nil {
		return err
	}
	anchor := store.FederationAnchor{EntityID: entityID, OrgID: org, JWKS: jwks}
	for _, mark := range strings.Split(marks, ",") {
		if mark = strings.TrimSpace(mark); mark != "" {
			anchor.TrustMarks = append(anchor.TrustMarks, mark)
		}
	}
	if err := anchor.Validate(); err != nil {
		return err
	}
	instanceID, _, err := selectInstance(ctx, conn, os.Getenv("SIGNARI_ISSUER"))
	if err != nil {
		return err
	}
	if err := store.SetFederationAnchor(ctx, conn, instanceID, anchor); err != nil {
		return err
	}
	fmt.Printf("relying parties %s vouches for sign in to organisation %s from the next request\n", entityID, org)
	return nil
}

// federationAnchors lists whose word this instance takes.
func federationAnchors(ctx context.Context, conn *pgx.Conn, format string) error {
	out, err := newOutput(format)
	if err != nil {
		return err
	}
	instanceID, _, err := selectInstance(ctx, conn, os.Getenv("SIGNARI_ISSUER"))
	if err != nil {
		return err
	}
	rows, err := store.FederationAnchors(ctx, conn, instanceID)
	if err != nil {
		return err
	}
	if len(rows) == 0 && out.text() {
		fmt.Println("no trust anchors, so no relying party is admitted by a federation")
		return nil
	}
	for _, r := range rows {
		out.add(map[string]any{"entity_id": r.EntityID, "org_id": r.OrgID, "trust_marks": r.TrustMarks})
		if out.text() {
			fmt.Printf("%s  organisation %s  trust marks %v\n", r.EntityID, r.OrgID, r.TrustMarks)
		}
	}
	return out.flush()
}

// federationRemoveAnchor stops taking an anchor's word.
func federationRemoveAnchor(ctx context.Context, conn *pgx.Conn, entityID string) error {
	if entityID == "" {
		return fmt.Errorf("-entity-id is required")
	}
	instanceID, _, err := selectInstance(ctx, conn, os.Getenv("SIGNARI_ISSUER"))
	if err != nil {
		return err
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	gone, err := store.RemoveFederationAnchor(ctx, tx, instanceID, entityID)
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	fmt.Printf("no longer taking %s's word; %d client(s) it admitted deleted\n", entityID, gone)
	return nil
}

// federationSubordinates lists who this instance speaks for.
func federationSubordinates(ctx context.Context, conn *pgx.Conn, format string) error {
	out, err := newOutput(format)
	if err != nil {
		return err
	}
	instanceID, _, err := selectInstance(ctx, conn, os.Getenv("SIGNARI_ISSUER"))
	if err != nil {
		return err
	}
	rows, err := store.Subordinates(ctx, conn, instanceID)
	if err != nil {
		return err
	}
	if len(rows) == 0 && out.text() {
		fmt.Println("this instance speaks for nobody")
		return nil
	}
	for _, r := range rows {
		out.add(map[string]any{"entity_id": r.EntityID, "intermediate": r.Intermediate, "max_path_length": r.MaxPathLength,
			"metadata_policy": len(r.MetadataPolicy) > 0})
		if out.text() {
			kind := "leaf"
			if r.Intermediate {
				kind = "intermediate"
			}
			fmt.Printf("%s  %s\n", r.EntityID, kind)
		}
	}
	return out.flush()
}

// federationRemoveSubordinate stops speaking for an entity.
func federationRemoveSubordinate(ctx context.Context, conn *pgx.Conn, entityID string) error {
	if entityID == "" {
		return fmt.Errorf("-entity-id is required")
	}
	instanceID, _, err := selectInstance(ctx, conn, os.Getenv("SIGNARI_ISSUER"))
	if err != nil {
		return err
	}
	if err := store.RemoveSubordinate(ctx, conn, instanceID, entityID); err != nil {
		return err
	}
	fmt.Printf("no longer speaking for %s; a statement already fetched lasts until it expires\n", entityID)
	return nil
}

// federationShow prints what this instance publishes.
func federationShow(ctx context.Context, conn *pgx.Conn) error {
	instanceID, issuer, err := selectInstance(ctx, conn, os.Getenv("SIGNARI_ISSUER"))
	if err != nil {
		return err
	}
	var hints, anchors, contacts []string
	var orgName, homepage *string
	var lifetime int
	if err := conn.QueryRow(ctx, `
		SELECT authority_hints, organization_name, homepage_uri, lifetime_seconds,
		       trust_anchor_hints, contacts
		FROM core.federation_config WHERE instance_id = $1::uuid`, instanceID).
		Scan(&hints, &orgName, &homepage, &lifetime, &anchors, &contacts); err != nil {
		return fmt.Errorf("this instance is not part of a federation -- " +
			"run `signari federation enable`")
	}
	var nkeys int
	_ = conn.QueryRow(ctx, `
		SELECT count(*) FROM core.signing_keys
		WHERE instance_id = $1::uuid AND purpose = 'federation' AND state IN ('active','next')`,
		instanceID).Scan(&nkeys)

	url, _ := oidfed.ConfigurationURL(issuer)
	fmt.Printf("entity id       %s\n", issuer)
	fmt.Printf("published at    %s\n", url)
	fmt.Printf("federation keys %d\n", nkeys)
	fmt.Printf("lifetime        %ds\n", lifetime)
	if len(hints) == 0 {
		fmt.Println("authority_hints (none -- published as a Trust Anchor)")
	} else {
		fmt.Printf("authority_hints %s\n", strings.Join(hints, ", "))
	}
	if len(anchors) > 0 {
		fmt.Printf("trust anchors   %s\n", strings.Join(anchors, ", "))
	}
	if len(contacts) > 0 {
		fmt.Printf("contacts        %s\n", strings.Join(contacts, ", "))
	}
	return nil
}

// credentialOffer mints an OID4VCI Credential Offer.
//
// The operator's half of the pre-authorized code grant. §3.4 puts the offer in a
// QR code or a deep link; §6.1 lets the wallet redeem it at /oauth2/token
// sending nothing but the code, so everything that decides what the resulting
// token can do is decided HERE.
func credentialOffer(ctx context.Context, conn *pgx.Conn, orgID, email, clientID,
	configs, credIssuer, issuer string, wantTxCode bool, txLength int,
	ttl time.Duration, byReference, authorizationCode bool) error {

	if orgID == "" {
		return fmt.Errorf("give -org, the organisation the holder belongs to")
	}
	if email == "" {
		return fmt.Errorf("give -email, the person this credential is about")
	}
	if clientID == "" {
		return fmt.Errorf("give -client-id, the wallet client whose scopes and " +
			"token lifetimes the redemption uses. OID4VCI section 6.1 lets the " +
			"wallet omit client_id when it redeems, so this is the only chance to " +
			"decide it")
	}
	ids := splitList(configs)
	if len(ids) == 0 {
		return fmt.Errorf("give -credential-configuration: at least one " +
			"credential_configuration_id, as it appears in the Credential Issuer's " +
			"metadata. An offer of nothing is not an offer")
	}
	if ttl <= 0 || ttl > time.Hour {
		return fmt.Errorf("-offer-expires must be between a moment and an hour; "+
			"section 3.5 says a pre-authorized code MUST be short lived, and it is "+
			"redeemed within seconds of being scanned (got %s)", ttl)
	}
	if wantTxCode && (txLength < 4 || txLength > 12) {
		return fmt.Errorf("-tx-code-length must be 4 to 12 digits: shorter is guessable within the "+
			"attempt limit, and longer is something nobody types correctly at a counter (got %d)", txLength)
	}

	// The Credential Issuer identifier the wallet will fetch metadata from.
	//
	// Defaulted to this deployment's issuer, which is right only when Signari is
	// both the authorization server and the credential issuer. §12.2.3 makes the
	// two identifiers a mix-up defence, so a deployment where they differ has to
	// say so rather than have one silently stand in for the other.
	ci := credIssuer
	if ci == "" {
		ci = issuer
	}
	if ci == "" {
		ci = os.Getenv("SIGNARI_ISSUER")
	}
	if err := oid4vci.ValidateIssuer(ci); err != nil {
		return fmt.Errorf("%w. Give -credential-issuer, or -issuer if this "+
			"deployment is also the credential issuer", err)
	}

	var userID string
	if err := conn.QueryRow(ctx, `
		SELECT id::text FROM core.users
		WHERE org_id = $1::uuid AND email_fold = lower($2)`,
		orgID, strings.TrimSpace(email)).Scan(&userID); err != nil {
		return fmt.Errorf("no user %q in that organisation", email)
	}

	// The client, its grant and the configurations are checked at mint time in
	// store.MintCredentialOffer, as the Admin API checks them: the person who
	// finds out otherwise is the holder, standing wherever they scanned it.
	spec := store.OfferSpec{UserID: userID, ClientID: clientID, CredentialIssuer: ci, ConfigIDs: ids,
		TxCode: wantTxCode, TxLength: txLength, TTL: ttl, AuthorizationCode: authorizationCode}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	minted, err := store.MintCredentialOffer(ctx, tx, orgID, spec)
	if errors.Is(err, store.ErrOfferClientCannotRedeem) {
		return fmt.Errorf("%w. Give the client that grant with `signari client set-grants`", err)
	}
	if err != nil {
		return err
	}
	offer, txPlain := minted.Offer, minted.TxCode

	blob, err := json.Marshal(offer)
	if err != nil {
		return err
	}

	// Publish the reference and its code together. Print neither until
	// the wallet can use the offer.
	var invocation string
	if byReference {
		root, err := rootKey()
		if err != nil {
			return err
		}
		invocation, err = store.OfferByReference(ctx, tx, root, orgID, blob, ttl)
		if err != nil {
			return err
		}
	} else {
		invocation = oid4vci.CredentialOfferURIScheme + "://?credential_offer=" + url.QueryEscape(string(blob))
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	fmt.Printf("credential offer for %s\n", email)
	fmt.Printf("  issuer    : %s\n", ci)
	fmt.Printf("  credential: %s\n", strings.Join(ids, ", "))
	fmt.Printf("  expires   : %s from now\n", ttl)
	fmt.Printf("\n%s\n\n%s\n", blob, invocation)
	if txPlain != "" {
		// Deliberately separate from everything above. §3.5: the transaction code
		// "MUST be sent via a different channel than the Credential Offer" —
		// printing it next to the offer for somebody to copy into the same
		// message would defeat the entire mechanism.
		fmt.Printf("\ntransaction code: %s\n", txPlain)
		fmt.Printf("  Send this to the holder by a DIFFERENT channel than the offer.\n")
		fmt.Printf("  It exists to stop somebody who photographed the QR code from\n")
		fmt.Printf("  redeeming it, so delivering both together protects nothing.\n")
		fmt.Printf("  %d wrong attempts end the offer.\n", oid4vci.MaxTxCodeAttempts)
	}
	return nil
}

// knownGrantTypes are the grants the token endpoint dispatches.
//
// Listed so `client set-grants` can refuse a typo. A grant type recorded on a
// client but never dispatched is a registration that looks like it did
// something, and the operator finds out at the first token request.
// knownGrantTypes is what the token endpoint dispatches (oauth.GrantTypes),
// not a list of its own: one kept here lacked CIBA, the UMA ticket grant and
// jwt-bearer, so no client could be registered for them and all three were
// refused as unauthorized_client to everybody.
var knownGrantTypes = oauth.GrantTypes

// clientSetGrants replaces the grant types a client may use.
//
// RFC 6749 §5.2: `unauthorized_client` is "The authenticated client is not
// authorized to use this authorization grant type" -- so which grants a client
// may use is registration data, and there was no way to set it. Every client
// carried the column default, which is why the device grant appeared to work
// for clients that were never registered for it: nothing checked.
func clientSetGrants(ctx context.Context, conn *pgx.Conn, clientID, grants string) error {
	if clientID == "" {
		return fmt.Errorf("give -client-id")
	}
	wanted := splitList(grants)
	// The rules are store.SetClientGrants', which the Admin API shares.
	if err := store.SetClientGrants(ctx, conn, clientID, wanted); err != nil {
		if errors.Is(err, store.ErrClientNotFound) {
			return fmt.Errorf("no client %q", clientID)
		}
		return err
	}
	// Token exchange is authorised by its own column, because the grant type
	// alone cannot say which audiences a client may exchange for.
	if slices.Contains(wanted, oauth.GrantTypeTokenExchange) {
		fmt.Printf("note: token exchange is authorised by its own permission and audience\n" +
			"      list, not by this one; grant it with `signari client set-exchange`.\n")
	}
	fmt.Printf("client %s\n  grant types: %s\n", clientID, strings.Join(wanted, ", "))
	return nil
}

// rarRegister records an RFC 9396 authorization details type.
//
// §10 says "The registration of authorization details types with the AS is
// outside the scope of this specification", so this command is our answer to a
// question the RFC deliberately leaves open. It registers FIELDS, not value
// schemas: §2.2 says the allowable values "are determined by the API being
// protected", which this server cannot check, and a validator that pretended to
// would look stricter than it is.
func rarRegister(ctx context.Context, conn *pgx.Conn, orgID, typ, fields, required, desc string) error {
	if orgID == "" {
		return fmt.Errorf("give -org")
	}
	if strings.TrimSpace(typ) == "" {
		return fmt.Errorf("give -type, the identifier clients will send in " +
			"authorization_details")
	}
	f := splitList(fields)
	req := splitList(required)
	// The rules -- §2.2's common fields only, every required one among them --
	// are store.RegisterDetailType's, which the Admin API shares.
	if err := store.RegisterDetailType(ctx, conn, orgID, store.DetailType{Type: typ, Fields: f,
		Required: req, Description: desc}); err != nil {
		return fmt.Errorf("registering the type: %w", err)
	}

	fmt.Printf("authorization details type %s\n", typ)
	fmt.Printf("  fields   : %s\n", strings.Join(f, ", "))
	if len(req) > 0 {
		fmt.Printf("  required : %s\n", strings.Join(req, ", "))
	}
	fmt.Printf("\nNo client may request it yet. Allow one with:\n")
	fmt.Printf("  signari rar allow -client-id <id> -type %s\n", typ)
	return nil
}

// rarAllow lets one client request one registered type.
//
// An allow-list rather than "any registered type", for the same reason group
// release is one: a client that can request every permission a deployment has
// ever defined is a client whose consent screen can say anything.
func rarAllow(ctx context.Context, conn *pgx.Conn, clientID, typ string) error {
	if clientID == "" || typ == "" {
		return fmt.Errorf("give -client-id and -type")
	}
	// The type is looked for in the client's own organisation.
	err := store.AllowClientDetailType(ctx, conn, clientID, typ)
	switch {
	case errors.Is(err, store.ErrClientNotFound):
		return fmt.Errorf("no client %q", clientID)
	case errors.Is(err, store.ErrInvalidDetailType):
		return fmt.Errorf("the client's organisation has no authorization details type %q; run "+
			"`signari rar register` first", typ)
	case err != nil:
		return err
	}
	fmt.Printf("client %s may now request authorization_details of type %s\n", clientID, typ)
	return nil
}

// rarList shows what is registered and who may ask for it.
func rarList(ctx context.Context, conn *pgx.Conn, format string) error {
	out, err := newOutput(format)
	if err != nil {
		return err
	}
	rows, err := conn.Query(ctx, `
		SELECT t.type, t.fields, t.required, COALESCE(t.description,''),
		       COALESCE(array_agg(c.client_id) FILTER (WHERE c.client_id IS NOT NULL), '{}')
		FROM core.authorization_detail_types t
		-- The organisation's own clients only: another's that allow a type of
		-- the same name are not this type's.
		LEFT JOIN core.client_authorization_detail_types c ON c.org_id = t.org_id AND c.type = t.type
		GROUP BY t.org_id, t.type, t.fields, t.required, t.description
		ORDER BY t.type`)
	if err != nil {
		return err
	}
	defer rows.Close()

	found := false
	for rows.Next() {
		var typ, desc string
		var fields, required, clients []string
		if err := rows.Scan(&typ, &fields, &required, &desc, &clients); err != nil {
			return err
		}
		found = true
		out.add(map[string]any{"type": typ, "description": desc, "fields": nonNilList(fields),
			"required": nonNilList(required), "clients": nonNilList(clients)})
		if !out.text() {
			continue
		}
		fmt.Printf("%s\n", typ)
		if desc != "" {
			fmt.Printf("  %s\n", desc)
		}
		fmt.Printf("  fields   : %s\n", strings.Join(fields, ", "))
		if len(required) > 0 {
			fmt.Printf("  required : %s\n", strings.Join(required, ", "))
		}
		if len(clients) == 0 {
			fmt.Printf("  clients  : none -- no client can request this yet\n")
		} else {
			fmt.Printf("  clients  : %s\n", strings.Join(clients, ", "))
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if !found && out.text() {
		fmt.Println("no authorization details types are registered")
	}
	return out.flush()
}

// credentialDefine registers a credential this issuer can mint.
//
// OID4VCI §12.2: the entry becomes one key of
// `credential_configurations_supported`, which is what a wallet reads to learn
// what it may ask for.
//
// requireAttestation is nil when -require-key-attestation was not given, which
// keeps an existing configuration's setting: redefining the claims must not
// quietly drop a requirement somebody set.
func credentialDefine(ctx context.Context, conn *pgx.Conn, orgID, configID, format, vct,
	always, selective string, lifetime time.Duration, displayName string,
	requireAttestation, deferred, walletInitiated, revocable *bool) error {

	if orgID == "" {
		return fmt.Errorf("give -org")
	}
	if strings.TrimSpace(configID) == "" {
		return fmt.Errorf("give -credential-configuration, the identifier a wallet " +
			"sends as credential_configuration_id")
	}
	if strings.TrimSpace(vct) == "" {
		return fmt.Errorf("give -vct, the credential type identifier. SD-JWT VC " +
			"section 3.2.2.1 requires a collision-resistant name, so use a URL you " +
			"control, e.g. https://example.com/identity_credential")
	}
	a, sel := splitList(always), splitList(selective)
	if len(a)+len(sel) == 0 {
		return fmt.Errorf("give -always and/or -selective: a credential carrying "+
			"no claims asserts nothing. Available: %s",
			strings.Join(store.CredentialClaims, ", "))
	}
	// The claims list, and a claim both always visible and selective, are
	// checked in store.CredentialSpec, as the Admin API checks them.
	required, err := store.DefineCredential(ctx, conn, orgID, store.CredentialSpec{ConfigID: configID, Format: format, VCT: vct,
		DisplayName: displayName, Always: a, Selective: sel, Lifetime: lifetime,
		RequireKeyAttestation: requireAttestation, Deferred: deferred, WalletInitiated: walletInitiated,
		Revocable: revocable})
	if err != nil {
		return err
	}

	fmt.Printf("credential configuration %s\n", configID)
	fmt.Printf("  vct       : %s\n", vct)
	if len(a) > 0 {
		fmt.Printf("  always    : %s\n", strings.Join(a, ", "))
	}
	if len(sel) > 0 {
		fmt.Printf("  selective : %s\n", strings.Join(sel, ", "))
	}
	if lifetime > 0 {
		fmt.Printf("  valid for : %s\n", lifetime)
	}
	if required {
		fmt.Printf("  key       : attested only (key_attestations_required); register the\n")
		fmt.Printf("              wallet provider with `signari attester add`\n")
	}
	if deferred != nil && *deferred {
		fmt.Printf("  issuance  : each request waits for `signari credential decide`, for as\n")
		fmt.Printf("              long as the wallet's token lasts\n")
	}
	if walletInitiated != nil && *walletInitiated {
		fmt.Printf("  who       : anybody who signs in here may ask for it from a wallet\n")
	}
	if revocable != nil && *revocable {
		fmt.Printf("  status    : each credential carries a place in a status list, and\n")
		fmt.Printf("              `signari credential revoke` takes it back\n")
	}
	fmt.Printf("\nThe claims under `always` are visible to EVERY verifier the holder\n")
	fmt.Printf("presents to. Only the `selective` ones can be withheld.\n")
	return nil
}

// credentialRequests shows what is waiting on a decision.
func credentialRequests(ctx context.Context, conn *pgx.Conn, orgID, format string) error {
	out, err := newOutput(format)
	if err != nil {
		return err
	}
	if orgID == "" {
		return fmt.Errorf("-org is required")
	}
	waiting, err := store.PendingCredentialRequests(ctx, conn, orgID)
	if err != nil {
		return err
	}
	if len(waiting) == 0 && out.text() {
		fmt.Println("nothing is waiting on a decision")
		return nil
	}
	for _, r := range waiting {
		out.add(map[string]any{"id": r.ID, "email": r.Email, "configuration": r.Configuration, "created_at": r.CreatedAt.UTC()})
		if out.text() {
			fmt.Printf("%s  %s  %s  %s\n", r.ID, r.CreatedAt.Format("2006-01-02 15:04:05"), r.Configuration, r.Email)
		}
	}
	return out.flush()
}

// credentialDecide approves or denies a waiting request. A decision stands.
func credentialDecide(ctx context.Context, conn *pgx.Conn, orgID, request, decision string) error {
	switch {
	case orgID == "" || request == "":
		return fmt.Errorf("-org and -request are required; `signari credential requests` lists them")
	case decision != "approve" && decision != "deny":
		return fmt.Errorf("-decision is approve or deny")
	}
	if err := store.DecideCredentialRequest(ctx, conn, orgID, request, decision == "approve"); err != nil {
		return err
	}
	fmt.Printf("%s: %s. The wallet learns it the next time it asks.\n", request, decision)
	return nil
}

// credentialList shows what this issuer publishes.
func credentialList(ctx context.Context, conn *pgx.Conn, format string) error {
	out, err := newOutput(format)
	if err != nil {
		return err
	}
	rows, err := conn.Query(ctx, `
		SELECT config_id, format, vct, always_claims, selective_claims,
		       COALESCE(display_name,'')
		FROM core.credential_configurations ORDER BY config_id`)
	if err != nil {
		return err
	}
	defer rows.Close()

	found := false
	for rows.Next() {
		var id, format, vct, display string
		var a, sel []string
		if err := rows.Scan(&id, &format, &vct, &a, &sel, &display); err != nil {
			return err
		}
		found = true
		out.add(map[string]any{"id": id, "format": format, "vct": vct, "always": nonNilList(a),
			"selective": nonNilList(sel), "display_name": display})
		if !out.text() {
			continue
		}
		fmt.Printf("%s (%s)\n", id, format)
		if display != "" {
			fmt.Printf("  %s\n", display)
		}
		fmt.Printf("  vct       : %s\n", vct)
		fmt.Printf("  always    : %s\n", strings.Join(a, ", "))
		fmt.Printf("  selective : %s\n", strings.Join(sel, ", "))
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if !found && out.text() {
		fmt.Println("this deployment issues no credentials")
	}
	return out.flush()
}

// credentialTrustRoot registers a CA an OID4VCI key proof's `x5c` chain may
// verify to (0150). Without one a chain is refused, never accepted on its own
// signature, which a self-signed certificate satisfies.
func credentialTrustRoot(ctx context.Context, conn *pgx.Conn, orgID, name, certPath string) error {
	if orgID == "" || name == "" || certPath == "" {
		return fmt.Errorf("credential trust-root needs -org, -name and -root-cert")
	}
	blob, err := os.ReadFile(certPath) // #nosec G304 -- the operator names the file
	if err != nil {
		return fmt.Errorf("reading the root certificate: %w", err)
	}
	// Exactly one certificate, and no key (store.ParseProofRootPEM).
	der, err := store.ParseProofRootPEM(blob)
	if err != nil {
		return fmt.Errorf("%s: %w", certPath, err)
	}
	cert, err := store.CheckProofRoot(der, time.Now())
	if err != nil {
		return err
	}
	if err := store.SetCredentialProofRoot(ctx, conn, orgID, name, der); err != nil {
		return err
	}
	fmt.Printf("trusted %q for x5c key proofs: %s, until %s\n", name, cert.Subject,
		cert.NotAfter.Format(time.DateOnly))
	return nil
}

// credentialRoots lists the roots x5c key proofs may verify to.
func credentialRoots(ctx context.Context, conn *pgx.Conn, format string) error {
	out, err := newOutput(format)
	if err != nil {
		return err
	}
	rows, err := conn.Query(ctx, `
		SELECT org_id::text, name, certificate FROM core.credential_proof_roots
		ORDER BY org_id, name`)
	if err != nil {
		return err
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		var org, name string
		var der []byte
		if err := rows.Scan(&org, &name, &der); err != nil {
			return err
		}
		found = true
		subject, until := "(does not parse)", ""
		var notAfter *time.Time
		if cert, perr := x509.ParseCertificate(der); perr == nil {
			subject, until = cert.Subject.String(), cert.NotAfter.Format(time.DateOnly)
			notAfter = utcPtr(&cert.NotAfter)
		}
		out.add(map[string]any{"org_id": org, "name": name, "subject": subject, "not_after": notAfter})
		if out.text() {
			fmt.Printf("%s  %s  %s  until %s\n", org, name, subject, until)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if !found && out.text() {
		fmt.Println("no roots: x5c key proofs are refused")
	}
	return out.flush()
}

// credentialUntrustRoot withdraws a root. Chains to it are refused from the
// next credential request, since the endpoint reads the roots on each one.
func credentialUntrustRoot(ctx context.Context, conn *pgx.Conn, orgID, name string) error {
	if orgID == "" || name == "" {
		return fmt.Errorf("credential untrust-root needs -org and -name")
	}
	if err := store.RemoveCredentialProofRoot(ctx, conn, orgID, name); errors.Is(err, store.ErrProofRootUnknown) {
		return fmt.Errorf("no root named %q in organisation %s", name, orgID)
	} else if err != nil {
		return err
	}
	fmt.Printf("no longer trusted for x5c key proofs: %q\n", name)
	return nil
}

// credentialIssued shows what can be revoked, an organisation's or one person's. Only a
// `-revocable` configuration leaves a record of what it issued.
func credentialIssued(ctx context.Context, conn *pgx.Conn, orgID, email, format string) error {
	if orgID == "" {
		return fmt.Errorf("credential issued needs -org")
	}
	out, err := newOutput(format)
	if err != nil {
		return err
	}
	userID := ""
	if email != "" {
		if userID, _, err = oneInOrg(ctx, conn, "users", "email_fold = lower($1)", email, orgID, "user with address"); err != nil {
			return err
		}
	}
	const pageSize = 500
	after, found := "", false
	for {
		page, err := store.IssuedCredentialsPage(ctx, conn, orgID, userID, after, pageSize)
		if err != nil {
			return err
		}
		for _, c := range page {
			found = true
			out.add(map[string]any{"id": c.ID, "configuration": c.Configuration, "user_id": c.UserID, "email": c.Email,
				"issued_at": c.IssuedAt.UTC(), "expires_at": utcPtr(c.ExpiresAt), "revoked_at": utcPtr(c.RevokedAt)})
			if out.text() {
				state := "valid"
				if c.RevokedAt != nil || c.UserID == "" {
					state = "revoked"
				}
				holder := c.Email
				if c.UserID == "" {
					holder = "(person removed)"
				}
				fmt.Printf("%s  %s  %s  %s  issued %s\n", c.ID, state, c.Configuration, holder,
					c.IssuedAt.UTC().Format(time.DateOnly))
			}
		}
		if len(page) < pageSize {
			break
		}
		after = page[len(page)-1].ID
	}
	if !found && out.text() {
		fmt.Println("nothing that can be revoked: only a revocable configuration keeps a record")
	}
	return out.flush()
}

// credentialRevoke takes back one credential or everything a person holds. It cannot be
// undone: a wallet that should hold one again is issued a new one, at a new place.
func credentialRevoke(ctx context.Context, conn *pgx.Conn, orgID, credentialID, email string) error {
	if orgID == "" || (credentialID == "") == (email == "") {
		return fmt.Errorf("credential revoke needs -org, and either -credential or -email")
	}
	var revoked int64
	var err error
	if email != "" {
		var userID string
		if userID, _, err = oneInOrg(ctx, conn, "users", "email_fold = lower($1)", email, orgID, "user with address"); err != nil {
			return err
		}
		revoked, err = store.RevokeCredentialsOf(ctx, conn, orgID, userID)
	} else {
		revoked, err = store.RevokeCredential(ctx, conn, orgID, credentialID)
	}
	if errors.Is(err, store.ErrIssuedCredentialUnknown) {
		return fmt.Errorf("no credential %s in organisation %s; `signari credential issued` shows them", credentialID, orgID)
	}
	if err != nil {
		return err
	}
	fmt.Printf("revoked %d. The status list says so from now; a verifier holding a copy may keep it for %s\n",
		revoked, oid4vci.StatusTokenTTL)
	return nil
}

// credentialEncryptionKey makes the key a wallet encrypts a credential request to
// (OpenID4VCI §10), or a new one. Until there is one the issuer offers no encryption at
// all, since a response may be sealed only for a request that was.
func credentialEncryptionKey(ctx context.Context, conn *pgx.Conn) error {
	instanceID, _, root, err := loadInstanceKeys(ctx, conn)
	if err != nil {
		return err
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// Take the configuration lock before the rotation lock, as the Admin API does.
	if err := store.LockConfigVersion(ctx, tx); err != nil {
		return err
	}
	key, err := keys.RotateEncryptionKey(ctx, tx, instanceID, root, "cli")
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	fmt.Printf("encryption key %s is published in the credential issuer metadata\n", key.KID())
	return nil
}

// attesterAdd registers a trusted Client Attester,
// draft-ietf-oauth-attestation-based-client-auth-10 §7.1 rule 4.
//
// Without at least one of these, no attestation can verify -- rule 4 requires
// the signature to check out against "a known and trusted Client Attester", and
// trust here means somebody deliberately registered the key.
func attesterAdd(ctx context.Context, conn *pgx.Conn, orgID, name, jwksPath, description string) error {
	if orgID == "" || name == "" || jwksPath == "" {
		return fmt.Errorf("attester add needs --org, --name and --attester-jwks")
	}
	blob, err := os.ReadFile(jwksPath)
	if err != nil {
		return fmt.Errorf("reading the attester JWKS: %w", err)
	}

	// Parsed before storing, and checked for private keys, by the writer the
	// Admin API shares. The description is for whoever reads `attester list`
	// later, which is where an operator decides whether an attester still
	// belongs; re-registering without one keeps the old.
	n, err := store.SetAttester(ctx, conn, orgID, name, blob, description)
	if err != nil {
		return fmt.Errorf("registering the client attester: %w", err)
	}
	fmt.Printf("registered client attester %q with %d key(s)\n", name, n)
	return nil
}

// attesterList shows who is trusted to vouch for clients.
func attesterList(ctx context.Context, conn *pgx.Conn, format string) error {
	out, err := newOutput(format)
	if err != nil {
		return err
	}
	rows, err := conn.Query(ctx, `
		SELECT org_id::text, name, jsonb_array_length(jwks->'keys'), created_at, COALESCE(description, '')
		FROM core.client_attesters ORDER BY org_id, name`)
	if err != nil {
		return err
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		var org, name, description string
		var keys int
		var created time.Time
		if err := rows.Scan(&org, &name, &keys, &created, &description); err != nil {
			return err
		}
		found = true
		out.add(map[string]any{"org_id": org, "name": name, "keys": keys, "created_at": created.UTC(),
			"description": description})
		if !out.text() {
			continue
		}
		fmt.Printf("%s  %-30s %d key(s)  %s\n", org, name, keys, created.Format(time.RFC3339))
		if description != "" {
			fmt.Printf("    %s\n", description)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if !found && out.text() {
		fmt.Println("no client attesters registered; attestation-based client " +
			"authentication cannot verify anything until one is added")
	}
	return out.flush()
}

// warnUndriven says which flows in a file were stored and will not run.
//
// Printed at the moment of installation, not only when a file is checked. An
// operator who applies a recovery flow has just been told it is deployed, and it
// is not: `/recover` is a hardcoded journey that never reads this document.
//
// The engine drives authentication, enrolment and recovery flows. The only
// designation it does not is `unenrolment`, and the reason is that there is no
// self-service unenrolment journey to drive -- see flow.Designation.Driven.
func warnUndriven(f *flow.File) {
	var undriven []string
	for i := range f.Flows {
		if !f.Flows[i].On.Driven() {
			undriven = append(undriven,
				fmt.Sprintf("%s (%s)", f.Flows[i].Name, f.Flows[i].On))
		}
	}
	if len(undriven) == 0 {
		return
	}
	fmt.Printf("\n  WARNING: %d flow(s) in this file are stored and NOT executed:\n",
		len(undriven))
	for _, u := range undriven {
		fmt.Printf("    - %s\n", u)
	}
	fmt.Printf("  This engine drives %s, %s and %s flows. It has no self-service\n"+
		"  %s journey at all -- deleting an account is `signari erase subject`\n"+
		"  and the admin API, which are operator actions rather than a sequence a\n"+
		"  subject walks -- so a flow declaring one is stored, checked, and has no\n"+
		"  endpoint to govern.\n",
		flow.Authentication, flow.Enrolment, flow.Recovery, flow.Unenrolment)
}

// clientSetDPoP pins a client to DPoP, per RFC 9449 §5.2.
//
//	"dpop_bound_access_tokens: A boolean value specifying whether the client
//	always uses DPoP for token requests ... If the value is true, the
//	authorization server MUST reject token requests from the client that do not
//	contain the DPoP header."
//
// Without this, whether a token is sender-constrained is decided per request by
// whether a proof happened to be attached. A client that means to be bound on
// every request cannot say so, and one request that omits the header quietly
// yields an ordinary bearer token -- a downgrade that needs no attack on DPoP,
// only the absence of a proof.
func clientSetDPoP(ctx context.Context, conn *pgx.Conn, clientID string, required bool) error {
	if clientID == "" {
		return fmt.Errorf("give -client-id")
	}
	if err := store.SetClientDPoP(ctx, conn, clientID, required); err != nil {
		if errors.Is(err, store.ErrClientNotFound) {
			return fmt.Errorf("no client %q", clientID)
		}
		return err
	}
	if required {
		fmt.Printf("%s now requires a DPoP proof on every token request\n", clientID)
	} else {
		fmt.Printf("%s no longer requires DPoP; tokens are bound only when a proof is sent\n", clientID)
	}
	return nil
}

// clientSetExchange grants or withdraws RFC 8693 token exchange, with the
// audiences the client may exchange for. Until it existed the permission had a
// reader on every exchange and no writer anywhere, while discovery advertised
// the grant, so no client could be given it.
func clientSetExchange(ctx context.Context, conn *pgx.Conn, clientID string, may bool, audiences string) error {
	if clientID == "" {
		return fmt.Errorf("give -client-id")
	}
	tx, err := beginEdit(ctx, conn) // the setter locks the client's row before it writes
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := store.SetClientExchange(ctx, tx, clientID, may, strings.Split(audiences, ",")); err != nil {
		switch {
		case errors.Is(err, store.ErrClientNotFound):
			return fmt.Errorf("no client %q", clientID)
		case errors.Is(err, store.ErrExchangeNeedsConfidentialClient):
			return fmt.Errorf("%s is a public client; %w, since a public client cannot prove "+
				"it is the one the permission was granted to", clientID, err)
		}
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if !may {
		fmt.Printf("%s may no longer exchange tokens\n", clientID)
		return nil
	}
	clean, _ := store.CleanExchangeAudiences(strings.Split(audiences, ","))
	if len(clean) == 0 {
		fmt.Printf("%s may exchange tokens for itself only\n", clientID)
	} else {
		fmt.Printf("%s may exchange tokens for itself and %s\n", clientID, strings.Join(clean, ", "))
	}
	return nil
}

// clientSetLogout registers a client's sign-out: where it may be sent after
// RP-initiated logout, and its front-channel logout URI. All three are set
// together, so the command's result is exactly what it was given.
func clientSetLogout(ctx context.Context, conn *pgx.Conn, clientID, postLogout, frontchannel string, sid bool,
	backchannel *string, backchannelSID *bool) error {
	if clientID == "" {
		return fmt.Errorf("give -client-id")
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, _, _, err := store.ClientLogoutOf(ctx, tx, clientID); err != nil {
		if errors.Is(err, store.ErrClientNotFound) {
			return fmt.Errorf("no client %q", clientID)
		}
		return err
	}
	uris := strings.Split(postLogout, ",")
	if err := store.SetClientLogout(ctx, tx, clientID, store.ClientLogout{
		PostLogoutRedirectURIs: &uris, FrontchannelURI: &frontchannel, FrontchannelSessionRequired: &sid,
		BackchannelURI: backchannel, BackchannelSessionRequired: backchannelSID,
	}); err != nil {
		return err
	}
	got, fc, fcSID, err := store.ClientLogoutOf(ctx, tx, clientID)
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if len(got) == 0 {
		fmt.Printf("%s: no post-logout redirect; RP-initiated logout ends on this server's page\n", clientID)
	} else {
		fmt.Printf("%s: post-logout redirects %s\n", clientID, strings.Join(got, ", "))
	}
	if fc == "" {
		fmt.Println("  no front-channel logout")
	} else {
		fmt.Printf("  front-channel logout %s (iss and sid added: %v)\n", fc, fcSID)
	}
	if backchannel != nil {
		if *backchannel == "" {
			fmt.Println("  no back-channel logout")
		} else {
			fmt.Printf("  back-channel logout %s\n", *backchannel)
		}
	}
	return nil
}

// clientSetLifetimes sets how long a client's access and refresh tokens live.
// Any may be given alone; the others keep their values. consent is a duration,
// "never", or "" to leave it.
func clientSetLifetimes(ctx context.Context, conn *pgx.Conn, clientID string, access, refresh time.Duration,
	grace *time.Duration, consent string) error {
	if clientID == "" || (access == 0 && refresh == 0 && grace == nil && consent == "") {
		return fmt.Errorf("give -client-id and any of -access-ttl, -refresh-ttl, -refresh-grace and -consent-ttl")
	}
	var consentTTL *time.Duration
	switch consent {
	case "":
	case "never":
		zero := time.Duration(0)
		consentTTL = &zero
	default:
		d, err := time.ParseDuration(consent)
		if err != nil || d <= 0 {
			return fmt.Errorf("-consent-ttl is a duration such as 2160h, or never, not %q", consent)
		}
		consentTTL = &d
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	before, err := store.ClientSettingsOf(ctx, tx, clientID)
	if errors.Is(err, store.ErrClientNotFound) {
		return fmt.Errorf("no client %q", clientID)
	}
	if err != nil {
		return err
	}
	var s store.ClientSettings
	if access != 0 {
		s.AccessTokenTTL = &access
	}
	if refresh != 0 {
		s.RefreshTokenTTL = &refresh
	}
	s.RefreshReuseGrace = grace
	s.ConsentLifetime = consentTTL
	if err := store.SetClientSettings(ctx, tx, clientID, s); err != nil {
		return err
	}
	after, err := store.ClientSettingsOf(ctx, tx, clientID)
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	fmt.Printf("%s: access tokens live %s, refresh tokens %s\n", clientID, after.AccessTokenTTL, after.RefreshTokenTTL)
	if after.RefreshReuseGrace > 0 {
		fmt.Printf("  a refresh token may be retried once within %s of being used\n", after.RefreshReuseGrace)
	}
	if after.ConsentLifetime == 0 {
		fmt.Println("  a person's consent to it does not expire")
	} else {
		fmt.Printf("  a person's consent to it lasts %s, then they are asked again\n", after.ConsentLifetime)
	}
	if after.AccessTokenTTL < before.AccessTokenTTL {
		// The window a revocation leaves open is what tokens already issued were
		// minted with, and this does not reach them.
		fmt.Printf("  access tokens issued before now keep the %s they were minted with\n",
			before.AccessTokenTTL)
	}
	return nil
}

// clientSetAlg sets the algorithms what the client is sent is signed with, refusing
// one the instance holds no active key for. alg is its ID and access tokens.
func clientSetAlg(ctx context.Context, conn *pgx.Conn, clientID, alg string,
	accessAlg, responseAlg, userinfoAlg, introspectionAlg *string) error {
	if clientID == "" || alg == "" && accessAlg == nil && responseAlg == nil && userinfoAlg == nil && introspectionAlg == nil {
		return fmt.Errorf("give -client-id and -alg, -access-alg, -response-alg, -userinfo-alg or -introspection-alg (%s)",
			strings.Join(store.ClientAlgorithms, ", "))
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	settings := store.ClientSettings{AccessTokenAlg: accessAlg, AuthorizationResponseAlg: responseAlg,
		UserinfoSignedAlg: userinfoAlg, IntrospectionSignedAlg: introspectionAlg}
	if alg != "" {
		settings.IDTokenAlg = &alg
	}
	if err := store.SetClientSettings(ctx, tx, clientID, settings); err != nil {
		if errors.Is(err, store.ErrClientNotFound) {
			return fmt.Errorf("no client %q", clientID)
		}
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if alg != "" {
		fmt.Printf("%s: ID tokens are signed with %s, and access tokens unless they are set apart\n", clientID, alg)
	}
	if accessAlg != nil && *accessAlg == "" {
		fmt.Printf("%s: access tokens are signed as its ID tokens are\n", clientID)
	} else if accessAlg != nil {
		fmt.Printf("%s: access tokens are signed with %s\n", clientID, *accessAlg)
	}
	if responseAlg != nil && *responseAlg == "" {
		fmt.Printf("%s: authorization responses are signed when a request asks, with RS256\n", clientID)
	} else if responseAlg != nil {
		fmt.Printf("%s: authorization responses are signed with %s, and a request has to ask for that\n",
			clientID, *responseAlg)
	}
	if userinfoAlg != nil && *userinfoAlg == "" {
		fmt.Printf("%s: userinfo answers in JSON\n", clientID)
	} else if userinfoAlg != nil {
		fmt.Printf("%s: userinfo answers in a JWT signed with %s\n", clientID, *userinfoAlg)
	}
	if introspectionAlg != nil && *introspectionAlg == "" {
		fmt.Printf("%s: an introspection answer as a JWT is signed RS256\n", clientID)
	} else if introspectionAlg != nil {
		fmt.Printf("%s: an introspection answer as a JWT is signed with %s\n", clientID, *introspectionAlg)
	}
	return nil
}

// parseWhen reads a moment given as a date (midnight UTC) or RFC 3339.
func parseWhen(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	return time.Parse("2006-01-02", s)
}

// instanceAddAlias registers a legacy issuer the instance `serve` would pick
// also claims, so a migrating client can be pinned to it.
func instanceAddAlias(ctx context.Context, conn *pgx.Conn, alias, retire string) error {
	if alias == "" {
		return fmt.Errorf("give -alias, the legacy issuer URL relying parties still compare against")
	}
	var retireAfter *time.Time
	if retire != "" {
		t, err := parseWhen(retire)
		if err != nil {
			return fmt.Errorf("-retire-after %q: want YYYY-MM-DD or RFC 3339", retire)
		}
		retireAfter = &t
	}
	instanceID, issuer, err := selectInstance(ctx, conn, os.Getenv("SIGNARI_ISSUER"))
	if err != nil {
		return err
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := store.AddIssuerAlias(ctx, tx, instanceID, alias, retireAfter); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	fmt.Printf("%s now also claims %s\n", issuer, alias)
	if retireAfter == nil {
		fmt.Println("  no retirement planned; aliases are for cutover, so set one with -retire-after")
	} else {
		fmt.Printf("  accepted until %s\n", retireAfter.UTC().Format(time.RFC3339))
	}
	fmt.Println("  pin a client to it with `signari client set-issuer-alias`")
	return nil
}

// instanceRetireAlias stops accepting an alias, now unless told when.
func instanceRetireAlias(ctx context.Context, conn *pgx.Conn, alias, retire string) error {
	if alias == "" {
		return fmt.Errorf("give -alias")
	}
	at := time.Now()
	if retire != "" {
		t, err := parseWhen(retire)
		if err != nil {
			return fmt.Errorf("-retire-after %q: want YYYY-MM-DD or RFC 3339", retire)
		}
		at = t
	}
	instanceID, issuer, err := selectInstance(ctx, conn, os.Getenv("SIGNARI_ISSUER"))
	if err != nil {
		return err
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := store.RetireIssuerAlias(ctx, tx, instanceID, alias, at); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	fmt.Printf("%s: %s is retired from %s\n", issuer, alias, at.UTC().Format(time.RFC3339))
	if list, err := store.IssuerAliases(ctx, conn, instanceID); err == nil {
		for _, a := range list {
			if a.Issuer == alias && a.Pinned > 0 {
				fmt.Printf("  %d client(s) pinned to it get %s from then on; relying parties still "+
					"comparing against the alias will refuse their tokens\n", a.Pinned, issuer)
			}
		}
	}
	return nil
}

// instanceAliases lists the instance's aliases and who is pinned to each.
func instanceAliases(ctx context.Context, conn *pgx.Conn, format string) error {
	out, err := newOutput(format)
	if err != nil {
		return err
	}
	instanceID, issuer, err := selectInstance(ctx, conn, os.Getenv("SIGNARI_ISSUER"))
	if err != nil {
		return err
	}
	list, err := store.IssuerAliases(ctx, conn, instanceID)
	if err != nil {
		return err
	}
	if !out.text() {
		for _, a := range list {
			out.add(map[string]any{"issuer": a.Issuer, "retire_after": utcPtr(a.RetireAfter), "pinned": a.Pinned})
		}
		return out.flush()
	}
	if len(list) == 0 {
		fmt.Printf("%s claims no other issuer\n", issuer)
		return nil
	}
	for _, a := range list {
		when := "no retirement planned"
		if a.RetireAfter != nil {
			when = "accepted until " + a.RetireAfter.UTC().Format(time.RFC3339)
			if !a.RetireAfter.After(time.Now()) {
				when = "retired " + a.RetireAfter.UTC().Format(time.RFC3339)
			}
		}
		fmt.Printf("%s  %s, %d client(s) pinned\n", a.Issuer, when, a.Pinned)
	}
	return nil
}

// clientSetSwitch writes one of a client's on/off settings and says what it
// now means.
func clientSetSwitch(ctx context.Context, conn *pgx.Conn, clientID string, s store.ClientSettings, now string) error {
	if clientID == "" {
		return fmt.Errorf("give -client-id")
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := store.SetClientSettings(ctx, tx, clientID, s); err != nil {
		if errors.Is(err, store.ErrClientNotFound) {
			return fmt.Errorf("no client %q", clientID)
		}
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	fmt.Printf("%s: %s\n", clientID, now)
	return nil
}

func clientSetExchangeContainment(ctx context.Context, conn *pgx.Conn, clientID string, on bool) error {
	if clientID == "" {
		return fmt.Errorf("give -client-id")
	}
	if err := store.SetClientExchangeContainment(ctx, conn, clientID, on); err != nil {
		if errors.Is(err, store.ErrClientNotFound) {
			return fmt.Errorf("no client %q", clientID)
		}
		return err
	}
	if on {
		fmt.Printf("%s may now only exchange subject tokens it holds or is named in the audience of\n", clientID)
	} else {
		fmt.Printf("%s may exchange any valid subject token, bounded by its audience allow-list\n", clientID)
	}
	return nil
}
