# Changelog

Each release, what it changes and what you need to know before upgrading to it.
Versions are `vMAJOR.MINOR.PATCH`; before 1.0, a minor version may change behaviour,
and its entry says how.

## v0.5.2 — 2027-01-02

**Plan downtime before upgrading from v0.5.1.** Finish pending wallet
requests, back up the database and stop all old engine nodes. Apply
[migrations 310 through 313](docs/schema-versions.md) with v0.5.2
before starting the new nodes. Migration 313 prevents older binaries
from serving the upgraded database. Keep the pre-upgrade backup for rollback.

Check [HTTPS and proxy settings](docs/upgrading.md#check-the-listening-address)
and use a new filename for each personal data export. Wallets with older
attested refresh tokens need a fresh sign-in.

The [OpenID4VCI 1.0 with HAIP 1.0 issuer listing](https://openid.net/certification/certified-oid4vci-haip-final/)
covers Signari 2026.12.31 (25d07cd7) for wallet-initiated SD-JWT VC issuance.
It does not extend to v0.5.2.

- **[Personal data exports](docs/data-export.md#save-a-copy-from-the-command-line).**
  `signari export subject -out` now requires a new file name. Scripts that
  reuse a path must choose a different one for each export. This keeps
  personal data out of existing files that other users can read.

- **[Custom sign-in pages](docs/headless-sign-in.md).** Check saved page
  addresses before upgrading. Signari refuses user information and
  malformed queries in the address. It reserves the `authz` parameter
  for the sign-in request.

- **Secret files.** The command line now requires a regular file for
  configuration secrets and remote access credentials. It checks the open
  file before reading it. If you use a pipe or device, switch to a private
  file before upgrading.

- **[Refresh tokens for attested applications](docs/attestation-based-client-auth.md#renewing-a-token).**
  Signari checks the original instance key on renewal. Apply migration 313
  and upgrade all issuers together. Older refresh tokens for attested
  applications require a fresh sign-in.

- **[Wallet credential signing](docs/oid4vci.md#send-a-signing-certificate-to-wallets).**
  Issuers can include their certificate chain in SD-JWT credentials and
  status lists and signed issuer metadata. Configure the active and next
  signing keys before rotation. Discovery lists available credential scopes.
  Attested wallets can optionally renew access during a live session.
  The [wallet setting](docs/oid4vci.md#let-a-wallet-renew-access-while-the-holder-is-signed-in)
  is off by default.

- **[Third Party-Initiated Login](docs/dynamic-registration.md#let-someone-start-sign-in-from-another-site).**
  Signari now saves and returns an application's HTTPS `initiate_login_uri`
  and rejects HTTP addresses. The portal sends the issuer only when an
  administrator has chosen the same address for the link. The Admin API
  and SDKs show the application's choice in `registered_initiate_login_uri`.

- **[Helm upgrades](deploy/helm/signari/README.md#check-the-secret-before-upgrading).**
  Helm now rejects `extraEnv` overrides that conflict with the engine's
  database, root key, issuer or chart-managed listeners. Check your saved
  values before upgrading. The operator example uses the chart's default
  Admin API port and Service name for release `signari`.

- **[Sign-in prompts](docs/prompts.md#check-a-custom-sign-in-flow).**
  `signari doctor` warns when a custom sign-in flow has a route that can
  skip an enabled prompt. The warning leaves the flow unchanged.
- **[Nested groups](docs/groups.md).** `signari plan` now catches loops
  that involve groups already in the organisation. The database still
  checks for loops when you apply a change.

- **[YAML files](docs/upgrading.md#check-your-yaml-files).**
  Signari now refuses a file with more than one document. Older versions
  used only the first. Existing rules stay in effect. Run `signari doctor`
  to find saved policies, flows and authorization models that need review.
  Check your original configuration and prompt files separately.

- **[Kerberos directory sync](docs/kerberos.md#directory-sync).**
  A refused listing or a read error now stops the import. Use MIT
  `kadmin` 1.14 or later. The keytab check matches the complete service
  name and Kerberos realm. Registration rejects a conflicting realm
  in the service name.

- **[SAML request signatures](docs/saml.md#signing-requests-from-shibboleth).**
  Signari's metadata now tells applications which SHA-256 methods to use.
  Refresh the metadata in Shibboleth. For browserless sign-in with an RSA
  key, set the signature and digest methods explicitly.

- **[Linux directory accounts](docs/ldap.md#check-imported-numbers).**
  If an imported user number matches a group number in the same
  organisation, Signari withholds the person's POSIX account details.
  Ordinary LDAP entries remain available. Run `signari doctor` to check
  for overlaps. Review file ownership before renumbering, then refresh
  the directory cache on each host.

- **[LDAP](docs/ldap.md#read-more-than-500-entries).** A search now
  respects the client's total entry limit across pages. Keep the same
  connection and use each page cookie once. If access changes during a
  search, discard any incomplete results. A failed bind clears the
  previous identity. Reconnect applications that use [LDAP outposts](docs/outposts.md)
  after upgrading the core so they receive proofs tied to the account ID.

- **[UMA access requests](docs/uma.md#resource-owner-intervention).**
  A denial now ends the request on the next poll. Expired requests
  cannot be approved. Polling tickets last long enough for the configured
  interval. Use the newest ticket on each poll and stop on
  `request_denied`. A different set of permissions for the same person,
  client and resource server must wait until the open request closes.

- **[Forward authentication](docs/forward-auth.md#nginx).** If you copied
  the nginx example, configure a trusted CA bundle and enable certificate
  verification for requests to Signari. The Traefik, Caddy and Envoy
  examples now copy all five identity headers from Signari, including
  groups and the signed identity. Update your proxy configuration and
  check it before reloading. An engine upgrade leaves those files alone.

- **[API access](docs/resource-indicators.md).** A client can request an
  authorization code with an API scope and a registered resource without
  asking for an ID token. See the [MCP guide](docs/mcp-authorization.md).
  Code exchange and refresh now honor a request for a subset of approved
  resources. A resource outside that grant returns `invalid_target`.
  Clients that used to send an unrelated resource must correct it or
  start a new authorization.

- **RADIUS.** Use [`signari radius add-client -secret-file`](docs/radius.md#register-a-device-and-start-the-listener)
  to keep the network device's shared secret out of command arguments.
  Existing registrations and the `-secret` option still work.

- **Device benchmarks.** [Ordinary polling](tools/bench/README.md#repeating-a-device-measurement)
  now reports the wait and request time separately. Rapid polling uses
  fresh codes after warm-up and separates pending replies from slowdowns.
  Device tests require verified HTTPS and both endpoints on the issuer's
  origin. They omit response bodies from errors. Treat older device
  benchmark logs as sensitive if a request failed.

- **Active Directory.** Signari stops a sync when account flags or
  identifiers are unreadable, an identifier repeats or a nested group
  search returns a person outside the initial result. Check
  [directory reader permissions](docs/ldap-source.md#check-an-active-directory-source)
  before upgrading. LDAP connection tests now process at most five
  entries even when the server returns more.

- **Directory sync.** A returning user with a changed email now gets the
  new address and access in one transaction. A changed address loses its
  old verification. If the directory cannot change an administrator's
  address, that account stays inactive until the addresses agree. Review
  previously changed addresses separately. This update does not change
  existing verification records retroactively.
- **LDAP.** Use `signari dir add -ldap-password-file` to keep the bind
  password out of command arguments. Signari checks custom LDAP filter
  syntax when you register a source. See the [FreeIPA guide](docs/ldap-source.md#import-a-team-from-freeipa).

- **Helm upgrade.** Earlier charts passed every key in the engine Secret
  to the serving pod, including any migration and backup credentials.
  The chart now selects keys for each workload. Before upgrading,
  [list any extra settings](deploy/helm/signari/README.md#check-the-secret-before-upgrading)
  you need from an existing Secret. Rotate privileged database passwords
  that the previous pods received once those pods have stopped.

- **Kubernetes operator.** The operator can save one-time credentials with
  the permissions in the shipped manifest. It checks the output Secret
  before applying the file and records any unconfirmed keys. Use the final
  HTTPS address before you upgrade. The operator refuses redirects and
  allows HTTP only for loopback tests without a CA. If a previous apply
  lost a credential, [check the Secret and replace the credential](operator/README.md#if-the-operator-cannot-finish).

- **Terraform provider.** You can trust a private Admin API certificate
  with `SIGNARI_ADMIN_CA_FILE`. Set the final HTTPS address before you
  upgrade. The provider refuses redirects and accepts HTTP only on loopback
  without TLS settings. When someone changes an existing configuration
  after you save a plan, the provider tells you to review a new plan.
  [Try the provider with OpenTofu](terraform-provider-signari/README.md#try-the-provider).

- **Configuration plans.** [Preview a group and apply it](docs/config-as-code.md#planning-and-applying).
  One apply now advances the configuration version once, so a second
  Terraform edit can proceed. Terraform and the Kubernetes operator reject
  incomplete previews. If you manage admin tokens in Terraform, run a fresh
  plan after upgrading to pick up their configuration version.

- **Conditional Admin API writes.** The [Go and TypeScript clients](docs/sdk.md)
  stop before sending a write if you pass an unusable version. To make an
  unconditional write, omit the version option. The [Admin API](docs/admin-api.md#conditional-writes)
  rejects blank or repeated `If-Match` headers and versions with a sign
  or extra leading zeros.

- **Wallet consent.** Wallets can [request credentials by scope](docs/oid4vci.md#request-a-credential-by-scope).
  Signari now shows the approval page when a wallet sends `prompt=consent`
  with authorization details alone. Removing a wallet's `openid_credential`
  permission stops code redemption, refresh and collection for those grants.
  Upgrade all serving nodes before using the new scopes.

- **Wallet encryption policy.** Schema 0311 keeps encryption optional
  for existing issuers. Upgrade all serving nodes before requiring
  encryption. Older nodes ignore the setting. Publish a key, then
  [choose when wallets must encrypt](docs/oid4vci.md#choose-when-wallets-must-encrypt)
  using the CLI or Admin API. The policy also covers pending approvals.

- **Wallet delivery.** A signing or encryption failure before commit
  leaves the holder's challenge available for retry. Concurrent issuer
  key rotations run in sequence. Wallets must send `application/json`
  or `application/jwt` at both credential endpoints. Omit unused response
  encryption settings instead of sending `null`. See
  [encrypted credential delivery](docs/oid4vci.md#a-credential-only-the-wallet-can-read).

- **Credential offers.** A failed token signature leaves the offer available
  for retry. Used, expired or exhausted offers stop appearing at their links.
  Before [inviting a holder to sign in](docs/oid4vci.md#invite-one-person-to-collect-a-credential),
  allow the wallet to request `openid_credential`. Wallets that send
  `issuer_state` must request only the credentials in that offer.

- **Wallet consent.** Holders can see which credential fields are always
  visible, which they can choose to reveal and which the wallet requires.
  A wallet that asks for specific fields receives the fixed claims and
  only the requested optional disclosures. After an upgrade, start a new
  sign-in for older wallet grants that lack the approved settings.
  [Set up a wallet and issue a staff badge](docs/oid4vci.md#a-wallet-that-asks-first).

- **Wallet credentials.** Finish waiting requests before upgrading the
  issuers together. Migration 310 changes how Signari saves these requests. Wallets must submit unfinished requests
  again. Signari now checks the original credential settings and required
  claims at collection. Concurrent requests leave one issuance record per
  revocable credential. A signing or encryption failure leaves the approval
  available for retry. See [deferred issuance](docs/oid4vci.md#a-credential-somebody-has-to-look-at-first).

- **Authorization.** A service with the same ID as a person could inherit
  that person's group and session facts. Signari now keeps the two
  identities separate. Give services their own grants. [Searches](docs/authorization.md#paging-through-search-results)
  respect the requested subject type, resource properties and page size.
  Include the subject type in all three searches.

- **Dynamic registration.** An initial access token now spends a use
  only when Signari saves the application. Concurrent requests respect
  the organisation's [registration limit](docs/dynamic-registration.md#the-limits).
  Registration and updates now refuse a scope request if none of the
  requested scopes are allowed. Reading the application also shows its
  saved authentication, signing and sign-out settings.

- **Device and backchannel sign-in.** When a poll waits for a database
  lock, Signari now checks expiry and records the poll time after the
  wait. A code that expired during the wait could previously appear
  to be pending.

- **Backchannel sign-in.** [Push clients](docs/ciba.md#set-up-a-callback)
  now receive a refusal when the person declines. Successful responses
  bind the signed ID token to the request and the tokens delivered with
  it. A failed callback now retries with the original response. Check that
  your application handles refusals and repeated messages.

- **Provisioning checks.** `scim verify` now checks Google Workspace and
  Microsoft Entra ID alongside SCIM. Missing account status makes the check
  fail. Scripts should also check the exit status of `scim sync`, which
  now reports a failure when a change fails or a group cannot be read.
- Sync removes inactive and out-of-scope members from managed groups.
  [Returning after suspension](docs/scim.md#when-someone-returns) requires
  the original linked account to be active at the service. Signari leaves
  the suspension in place for review.

- **Outbound provisioning.** A [bulk removal](docs/provisioning.md#the-safety-limit)
  now requires confirmation for at least five linked accounts and more
  than 25% of managed accounts at a target. Previews distinguish suspensions
  from deletions. Review the scope before confirming a run.
- Signari now follows short SCIM pages to the end and refuses incomplete
  account lists before recreating accounts. The Google and Entra targets
  also check each page of group members.

- **Cloud directory sync.** Signari now requests nested group IDs from
  Microsoft Graph with the required query settings. It asks Google for
  only the fields it uses. A failed or incomplete page stops the sync
  before any accounts or groups change. Review the [permissions and
  page limits](docs/directory-sync.md#a-failed-page-is-an-error) before upgrading.
- **Network sign-in.** Signari now stops at startup if it cannot recognise
  the [certificate field](docs/eap-tls.md#which-field-is-the-identity) you choose
  for EAP-TLS. Leaving it unset still selects the common name. The `upn`
  setting now reads long user principal names and refuses certificates
  with blank or multiple principal names.
- **Directory sync.** StartTLS now verifies each LDAP replica against the
  hostname in its URL. Attribute names can use different capitalisation.
  The [sync guide](docs/directory-sync.md#add-a-source-and-sync-it) and
  the command explain how to take a new source out of preview mode.
- Account updates, mapped attributes and group membership changes now
  commit together. A refused group change rolls back the whole sync.
  The removal limit also applies to fractions above the threshold.
  A zero limit prevents all account deactivations and group removals.
  Signari now adds and removes memberships in batches.
- **SAML sign-in.** Signari now accepts a signed assertion when the provider
  declares its XML namespace on the surrounding response. Previously, a
  valid sign-in could fail with an undeclared namespace error. Signari
  still checks both signatures when the provider signs both elements.
- **Go console preview.** Updated [Laravel Go](https://github.com/laravel/go-framework/blob/v0.7.0/CHANGELOG.md)
  from v0.4.0 to v0.7.0. The preview still uses Go 1.27.5 or newer.
  Existing `TRUSTED_PROXIES` settings continue to work. PHP remains the default console.
- **PHP console security updates.** The console now uses `nette/php-generator`
  4.2.7, `nette/utils` 4.1.7 and `openspout/openspout` 4.33.3. If you run
  the console from source, run `composer install` in `admin/` to install
  the fixes from the updated lockfile.
- On the [device sign-in page](docs/device-flow.md#rate-limiting), confirming
  a code you already entered no longer uses a second code attempt. Older
  themes still work. Device and backchannel sign-ins collect an approval in
  fewer database calls and check that the session belongs to the approver.
- When two tabs answer the same device request, the second tab can no longer
  report a refusal after the first approved it. Signari also checks that the
  code is still valid after waiting for the database.
- When token issuance takes a second or longer, `expires_in` now reports the
  whole seconds left on the access token. The engine withholds the token if
  less than a second remains or the database fails to commit the exchange.
- The token endpoint reads fewer client settings for common requests.
  Token and UserInfo responses also use a faster JSON writer for common claims.
- Sign-in and token requests now group related database reads. The engine keeps
  the authorization code available for a retry if token signing fails.
  Public keys and discovery documents refresh when their source changes.
- The [provider comparison](docs/comparison.md#performance-results) shows the latest five-provider measurements and the exact build tested.
- The public listener requires HTTPS outside loopback unless you set
  `SIGNARI_ALLOW_HTTP=1` for a trusted proxy. Give both TLS files or neither.
  [Check the listening address](docs/upgrading.md#check-the-listening-address) before upgrading.
  The Compose demo publishes the engine on the local machine only.
- The [first application guide](docs/first-application.md) explains how to find a stopped service and check the Express example.
- [Rebuild a release](docs/rebuilding.md) compares the published binary with a fresh build of its tag.
  [Statement coverage](https://github.com/Binary-ly/signari/tree/coverage) tracks both the engine and PHP console.

## v0.5.1 — 2026-12-19

Signari now asks for confirmation when an application starts a sign-out with
an ID token from another session or an unregistered return address. The OpenID
Foundation flagged this during certification review. There are no database
migrations. You can replace the v0.5.0 binary in place.

- **OpenID Connect certification.** The OpenID Foundation
  [lists Signari v0.5.1](https://openid.net/certification/certified-openid-connect-implementations/)
  for Basic, Config, Form Post, RP-Initiated Logout, Front-Channel Logout
  and Back-Channel Logout. [See what each profile covers](https://signari.dev/certifications#oidc).
- **A sign-out asks first unless its `id_token_hint` is for this browser's session.**
  Any `id_token_hint` that Signari had signed let an application's sign-out skip the
  "Sign out?" question, whichever session it came from. Sent with a
  `post_logout_redirect_uri` that was not registered, or a registered one with a query
  added, it signed the person out without asking and left them at a signed-out page.
  OpenID's RP-Initiated Logout requires the question then, and the OpenID Foundation's
  certification review found it missing. Now the question is skipped only for a hint
  that Signari signed for a session this browser holds, whose application matches any
  `client_id`, returning only to an address that application registered.
  [Signing out](docs/logout.md#when-signari-asks-first) lists the conditions.
- **Dependency updates.** The PHP console updates Guzzle to 8.8.1, its PSR-7
  library to 3.7.0 and several Symfony components to 8.2.2. The Django
  quickstart moves to 6.1.4. Install from the updated Composer lock file and
  hashed Python requirements when upgrading those components.
- **Go console preview.** The preview now uses Laravel Go v0.4.0 and needs
  Go 1.27.5 or newer. The PHP console remains the default. The engine still
  builds with Go 1.26.12.
- **Uptime reporting.** The probe records failures before the workflow reports
  them. Gaps over 30 minutes interrupt incidents and no longer count toward the
  90 days of observation.
- **Test coverage.** CI checks [documentation examples](docs/README.md) and
  runs the offline flow and policy examples. A separate [Linux startup
  check](docs/fuzzing.md#checking-the-linux-build) builds and starts all 22
  fuzz targets on x86-64.
  The [benchmark tool](tools/bench/README.md) can repeat measurements and
  counts device polling slowdowns separately.
- **The security packages' tests are held to a mutation score.** For eight packages,
  including client authentication, DPoP, tokens, MFA and outbound requests, CI changes
  one operator at a time and runs the package's tests against each change. It fails when
  a package's tests catch fewer of these changes, or run less of the package, than
  [tools/mutate/baseline.json](tools/mutate/baseline.json) records. The first run found
  checks that no test in their package covered, and tests for them came with it. They
  cover a request object made for another server, a DPoP header with two proofs, a
  `cnf` or `act` claim mapped onto an access token, and a CA bundle, which must add to
  the system's roots rather than replace them. Each check already worked.
- **Releases carry SLSA Build Level 3 provenance.** The release workflow has the SLSA
  framework's generic generator make provenance for the binary and its SBOM, in jobs of
  its own that sign it under an identity the rebuild's steps cannot use, and attaches it
  as `signari-<tag>.slsa.intoto.jsonl`. [SECURITY.md](SECURITY.md) says how to check it
  with `slsa-verifier`, and CI checks the newest release's the same way.

## v0.5.0 — 2026-12-11

v0.5.0 is about running Signari. CI now follows the backup runbook to a second
PostgreSQL server, and kills one of three copies while people sign in. The public
deployment's uptime is published every five minutes. Someone who had never seen
Signari installed it from signari.dev alone, and this release fixes what they ran
into, including help that printed the database password. It has no migrations, so
you can replace the binary in place.

- **Help no longer prints the database password.** Every command's `-h` showed the
  `-dsn` default, which is `SIGNARI_DSN`, so with the environment file loaded it
  printed the engine's database password in clear, ready to be pasted into an issue.
  Help now shows it as `xxxxx`, in a URL and in a `password=` setting alike.
- **`signari setup` names the organisation.** Its summary has an `Organisation` line
  with the id `signari client create -org` takes. Once the organisation had an owner,
  nothing printed it.
- **Installing on a server, as someone new to Signari found it.** The installation page
  says to install PostgreSQL first and how, and that a proxy on another machine needs
  `-addr` as well as `-trusted-proxies`. The [Go quickstart](docs/quickstart-go.md)
  clones the repository, names its Go version, says where `<org-id>` comes from, and
  listens on port 8090, clear of the 8080 setup gives Signari.
- **`signari keys list` with the wrong root key says so.** It failed with "unwrapping
  key …: cipher: message authentication failed", and the
  [backup runbook](docs/runbook-backup-restore.md#verifying-a-restore-worked) told you to
  look for "unwrapping subject key (is the root key correct?)", so a dump restored with
  another backup's key did not match the warning written for it. It now fails with
  "unwrapping signing key … (is the root key correct?)", and the runbook quotes that.
- **CI follows the backup runbook on every change.** It signs a person in, backs the
  database up with the root key, signs them out everywhere, destroys the deployment,
  restores it on a second PostgreSQL server and checks that the ended session is refused
  after `restore finalize` while a new sign-in works.
- **CI kills a copy of Signari while people sign in.** It runs three copies on one
  database behind a load balancer, has six people sign in through it again and again,
  kills one with `SIGKILL`, and fails if any sign-in fails without a request in flight
  on that copy. [Running several copies](docs/high-availability.md#when-a-copy-dies)
  now says what a copy's death costs and what the load balancer must do.
- **The public deployment's uptime is published.** Every five minutes a workflow asks
  https://conformance.signari.dev for discovery, its signing keys and its sign-in page,
  and has its token endpoint refuse an unknown application, which needs the database.
  Every probe, the uptime they show and every incident are kept on the repository's
  [`uptime` branch](https://github.com/Binary-ly/signari/tree/uptime).

## v0.4.0 — 2026-12-11

v0.4.0 is about staying stable from one release to the next. It writes down what
stays stable and how a part is retired, has CI hold every change to the last release,
and moves Signari past five Go advisories and the console past five more. It has no
migrations, so you can replace the binary in place. One change reaches applications
without any setting: a back-channel logout notice goes to the address the application
has when the notice is sent.

- **A back-channel logout notice goes where the application takes notices when it is
  sent.** A notice was sent to the address the application had when the notice was
  queued, and it is retried for minutes, so an application that changed its
  `backchannel_logout_uri` in that time kept being sent logout tokens at the address it
  gave up. Now each attempt reads the application's address. A notice for an
  application that has removed its address, or been deleted, is closed at once with
  that reason in Logout delivery, where it was retried until it parked. Notices queued
  by v0.3.0 are delivered the same way after the upgrade.
- **A `one_of` branch with no condition can be written as its bare name**, `- password`,
  as a stage can. It was refused with "expected a stage name or a mapping", and the
  flow in [external factors](docs/external-factors.md) was written that way.
- **What stays stable from one release to the next is written down.**
  [Deprecations](docs/deprecations.md) lists what holds from one release to the next,
  what does not, how a part is retired and what is retired today, which is nothing.
- **CI holds each change to the last release.** On every push it compares the Admin
  API's OpenAPI document, and `config.schema.json`, with the last release's, and fails
  on a change that would refuse a request or a configuration file the release took, or
  drop something it returned. It reads every configuration, flow and policy file the
  docs show, and those of the last release's docs. It also installs every earlier
  release from its published binary, writes a person, an application, a group, an
  admin token and a sign-in with it, upgrades to the change, and checks that each
  still works.
- **Each release checks the claims Signari 1.0 will make.** `release/v1.json` lists
  them with the evidence for each, and `tools/v1check` works out from that evidence
  whether each one holds. The release workflow runs it before it signs anything.
  Before v1.0 it reports the claims and holds nothing back; from v1.0, a release
  whose claims do not all hold is not signed and gets no image.
- The console is being rebuilt in Go, on Laravel Go, in `admin-go/`. It is not part
  of the release: Compose and the Helm chart still run the PHP console in `admin/`.
- **Built with Go 1.26.12 and `golang.org/x/net` v0.65.0**, past five Go advisories
  reachable from Signari's HTTP client and server: GO-2026-7037, GO-2026-7039,
  GO-2026-7051 and GO-2026-7052, CPU and memory exhaustion through media types,
  multipart headers, IDNA processing and HTTP/2 trailers; and GO-2026-7049, an HTTP/2
  connection made through an HTTPS proxy pooled under the target's name. Go 1.26.12 is
  now the floor for building from source.
- The console's `league/commonmark` is 2.10.12, past three advisories of denial of
  service through regular expressions in Markdown parsing.
- The console's Guzzle HTTP client is past the two advisories published against
  `guzzlehttp/guzzle` 8.6.0: response header lines that could be read as separate
  headers, and proxy credentials the stream handler could send to a tunnelled origin.

## v0.3.0 — 2026-12-10

v0.3.0 adds the `address` and `phone` scopes and the rest of OpenID Connect's standard
claims, and fixes three defects. Its two migrations can run under v0.2.2, so the usual
[upgrade order](docs/upgrading.md) applies. One change reaches applications without any
setting: an application granted `profile` now also receives `updated_at`, and `locale`
for a person who has one.

- **The `address` and `phone` scopes, and the rest of OpenID Connect's standard
  claims.** A person can now hold `middle_name`, `nickname`, `profile`, `picture`,
  `website`, `gender`, `birthdate`, `zoneinfo`, `phone_number` with
  `phone_number_verified`, and an `address`, set through `PATCH /admin/users/{id}` and
  read back by `GET`. `profile` releases them with the names, and `locale` and
  `updated_at` too. `address` releases the address, and `phone` the phone number.
  Each is released only when it is set, in the ID token and at userinfo alike, and
  discovery lists the new scopes and claims. The phone number is the claim's alone,
  not the number SMS sign-in codes go to. The consent screen's line for `profile`
  now says it brings more than a name.
- **An application can keep scope claims out of its ID tokens.** With
  `signari client set-id-token-claims -in-id-token=false`, or
  `scope_claims_in_id_token: false` in the client PATCH and `apply`, its ID tokens
  carry only the claims its `claims` parameter asks for under `id_token`, and it reads
  the rest from userinfo, which is how OpenID Connect describes the code flow.
  A refreshed ID token carries the same ones. Applications are unchanged until you
  set it.
- **A replayed authorization code revokes its access token even when there is no
  refresh token.** A second redemption of a code revoked the refresh tokens of its
  session, which reached the access token only through a refresh token. A sign-in
  without `offline_access` has none, so its access token kept working at userinfo
  after the code was replayed. Such a code now records its access token, and a
  replay revokes it.
- **A DPoP proof's `htu` is compared after normalisation.** A proof naming
  `https://host:443/path`, or the host in other letter case, was refused for
  `https://host/path`. The scheme and host are now compared without case, a default
  port counts as no port, and an empty path as `/`.
- **A client PATCH that sets only `require_state`, `require_signed_request_object` or
  one of the response algorithms is applied.** It was refused with
  `nothing_to_change`, because the check for settings in the request did not list
  them. They were applied when the request also set another setting.

## v0.2.2 — 2026-12-10

v0.2.2 fixes a security defect in organisation-scoped Admin API tokens, present since
v0.1.0: the first entry below says what it allowed and what to check. Upgrade if you
hand out such tokens.

- **An Admin API token scoped to one organisation stays inside it on five more routes.**
  - `POST /admin/subjects/{id}/erase` erased a person in another organisation, and did
    not wait for a second person even where that organisation requires one.
  - `GET /admin/clients/{id}/id-jag-audiences`, `GET .../kerberos-realms` and
    `GET .../identity-providers/{slug}/saml-keys` read another organisation's
    settings.
  - `PATCH /admin/users/{id}` with a `password` checked the password against another
    organisation's person before refusing. Its answer said whether the password
    contained their address, or matched one they had used before.

  Each now answers 403 `outside_token_organisation`. Unscoped tokens are not affected.
  `GET /admin/clients/{id}/id-jag-audiences` for a client that does not exist now
  answers 404 `client_not_found`, as setting or removing one does, instead of an empty
  list.
  If you hand out organisation-scoped tokens, check the audit log for
  `admin.subject_erased` events whose organisation differs from the token's.
- **`GET /admin/me` names every scope a role holds.** It added the scopes a role's own
  scopes imply only one step deep. An organisation owner's `organizations:write`
  implies `relations:write`, which implies `relations:read`, and that last one was
  left out, so the console hid the Relations screen from owners, who may read it.
- **The console's sign-in lasts.** It asked for no `offline_access`, so Signari issued
  no refresh token and the sign-in ended with its first access token, minutes after it
  began.
- **Six of the console's table filters filter.** Applications' "Disabled only",
  "Public clients without PKCE" and "No back-channel logout endpoint", People's
  "Imported hash not yet upgraded" and "Ready for passwordless (2+ passkeys)", and
  Logout deliveries' "No endpoint registered" each left the list unchanged.
- **Admin API tokens show their scopes in the console.** The Scopes column was empty
  for every token.
- **The console offers Erase only for people already deactivated.** Signari erases an
  active person only when the same request asks it to deactivate them, which the
  console's Erase does not, so for an active person it failed with
  `account_still_active`. Deactivate first, then erase.
- **Signari starts on PostgreSQL 18.** A release refuses to start on a database whose
  schema differs from the one it was built for, and compares a fingerprint of it.
  PostgreSQL 18 records each column's NOT NULL a second time, as a constraint, so
  the same schema fingerprinted differently there. Every release so far refused to
  start on 18 with "schema fingerprint mismatch", although `signari setup` had
  finished and `signari doctor` found nothing critical. The fingerprint now counts a
  NOT NULL once, by its column, so a database on 18 matches. A database set up on 18
  by an earlier release needs nothing done: the upgraded engine starts on it. 18 is
  still not among the versions the test suites run on, which `signari doctor` says.
- **`signari setup` no longer chooses a port another program holds.** Behind a proxy,
  setup has Signari listen on `127.0.0.1:8080`, and wrote that address even when
  another program already listened there, such as CrowdSec's local API, so the
  service failed to start. It now takes the next free port up to 8099 and names it
  in its summary. An `-addr` you give, or an address an earlier run wrote, is kept.
- **`signari doctor` checks the issuer `serve` uses.** With `SIGNARI_ISSUER` unset,
  `serve` uses the only instance there is, but `doctor` reported "no issuer is
  configured" as a critical finding and exited non-zero, failing any deploy step it
  gated. It now checks that instance's issuer. With no instance, or several, the
  finding stands, since `serve` would not start either.
- **`signari role grant` and `role revoke` write the organisation's role events.** They
  now write `admin.role_granted` and `admin.role_revoked`, as the Admin API does, naming
  the role, the person or application and the group, with `via` set to `cli` and the
  operator. Until now the only record was the generic one every command leaves, which
  names the flags but not their values, so the trail could not say who was made an
  organisation's owner.
- **A command on an application is recorded in that application's organisation.**
  `signari client set-admin-api` and the other commands that take `-client-id` but no
  `-org` left their audit record in no organisation's trail. The record is now in the
  application's organisation, and names the application.
- **The Go Admin API client can hand on an answer unchanged.** With
  `signariadmin.Body(&dst)`, a call keeps a successful answer's bytes in `dst` exactly
  as the server wrote them, instead of decoding them. Use it for a subject's export,
  where decoding and encoding again would reorder its fields and round large numbers.
- **The OpenAPI document declares everything a RADIUS authorization carries.**
  `GET /admin/organizations/{orgID}/radius-authorizations` has returned each group's
  `session_timeout`, `class` and `vendor_attributes` since v0.1.0, but the document
  left all three out of its schema, so the generated Go and TypeScript clients had no
  fields for them. The document and both clients now have them.
- **Signed and encrypted objects are read only in the compact serialization.** Every
  JWT, key proof, client assertion, request object, Security Event Token, Entity
  Statement, Trust Mark and encrypted response Signari receives is now read in the
  compact form, which is the only form a JWT takes. Until now the JSON serialization
  was parsed too, so a Security Event Token sent as JSON with one signature was
  accepted. One sent with several signatures was already refused.
- **Audit streaming reports a batch whose position it could not save.** When the sink
  accepted a batch but the stream's position could not be saved afterwards, the pump
  reported success, so the next pass sent the batch again with nothing in the log to
  explain the duplicate. It now logs `audit streaming batch failed` with the reason.
- **The `federation`, `trust-mark` and `client-metadata` commands work on a database
  with several instances.** They now act on the instance `SIGNARI_ISSUER` names, as
  every other command does. Until now they ignored it, so with more than one instance
  they always refused, with an error telling you to set the variable they did not read.
- **A Trust Anchor's organisation has to be in its own instance.** `signari federation
  add-anchor` and the Admin API's `PUT .../federation/anchors` accepted an
  organisation of another instance. Relying parties the anchor vouched for were then
  registered there, so one instance's anchor admitted clients to another instance's
  people. Both now refuse it, as the client-metadata rules already did. An anchor
  already set this way keeps working until it is set again; `signari federation
  anchors` shows each anchor's organisation.
- **A provisioning target in dry-run mode is only ever previewed.** Until now
  `signari scim sync -apply`, and the Admin API's sync with `{"apply": true}`, ran on
  it. A Google Workspace or Entra target was then written to for real, since neither
  read the setting. A SCIM target sent nothing but recorded links with no account
  behind them, so a sync with two or more people to create failed. With
  `-on-deactivate delete` it also dropped the links of accounts it had not deleted,
  so they were never deleted after dry run was turned off. Such a sync now previews,
  and answers `applied: false`.
- **`signari idp apple-secret` seals the client secret it mints.** It stored the
  secret unsealed, where every other provider secret is sealed with the root key. So
  after it ran, the Apple provider could not be loaded for sign-in, and
  `signari keys rewrap-root` stopped at it.
- **`signari uma requests` no longer crashes for an organisation with no
  authorization model.** With a request waiting, it stopped on a nil pointer. It now
  lists the request and says there is no relation to grant until a model is
  installed, as the Admin API already did.
- **The janitor's pass line counts every sweep.** Spent attestation challenges, used
  assertions and request objects, and poll events left by a receiver that stopped
  were swept without being counted. A pass that did only those logged nothing.
- **`signari scim verify` no longer says a target it skipped agrees.** A Google
  Workspace or Entra target has no SCIM interface to read, and was skipped. The
  summary then said every target agreed with the directory. It now says how many
  targets were not verified.
- **The installer takes a prefix and a staging directory,** as `--prefix` and
  `--destdir` or `PREFIX` and `DESTDIR` in the environment. The prefix chooses where
  the program goes. The staging directory builds a package's tree: the program and
  the service's unit, and nothing else on the machine. See
  [installation](docs/installation.md#where-it-installs).
- The console's Laravel framework and Carbon dependencies are past the advisories
  published on 4 and 10 December 2026: numeric validation that an extreme exponent
  could make exhaust resources, and two Carbon methods that took quadratic time in
  the length of their input.
- CI now measures statement coverage of the engine and the console on every change,
  runs staticcheck on the engine and the Terraform provider, and checks the console
  with Pint and Larastan.

## v0.2.1 — 2026-11-30

- **The sign-in pages and the console are drawn in Signari's identity by default:**
  IBM Plex, the drawn wordmark in the header when an organisation sets no logo or name,
  square panels, and a new palette for light and dark. An organisation's own brand
  settings still apply over it. A deployment that relied on the old defaults looks
  different after the upgrade; [theming](docs/theming.md) lists the new ones.
- **The Go and Express quickstarts were open to login cross-site request forgery.**
  Each kept a sign-in's `state` on its server without tying it to the browser that
  began the sign-in. So somebody could begin a sign-in, stop at the callback, and send
  that link to another person, whose browser would then be signed in to the
  application as them. RFC 6749 section 10.12 says a client MUST protect its
  redirection URI from this. Both now keep the `state` in a cookie as well, and refuse
  a callback that does not bring it. **If you copied either into an application, make
  the same change.** The Next.js, Django, Spring Boot and Laravel quickstarts were not
  affected. The engine was not affected: this is the application's check.
- CI now signs in to all six quickstarts in Chrome whenever they, the compose stack or
  the engine change: with a password, by single sign-on, and with a callback opened
  in a browser that did not begin the sign-in, which each must refuse.
- **The engine's container image is published** with each release, as
  `ghcr.io/binary-ly/signari:<version>`, the image the Helm chart deploys. Until now
  the chart named an image no release had published, so an install could not pull
  it. The image holds the release binary itself, checked byte for byte, and is
  signed with cosign, with the binary's SBOM and SLSA build provenance attested to
  its digest. [The security policy](SECURITY.md) says how to check one.
- The Helm chart is at 0.2.1 and deploys the engine's 0.2.1 image. Its page now says
  the console's images are not published yet, and how to give it your own.
- **A Trust Anchor can set `trust_mark_owners` and `trust_mark_issuers`.**
  `signari trust-mark owners` and `trust-mark issuers` refused both from every entity,
  by a rule written before the engine served the `federation_fetch_endpoint` a Trust
  Anchor must publish. They are now refused only from an entity with
  `authority_hints`, which the specification says every reader must ignore them from.
- The console's Symfony and league/csv dependencies are past the advisories published
  on 25 November 2026, among them the mailer's `require_tls` bypass by a man in the
  middle and URL generation to another host.
- [Doctor](docs/doctor.md) lists all 41 of its checks, and a test fails the build
  when a check and the page disagree, as the command and setting references already
  did.
- The console's README is a guide to running it, each quickstart has a README, the
  Terraform provider's and the Admin API clients' pages say how to use them while
  none is published to a registry, and NOTICE.md names its dependencies' licences
  correctly.
- **The Admin API clients are Apache-2.0.** `sdk/go` and `sdk/typescript` were
  AGPL-3.0 like the rest, so a program importing one to automate Signari took on
  AGPL's terms. The engine, console, operator and Terraform provider stay AGPL-3.0.
- Each release carries the licences of everything its binary links, as
  `<binary>.licenses.txt`, written by the new `scripts/third-party-licenses.sh`. CI
  runs it on every change, so a dependency without a licence fails then.
- SECURITY.md says a report is acknowledged within five business days, and what to
  do without access to GitHub's private reporting.
- The architecture decision records the code cites as ADR-001 to ADR-012 are in the
  repository's `adr/` folder.
- The feature pages describe how Signari behaves now. The accounts of how defects were
  found, which several pages carried, are condensed into
  [Before v0.1.0](#before-v010) below, and the private work plan's item numbers are
  gone from the code's comments.
- The repository has issue forms, a pull request checklist and a
  [code of conduct](CODE_OF_CONDUCT.md), and the README shows the status of CI, the
  conformance plans and the quickstarts.
- Two tests that could fail for reasons outside themselves are fixed: one compared the
  configuration version with a value other packages move at the same time, and one
  took the planner's walk of a tiny table for a missing index.

## v0.2.0 — 2026-11-25

- **`serve` refuses a privileged database role.** When `SIGNARI_DSN`, or
  `SIGNARI_READ_DSN` with the Admin API on, signs in as, acts as or may `SET ROLE`
  to a superuser or a `BYPASSRLS` role, `serve` now stops at startup, saying so.
  The engine's own role reads every organisation by design; what such a role adds
  is power over the database server the engine never needs: running programs and
  reading files on it, changing its configuration, every database on the cluster,
  and every row-level policy. v0.1.0's README and its compose file both served as
  a superuser, so **a
  deployment that followed either stops after this upgrade** until it serves as
  `signari_engine`: [Upgrading](docs/upgrading.md) ("Serving as signari_engine") says how,
  with `signari setup` against the existing database or two commands by hand.
  `-allow-rls-bypass` or `SIGNARI_ALLOW_RLS_BYPASS=1` starts it as before, with a
  warning, and `signari doctor` reports such a role as critical either way.
- **`signari setup`** takes a machine with PostgreSQL 16 or newer to a deployment
  its first administrator can sign in to, serving as `signari_engine` with a
  generated password, and asks at a terminal only what it cannot work out. A
  second run changes nothing; `-dry-run` prints the plan, `-check` exits 0 when
  everything is there and 2 when not, and `-json` prints one line for a script.
  See [the command reference](docs/cli.md).
- **A one-line installer**, `scripts/install.sh`, fetched from the repository
  (`https://raw.githubusercontent.com/Binary-ly/signari/main/scripts/install.sh`)
  until signari.dev serves it: it installs a release only once its SHA-256, and
  with cosign its signature, match, makes the systemd service as root, and runs
  `signari setup` on a release that has it, as this one does. Given
  `--version v0.1.0`, which has no setup, it installs that release and points to
  its manual steps.
- `signari setup` appends each run to a log, `/var/log/signari/setup.log` for root,
  with every secret in it replaced, and a failed run prints the log's last 15 lines.
- For an `https://` issuer, `signari setup` settles who ends TLS, `-tls`: a proxy in
  front, certificate files, or nobody yet. It offers Let's Encrypt's certificate for
  the issuer's host when there is one, and copies each renewal with a certbot hook.
- `signari setup -compose <dir>` writes a compose project instead of setting up the
  machine: PostgreSQL 17, a one-shot setup service and the engine, with the passwords
  and the root key written only when they are missing.
- **`signari uninstall`** removes what the installer and `signari setup` made, exactly
  as their manifest lists it. The root key and the database stay unless
  `-delete-root-key` or `-drop-database` is given, and each is confirmed.
- `signari healthcheck` exits 0 when the engine answers `/readyz`, for a container's
  healthcheck in an image with no shell or `curl`.
- The installer refuses a release older than the one installed unless given
  `--allow-downgrade`, and says to restart a running service once it replaces the
  binary.
- **The sign-up and reset forms ask for the password policy's real minimum.** v0.1.0's
  forms said 8 characters, in their hint and their `minlength`, while the policy
  refused anything shorter than 15, so a password that followed the form was refused.
  They now say and enforce the policy's minimum: 15, or what
  `SIGNARI_PASSWORD_MIN_LENGTH` raises it to.
- **Erasure and backups.** v0.1.0's docs said an erased person's ciphertext was
  unreadable in backups too. A backup taken before the erasure still holds their key,
  wrapped under the root key, and their account in the clear, until that backup is
  deleted. [Erasure](docs/erasure.md) and [the command reference](docs/cli.md) now say so.
- **New documentation**, for someone who has never run an identity provider: an
  introduction, installation, a first application that ends in a real sign-in, how
  Signari works, the protocols explained and a glossary. Troubleshooting is arranged
  by the exact error message, and the reference pages are rewritten in the same plain
  style.
- `serve` takes its listen address from `SIGNARI_ADDR` when `-addr` is not given.
- The compose stack's engine serves as `signari_engine`, with a password an init
  script gives it on a fresh volume; a volume made before needs it set once, as
  `deploy/postgres-init/20-engine-role.sh` says.
- **pgx 5.13.0**, past two advisories against the PostgreSQL driver: SQL injection in
  simple-protocol batches (GHSA-j38q-h3ph-jjpq, before 5.12.0) and `require_auth` /
  `channel_binding` enforcement skipped by a server that omits AuthenticationOk
  (GHSA-95fj-3fxw-g62g). Neither path was in use: the engine's queries do not run in
  the simple protocol, which `signari doctor` reports as critical, and nothing sets
  `require_auth`. **Check your `SIGNARI_DSN`**: pgx now parses connection strings as
  libpq does, so in a URL a `+` in a query value is a literal plus, a repeated parameter
  takes its last value, and an IPv6 host must be in brackets.
- **go-ldap 3.4.15 refuses a malformed filter** it used to repair silently, such as an
  unclosed `(&(a=b)x`. An LDAP directory source whose user filter (`-filter`) was
  malformed now fails its sync with the parser's error, instead of searching with a
  different filter than the one written.
- Also cbor 2.10.0 (stale map entries after a null key or value), etree 1.8.1,
  maxminddb 2.9.1 (a crafted database could exhaust memory), and the operator's
  Kubernetes libraries (0.37.2) and controller-runtime (0.25.3).
- **Releases are signed.** `.github/workflows/release.yml` rebuilds each published
  release from its tag and, only if the binary comes out byte-identical, signs the
  binary and its SBOM with cosign and records SLSA build provenance. v0.1.0 was
  signed this way after its release; [the security policy](SECURITY.md) says how to check a download.
- The SBOM no longer records the hashes of the SBOM tool's own executable, which
  differed with wherever the tool was installed, so it is the same on any machine.
- The release's provenance is attached beside the binary as `.intoto.jsonl`.
- **Dependencies.** go-jose 4.1.9, `golang.org/x/crypto` 0.59.0, `x/net` 0.63.0 and
  `x/sys` 0.50.0, past published advisories, none of which `govulncheck` found
  reachable. The workflows' actions are pinned by commit, the Node examples install
  from a lockfile with `npm ci`, and the Django example's requirements carry hashes.
  Dependabot proposes updates weekly.
- **Batched authorization questions are faster on deep folder trees.** When an
  application asks `POST /access/v1/evaluations` about many documents in one folder,
  the engine reads the folders above them once for the batch, rather than starting
  each document's search up the folders afresh. A batch of a hundred documents in one
  deep folder went from 46 to 162 batches a second at one client.
- **A CLI write and an Admin API write at once no longer deadlock.** The operator CLI
  took the configuration version's row after the rows it wrote; the Admin API,
  `signari apply` and an SSF receiver changing its stream take it before. So a
  command and an API write to the same client, provider or organisation, or adding
  two people to one organisation, could each hold what the other waited for, and
  PostgreSQL ended one of them a second later: a 500 from the API, or a failed
  command. Every CLI write now takes the version's row first. Migration 0307 runs
  the version's trigger before each statement rather than after it, and in a CLI
  session the audit trail's append takes the row before its own lock. The commands
  that lock a row by reading it before they write take the row themselves.
- Migration 0307 is not compatible with the release before, since it changes the
  triggers on tables that release writes: stop it before migrating, as
  [Schema versions](docs/schema-versions.md) says, and keep the backup [Upgrading](docs/upgrading.md) asks for,
  which is the way back.
- An SSF verification refused for coming too soon says in `Retry-After` how long its
  window has left, not the whole 30 seconds, and [Shared Signals](docs/ssf-caep.md) says how the
  windows fall.

## v0.1.0 — 2026-11-22

The first public release.

### What is in it

- **One Go binary and one PostgreSQL database.** The engine serves the protocols, the
  sign-in pages and the Admin API, and carries the `signari` operator CLI. The console
  (`admin/`, Laravel) reads the engine's data through versioned views and writes only
  through the Admin API; the database's own grants keep the two apart.
- **OAuth 2.0 and OpenID Connect:** authorization code with PKCE, refresh token
  rotation, client credentials, the device grant (RFC 8628), CIBA, token exchange
  (RFC 8693), JWT bearer (RFC 7523), PAR (RFC 9126), DPoP (RFC 9449), rich
  authorization requests (RFC 9396), mutual TLS (RFC 8705), dynamic registration
  (RFC 7591), introspection, revocation, and RP-initiated, front-channel and
  back-channel logout.
- **The rest of an estate:** SAML 2.0 in both directions, WS-Federation, LDAP as a
  server and as a source, RADIUS with EAP-TLS, Kerberos/SPNEGO, SCIM in both
  directions, OID4VCI credential issuance, OpenID Federation, UMA 2.0, AuthZEN and
  Shared Signals/CAEP.
- **Configuration as files:** sign-in flows, access policy and configuration are files
  with their own tests (`signari flow test`, `signari policy test`), planned before they
  are applied (`signari plan`).
- **Integrations:** a Terraform provider, a Kubernetes operator, Go and TypeScript
  clients of the Admin API, and a Helm chart.

### Conformance

Every OpenID Foundation conformance plan this release targets was run whole, from a
fresh clone, with no failed condition: Config, Basic and Form Post OP; RP-Initiated,
Front-Channel and Back-Channel Logout; FAPI 2.0 Security Profile (private_key_jwt with
DPoP, and both mutual-TLS variants) and Message Signing; the OID4VCI issuer plans; and
four OID4VP verifier plans. The results are in
[deploy/conformance/README.md](deploy/conformance/README.md). Two plans cannot pass by
design: Hybrid's `code token` and `code id_token token` and the Dynamic OP plan, since
the provider never puts an access token in the front channel.

### Security

- No publicly known vulnerability is fixed in this release; there are no earlier
  releases to have had one.
- Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes.
- Release builds are reproducible (built twice and compared byte for byte) and come with
  CycloneDX SBOMs for the binary and the image. Release artefacts are not yet signed.
- Not yet independently audited.

### Requirements

PostgreSQL 17, the version the compose file, the Helm chart and the test suite use, and
Go 1.26.11 or later to build from source. The README's quick start runs it;
[docs/upgrading.md](docs/upgrading.md) covers moving to later releases.

## Before v0.1.0

Defects found and fixed while Signari was being built, before its first release, so no
released version has them. Each was first written up on the page of the feature it
touched. They are kept here, by area, so that the reason for a rule can still be found
once the page describes only the rule. A date is given where the record had one.

### Audit trail

- **Audit entries written at the same moment forked the chain.** Each append read the
  chain's tail under a row lock, which under `READ COMMITTED` did not serialise
  appenders, so two entries could claim the same predecessor and verification reported
  tampering on data nobody had touched. Running two instances made it frequent enough to
  notice. Appends now take a transaction-scoped advisory lock on the chain, and a test
  with 12 concurrent writers looks for any shared predecessor.
- **Deleting an organisation or an admin token rewrote audit history.** Two foreign keys
  with `ON DELETE SET NULL` cleared `org_id` and `admin_token_id`, which are inside the
  chain hash, so the first export reported the chain broken at entry 371. Migration 0043
  dropped both, and `TestRevokingATokenDoesNotRewriteHistory` asserts they stay gone.
- **An identifier spelled differently from its stored form broke the chain.** The hash
  covered an ID as the caller wrote it, while PostgreSQL stored the canonical form, so
  such an Admin API request left an entry that never verified. IDs now go through
  PostgreSQL before they are hashed.
- **After a checkpoint, the report pointed at the old break.** It named the disclaimed
  fork at entry 136 when the real problem was a row deleted at 5635. It now names the
  first break after the checkpoint.
- **An export could hold more rows than its verification had read** (October 2026). The
  chain was verified in one snapshot and the rows were read in another. Both are now read
  from one snapshot.
- **Every LDAP rename put both usernames in the audit trail** (October 2026), in
  plaintext in the row's detail, inside the hash chain, where erasure cannot reach. A
  rename records that the username moved, not what to, and names the entry by its
  subject ID.
- **A refused LDAP write was a log line, not an audit entry** (October 2026). The line
  named the account, and an attempt to change the directory without permission did not
  appear in the trail. It is audited as `ldap.write_refused`, with the operation, by the
  account's subject ID.
- **An entry's time sat outside its hash** (October 2026). `occurred_at` defaulted to the
  database's clock and was not hashed, so a row's time could be rewritten and the chain
  still verified. The engine sets it, and from hash version 2 the hash covers it.
- **About 115 commands wrote and recorded nothing** (October 2026), among them granting
  impersonation, rotating keys and creating admin tokens. Migration 0140's triggers
  notice that a command wrote, and every command that writes leaves a record, its own or
  `admin.cli_command`.
- **The audit table carried a `detail_enc` column nothing wrote or read** (October
  2026). It was meant for personal detail sealed under the subject's key, and was
  dropped. The chain hashes the plaintext `detail`, so nothing personal is written
  there.
- **The trail could only grow** (October 2026): nothing could shrink it without breaking
  the chain. `signari audit archive` moves the oldest entries to a file that verifies on
  its own, and the trail left verifies from it.
- **A one-client admin token read the entire organisation's trail**, every other
  client's events included. A token narrowed to clients or groups reads only the events
  about its own objects.
- **`PATCH /admin/clients/{id}` wrote no audit event**, so disabling a client, which cuts
  a compromised integration off from every person at once, left no record of who did
  it. Adding admin token attribution to the trail showed it. It is audited now.
- **An event subscription could name a type nothing records** (October 2026). The
  name was stored, and the subscription received nothing. Such a name is refused now,
  with the nearest one suggested.
- **A RADIUS outpost's sign-ins were recorded as LDAP binds naming no outpost**
  (November 2026), and every wrong password was recorded twice, which doubled the
  sign-in counts on `/metrics` too. Each password an outpost checks is recorded once
  now, with `via` set to the protocol it arrived on and `outpost` to the outpost's name.

### Authorization

- **`deny_on_first_deny` did not stop at a failed entry** (August 2026). A malformed entry
  or an errored decision skipped the short-circuit check, so later entries were evaluated
  anyway, though Authorization API 1.0 §7.1.2.1 counts an error as a denial.
  `TestTheBatchLoopHasNoContinuePastTheShortCircuit` fails if that comes back.
- **Search results were cut at 1000 with no `next_token`** (August 2026), which §8.2.2
  requires when a response does not hold every result. Searches are now paged by keyset.
- **Requests with unknown fields were refused** (August 2026), though §10.1.1 says a
  receiver must ignore them. They are ignored now, and a misspelled required field is
  reported as missing.
- **A body with a duplicate JSON member reached policy evaluation** (August 2026). Go's
  decoder merged the repeated object into the first, so a proxy that kept the last copy
  saw a different subject from the one Signari decided on. Duplicates are refused at any
  depth by `internal/jsonstrict`.
- **An evaluation without `resource.id` was answered as a denial** (August 2026), rather
  than as the malformed request it was. It is now a 400 naming the field.
- **Deleting a person or a group left their grants behind** (October 2026), so a group
  made later under the same name held every grant the old one had. A deletion now removes
  the grants in the same statement.
- **Resource and subject search answered from the relation graph alone** (October 2026),
  and listed a document for a subject whose missing second factor would have refused it.
  Each candidate is now evaluated in full, as `/access/v1/evaluation` evaluates it.
- **Default-deny could not be written in an access policy.** The first design expected
  it to be a rule with no `when`, but every matching rule applies, so such a rule also
  matched the requests the earlier rules had approved, and denied them. It is
  `default: deny` at the top of the file.
- **The access policy was asked only at the authorization endpoint, the portal, remote
  access and WS-Federation** (October 2026). A deny rule for an application blocked its
  browser sign-ins, and still let through its smart-TV, SAML and CIBA ones, and every
  refresh of a token already issued. It is asked at every way into an application.
- **A grant with no sign-in behind it was decided like a refresh** (October 2026). A rule
  admitting an application only from the office network held at its sign-in page, and
  did nothing about anybody holding an assertion for it. Such a grant refuses a
  where-from condition now.
- **Forward authentication checked neither host nor organisation nor policy**
  (October 2026). Anyone who could sign in anywhere in the deployment passed every
  protected host of every organisation. The verify endpoint now checks that the host
  is one of the signed-in person's organisation's protected hosts and is enabled, and
  that the access policy allows it.
- **At forward authentication, the travel condition let everybody through** (October
  2026). The network and device conditions refused there, because the request comes
  from the proxy and carries its address. The travel condition read the missing
  address as "not checked" and counted that as met. All three refuse there now.
- **The Traefik and Caddy forward-authentication recipes pointed at `/proxy/verify`**
  (October 2026), and `signari proxy check` passed them. Traefik and Caddy hand a
  `401` to the browser as it is, so a person behind them saw an error page and was
  never sent to sign in. The recipes point at `/proxy/verify/redirect` now, and the
  check's browser probe fails a set-up that strands a browser on the `401`.
- **Every forward-authentication path rule minded case** (November 2026), so an
  application that did not had to be given each spelling a `deny` should cover. A
  `deny` or `auth` rule now meets every spelling of its path, and a `public` rule only
  the spelling written.
- **The forward-authentication recheck read only the session row.** So a deactivation
  that ended no session, such as a SCIM PUT with `"active": false`, left the proxy
  cookie working for the rest of its 30 minutes. The recheck reads the person as well
  now.
- **A `users:write` admin token could take over an administrator**, because a check
  read an ID more strictly than the write it guarded, and PostgreSQL accepts other
  spellings of the same uuid, braced or with a hyphen after every four digits. An ID
  in a path or a body must now be a UUID in its canonical form, so every check, write
  and audit record names the row the same way.
- **A `users:write` admin token could take over or remove an account that may
  impersonate.** Setting `may_impersonate` was never possible through the Admin API,
  but joining a flagged group was, and joining is what grants the power. A
  `users:write` token could also change a flagged member's email address, remove
  their factors, set their attributes or delete them. Each is now refused with
  `403 privileged_target`, unless the token also holds `privileged-users:write`.
- **The UMA permission endpoint took a client's own credentials** (November 2026),
  though UMA §1.3 requires a protection API access token (PAT). They are answered `401`
  now, and a resource server gets an organisation's PAT by the client credentials grant
  instead.

### Client authentication and tokens

- **FAPI 2.0.** Signari now binds the authorisation code to the DPoP key.
  A missing PKCE verifier returns `invalid_grant` instead of `invalid_request`.

- **The token endpoint asked for a secret from an application that had authenticated
  another way.** It decided whether any authentication was present before it looked at a
  `private_key_jwt` assertion or an attestation, and told both "client authentication is
  required". It now reads the method registered for the application.
- **A confidential client could not exist without a secret.** A CHECK constraint from the
  days when a secret was the only credential required one. The rule is now "some
  credential".
- **`private_key_jwt` failed at `/oauth2/par`.** The accepted audiences were the issuer
  and the token endpoint only. The endpoint being called is accepted as well now.
- **Mutual TLS: tokens from `client_credentials` were not bound to the certificate.**
  Binding had been added to the authorization code grant alone. Both grants bind now.
- **Mutual TLS: `self_signed_tls_client_auth` could not work, and the two certificate
  methods could not share a listener.** The listener now uses `tls.RequestClientCert`, and
  `VerifyClientCertificate` checks the chain by the method the application registered.
- **Mutual TLS: Signari's own resources did not check a certificate-bound token's
  certificate** (October 2026). Userinfo, the credential endpoint and the token endpoint
  now require the connection to present it.
- **Mutual TLS: a public client's refresh token was not bound to its certificate**, so a
  certificate-bound access token could be minted from a refresh token anybody could
  present. Migration 0084 put the binding on the refresh family, checked at every
  refresh.
- **A pushed authorization request had no working size limit or rate limit** (until
  October 2026). The 64 KiB limit was declared and applied to nothing, so a push was read
  up to 10 MB, and a public client's pushes were not counted. Both are enforced now.
- **Rich authorization requests: the details were dropped at the first refresh**, so a
  grant for one payment fell back to its scope with nothing logged. The refresh family
  stores them now.
- **Rich authorization requests: the resource server never received the granted
  details**, though RFC 9396 §9 requires it. They are a claim in the access token,
  filtered by `locations`, and a member of the introspection response.
- **Rich authorization requests: consent did not cover the details.** The consent screen
  listed scopes only, a stored consent to a scope could approve a later transfer, Allow
  sent the browser back to the same screen for ever, and a request with details and no
  scope was refused. Details now always prompt and are shown, the answer carries on in
  the same request, and a request with no scope is accepted.
- **Transaction tokens: the call chain was lost at the first replacement** (August 2026).
  Each token now carries `req_wl_chain`, as draft-11 §13.15 requires.
- **Transaction tokens: `subject_token_type` was defaulted rather than listed** (August
  2026), so an unknown value fell through to the access token path. The types are listed,
  and `refresh_token` is refused by name.
- **Transaction tokens: a caller could make a token carry the presented access token**
  (August 2026), against draft-11 §13.4, through the `tctx` and `rctx` it sent. A context
  that contains the subject token is refused, and the two maps are bounded to 8 KiB
  together.
- **Transaction tokens: a token with no `exp` passed the expiry checks** (August 2026).
  No path could produce one, since only Signari signs them. Both checks refuse it now.
- **Nothing could grant token exchange, while discovery advertised the grant** (October
  2026). `signari client set-exchange`, the Admin API's client PATCH (`may_exchange`,
  `exchange_audiences`) and `signari apply` (`token_exchange`) set it now.
- **Nothing made the links the jwt-bearer grant mints for** (October 2026), so the
  documented set-up minted nothing without SQL. A key-publishing issuer is never a
  sign-in option, and no command could link an assertion's `sub` to a local account.
  `signari idp link`, `idp links` and `idp unlink` create, list and remove those links
  now.
- **The `token_issue` hook was asked at the authorization code only** (October 2026),
  and the claims it was allowed to contribute were checked and then thrown away. It is
  asked at every grant, and the claims `signari provider claims` allows go into the
  access token.
- **Any registered application could run a device flow**, whatever it was registered
  for, though the default `grant_types` does not include it. Three grants were gated
  one by one, `authorization_code` in `oauth.ValidateCodeRedemption` and
  `client_credentials` and `refresh_token` in their handlers, and the device grant in
  none of them, so the registration was not consulted. It was found while wiring
  OID4VCI, which needed the same check. One check in one place now covers every grant
  the token endpoint dispatches, and the device authorization endpoint checks too.
- **The device flow checked the client ID after the code was consumed.** The caller
  checked it after `PollDeviceCode`, which marks an approved code redeemed, so anyone
  holding a leaked device code could present any client ID and have the approval
  burned. The legitimate device then received only `expired_token`. The client ID is
  verified inside the polling transaction, before anything is consumed.
- **A draft of the device flow's user code normalisation broke correct codes.** It mapped
  "confusable" characters to what the reader supposedly meant, rewrote `L`, which is in
  the alphabet, and mapped `Z` to a character that is not. Normalisation forgives case,
  hyphens, spaces and underscores, and nothing else, and
  `TestNormalizeDoesNotRewriteAlphabetCharacters` pins it.
- **The device flow's per-record attempt counter could not work.** `failed_attempts`
  destroyed a record after five wrong guesses, but a wrong code has no record to charge,
  since Signari cannot know which one was aimed at. It was removed before it shipped,
  and the verification endpoint is rate limited instead.
- **Any `http` or `https` URI was accepted as a `resource`** (October 2026), so an
  application could have a token minted for any API that trusts this issuer, another
  organisation's included. A resource must now be registered for the application's
  organisation, with `signari resource add`, and an unregistered one is refused
  `invalid_target`.
- **`client_credentials` ignored `resource`**, and set the token's audience to the
  application, the Admin API's audience aside. So a service sending one for an
  unregistered resource was given a token. It is refused `invalid_target` now, and a
  registered resource becomes the token's audience.
- **A pushed request's handle was spent by the first page**, which looked like single
  use but meant that a person who was not already signed in could not finish a pushed
  request. The handle is now spent in the transaction that issues the code.
- **`signari client set-grants` refused the CIBA grant** (October 2026), so no
  application could be given it.
- **CIBA's ping and push modes notified nobody** (October 2026). The person's answer
  was recorded but no delivery was released, so both modes were advertised and parked
  a delivery, and neither notified its application. The tests approved by writing the
  decision directly, which skipped the page where the release was missing. They go
  through `/account/requests` now.
- **A CIBA `client_notification_token` was also copied into the request row in the
  clear**, and never read back. Migration 0132 dropped that column, so the token is
  kept only in the parked delivery, sealed under the root key.
- **CIBA `acr_values` were stored but never checked** (October 2026). An approval must
  now meet them, and an acr value Signari does not implement is never treated as met.
- **The CIBA prompt limit was counted per person only**, so one application spending
  the allowance denied that person CIBA from every other application. It is counted
  per person and per application now.
- **A refusal went in the query whatever response mode was asked for**, so an
  application listening at a fragment saw nothing. A refusal now travels the way the
  response would have: in the fragment for a hybrid request unless another mode was
  asked for, and through the form for `form_post`.
- **A fragment was percent-encoded twice** (November 2026). A script reading
  `location.hash` found `iss` still percent-encoded and, checking it as RFC 9207
  says, refused every hybrid response as a mix-up. The repository's own tests decoded
  twice and agreed with it; the OpenID Foundation's Hybrid plan, which decodes once as
  a browser does, found it. A fragment is encoded once now.
- **Only dynamic registration refused a redirect URI with a fragment** (November
  2026). Every other way of registering an application accepted one, though RFC 6749
  §3.1.2 says the endpoint URI "MUST NOT include a fragment component". Every way
  refuses it now.
- **`response_type` was compared as a raw string**, so of two spellings of one
  request, `id_token code` and `code id_token`, one was accepted and the other refused,
  until a test caught it. It is compared as a set now.
- **The device flow's guessing limit was global**, which made it a denial of service.
  User codes are drawn from one space shared by every device, so the limit belongs on
  the guesser, and it is per address now.
- **Dynamic registration's shared allowance was spent before the check on who may
  register**, so anybody could exhaust it with invalid requests. Only a caller allowed
  to register can spend it now.
- **Nothing could let a dynamically registered application have a secret**, so every
  registered application was public whatever the policy said. `signari registration
  enable -allow-confidential` sets it, and the whole policy is written on each run.
- **Dynamic registration dropped `subject_type`**, so an application that asked for
  pairwise subjects was handed the ID that every other application sees. Every
  response says the application's `subject_type` now.
- **A claim mapper's scope was not checked**, so a typo made a mapper that released
  nothing to anybody, and looked configured. A scope a mapper names must now be
  standard or declared by the organisation, or the mapper is refused with
  `400 unknown_scope`, and `signari doctor` names a mapper saved before that check
  that waits for neither.
- **`signari client set-grants` refused the UMA grant type** (October 2026), so no
  client could be given `urn:ietf:params:oauth:grant-type:uma-ticket`. It accepts it now.
- **`signari client set-grants` refused the jwt-bearer grant** (October 2026), so no
  application could be given it. It accepts it now.
- **A jwt-bearer assertion minted tokens for a person who had disconnected the
  application** (October 2026). Its next assertion mints no token for them now, and
  consenting again at sign-in restores it.
- **jwt-bearer assertions without `jti` were accepted, and skipped replay protection.**
  Nothing told the administrator which issuers were unprotected. An assertion without
  `jti` is refused now, and an issuer that sends none gets a specific error in the log.
- **OpenID Connect discovery advertised three endpoints that did not exist.** An
  endpoint is advertised only once it works now, a rule the Shared Signals transmitter
  metadata follows too.

### Signing in

- **Changing a phone number.** Requesting an enrolment code used to replace
  the active number immediately. The old number now works until the person
  confirms the new one.

- **The sign-in page panicked on every deployment without a CAPTCHA.** Two methods were
  not safe on a nil provider, and CAPTCHA is off by default.
- **Adaptive CAPTCHA counted failures in each instance's memory**, so behind a load
  balancer it could stop challenging anybody. The counter is in the database now.
- **Sign-in rate limits were kept in each instance's memory**, so every instance added a
  budget of its own. They are now counters in the database that every instance shares.
- **The sign-in limit was one bucket for the whole deployment**, which one attacker could
  exhaust for everybody. It became counters per address and per account.
- **The per-address limit charged every attempt**, so an office behind one address could
  not sign in: the first soak run ended with 33,615 refusals and no completed sign-in. It
  charges failures only now. A separate per-address ceiling on all attempts, which capped
  the soak at 600 sign-ins, was removed.
- **The in-process guard was a fixed 100 sign-ins a second**, which four cores already
  exceeded. It is now set from what the machine can hash, measured at start, and never
  less than 100.
- **Answering a prompt did not end it**, so nobody could finish signing in once a
  deployment defined one. The check read through the pool and missed the uncommitted
  answer. It reads through the transaction now, and
  `TestPendingPromptsSeesAnUncommittedAnswer` guards it.
- **Sign-ins recorded no location**, so the impossible-travel check had nothing to compare
  against. Its test had inserted the earlier location by hand. Each sign-in records its
  position now.
- **A failed passkey sign-in could tell the authenticator to delete a valid passkey**
  (August 2026), which for a person with one passkey was a lockout. Only a credential
  Signari does not hold is signalled now, guarded by
  `TestAKnownCredentialIsNeverSignalledAsUnknown`.
- **The authenticator QR code could not be scanned.** Its format bits were written in
  reverse, and a penalty rule over-counted near the edges and picked a worse mask. Both
  follow the standard now, and the scores match Python's `qrcode` library exactly.
- **No device could be recognised as holding a hardware key**, because the device trust
  check looked for "HARDWARE" in a value that is `CHROME_BROWSER_HW_KEY`.
- **Registering a newly added sign-in provider kind failed**, because the database's list
  of kinds was kept apart from the presets. `TestEveryProviderKindIsStorable` compares the
  two.
- **A person whose only second factor was Duo would have signed in on a password
  alone.** `HasSecondFactor` did not count Duo, and the test meant to catch it found
  factor tables by a name pattern that `duo_enrollments` does not match. The test names
  every credential table now, and fails on one nobody has classified.
- **The Duo base URL override read an environment variable that does not exist**, so it
  never applied. It reads `SIGNARI_INSECURE_ISSUER` now.
- **A device with its host firewall off was reported compliant** (August 2026), though
  the comment said every reported signal was checked. `SIGNARI_CHROME_REQUIRE_FIREWALL=1`
  adds the signal, off by default because many managed fleets run without it.
- **Sign-up by invitation failed in two ways at once.** The new tables' row-level
  security hid the invitations from the engine, which nobody saw because development
  connected as a superuser, and a CHECK constraint forbade claiming an invitation before
  the account existed. Every policy is now tested to admit the engine, and an
  unexpected error in a claim is logged rather than taken for a spent link.
- **`prompt=create` was ignored, and so was any unknown `prompt` value** (until October
  2026). An unknown value is an error now.
- **The re-authentication window was fixed, and covered the sign-in methods only**
  (October 2026). `signari instance reauth-window` sets it for each organisation, 1m to
  24h, and it covers the password, the sign-in methods, the recovery codes, the
  sessions and the connected applications.
- **Every session lasted twelve hours, used or not, and every grant ended with its
  session** (October 2026), so `offline_access` lasted only while the person stayed
  signed in. `signari instance session-lifetime` sets the lifetime, an idle limit and
  how long an offline grant lasts.
- **A passkey sign-in whose signature counter did not advance could not be refused**
  (October 2026): the refusal could not be switched on. `signari webauthn policy
  -refuse-cloned`, on by default, refuses it.
- **A passkey counter that fell to zero raised no signal.** Signari checked WebAuthn §7.2
  step 21 with an **and** where the specification has an **or**, so a credential whose
  stored counter was non-zero and that presented zero was ignored. A comment said such
  an authenticator had stopped counting, and that rejecting it would lock a person out,
  though Signari did not reject such a sign-in. The condition follows the specification
  now.
- **An invitation could not be revoked** (October 2026). Sign-up refused a revoked
  invitation, but nothing could revoke one, so a link sent to the wrong address stayed
  good until it expired. `signari invite revoke` closes one at once.
- **Two organisations could share an upstream provider's slug**, and its sign-in URL,
  which names no organisation, routed at random between them. A slug is unique across
  the deployment.
- **An upstream provider could not be disabled** (October 2026). The switch existed in
  the schema and was read on every path, and nothing could turn it off.
  `signari idp disable` and `idp enable` do.
- **Nothing could register an application's sign-out addresses** (October 2026). Every
  `post_logout_redirect_uri` was refused and the front channel reached no application,
  and only dynamic registration could set the back channel, unchecked: nothing could set
  `backchannel_logout_uri` or `backchannel_logout_session_required` for a client
  registered by hand, and a dynamic registration's back-channel logout URI was not held
  to https with no fragment. `signari client set-logout` sets all three,
  `PATCH /admin/clients/{clientID}` sets the redirects, the front channel and both
  back-channel fields, `signari apply` sets the redirects and the front channel, and a
  back-channel URI, a dynamic registration's included, must be https with no fragment.
- **A `post_logout_redirect_uri` that was not registered was answered 400** (November
  2026). By then the session at Signari had ended, but the front channel, the SAML
  applications and the provider the person came through had not been told, so a
  mistyped address left the person signed in to all of those. The sign-out finishes,
  and only the return to the application stops.
- **An LDAP bind took a texted code, and a desktop sign-in an emailed or texted code
  sent for a browser's sign-in** (November 2026). Each emailed or texted code is taken
  only for the sign-in it was sent for now, and nothing at a bind sends one.
- **A person could not choose the language of their pages** (October 2026).
  `signari user locale` set the notices' language, and pages followed the browser
  alone. The **Language** selector on `/account` saves the choice on the account and in
  a cookie every page reads.
- **What a person was told about their own input or sign-in was an English sentence for
  every reader** (November 2026), and in places an error's own text. The helpers that
  render it take a message key, and `TestEveryMessageKeyIsUsedAndEveryUsedKeyExists`
  fails the build on a key missing from `en.json`.
- **Only an administrator could remove an authenticator app** (October 2026), so
  somebody who had moved to a new phone was asked at every sign-in for an authenticator
  they no longer had. `/account/security` removes it, under the recent-sign-in rule.
- **Nothing told a person about a sign-in from a new device** (October 2026). The session
  list showed it only to somebody who went looking. Such a sign-in is mailed to the
  person, and texted where a number is verified.
- **A passkey that stopped being backed up was only audited** (October 2026). The person
  is told as well, by mail and by text where a number is verified, as WebAuthn §6.1.3
  asks.
- **Signing in as a second account signed the first one out** (October 2026), and
  `prompt=select_account` could only ask for a fresh sign-in. The browser now keeps
  both accounts signed in, and the person chooses between them.
- **A sign-in an application started could not be cancelled** (November 2026). The
  only way out was to close the page, and the application received no answer.
  **Cancel** now sends the application `error=access_denied` with its `state`, as RFC
  6749 §4.1.2.1 describes.
- **Under `fips140=only`, checking a one-time code the module refuses panicked the
  request** (October 2026), at the moment the person typed a code. A SHA-1 code, or
  one from a token seed under 112 bits, is refused with an error now.
- **Nothing walked the `unenrolment` flow designation** (October 2026), so deleting an
  account was an administrator's act only. A person can now delete their own account
  at `/account/delete`, held to the flow's proof rule.
- **A second factor did not waive the password reset delay** (October 2026): the
  waiver existed and nothing called it. A second factor proven on the reset link's
  page now waives it, recorded as `account.password_reset` with `waived_by`.
- **A sign-in walked past every flow stage it did not act on**, so
  `password, kerberos, session` read as two proofs and was a password sign-in. A
  sign-up or recovery stopped at such a stage with a 501 the first time somebody tried
  it. Neither told the administrator. A file that names a stage its journey does not
  run is now refused when it is parsed, naming the stage.
- **A flow naming `enrol_mfa` was refused when parsed** (October 2026), and an
  unconditional `mfa` turned away everybody with nothing enrolled. `enrol_mfa` now
  holds the sign-in of somebody with no second factor until they enrol an
  authenticator app.
- **A sign-up rule's requirement of a proved address was consulted by nothing**
  (October 2026), so a rule naming one domain let anybody sign up, and straight in, as
  any address there. The `verify_email` stage now holds such a sign-in until a code
  sent to the address comes back.
- **The flow walker passed `password` and `passkey` whatever had been presented**
  (October 2026). `passkey, session` admitted a password, and a `one_of` of a
  conditional passkey and a password let a passkey holder in on a password. A
  sign-in's proving stage must now be the proof presented, and a sign-in by any other
  is refused as `flow_requires_another_proof`.
- **A flow naming `email_otp` at sign-in was refused when it was parsed** (October
  2026). Such a flow now turns on sign-in by an emailed code.
- **`risk_elevated` read false at every sign-in** (October 2026). It now holds on
  impossible travel or a sign-in from a country the person has never signed in from,
  given a GeoIP source and history.
- **A security key or passkey did not count as a second factor after a password**
  (October 2026). A person whose one factor beyond the password was a key signed in
  on the password alone, and an application sending `acr_values=2` was told the
  account had no second factor. After a password, the code page now offers a button
  that asks for the key, and password plus key gives a multi-factor session.
- **A sign-in the form could not raise to multi-factor looped** (October 2026).
  Somebody with a factor whose flow never asks a password sign-in for one, and with no
  passkey, was brought back to the form by `acr_values=2` or a client's floor. They
  are refused with `unmet_authentication_requirements` now.
- **Nothing set a multi-factor floor for a client** (October 2026).
  `signari client set-acr` sets one now, checked at authorization, at device and
  backchannel approvals, and at every refresh.
- **Every per-address budget and the captcha counter keyed an IPv6 client by its full
  address** (October 2026). Stepping to the next address in the subnet reset the
  budget, so it limited nothing. They key the /64 now.
- **Password-reset notices and sign-in codes shared one SMS allowance.** Anybody can
  request a reset for anybody, so enough requests stopped a person receiving sign-in
  codes, and enough across an organisation stopped everyone in it. Codes and account
  notices draw on separate allowances now.
- **The official FIDO metadata BLOB did not load** (October 2026). It is signed through
  a chain with two intermediates, and the WebAuthn library read only the first, so the
  log said `certificate signed by unknown authority` and every registration under an
  allow-list was refused. It loads now.
- **The configuration reference gave `SIGNARI_PASSWORD_MIN_LENGTH`'s default as 8.** It
  is 15, the floor for a password used on its own.
- **A desktop sign-in signed in on the password alone under an `mfa` stage that runs for
  everybody**, when the person had nothing enrolled, because the desktop asked only
  whether a factor was enrolled. Such a person is refused at the desktop now, as at the
  sign-in page.
- **The desktop endpoint's reply time told failures apart** (October 2026). An unknown
  username or a missing credential was answered before any hashing. Each refusal spends
  one password hash now, as a wrong password does.
- **Desktop sign-in charged no budget** (October 2026), so an outpost token could spend
  its whole allowance of calls guessing one person's password. Each failure is charged
  to the account's sign-in budget now, the one the sign-in page and LDAP draw on.
- **Nothing linked a Kerberos sign-in** (November 2026), so a ticket signed somebody in
  only through a link the administrator gave people themselves. The sign-in page links
  to `/login/kerberos` when the host has a keytab and the flow admits a ticket, and a
  flow that admits only a ticket is sent there straight from the authorization request.
- **SPNEGO refused every ticket from a real MIT Kerberos KDC.** Its tickets carry a
  Privilege Attribute Certificate with no Windows logon block. The first ticket from a
  real MIT KDC found it. Every CI run now takes a ticket from one and checks that SPNEGO
  accepts it (`TestARealKDCsTicketIsAccepted`).
- **An answer to a prompt replaced the one before it** (October 2026). Editing a prompt
  kept the answers given to the old text, and asked nobody again. Each answer is its own
  row now, with the version it answered, and a changed prompt is put to everybody again.
  Answers from before then are version 1, and what they answered was not kept.
- **An upstream SAML response signed at both the response and the assertion was
  refused** (November 2026). The two signatures were counted together. Each is verified
  in its place now, and both must verify.

### Directories, groups and provisioning

- **A directory sync deactivation never took effect** (August 2026). It wrote a revocation
  reason the sessions table refuses, so the transaction rolled back and the person stayed
  signed in. The test gives the person a session first now.
- **A second sync of an unchanged directory proposed the same updates every time**,
  because each link stored the email address as the name. Links keep the name the
  directory sent.
- **An LDAP source with no bind DN could not connect**, because the anonymous bind was
  sent in a form the client library refuses. It uses `UnauthenticatedBind` now, and a bind
  DN with an empty password is refused.
- **The SCIM source failed against the real schema in three places** (August 2026): a name
  column `core.users` does not have, a missing `user_handle`, and a status value the table
  refuses. Names live on the source's link, a create makes the handle, and a deactivation
  writes `deactivated`.
- **Releasing every group to an application failed**, because an empty list was sent as
  SQL `NULL`. Both kinds of release work.
- **A SCIM source could take over an existing group** by sending a matching display
  name: its people went in, everyone else was removed, and the group kept what it
  granted. A source manages only the groups it creates now.
- **Any account that could bind to the LDAP directory could list it** (until October
  2026). A search is limited to the bound entry unless the binder is in
  `SIGNARI_LDAP_SEARCH_GROUP`.
- **The LDAP outpost served only plaintext** (until October 2026). It serves LDAPS, and
  refuses to start without a certificate unless `-ldap-insecure` says otherwise.
- **A SCIM source could not be disabled.** The switch existed and was read on every
  request, and nothing could turn it off. `signari scim-source disable` and
  `scim-source enable` do.
- **No command read back what a directory sync recorded.** Every sync recorded when it
  ran, how many people it created, updated and deactivated, and its last error.
  `signari dir list` shows them.
- **A SCIM DELETE of a person or group that was not there answered `204`** (October
  2026), as if it had removed somebody. It answers `404`, as RFC 7644 §3.6 requires, so
  a retried deprovisioning learns it is done.
- **The SCIM filter `userName eq "a" or userName eq "b"` was read as a search for one
  person with an odd name**, which matched nobody and invited a duplicate create. A
  value is JSON, so it is two comparisons.
- **LDAP group membership was read at bind** (October 2026), so a connection opened
  before someone left the search or write group kept listing or rewriting the directory
  until it was closed. Membership is read on every operation.
- **The LDAP listener served plaintext when it had no certificate**, with only a warning.
  A deployment that ended TLS in front of the engine, and so started it with no
  certificate, received every directory password in clear. It refuses to start unless
  `SIGNARI_LDAP_INSECURE=1` asks for plaintext by name.
- **An LDAP filter the directory could not evaluate was FALSE** (October 2026), so
  `(!(shoeSize=12))` returned the entire directory. It is Undefined, and stays Undefined
  through a NOT, so it matches nothing.
- **An LDAP search read the first 500 people and filtered those** (October 2026), so
  nobody after them could be found by any search. Every person can be found, and a
  truncated result says so.
- **Any one-level or subtree LDAP search under the base returned the whole directory**
  (October 2026), wherever it was based. The search base and scope are honoured.
- **The LDAP listener ignored critical controls**, so a client that made a server-side
  sort a condition of its search got the search without it. An operation carrying a
  critical control other than paged results is answered `unavailableCriticalExtension`
  (12).
- **A parallel burst of wrong LDAP binds was hashed in full before the first failure was
  counted.** The guessing budgets were read before the Argon2 verification and charged
  only after it, so every bind that arrived while others were being verified read a
  count under the limit. Each bind claims its place first, and hands it back unless the
  password is wrong.
- **Every LDAP entry lacked `sn`**, a MUST attribute of the `person` class each one
  declared, so every entry was schema-invalid, and `cn` was the username, since Signari
  stored no display name. It was found while working out what an `add` would have to
  require. `display_name`, `surname` and `given_name` columns hold `cn`, `sn` and
  `givenName`.
- **The LDAP directory's `delete userPassword` deleted the password of somebody with no
  passkey at all**, leaving an account nobody could sign in to. It passes the rule for
  removing a password: the entry must hold at least two passkeys.
- **An attribute's `user_readable`, `user_writable` and `required` were stored and
  honoured nowhere** (October 2026). They now decide what the person sees and sets on
  `/account/profile` and the sign-up form.
- **`yes` stored in a boolean attribute went out as `false`** when it was released as
  a claim. A value must now fit its attribute's type, or it is refused with
  `400 invalid_attribute_value`, and `value_type` can change only while the attribute
  holds no values.
- **An LDAP outpost's token listed every account in the organisation when used directly
  against the core.** The outpost enforced its search group itself. Since migration
  0142 the group is recorded on the outpost's registration and enforced by the core.
- **An LDAP outpost answered a bind "wrong password" when the core could not be
  reached** (November 2026), which sends people to reset passwords they typed
  correctly. It answers `unavailable` (52) now.
- **Binds through an outpost had no per-address budget**, since the socket at the core
  is the outpost's, so one host could go on guessing by changing usernames. The outpost
  tells the core the address a bind reached it from now, and the failed sign-in budget
  applies to that address.
- **Directory sync fetched no groups** (October 2026), so group mappings changed
  nothing. A source fetches groups when `-fetch-groups` is set, which is off by default.

### Other protocols

- **The RADIUS listener did not exist, while the documentation described it.**
  `internal/radius` was complete and tested, and nothing imported it, so `signari serve`
  could not answer an Access-Request, and the page documented a `SIGNARI_RADIUS_CLIENTS`
  variable that never existed. The listener was built, and the page corrected.
- **An IPv4-mapped `::ffff:0.0.0.0/96` passed the RADIUS check against a network that
  covers every address**, and outranked every real range. A mapped network is read as
  the IPv4 network it means now.
- **A RADIUS retransmission was answered as a new request**, so a retried wrong password
  counted twice, a retried code was refused, and an access point that missed an Accept
  was sent a Reject. The same bytes within thirty seconds get the same reply now.
- **`signari federation enable` failed on every instance with OpenID Connect keys.** The
  one-active-key index did not include the key's purpose, so a federation key collided
  with the protocol key. Migration 0075 added the purpose to it.
- **Signari's own Access-Accept failed RADIUS verification.** Its `Message-Authenticator`
  was not computed as RFC 3579 §3.2 says, so every device would have discarded it.
  `TestResponseCarriesMessageAuthenticatorFirst` verifies it as a device does.
- **Revoking a RADIUS device needed a restart, and no command did it.**
  `signari radius disable-client` and `enable-client` were added, and the listener
  re-reads its devices every minute. Its guard against an empty list also stopped the last
  device being revoked; a reload honours an empty list now.
- **The WS-Federation token response had an unbound `wsu` prefix**, so it failed to parse
  at the application. Every namespace is declared on the root element.
- **Under `fips140=only`, AES-GCM sealing failed in five places** (November 2026): four
  values that chose their own nonce, and SAML assertion encryption with its own IV. Each
  lets the module choose now. SAML assertion encryption also gained
  `-sp-key-transport rsa-oaep-sha256`, because the default key transport uses SHA-1.
- **Shared Signals: a receiver without Back-Channel Logout got no security events**,
  because the events were queued in the loop that sends Back-Channel Logout. They are
  queued from the session's participants now.
- **Shared Signals: the receiver's token was never sent on push delivery**, so a receiver
  that required it answered 401 and its events were parked. It is sent as
  `Authorization: Bearer`.
- **Shared Signals: the receiver accepted duplicate JSON members** (August 2026). It
  refuses them through `internal/jsonstrict`.
- **No remote access session opened through the engine** (October 2026). The panic
  recovery every request passes through hid the connection a WebSocket upgrade takes
  over, so a signed-in person opening a connection got `501 Not Implemented`, and the
  session was recorded as `upgrade failed`, on every deployment. The harness serves the
  proxy without the engine's middleware, so it did not show this. Every response
  wrapper passes the connection through now.
- **An open remote access channel asked nothing after it opened** (October 2026), and
  stayed open until the browser tab closed. Every 30 seconds it asks whether the
  session is live, the policy still allows it and the person is still in the
  connection's group.
- **The remote access viewer wrote over guacd's reason** (November 2026). It said
  "Disconnected." as the session closed, even when guacd had given a reason. The reason
  stays on screen.
- **Nothing recorded a certificate sign-in** (October 2026). The EAP-TLS listener logged
  the username, and nothing else said who had joined the network. Every outcome is
  audited, with `via: eap-tls` and the certificate's serial.
- **SAML: `-sign-responses` and `-sign-assertions=false` were stored and ignored**
  (October 2026), so every response signed the assertion only. Both are honoured now.
- **SAML: metadata that began with an XML comment was refused** (November 2026), and
  Shibboleth's metadata generator begins every document with one. A comment before or
  after the document element is allowed now, because it is in no element's text and
  under no signature.
- **SAML: every signing certificate had the same name**, `O=Signari, CN=<host>`
  (October 2026). A provider that trusts every published certificate finds the
  signer's by name, and xmlsec1 verified a response with three such certificates
  loaded in one order and found no key in another. Each certificate now names its key
  in its subject, `OU=key <kid>`.
- **SAML required an in-process RSA private key and refused every other** (October
  2026). Signing now goes through the key's `crypto.Signer` alone, so a key whose
  private half never leaves a key store signs SAML as a software key does.
- **SAML: nothing recorded a signed AuthnRequest's ID** (October 2026), though the
  table for it documented the rule. Its ID is now recorded when the assertion is
  issued, and the same request presented again is answered with a `Requester` status
  and no assertion.
- **SAML: an application with an EC key was refused** (October 2026), on the redirect
  binding as an unsupported signature algorithm and on the POST binding as a
  signature that did not verify. A P-256 key can sign with `ecdsa-sha256` on either
  binding now.
- **SAML: every `LogoutResponse` left as an auto-submitting POST form.** That included
  endpoints registered as `HTTP-Redirect`, which was all of them, since that was the
  only binding `saml add-sp` could store. A provider expecting `SAMLResponse`,
  `SigAlg` and `Signature` as query parameters got a form POST, and had nothing to
  parse. The binding is stored and honoured now.
- **SAML: a request that named one binding and a URL registered for the other was
  answered by POST**, whatever it asked for. It is refused now.
- **OID4VCI: the token endpoint resolved a client before it dispatched on the grant
  type.** That would have refused as `invalid_client` every conformant wallet, which
  redeems a pre-authorized code with `grant_type` and `pre-authorized_code` alone. The
  client is now chosen when the offer is minted, and read back from the code at
  redemption.
- **OID4VCI: the credential endpoint accepted any access token audienced to the
  issuer** (October 2026). A sign-in token from an unrelated client minted any
  configuration for its subject, bound to whatever key the caller proved, and a token
  its client had revoked kept minting until it expired. It now accepts only a token
  that a redeemed offer minted, for the configurations that offer named.
- **OID4VCI: no batch could be issued** (November 2026). The `c_nonce` was spent at
  the first proof, so it refused the second. It is spent once per request now.
- **OID4VCI: a spent or unknown `c_nonce` was answered `invalid_proof`**, as was a
  proof with no nonce, and `invalid_proof` tells a wallet to give up. A spent or
  unknown nonce is now `invalid_nonce`, after which a wallet retrieves a new one
  (§8.3.1.2). A request with no `proofs` was `invalid_credential_request`, and is
  `invalid_proof` now.
- **OID4VCI: migration 0081 scoped the `c_nonce` to an organisation**, which forced an
  unauthenticated endpoint to guess one. Migration 0082 took that back.
- **OID4VCI: nothing decoded an authorization detail's `claims`** (November 2026), so
  a wallet that marked a claim mandatory was given a credential without it, with no
  error. A mandatory claim the configuration does not carry is now refused at the
  authorization endpoint, and one the person's record has no value for at the
  credential endpoint.
- **OID4VCI: the credential endpoint read no attesters** (October 2026), so every
  attested proof was refused. It now reads the organisation's attesters on every
  request.
- **SD-JWT: the code cited a draft, and section numbers that had moved** (August
  2026). It still cited `draft-ietf-oauth-selective-disclosure-jwt` nine months after
  it was published as RFC 9901, and its SD-JWT VC citations had not followed the
  drafts' renumbering: `typ` at §3.2.1 for §2.2.1, the registered claims red list at
  §3.2.2.2 for §2.2.2.3 in four places, salt entropy at §4.2.1 for §9.3, and draft-18
  dated 10 August 2026 for 3 August 2026. The review that found them found no defect
  in the implementation.
- **Shared Signals: nothing could change a stream's status.** The column was read and
  nothing wrote it. `signari ssf set-status` now sets it, to SSF 1.0 §8.1.2.1's
  `enabled`, `paused` or `disabled`.
- **Shared Signals: `credential-change` was advertised and accepted in
  `ssf add-stream -events` while nothing emitted it.** Only events Signari emits are
  advertised now.
- **Shared Signals: the receiver's fetch of a transmitter's keys ignored
  `SIGNARI_CA_BUNDLE`** (October 2026). It now trusts the named authority, as every
  other outbound call does.
- **WS-Federation ignored `wreq` and `wreqptr`** (November 2026), though either carries
  a WS-Trust token request that the specification makes the authoritative source of the
  request's parameters. Both are refused with `400` now.
- **WS-Federation issued tokens across organisations and for disabled applications.**
  The endpoint was first written with neither check, so a session in one organisation
  could get a signed token for another organisation's application, or for one its
  administrator had switched off. The endpoint, the SAML endpoint and the function that
  signs the assertion for both protocols make both checks now.
- **WS-Federation sent applications nothing at sign-out** (November 2026). The page that
  confirms a sign-out loads each application's reply URL with `wa=wsignoutcleanup1.0`
  now, as WS-Federation 1.2 §13.2.4 has the identity provider do.
- **A WS-Federation token could be sent with no signature** to a provider set with
  `saml signing -sign-assertions=false`. The token is always signed now, and that
  setting is not read for WS-Federation.
- **EAP-TLS under TLS 1.3 could not finish** (November 2026). The byte of application
  data RFC 9190 has the server send before EAP-Success was not sent, and the keys given
  to the access point were derived with the wrong arguments, so a real supplicant could
  finish only under TLS 1.2. `eapol_test` from wpa_supplicant 2.10 checks both versions
  now.
- **A RADIUS request with two passwords was accepted on the first** (October 2026). Only
  a second `User-Name` was rejected, so a request carrying the right password first, and
  anything after it, was accepted, and a proxy that read the other would have checked
  something else. A second `User-Name`, `User-Password` or `State` is rejected now.
- **The EAP-TLS certificate chain buffer could grow without limit.** Its one-megabyte
  cap held only when the first fragment declared a total length, so a supplicant that
  declared none could grow the buffer for as long as it kept sending. The cap holds
  whatever the fragments declare now.
- **No test exercised OpenID Federation's shortest-chain rule.** Inverting it to prefer
  the longest chain passed every test in the package, since the end-to-end federation
  has one anchor and one path. `TestTheShortestValidChainIsPreferred` builds a topology
  with a real choice now.
- **Shared Signals: the receiver answered errors `401`**, with a uniform body, so as not
  to tell an unauthenticated caller which issuers it was configured for. RFC 8935 §2.3
  requires `400`. It answers `400` with a registered error code now.
- **Shared Signals: the receiver's error responses had no `Content-Language` header**,
  which RFC 8935 §2.3 says they MUST include. They have one now.
- **Shared Signals: the receiver answered with an unregistered error code,
  `internal_error`** (RFC 8935 §2.4). It uses registered codes only now.
- **Shared Signals: `exp` in a SET was ignored, then honoured as an expiry.** Ignoring it
  let a deliberately time-boxed event be acted on afterwards. Honouring it still
  accepted a SET with a future expiry, which SSF 1.0 §4.1.7 forbids so that a SET cannot
  be shaped like an ID token. A SET carrying `exp` is refused now.
- **Shared Signals: a top-level `sub` in a SET was not refused**, though SSF 1.0 §4.1.2
  forbids it. The receiver had been written against RFC 8417 alone. A SET carrying
  `sub` is refused now, an empty string included.
- **Shared Signals: a token with several event entries was refused outright**, which
  rejected conforming transmitters. RFC 8417 §2.2 permits several entries describing one
  event. They are accepted now when every entry is permitted, and applied in one
  transaction.
- **Shared Signals: the receiver found a source by issuer alone** (October 2026), and
  whichever organisation's row the database returned answered for two organisations
  sharing a transmitter. The other organisation's events were refused for their
  audience, and had the two shared an audience, its events would have been resolved in
  the first organisation's directory. A source is chosen by issuer and audience together
  now. The migration that made it so refuses to run while two organisations hold one
  pair, and names them.
- **Shared Signals: Signari's own events carried their subject only inside the event
  object**, the pre-1.0 CAEP shape, so an SSF 1.0 receiver found no top-level `sub_id`
  and could not tell who an event was about. Publishing `spec_version: "1_0"` made it
  worse, by advertising conformance to Final. Events carry a top-level `sub_id` now,
  with the event-level `subject` kept alongside.
- **Shared Signals: the receiver read `subject` before `sub_id`**, so for an event
  carrying both it could act on a different principal from a conformant 1.0 receiver.
  `sub_id` comes first now, and two subjects that disagree are refused.
- **Shared Signals: the receiver ignored the top-level `sub_id`.** A conformant SSF 1.0
  transmitter, Signari included, could send a `session-revoked` event that passed every
  check and named no one. The session stayed alive, the event was reported as a
  success, and nothing recorded the failure. The receiver reads the top level as well as
  the event body now.
- **Shared Signals: comparing two subjects ignored `iss`**, so `user-42` at two issuers
  read as one principal, and a transmitter could name its own person in the event body
  and somebody else's at the top level. The within-event check had the same flaw since
  it was written. `subjectsDiffer` compares `iss` as well as `sub` now.
- **Shared Signals: a Complex Subject revoked nothing.** The receiver read `format`,
  `iss`, `sub` and `email` off the subject object directly, so a §3.3 Complex Subject
  matched nobody and was recorded `no_matching_user`. It is resolved through its `user`
  member now.
- **Shared Signals: a SET whose `aud` was a single string was refused as
  `malformed claims`.** `aud` was parsed as an array only, so the whole claim set failed
  to unmarshal, though SSF 1.0 §4.1.8, RFC 7519 §4.1.3 and three of the specification's
  own example SETs use the string form. Both forms are accepted now, and checked.
- **Shared Signals: Critical subject members were ignored.** The receiver read `format`,
  `iss`, `sub` and `email` and ignored every other member, so a session revocation a
  transmitter scoped to one device by marking the member Critical was applied to every
  session the person had. Each source has its own Critical members now, and an event
  with one the receiver cannot process is discarded, as SSF 1.0 §3.6 requires.
- **Shared Signals: Signari transmitted SETs but published no
  `/.well-known/ssf-configuration`**, so a receiver had no way to learn its issuer,
  signing keys or delivery method without an administrator telling it out of band.
  §7.1's document is served there now.

### Running Signari

- **The sign-out notice drain held a database connection for up to 250 seconds**, and made
  every call with row locks held. Delivery now claims, delivers and records in three
  phases, with no transaction open across the network. The security-event drain kept the
  same fault after the first fix, and event deliveries made 32 calls inside one
  transaction; all three share one mechanism now.
- **A new access policy took up to 30 seconds to reach an instance.** Every instance reads
  the policy's digest on each decision now.
- **A retired issuer alias was accepted until every instance restarted.** Aliases are read
  per request now.
- **The policy diagram drew arrows between applications' rules**, as if they applied in
  sequence, and cut rule names at 30 characters whatever the room. The universal rules are
  a band above a grid now, and names are cut to the width available.
- **Every command was cancelled at 60 seconds** (October 2026), which cut off an audit
  export of a large trail, and a migration building an index or waiting for another
  migrate, partway through. A command that edits configuration has 60 seconds, one
  whose work grows with the data has no limit, and `-timeout` replaces either.
- **A command that named something by a slug, a name or an address acted on every
  organisation's row of that name**, or on whichever one came back first (October
  2026). Without `-org`, the name must belong to exactly one organisation, or the
  command refuses and asks which.
- **`user create`, `client create`, `rac add` and `audit checkpoint` took the oldest
  organisation, whatever `-org` said** (October 2026).
- **One set of every flag served every command** (October 2026), so a mistyped command's
  flags were accepted and did nothing, and every failure exited 1. A remote access
  connection registered with `-password`, which is `user create`'s flag, was registered
  with no password. A flag a command does not read is refused, and a command used
  wrongly exits 2.
- **The command reference listed a `signari delete` for months, though it never
  existed.** The test meant to catch that could not see the page's tables.
- **The Admin API had one token, in an environment variable, that granted everything, in
  every organisation, with no expiry.** Changing it meant restarting every node, so a
  leaked token stayed valid indefinitely; every change was attributed to "the admin
  token"; and a monitoring script held the same credential as the console. Each program
  has its own scoped admin token, and the environment token is kept for break-glass.
- **Admin tokens never expired by default, and only the command line could make or
  revoke one** (October 2026). A token lasts ninety days unless told otherwise, and the
  Admin API mints, rotates and revokes them.
- **`users:read` read every attribute value a person held, personal ones unsealed**
  (November 2026), so a help desk's lookup token read what a payroll integration's
  needed. A token can be narrowed to named attributes.
- **A refusal for a token narrowed to named objects went out as
  `outside_token_organisation`** (November 2026), with "outside this token's
  organisation" in front. It is `outside_token_objects`.
- **Admin token client IDs were compared without regard to case**, so a token for `app`
  could read and disable `APP`. They match exactly.
- **`patchClient` changed a client without reading which organisation owned it**, so the
  organisation boundary held for new records and not for edits. An update checks the
  existing row, inside the transaction that would modify it.
- **Panics were caught by `net/http` itself**, and written to stderr in Go's own format
  with no correlation id, which a log processor could not parse. `withRecovery` catches
  them, and logs `err`, `method`, `path`, `correlation_id` and `stack`.
- **LDAP binds and RADIUS sign-ins logged the username they were given, valid or not**
  (October 2026), an LDAP write refusal the bound DN, and an EAP-TLS refusal the
  certificate's subject. They log none of it, and `TestNoLogLineNamesAPerson` fails on
  a log call that names a person.
- **`scripts/build-release.sh` built only the binary** (October 2026). Nothing built a
  pinned image, and nothing refused to tag an unpinned one.
- **The schema fingerprint covered only columns and constraints** (October 2026). A
  policy dropped by hand left the digest as it was, and so did FORCE ROW LEVEL SECURITY
  turned off, a view given to a role that bypasses it, or a table granted to the
  console, so every hand change that opens one organisation's rows to another passed the
  check. It covers the organisation boundary too.
- **The fingerprint the ledger recorded never matched a read made anywhere else**
  (October 2026), because the migrations set `search_path = core, public`. Names are
  read with only `pg_catalog` on the search path.
- **The same schema fingerprinted differently on PostgreSQL 16 and 17** (November
  2026), so a release pinned on 17 would have refused a 16 database. 17 lists an owner's
  `MAINTAIN` among what it holds, and 16 has none. Fingerprint scheme 3 leaves an
  owner's own `MAINTAIN` out.
- **An unpinned binary compared nothing** (October 2026). It compares the live schema
  with what the ledger recorded for the latest migration.
- **`signari apply` rewrote the fields a file left out from their defaults** (October
  2026), though the plan said they kept their values. An apply that moved one redirect
  URI switched back on a client an administrator had disabled, renamed it to its
  identifier, and reset its scopes.
- **A file that declared another organisation's client rewrote it** (October 2026). The
  client was planned as a create, and the apply rewrote the other organisation's client,
  redirect URIs included. Such a file is refused by name.
- **An extension provider registered before October 2026 had no signing secret**, so the
  engine's calls to it were unsigned. Registration prints a secret, every call carries
  `Signari-Signature`, and a provider with none is called unsigned until it is rotated.
- **The console read the configuration version immediately before each write**
  (October 2026). That caught only two saves in the same moment, so a save from a
  page rendered before somebody else's change still undid it. The console now sends,
  with every write, the version each page was rendered from.
- **Only three CLI commands moved the configuration version** (October 2026), so a
  conditional write read before `client disable` applied over it, and put the client
  back. A trigger on every `core` table now moves it for a session the CLI has marked
  as itself.
- **The Admin API's OpenAPI document had no bodies** (October 2026). Each operation
  now has typed request and response schemas, and a test holds every answer to its
  schema.
- **Admin API timestamps were not all RFC 3339.** Most read endpoints wrote the
  offset as `+02`, which RFC 3339 does not allow and a strict parser refuses, and a
  person's factors used a space for the `T`. Every timestamp now carries the offset's
  minutes.
- **`GET /admin/clients/{clientID}` gave seven fields** (October 2026), so a caller
  could not compare a desired configuration with Signari's. It now gives every
  setting the client has.
- **`PATCH /admin/clients/{clientID}` dropped a field it could not set and answered
  200** (October 2026). Such a field is now `400 invalid_json`, naming it.
- **Attribute declarations came back as `ID`, `ValueType` and the like** (October
  2026), unlike every other Admin API response. They now come back by the names a
  declaration is made with.
- **`GET /admin/users/{userID}/sessions` stopped at 200** (October 2026), with no way
  to see the rest. It is now paged with `limit` and `cursor`, like the other lists.
- **`serve` could not start under `fips140=only`** (October 2026). The root key and
  each subject key gave AES-GCM a nonce of their own, which the module refuses ("use
  of GCM with arbitrary IVs is not allowed"), so the engine stopped while unwrapping
  its first signing key. Both now let the module make the nonce
  (`NewGCMWithRandomNonce`), in the same stored layout, so every sealed value opens.
- **Every binary refused every database but its own version** (October 2026). So a
  previous-release node that restarted during a rolling upgrade crash-looped, and the
  only way back from any upgrade was a restore. A migration can now be declared
  compatible with the release before (`-- signari:compatible-with-previous`), and a
  binary serves a database ahead of it when every migration since its own version is.
- **A database restored by the runbook was refused at startup as hand-patched.** A
  CHECK written with `BETWEEN`, which PostgreSQL renders differently once it has parsed
  its own rendering again, changed the schema's fingerprint in the round trip. The
  first run of the restore drill found it, and migration 0161 rewrote it. A test now
  dumps and restores a database migrated from empty, and fails on any line of the
  fingerprint the round trip changes.
- **Nothing declared which PostgreSQL versions Signari runs on, and nothing checked**
  (October 2026). An older major than 16 is now refused: `signari verify`, `serve` and
  `migrate` refuse it before applying anything.
- **Each node read its signing keys once at startup, and never again.** After a
  rotation, the new `next` key was in the database and in neither of two running
  nodes' JWKS. So it never reached any application, the day-long wait protected
  nothing, and after a restart the nodes would begin signing with a key no application
  had cached. Each rotation command succeeded while the nodes went on publishing the
  old set. It was found by rotating against two running nodes and reading their JWKS.
  Each node now reads its keys again every minute.
- **Two of the key set's read methods took the snapshot twice in one operation**, once
  to size a slice and once to fill it, so a replacement landing between the two would
  size from one set and copy from another. Each operation takes one snapshot now.
- **`signari keys rotate` refused any algorithm that had no key already** (November
  2026). So although EdDSA and PS256 could be chosen for a client, nothing could
  publish a key for them. Any algorithm now gets its first key the same way, published
  and then promoted.
- **Key rotation stopped at `passive`.** The state diagram said
  `next → active → passive → removed`, and `MinPassiveBeforeRetire` had been declared
  from the beginning, but nothing read it. Passive keys stayed in the JWKS, so the
  published set grew with every rotation. `signari keys retire` is now the last step.
- **`core.admin_tokens` had no row-level security**, although every other table that
  holds an organisation's data had it `FORCE`d. Nothing was exposed while only the
  engine read the table, but once the console read it, one organisation's screen
  could have listed every organisation's credentials, by name and scope. The table
  now has the `admin_tokens_org_isolation` policy.
- **Three console screens failed with a 500 error on real data**, because Filament
  could not inject the parameters of three column closures. Their tests passed,
  because an empty list evaluates no column closures. The tests now assert that a
  real provider's entity ID is visible, not only that the page returns 200.
- **The configuration reference said `SIGNARI_ROOT_KEY_REF` named an external key.** It
  is the label stored beside every value the root key seals, and fetches no key. A root
  key held in a key management service is not built yet.
- **A client could hold a connection for as long as it liked** by sending its body a
  byte a minute. Every listener now allows 10 seconds for headers, 30 to read a whole
  request, 60 to answer it and 120 for an idle keep-alive.
- **No table was ever pruned** (October 2026). The janitor deletes the rows nothing
  reads any more now, under the `SIGNARI_RETENTION_*` settings, and password history
  keeps the newest `SIGNARI_PASSWORD_HISTORY` hashes.
- **The configuration reference and the Helm chart's example trusted the whole pod
  network as proxies.** A trusted address is believed about who the client is, so every
  pod in the cluster could set `X-Forwarded-For`, spend another client's budget and pass
  a network rule. Neither does now.
- **`SIGNARI_CA_BUNDLE` was read by sign-out and event delivery alone**, so a key set
  behind an internal authority failed with an unknown-authority error that did not name
  the cause. It is added to the system roots for every outbound HTTPS call now.
- **`SIGNARI_ALLOW_PRIVATE_DELIVERY` replaced the address check with none at all**, so a
  client's sign-out or CIBA notification URL could read the instance's credentials. It
  opens the private ranges now, and no cloud metadata endpoint is reached in any form
  that carries one.
- **Sign-out delivery did not go through `safedial`.** `outbox/tls.go` built a plain
  `http.Client`, so sign-out delivery, whose destination the client chooses, had neither
  the save-time check nor the dialler check that webhooks had. It uses
  `safedial.Transport()` now.
- **An allowance could reach a cloud metadata endpoint.** The first version of the check
  knew only the first endpoint address, so allowing `fd00::/8` or `100.64.0.0/10`
  reached the others. No allowance reopens any of them now.
- **A parked notice was counted as pending**, so one of them made the oldest pending
  notice's age grow without limit.
- **The Admin API was not counted in the HTTP metrics** (October 2026), so every write
  to the deployment went unmeasured. It is counted under its own `/admin/…` route
  patterns now.
- **Three metric series were served and never incremented** (October 2026), so they
  always read zero. `TestEveryDeclaredMetricIsIncremented` fails now on a series that
  nothing outside a test increments.
- **An unset `SIGNARI_TEST_DSN` skipped the database tests without saying so**, which
  once let a mutation harness report eight covered guards as uncovered. Running the
  suite without a database needs `SIGNARI_ALLOW_SKIPPED_DB_TESTS=1` now.
- **The outpost's systemd unit gave up after five quick failures** (November 2026). It
  had neither `StartLimitIntervalSec=0` nor `RestartSec`, so systemd stopped ("Start
  request repeated too quickly") and left the outpost down after its core returned. The
  unit on the outposts page has both now.
- **An outpost could not reach a core whose certificate an internal authority issued**
  (November 2026). It trusted the system's roots alone. It reads `SIGNARI_CA_BUNDLE`
  now.
- **The console fetched the administrator's avatar from ui-avatars.com** (November
  2026), with their initials in the address, on every screen with an account menu,
  through Filament's default avatar provider. The console draws it as a data URI now,
  and its content policy is `default-src 'self'` with `data:` images.
- **An erasure left the account behind** (October 2026). It destroyed the key and
  deactivated the account, so the address, username and names stayed in the clear. A
  person who had never enrolled a second factor had no key, and was refused as unknown
  with nothing erased. An erasure removes the account in the same transaction now, and
  such a person is given a `core.subject_keys` row already marked erased.
- **The background workers shared the request pool** (October 2026). A burst of
  sign-ins left the outbox waiting to deliver the sign-out notices that end sessions at
  other applications, and a long janitor pass held connections that requests were
  waiting for. The workers have their own pool now, sized by
  `SIGNARI_DB_WORKER_MAX_CONNS`.
- **The compose demo's CA had no `keyUsage`** (until 15 November 2026). RFC 5280
  requires it of a CA certificate, and Python 3.13 and later refuse one without it, so
  every Python client refused the chain. The CA under `deploy/tls` carries it now.
- **The compose demo started the engine beside `bootstrap`.** The engine found no
  signing keys yet and exited. With the `first-run` profile, the engine now starts after
  `bootstrap` has finished.

### Import

- **Password imports.** A recognised hash format could pass the import but
  fail at every sign-in. The importer now checks the same limits as sign-in.

- **A person whose hash came across with `signari import authentik` stayed `pending` for ever**,
  so a cutover dashboard read zero. The rehash at their first sign-in marks the migration
  complete now.
- **`signari import keycloak` gave every client the browser grants alone** (August 2026),
  so a client that also made machine-to-machine calls failed at cutover. Grants are
  derived from each client now, and a public client never gets `client_credentials`.
- **A password migration source could not be tested before it was enabled**
  (October 2026), so a broken source was found by the first person to sign in after
  `enable`. `signari migration-source test` asks the source as a pending person's
  first sign-in will, and names the step that stopped it.
- **A migration source that could not be reached counted as a wrong password**
  (October 2026). An outage now tells the person that sign-in is temporarily
  unavailable, and is not counted against them.
- **Under `fips140=only`, an imported hash the module refuses panicked the sign-in.**
  These are phpass and WordPress (MD5), MD5-crypt and Apache's apr1, yescrypt, the
  LDAP `{SSHA}`, `{SHA}`, `{SMD5}` and `{MD5}` schemes, and PBKDF2 with SHA-1 or a
  salt shorter than 128 bits. Each now fails with an error that says to reset the
  password.
- **A `signari import keycloak` dry run counted every person as created** (October
  2026), and said nothing of what would be left behind. A dry run is the import itself,
  run in a transaction that is rolled back, so its report is what the import would do.
- **A SAML client with no NameID format came out of `signari import keycloak` as
  `persistent`** (October 2026). The source server sends such a client the username when
  the request asks for no format. It is skipped and named now.
- **A username or address conflict failed the whole of `signari import keycloak`.** A
  person whose username belongs to another account here under a different address is
  skipped and named now, and where either side has no address they are taken to be the
  same person.
- **A password with `hashIterations` above one million came through
  `signari import keycloak`, then was refused at every attempt.** It is skipped and named
  with the count now.
- **`signari import keycloak` required PKCE only of public clients**, so every imported
  confidential client accepted an authorization request without a challenge. Every
  client created here requires it now, and the import report lists each confidential
  client this applies to.
- **`signari import keycloak` wrote no names** (October 2026). It read `firstName` and
  `lastName` and wrote neither, so no name was released at all. They become the
  account's given name, surname and display name now.
