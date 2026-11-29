# Changelog

Each release, what it changes and what an operator should know before upgrading to it.
Versions are `vMAJOR.MINOR.PATCH`; before 1.0, a minor version may change behaviour,
and its entry says how.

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
  its digest. `SECURITY.md` says how to check one.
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
- [Design decisions](docs/design-decisions.md) publishes the records the code cites as
  ADR-001 to ADR-012: the schema boundary, the key layer, the session model and the
  rest, with the two that were reversed kept and marked superseded.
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
  `signari_engine`: `docs/upgrading.md` ("Serving as signari_engine") says how,
  with `signari setup` against the existing database or two commands by hand.
  `-allow-rls-bypass` or `SIGNARI_ALLOW_RLS_BYPASS=1` starts it as before, with a
  warning, and `signari doctor` reports such a role as critical either way.
- **`signari setup`** takes a machine with PostgreSQL 16 or newer to a deployment
  its first administrator can sign in to, serving as `signari_engine` with a
  generated password, and asks at a terminal only what it cannot work out. A
  second run changes nothing; `-dry-run` prints the plan, `-check` exits 0 when
  everything is there and 2 when not, and `-json` prints one line for a script.
  See `docs/cli.md`.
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
  deleted. `docs/erasure.md` and `docs/cli.md` now say so.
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
  signed this way after its release; `SECURITY.md` says how to check a download.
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
  `docs/schema-versions.md` says, and keep the backup `docs/upgrading.md` asks for,
  which is the way back.
- An SSF verification refused for coming too soon says in `Retry-After` how long its
  window has left, not the whole 30 seconds, and `docs/ssf-caep.md` says how the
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

### Client authentication and tokens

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

### Signing in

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

### Import

- **A person whose hash came across with `signari import authentik` stayed `pending` for ever**,
  so a cutover dashboard read zero. The rehash at their first sign-in marks the migration
  complete now.
- **`signari import keycloak` gave every client the browser grants alone** (August 2026),
  so a client that also made machine-to-machine calls failed at cutover. Grants are
  derived from each client now, and a public client never gets `client_credentials`.
