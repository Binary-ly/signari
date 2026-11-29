# Changelog

Each release, what it changes and what an operator should know before upgrading to it.
Versions are `vMAJOR.MINOR.PATCH`; before 1.0, a minor version may change behaviour,
and its entry says how.

## Unreleased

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
- The Helm chart is at 0.2.0 and deploys the engine's 0.2.0 image. Its page now says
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
- Each release will carry the licences of everything its binary links, as
  `<binary>.licenses.txt`, written by the new `scripts/third-party-licenses.sh`. CI
  runs it on every change, so a dependency without a licence fails then.
- SECURITY.md says a report is acknowledged within five business days, and what to
  do without access to GitHub's private reporting.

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
