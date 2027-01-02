<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/readme-banner-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/brand/readme-banner-light.png">
    <img alt="Signari" src="docs/brand/readme-banner-light.png" width="640">
  </picture>
</h1>

[![CI](https://github.com/Binary-ly/signari/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Binary-ly/signari/actions/workflows/ci.yml?query=branch%3Amain)
[![OIDF conformance](https://github.com/Binary-ly/signari/actions/workflows/conformance.yml/badge.svg?branch=main)](https://github.com/Binary-ly/signari/actions/workflows/conformance.yml?query=branch%3Amain)
[![Quickstarts](https://github.com/Binary-ly/signari/actions/workflows/quickstarts.yml/badge.svg?branch=main)](https://github.com/Binary-ly/signari/actions/workflows/quickstarts.yml?query=branch%3Amain)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16996/badge)](https://www.bestpractices.dev/projects/16996)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Binary-ly/signari/badge)](https://scorecard.dev/viewer/?uri=github.com/Binary-ly/signari)

<a href="https://openid.net/certification/"><img src="https://openid.net/wordpress-content/uploads/2016/05/oid-l-certification-mark-l-cmyk-150dpi-90mm.jpg" width="126" alt="OpenID Certified by Binary for the Signari builds and profiles listed below"></a>

[Latest test coverage](https://github.com/Binary-ly/signari/tree/coverage) · [Rebuild a release](https://signari.dev/docs/rebuilding)

Signari is an identity provider you run yourself. It checks who is signing in
so your applications can share one account per person. You run one program
and a PostgreSQL database. The web console is optional.

[Try your first sign-in](https://signari.dev/docs/first-application) on your
computer or [install Signari on a server](https://signari.dev/docs/installation).

**Current release v0.5.2**

## OpenID certification

Binary self-certified the builds below. Each listing covers the named build
and profile only. Signari v0.5.2 is a later release.

- **Signari 2026.12.31 (25d07cd7)** appears in the
  [OpenID4VCI 1.0 with HAIP 1.0 issuer record](https://openid.net/certification/certified-oid4vci-haip-final/).
  The wallet starts the request and Signari issues an SD-JWT credential.
  See the [tested source](https://github.com/Binary-ly/signari/tree/25d07cd75579ef40b9334ddccc1fd2821853684d) and
  [public test plan](https://www.certification.openid.net/plan-detail.html?plan=y1SMDv2KfggvG&public=true).
- **Signari v0.5.1** covers six OpenID Connect profiles.
  The [provider record](https://openid.net/certification/certified-openid-providers-profiles/)
  lists Basic, Config and Form Post. The [logout record](https://openid.net/certification/certified-openid-providers-for-logout-profiles/)
  lists RP-Initiated, Front-Channel and Back-Channel Logout.
- **Signari v0.3.0** covers four [FAPI 2.0 provider profiles](https://openid.net/certification/certified-fapi-2-0-op-security-profile-final-message-signing-final/)
  for the Security Profile and Message Signing.

[See what each profile covers](https://signari.dev/certifications).
[Weekly conformance tests](deploy/conformance/README.md) check the current code.
Signari has not had an independent security audit. Read the maintainer’s
[OWASP ASVS 5.0 review](docs/security-review-asvs.md) and the
[FIPS 140-3 notes](docs/fips.md) before you run it in production.

OpenID® and the OpenID® Certified™ mark belong to the OpenID Foundation.

## Two pieces, one database

**`engine/`**: Go. The protocol server, the `signari` command-line tool, and the
sign-in pages, which are server-rendered HTML with no JavaScript framework.

**`admin/`**: Laravel and Filament. The console.

They share one PostgreSQL database, and the database's own permissions keep them
apart. The engine owns schema `core`; the console has **no privileges on it at
all** and reads through versioned `core_v1` views, where row-level security
returns only the rows of the organisation a request has chosen. The engine's own
role, `signari_engine`, is the one those policies let see every organisation.
Every console write goes over the engine's Admin API.

## What it speaks

**OAuth 2.0 / OIDC**: authorization code with PKCE, refresh with rotation,
client credentials, device grant (RFC 8628), CIBA, token exchange (RFC 8693),
JWT bearer (RFC 7523), PAR (RFC 9126), DPoP (RFC 9449), rich authorization
requests (RFC 9396), mutual-TLS (RFC 8705), dynamic registration (RFC 7591),
introspection, revocation, and three logout mechanisms.

**Beyond OIDC**: SAML 2.0 in both directions, WS-Federation, LDAP as a server and
as a source, RADIUS with EAP-TLS, Kerberos/SPNEGO, SCIM in both directions, OID4VCI
credential issuance, OpenID Federation, UMA 2.0, AuthZEN, and Shared Signals/CAEP.

## How each part is tested

Not everything above has been checked the same way. In order of how independent
the check is:

| Checked by | What |
|---|---|
| The OpenID Foundation's conformance suite, every plan run whole each week ([results](deploy/conformance/README.md)) | OpenID Connect sign-in (the Basic, Config and Form Post plans); RP-initiated, front-channel and back-channel logout; FAPI 2.0, with PAR, DPoP, mutual TLS and signed requests; OID4VCI issuance and OID4VP presentation, whose plans are the suite's alphas |
| Five client libraries in Chrome, whenever the engine changes | The authorization code flow with PKCE, and single sign-on, through Go's standard library, openid-client, Authlib, Spring Security and jumbojett's OpenIDConnectClient, the quickstarts in `examples/` |
| Another implementation, in every CI run | SAML signatures and encryption, and WS-Federation's tokens, by xmlsec1; the LDAP server, by OpenLDAP's `ldapsearch` and `ldapwhoami`; the engine's discovery document and signed tokens, by the `jose` library; Kerberos, with a ticket from MIT Kerberos's own KDC. No ticket from Active Directory has been tried |
| Another implementation, run by hand | The SAML identity provider's artifact binding, with Shibboleth SP 3.4.1; RADIUS with EAP-TLS, with wpa_supplicant's `eapol_test` 2.10; LDAP as a source, with OpenLDAP's `slapd` |
| This repository's own tests | Refresh token rotation, client credentials, the device grant, CIBA, token exchange, JWT bearer, introspection, revocation, dynamic registration, SCIM in both directions, OpenID Federation, UMA 2.0, AuthZEN and Shared Signals/CAEP |

## Design

**Sign-in flows, access policy and configuration are files.** They diff in a pull
request, they carry their own tests, and `signari flow test` and
`signari policy test` run those tests in CI with no database. `signari plan` shows
what an apply would change before it changes it, and a setting missing from a file
is not deleted unless you ask for that.

**Revocations are never cached.** Whether an application is disabled, a person
deactivated, or a session or token revoked is read from the database on every
request, so a revocation takes effect at once (CWE-613, insufficient session
expiration). Signari has no Redis for that reason.

**It refuses to start when something is wrong.** A missing root key, a schema the
binary was not built for, a signing key it cannot unwrap, or an issuer that would
publish metadata it cannot honour each stops startup with a message that says what
to fix. `signari doctor` reports the rest.

## Quick start

On a Linux server with PostgreSQL 16 or newer:

```sh
curl -fsSL https://signari.dev/install | sh
```

The script downloads the release and installs it only if it matches the
release's SHA-256 sums and, when `cosign` is installed, its Sigstore signature.
Then `signari setup` asks what it cannot work out for itself: the address people
will reach Signari at, the first administrator's email, and which PostgreSQL to
use. It prints its plan before it changes anything, and ends with a one-time link
for that administrator and where it put the root key. To give the answers up
front and be asked nothing:

```sh
curl -fsSL https://signari.dev/install | sh -s -- --yes --issuer https://login.example.com --email you@example.com
```

To read the script first, download it with
`curl -fsSL https://signari.dev/install -o install.sh`,
and `sh install.sh --dry-run` prints every command it would run. Its second line
is `# signari-install-script`, so a page that lacks that line is not the script.
The same script is `scripts/install.sh` in this repository.
Running either again is safe: a step already done is skipped, and
`signari setup -check` says what is set up and what is missing. The engine connects
as `signari_engine`, with a password setup generates, and never as a superuser.

### With Docker

For a first sign-in, follow [Your first application](docs/first-application.md).
You can then [add Express](docs/first-application.md#try-express) to try single sign-on.

To start all six, use Git, Bash and Docker Compose. On Docker Desktop 4.34 or
later, enable host networking first. Use a new folder under your home directory
so Docker can read the files. You can keep `you@example.com` for this example.
The invitation appears in the terminal, so you do not need an inbox.
Run these commands to start the examples:

```sh
(
set -e
git clone https://github.com/Binary-ly/signari "$HOME/signari"
cd "$HOME/signari/deploy"
umask 077
set -C
cat > .env <<EOF
SIGNARI_ROOT_KEY=$(head -c 32 /dev/urandom | base64)
SIGNARI_FIRST_EMAIL=you@example.com
SIGNARI_TLS_CERT=/tls/engine.crt
SIGNARI_TLS_KEY=/tls/engine.key
EOF
docker compose --profile first-run --profile demo up -d
docker compose logs bootstrap     # the one-time link
)
```

Keep `.env`. Every later start needs the same root key.
[Check that Signari is ready](docs/first-application.md#2-accept-the-development-certificate).
Open the invitation, set a password and skip the **Sign in** link on the confirmation page.
Start from [`http://localhost:8097/login`](http://localhost:8097/login). The same profile runs the
Express, Next.js, Django, Spring Boot and Laravel quickstarts on ports 8091 to 8095;
each guide's "In compose" section gives the address. The development keys
are public. Keep this example on a private machine and never install its
certificate authority system-wide.
[Your first application](docs/first-application.md) walks through all of it. A data volume
made before the engine served as `signari_engine` needs that role's password set once,
as the [script that makes the role](deploy/postgres-init/20-engine-role.sh) says.

### From source

With Go 1.26.12 or later and PostgreSQL available, build and run setup:

```sh
git clone https://github.com/Binary-ly/signari && cd signari/engine
go build -o signari ./cmd/signari
./signari setup
```

The root key seals every stored secret and is not kept in the database it
protects. Lose it and the sealed data (signing keys, bind passwords, RADIUS
secrets) cannot be recovered, so copy it off the machine once setup has made
it. See [the configuration reference](docs/configuration.md) for every setting and
[Backup and restore](docs/runbook-backup-restore.md) for why a
database backup is not enough on its own.

For the console, see [the console's guide](admin/README.md). For Kubernetes, see
the [Helm chart](deploy/helm/signari/README.md).

## Documentation

**[The documentation home](docs/README.md)** indexes every page by task.
The three you will reach for first:

| | |
|---|---|
| [Configuration](docs/configuration.md) | Every environment variable |
| [Command reference](docs/cli.md) | Every command |
| [Doctor](docs/doctor.md) | Whether this deployment is sound |

All three are kept complete by tests: the engine's `internal/docsync` package fails
the build when a command, a setting or a doctor check exists in code and not on
its page.

## Contributing

Issues and pull requests are welcome. The [contributing guide](CONTRIBUTING.md) says what a
pull request needs and how a first contribution signs the Contributor License
Agreement; vulnerabilities go privately, as the [security policy](SECURITY.md) explains.

## Licence

[AGPL-3.0-only](LICENSE). Running Signari does not make your applications AGPL:
an application that signs people in through it over OIDC is a separate program
talking to it over a network protocol. The obligation applies to modifying Signari
itself and offering that modified version to others over a network. The two Admin
API clients in `sdk/` are Apache-2.0, so automation that imports one is not bound
by AGPL either. See the [licensing notice](NOTICE.md), which also covers commercial
licensing and the contribution terms that make it possible.
