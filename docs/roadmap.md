# Roadmap

## Introduction

Use the [changelog](../CHANGELOG.md) to check what you can use today.
The plans below cover December 2026 to December 2027. Priorities can
change as testing and deployment experience reveal what people need.

## Published OpenID certifications

Each OpenID Foundation listing covers the build and profile shown.

- **Signari 2026.12.31 (25d07cd7)** appears in the
  [OpenID4VCI 1.0 with HAIP 1.0 issuer record](https://openid.net/certification/certified-oid4vci-haip-final/).
  The wallet starts the request. Signari issues a [JSON Web Token (JWT)](glossary.md#jwt)
  that lets the holder choose which details to share. The format is
  [Selective Disclosure JWT (SD-JWT)](glossary.md#sd-jwt).
  See the [tested source](https://github.com/Binary-ly/signari/tree/25d07cd75579ef40b9334ddccc1fd2821853684d) and
  [public test plan](https://www.certification.openid.net/plan-detail.html?plan=y1SMDv2KfggvG&public=true).
- **Signari v0.5.1** has [six OpenID Connect profiles](https://openid.net/certification/certified-openid-connect-implementations/).
  The [provider record](https://openid.net/certification/certified-openid-providers-profiles/)
  covers Basic, Config and Form Post. The [sign-out record](https://openid.net/certification/certified-openid-providers-for-logout-profiles/)
  covers RP-Initiated Logout, Front-Channel Logout and Back-Channel Logout.
- **Signari v0.3.0** has [four Financial-grade API (FAPI) 2.0 profiles](https://openid.net/certification/certified-fapi-2-0-op-security-profile-final-message-signing-final/).
  Two cover the Security Profile and two cover Message Signing.

[See what each profile covers](https://signari.dev/certifications).

## What Signari intends to do

### Compare identity providers

[Compare identity providers](comparison.md) covers sign-in, directories, provisioning, access control and deployment.
The [latest measurements](comparison.md#performance-results) cover full sign-ins for four providers
and discovery, public keys and token requests for five. We plan to investigate the differences
and repeat the checks every quarter.

### Certification and outside checks

- **Remaining OpenID profiles.** The [v1 release criteria](../release/v1.json)
  still call for the Hybrid and Dynamic OpenID Connect profiles.
- **OSS-Fuzz.** The [submission](https://github.com/google/oss-fuzz/pull/16843) is open for review.
  The aim is to run the engine's [fuzz targets](fuzzing.md) continuously on Google's infrastructure.
- **The Open Source Security Foundation (OpenSSF) Best Practices gold
  badge.** Signari has [silver](https://www.bestpractices.dev/en/projects/16996). Gold needs a reviewer besides the maintainer, so it also depends on the
  next item.
- **Test coverage.** [See the latest statement coverage](https://github.com/Binary-ly/signari/tree/coverage)
  for the engine and the PHP console, with the tested revision and a link to the run.
  The engine targets are 90% statement coverage and 80% branch coverage.
- **Independent builds.** The [rebuild guide](rebuilding.md) explains how to compare a release with its source.
  We still need a matching result from an independent builder.

### More people

- Name a reviewer, as [governance](../GOVERNANCE.md) describes, so that most changes
  are reviewed by someone other than their author.
- Keep a set of small, well-described issues labelled `good first issue` for new
  contributors.

### Safer defaults

The development branch restricts plain HTTP to the local machine by default.
For a remote proxy, configure Transport Layer Security (TLS) on the proxy.
The [upgrade guide](upgrading.md#check-the-listening-address) covers existing proxies.
The change will ship in a future release.

### Proved against real systems

The [interoperability page](interoperability.md) lists the runs already recorded.
These cases still need a real deployment:

- Remote desktop to Windows, and to any host that requires Network Level
  Authentication. So far it has been tried only against xrdp.
- Directory sync against live Google Workspace and Microsoft Entra directories.
  Automatic provisioning from Microsoft Entra also needs a live run.
- A Windows network sign-in using Protected Extensible Authentication Protocol
  (PEAP). Signari uses a [password prompt inside the tunnel](eap-tls.md#eap-ttls-and-peap-a-password-inside-the-tunnel).
  Windows needs an additional module for this method. [Microsoft lists the built-in methods](https://learn.microsoft.com/en-us/windows-server/networking/technologies/extensible-authentication-protocol/network-access).

### Distribution

- Publish the Terraform provider to the Terraform Registry.
- Add signari.dev to the HTTP Strict Transport Security (HSTS) preload list.

## What Signari will not do

Each of these was considered and refused. The need behind it is still met another
way.

| Not planned | Why | What meets the need |
|---|---|---|
| Extension code running inside the engine | Code you add would run with every key and secret the engine holds | Extensions run as separate services ([extending Signari](extensibility.md)) |
| A scripting language for policies | The same reason | Access policy files that test themselves ([access policy](policy.md)) |
| The password grant and the implicit flow | OAuth 2.1 and the OAuth security best practice (RFC 9700) retire them | The device grant, and the authorization code with Proof Key for Code Exchange (PKCE) |
| A `request_uri` fetched from a URL | Fetching it would have Signari connect to an address somebody else chose | [Pushed authorization requests](par.md), whose `request_uri` is a handle Signari issued ([signed authorization requests](jar.md#what-is-not-here)) |
| OpenID Connect Session Management's `check_session_iframe` | Browsers block the third-party cookies it needs | [Signing out](logout.md) through Back-Channel Logout and Front-Channel Logout |
| StartTLS on Signari's own Lightweight Directory Access Protocol (LDAP) listener | A client can be told the connection was upgraded when it was not, and then send a password in the clear | LDAP over TLS from the first byte ([LDAP](ldap.md)) |
| Microsoft's challenge-handshake protocol (MSCHAPv2) inside PEAP | It needs each password's NT hash, which Signari never keeps | PEAP with a generic token card (PEAP-GTC), and [EAP-TLS](eap-tls.md) |
| Encrypting Security Assertion Markup Language (SAML) assertions with RSA1_5 or AES-CBC | Both are open to padding-oracle attacks. An upstream provider's AES-CBC is taken only behind a signature, and RSA1_5 not at all | AES-256-GCM with RSA-OAEP ([SAML 2.0](saml.md)) |
| Databases other than PostgreSQL | Keeping organisations apart depends on PostgreSQL's row-level security | PostgreSQL 16 or later, on a server where `signari migrate bootstrap` may create its roles ([upgrading](upgrading.md)) |
| A visual flow editor | A file can be reviewed, compared and tested | [Sign-in flows](flows.md) kept in files |
| Password composition rules and periodic expiry | The US National Institute of Standards and Technology's guideline (NIST SP 800-63B-4) says they must not be required | Length, a breached-password check and a second factor ([password policy](password-policy.md)) |
| `client_secret_jwt` and HS256 | Both need Signari to keep a client secret it could read | `private_key_jwt`, mutual TLS and attestation ([how an application proves who it is](client-authentication.md)) |
