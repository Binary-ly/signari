# Roadmap

## Introduction

This page says what Signari intends to do between December 2026 and December 2027,
and what it has decided not to do. It helps you judge whether Signari will suit you
next year, and where a contribution would help most.

A plan is not a promise. Items move when evidence changes them, and this page is
updated when they do. The [changelog](../CHANGELOG.md) records what has shipped.

## What Signari intends to do

### Certification and outside checks

- **OpenID Foundation certification.** The [Foundation's FAPI listing](https://openid.net/certification/certified-fapi-2-0-op-security-profile-final-message-signing-final/)
  covers four FAPI 2.0 provider profiles for Signari v0.3.0.
  Seek certification for further OpenID Connect profiles and newer releases.
- **OSS-Fuzz.** The [submission](https://github.com/google/oss-fuzz/pull/16843) is open for review.
  The aim is to run the engine's [fuzz targets](fuzzing.md) continuously on Google's infrastructure.
- **The Open Source Security Foundation (OpenSSF) Best Practices gold
  badge.** Signari has [silver](https://www.bestpractices.dev/en/projects/16996). Gold needs a reviewer besides the maintainer, so it also depends on the
  next item.
- **Test coverage.** Statement coverage is measured on every change, and both the
  engine's and the console's are above 80%. Publish the figures, and raise the
  engine's to 90% of statements and 80% of branches, as the gold badge asks.

### More people

- Name a reviewer, as [governance](../GOVERNANCE.md) describes, so that most changes
  are reviewed by someone other than their author.
- Keep a set of small, well-described issues labelled `good first issue` for new
  contributors.

### Safer defaults

- **Plain HTTP off by default.** The engine will refuse to serve plain HTTP on any
  address but the local machine unless a setting allows it. The container image,
  the Helm chart and the Compose example will set it, because they run behind a
  proxy that terminates Transport Layer Security (TLS).

### Proved against real systems

The [interoperability page](interoperability.md) lists the runs already recorded.
These cases still need a real deployment:

- Remote desktop to Windows, and to any host that requires Network Level
  Authentication. So far it has been tried only against xrdp.
- Directory sync and provisioning against live Google Workspace and Microsoft Entra
  directories. So far they are tested against stand-in servers.
- A Windows network sign-in using Protected Extensible Authentication Protocol
  (PEAP). So far it is tested against a peer written for the test.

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
