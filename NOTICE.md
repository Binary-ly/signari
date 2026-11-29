# Licensing

Signari is licensed under the **GNU Affero General Public License v3.0 only**
(`AGPL-3.0-only`). The full text is in [LICENSE](LICENSE).

## What AGPL means here, in plain terms

AGPL is the GPL plus one clause that matters for server software: if you run a
modified version and let other people use it **over a network**, you must offer
them the source of your modifications. Ordinary GPL does not require that,
because it is triggered by *distribution*, and nobody distributes a hosted
service.

For an identity provider that is the correct choice for two reasons:

* **Auditability.** Nobody should have to trust an authentication server they
  cannot read. AGPL guarantees that anyone relying on a deployment can see what
  it actually does.
* **It keeps the hosted option open.** A cloud provider cannot take this, run it
  as a service, and keep their changes private. Apache-2.0 or MIT would allow
  exactly that.

**Using Signari does not make your applications AGPL.** An application that signs
people in through it over OIDC, SAML or LDAP is a separate program talking to it
over a network protocol, not a modification of it. The obligation applies to
modifying *Signari itself* and offering that modified version to others over a
network.

## `-only`, not `-or-later`

`AGPL-3.0-only` pins the terms to version 3. `-or-later` would pre-commit this
project to the terms of a licence that does not exist yet and that nobody has
read. Since the copyright is held in one place, moving to a future version stays
possible — it just becomes a decision rather than an automatic consequence.

## Commercial licensing

The copyright holder can grant terms other than AGPL to anyone who needs them,
which is dual licensing. To ask, open an issue on GitHub saying so; the
conversation can move somewhere private from there. That option only survives while the
copyright stays consolidated: **outside contributions need a CLA or copyright
assignment before they are merged**, or dual licensing quietly becomes impossible.

## The Admin API clients

The two clients of the Admin API, `sdk/go` and `sdk/typescript`, are licensed under
the Apache License 2.0 instead, each with its `LICENSE` beside it. A program that
imports one to automate Signari takes on none of AGPL's terms. Everything else in
this repository is `AGPL-3.0-only`.

## Dependencies

Signari's dependencies keep their own licences, all of which may be combined with
AGPL-3.0: MIT (pgx, Laravel), BSD (go-webauthn, Go's `golang.org/x` modules),
Apache-2.0 (go-jose, OpenTelemetry, the Kubernetes client libraries) and MPL-2.0
(the Terraform plugin framework, in the Terraform provider only). Each module's
licence is in its own source. A release's CycloneDX SBOM lists every module linked
into the binary, with its version and hash, and from the release after v0.2.0 the
release carries their licence texts too, beside the binary as
`signari-<version>-linux-amd64.licenses.txt`, with Go's own first.
