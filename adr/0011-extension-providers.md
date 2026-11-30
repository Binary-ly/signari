# ADR-011: Extensions run as out-of-process providers

## Status

Accepted, August 2026. Built: nine hooks are consulted.

## Context

Deployments need to plug their own logic into decisions such as authorization,
token issuance and password checks. Options considered: Go plugins, an embedded
scripting language, WebAssembly, and an HTTP call to a separate service.

## Decision

Extensions are separate services, registered as providers for named hooks. The
engine calls them over HTTP with a JSON contract (version header
`Signari-Hook-Version`), through the dialer that refuses private and loopback
addresses. Each provider is registered `fail_closed` or `fail_open`; there is no
default. No third-party code runs inside the engine process.

- Go plugins were rejected: Linux only, tied to the exact toolchain and
  dependencies, cannot be unloaded, and share memory with the signing keys.
- Embedded scripting was rejected: an expression language on the sign-in path is
  remote code execution behind a configuration screen.
- WebAssembly is deferred: it needs a runtime and a host interface that would have
  to be supported long term.

## Consequences

- Hooks cost a network round trip.
- A provider sees only the fields in the contract.
- Operators run and monitor a separate process. `signari provider list` shows which
  hooks are consulted. See `docs/extensibility.md`.
