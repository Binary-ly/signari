# ADR-001: The OpenID Connect provider is written in-house

## Status

Superseded on 24 August 2026. The original decision was to build on a maintained
third-party OpenID provider library, behind Signari's own interfaces.

## Context

An OAuth 2.0 and OpenID Connect provider can be built on an existing library or
written from the specifications.

## Decision

No library was adopted. The provider is implemented in `engine/internal/oauth`,
`engine/internal/tokens` and `engine/internal/oidc`.

## Consequences

- Every protocol rule is Signari's to get right. The OpenID Foundation conformance
  plans run against it every week (`.github/workflows/conformance.yml`).
- No upstream library's release schedule or breaking changes apply.
