# ADR-002: Each instance sets its passkey RP ID once

## Status

Accepted, 12 August 2026.

## Context

WebAuthn binds every passkey to a relying party ID (RP ID), a domain. A passkey
works only under the RP ID it was created with. Related origin requests can let it
be used from other domains, but the RP ID itself cannot change.

## Decision

- The RP ID is stored per instance. It defaults to `localhost` in development.
- Deployments should use the registrable domain (`example.com`) rather than the
  sign-in host (`login.example.com`), so sign-in can later move to another host.
- The database refuses to change an instance's RP ID while any passkey is bound to
  it (`core.refuse_rp_id_change`, migration 0009). The Admin API asks for
  confirmation before changing one that is already set.

## Consequences

- Choosing the sign-in host as the RP ID is allowed, but ties every passkey to that
  host.
- `signari instance related-origins` lists further origins, which also covers
  moving from an old domain the deployment still controls. Browsers are only
  required to accept five registrable domains in that list.
