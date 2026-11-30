# ADR-008: A configuration version, without a change bus

## Status

Accepted, August 2026. Revised on 30 August 2026: the change bus this record first
described was never built, and is not planned.

## Context

Several engine nodes serve one database. Clients of the Admin API need to detect
concurrent changes, and nodes need to pick up configuration changes.

## Decision

- Every configuration change increments `core.config_version` in the same
  transaction: in `mutate()` and `mutateIf()` (`engine/internal/adminapi/server.go`),
  in `signari apply`, and for other CLI commands through a trigger on every `core`
  table (migration 0139).
- The Admin API's `If-Match` preconditions compare against this version.
- There is no `LISTEN`/`NOTIFY` bus. Because of ADR-007, nothing that refuses access
  is cached, so there is no cached configuration to invalidate.

## Consequences

- `TestEveryCoreTableBumpsTheVersionOnACLIWrite` fails for a table without the
  trigger.
- A few values are cached with short delays: signing keys and RADIUS clients (up to
  a minute), CORS origins (up to a minute), sign-in flows (up to thirty seconds).
  Everything else takes effect on commit.
- `TestEveryConfigConsumerThatCachesIsDeclared` fails when a new cache appears
  without being declared.
