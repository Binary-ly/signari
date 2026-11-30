# ADR-006: The console is subject to row-level security

## Status

Accepted, August 2026. Corrected on 22 October 2026 to name the role the Admin API
reads as.

## Context

The `core_v1` views run with the privileges of their owner, `signari_engine`, and
that owner is under `FORCE ROW LEVEL SECURITY`. The first read of a view as
`signari_admin` returned no rows.

## Decision

Keep that behaviour:

- The console runs `SET LOCAL app.org_id = '<uuid>'` in each transaction (the
  `ScopeToOrganisation` middleware). Without it, every view returns no rows.
- Reads across organisations go through the Admin API, which uses the engine's
  connection pool and reads as `signari_engine` (allowed by `core.is_engine()` in
  every policy).

## Consequences

- The console is isolated per organisation by the database, the same way the
  engine is.
- `FORCE` is required, because a table's owner bypasses row-level security by
  default.
- The setting must be `SET LOCAL`, not `SET`. On a pooled connection, `SET` carries
  one request's organisation into the next.
