# ADR-007: Sessions live in PostgreSQL and refusals are never cached

## Status

Accepted, August 2026. The pooling consequences were corrected on 20 October 2026.

## Context

A session kept only in a signed cookie cannot be ended before it expires. A cached
"still allowed" served after a revocation lets a revoked session or token keep
working.

## Decision

- Sessions live in `core.sessions`. There is no separate cache server.
- Every decision that refuses access is read from the database on the request path:
  a disabled application, a deactivated person, a revoked session or token.

## Consequences

- `serve` uses only transaction-scoped advisory locks and settings, so it can run
  behind a transaction-mode pooler such as PgBouncer with
  `default_query_exec_mode=cache_describe`, or with no pooler. `signari doctor`
  refuses the two query modes that do not work.
- Background workers have their own pool (`SIGNARI_DB_WORKER_MAX_CONNS`, default
  3).
- CLI commands set `signari.cli_write` and `signari migrate up` holds a
  session-level lock, so the CLI must connect directly or through a session-mode
  pooler. See `docs/connection-pooling.md`.
