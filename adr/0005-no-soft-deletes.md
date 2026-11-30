# ADR-005: No soft deletes in `core`

## Status

Accepted, August 2026.

## Context

With a `deleted_at` column, every query on the sign-in path must filter deleted
rows. Missing that filter once lets a deleted account sign in.

## Decision

Deleting a row removes it. A person or application that is switched off has an
explicit `status` column, which the request path checks.

## Consequences

- No table in `core` has a `deleted_at` column.
- Restoring something deleted means recreating it, or restoring from a backup.
