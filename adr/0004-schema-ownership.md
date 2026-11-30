# ADR-004: The console has no privileges on the engine's schema

## Status

Accepted, August 2026.

## Context

The engine (Go) and the console (Laravel) share one PostgreSQL database. If both
write the same schema, their migrations and deployments become coupled, and the
console's conventions, such as soft deletes, leak into the protocol tables.

## Decision

- Two schemas with two owners: `core` belongs to `signari_engine`, `admin` to
  `signari_admin`, the console's role.
- `signari_admin` has no privileges on `core`. It reads engine data through the
  versioned `core_v1` views.
- Every change the console makes goes through the engine's Admin API.

## Consequences

- `php artisan signari:verify-boundary` checks that reading or writing `core` as
  `signari_admin` fails with `permission denied for schema core`.
- Console models cannot have relationships to engine tables.
- Each change from the console is an HTTP request to the Admin API.
