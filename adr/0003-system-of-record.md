# ADR-003: Relational tables are the system of record

## Status

Accepted, August 2026.

## Context

Identity data can be stored as rows, or rebuilt from an event log (event sourcing).
Event-sourced systems read from projections that lag behind writes, need a single
writer per projection, and leave referential integrity to the application.

## Decision

Relational tables in PostgreSQL are the system of record. An append-only event log
exists only for the audit trail and for delivering events to other systems.

## Consequences

- Every read sees the last commit, and PostgreSQL enforces references between rows.
- The audit trail cannot be replayed to rebuild state.
