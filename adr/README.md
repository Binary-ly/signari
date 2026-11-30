# Architecture decision records

Decisions that are expensive to reverse, one file each. The code cites them by
number, for example `ADR-004`. A decision that was later reversed keeps its file and
is marked superseded.

| Record | Status |
|---|---|
| [ADR-001: The OpenID Connect provider is written in-house](0001-openid-provider.md) | Superseded |
| [ADR-002: Each instance sets its passkey RP ID once](0002-passkey-rp-id.md) | Accepted |
| [ADR-003: Relational tables are the system of record](0003-system-of-record.md) | Accepted |
| [ADR-004: The console has no privileges on the engine's schema](0004-schema-ownership.md) | Accepted |
| [ADR-005: No soft deletes in `core`](0005-no-soft-deletes.md) | Accepted |
| [ADR-006: The console is subject to row-level security](0006-console-row-level-security.md) | Accepted |
| [ADR-007: Sessions live in PostgreSQL and refusals are never cached](0007-sessions-and-caching.md) | Accepted |
| [ADR-008: A configuration version, without a change bus](0008-configuration-version.md) | Accepted |
| [ADR-009: Signing keys are `crypto.Signer`s](0009-signing-keys.md) | Accepted |
| [ADR-010: Licence](0010-licence.md) | Superseded |
| [ADR-011: Extensions run as out-of-process providers](0011-extension-providers.md) | Accepted |
| [ADR-012: Administrator roles are read on each request](0012-administrator-roles.md) | Accepted |
