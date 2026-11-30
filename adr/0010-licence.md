# ADR-010: Licence

## Status

Superseded on 24 August 2026. The original decision was a permissive licence with
no contributor agreement.

## Decision

- The engine, console, operator and Terraform provider are licensed under
  AGPL-3.0-only.
- Contributions require a Contributor License Agreement, so the copyright holder
  can also offer commercial terms.
- The Admin API clients, `sdk/go` and `sdk/typescript`, are Apache-2.0, so programs
  that use them are not subject to the AGPL.

## Consequences

- Anyone running a modified Signari as a network service must offer its source.
- Some contributors and companies avoid AGPL projects with a CLA.

See `NOTICE.md` for the licensing details.
