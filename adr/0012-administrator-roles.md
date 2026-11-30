# ADR-012: Administrator roles are read on each request

## Status

Accepted, 22 October 2026.

## Context

If an access token carried an administrator's roles, removing a role would not
take effect until the token expired.

## Decision

- Four built-in roles, each a set of existing Admin API scopes: `org-owner`,
  `user-manager`, `app-manager` and `auditor`. A row in `core.admin_role_bindings`
  (migration 0191) grants one to a person, or to an application acting as itself,
  in one organisation. A `user-manager` binding can be limited to a group.
- Roles are used with an access token for the audience `<issuer>/admin`, issued
  only to applications designated for it (`clients.admin_api`, migration 0192).
- On every request the Admin API checks that the token, its grant, its application
  and its holder are still valid, that the application is still designated, and
  what the holder's bindings are. A person's token must come from a live session
  that used a second factor.

## Consequences

- Removing a role takes effect on the next request.
- Every existing Admin API check applies to roles unchanged.
- Roles cannot be customised, and cannot span organisations.
- Sender-constrained tokens are refused, because the Admin API does not check
  proofs.
- Role holders and designated applications are privileged targets: a
  `user-manager` cannot reset an `org-owner`'s password, and an `app-manager`
  cannot redirect an owner's sign-in.
