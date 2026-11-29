# Design decisions

## Introduction

Some choices in Signari are expensive or impossible to change once deployments
depend on them: the database schema, the key layer, the session model. This page
records each one, why it was made, and what it rules out.

The code cites these records by number, such as ADR-004, for "architecture
decision record". A record that was reversed stays here, marked superseded, with
what replaced it. A record quietly edited to match what was done later is a record
nobody can trust.

## ADR-001: The protocol engine is Signari's own

**Status: superseded on 24 August 2026.**

**The decision as first taken.** Build the OpenID Connect (OIDC) provider on a
maintained open-source library, wrapped behind Signari's own interfaces, and avoid
a library whose public branch had stopped receiving security fixes.

**What happened instead.** No library was adopted. The OAuth 2.0 and OpenID
Connect provider was written in this repository, in `engine/internal/oauth`,
`engine/internal/tokens` and `engine/internal/oidc`, and no third-party protocol
library is imported for it. The record was marked superseded months after the
course changed, so the reasons for the change survive only in the commits of the
time.

**What it costs.** Every protocol rule is Signari's own to get right. The
[OIDF conformance results](../deploy/conformance/README.md) are the outside check
on that, and they run every week.

## ADR-002: A passkey's domain is chosen once

**The decision.** WebAuthn binds every passkey to a domain, its "relying party ID".
Each instance has its own, stored on the instance, and `localhost` by default in
development. You should set it to the registrable domain, such as `example.com`,
rather than the sign-in host, such as `login.example.com`.

**Why.** A passkey works only under the relying party ID it was made with, for
good. Related origin requests can later let it be used from further domains, but
the domain it is bound to never changes. Binding to `login.example.com` rules out
ever moving sign-in to another host. That is still a fair trade for a deployment
that keeps every ceremony on that host, as an OpenID Connect deployment does.

**How it is enforced.** The database refuses to change an instance's relying
party ID while any passkey is bound to it (`core.refuse_rp_id_change`, migration
0009). The Admin API asks for a confirmation before it changes one that is set.

**A consequence worth using.** Related origin requests also serve a migration. If
passkeys were made under an old domain that you still control, Signari can sign
people in under that relying party ID, and the old domain's `/.well-known/webauthn`
lists Signari's origin. `signari instance related-origins` sets them. WebAuthn
requires a browser to accept at least five registrable domains in that list, and
you should not count on more.

## ADR-003: Tables are the record, and events are for audit

**The decision.** Relational tables are the system of record. An append-only log of
events exists only for the audit trail and for sending events to other systems.

**Why.** A core rebuilt from its events has costs that are well documented where it
has been tried at scale. Reads lag behind writes. One writer per projection caps
throughput. A stalled projection looks like lost data. The database checks no
reference between records. Signari wants every read to see the last commit, and
every reference to be checked by PostgreSQL.

**What it rules out.** Rebuilding the current state by replaying history. The audit
trail says what happened, and a change to it can be detected, but it is not where
the current state lives.

## ADR-004: The console cannot reach the engine's tables

**The decision.** One database holds two schemas with two owners. `core` belongs to
`signari_engine`, and `admin` to `signari_admin`, the console's role. The console
has no privilege on `core`. It reads the engine's data only through the versioned
`core_v1` views, and every change it makes goes through
[the Admin API](admin-api.md).

**Why.** Two programs writing one schema couple their deployments. They keep two
migration histories, with no single answer to "which version is this database?",
and one framework's conventions, such as soft deletes, leak into the other's
tables. A `REVOKE` is one line, and it holds whatever the deadline. A rule for
reviewers does not.

**How it is checked.** `php artisan signari:verify-boundary` tries to read and
write `core` as the console's role, and expects PostgreSQL to refuse with
`permission denied for schema core`.

**What it rules out.** A console model cannot relate to an engine table directly.
A report reads through the Admin API or through a view kept as a contract, and
every change from the console costs one more HTTP request.

## ADR-005: Deleting means deleting

**The decision.** Nothing in `core` is deleted softly. A delete removes the row. A
person or an application that is switched off has an explicit `status`, which the
request path checks.

**Why.** Once a `deleted_at` column exists, every query on the sign-in path has to
remember `AND deleted_at IS NULL`, and forgetting it once lets a deleted account
sign in. Deactivated accounts that could still sign in are a known class of
vulnerability in identity providers.

**How it holds.** No table in `core` has a `deleted_at` column.

## ADR-006: The console is held to the same row-level security

**The decision.** The `core_v1` views run with their owner's privileges, those of
`signari_engine`, and that owner is under `FORCE ROW LEVEL SECURITY`. So the
console must run `SET LOCAL app.org_id = '<uuid>'` in each transaction, which its
`ScopeToOrganisation` middleware does, or every view returns no rows. A read
across organisations goes through the Admin API. The Admin API is given the
engine's own connection pool and reads as `signari_engine`, which every policy
lets through with `core.is_engine()`.

**Why.** This was found by measuring rather than designed: the first read of a
`core_v1` view as `signari_admin` returned no rows. It was kept, because it gives
the console the database's own isolation between organisations, exactly as the
engine has it. Seeing every organisation becomes an explicit, audited request,
instead of something a role can do without asking.

**Two traps it depends on.** `FORCE` is needed because a table's owner skips
row-level security by default. And it must be `SET LOCAL`, never `SET`: on a
pooled connection, `SET` hands the last organisation's setting to the next request.

## ADR-007: Sessions are rows, and a refusal is never cached

**The decision.** Sessions live in `core.sessions`, in PostgreSQL, with no separate
cache in front. Every decision that refuses is read from the database on the
request path: an application switched off, a person deactivated, a session or a
token revoked. None is served from a cached copy of the configuration.

**Why.** A session kept only in a signed cookie cannot be ended before it expires,
which an identity provider cannot accept. A second store would also need clients in
both of Signari's languages, Go and PHP. The caching rule matters most of all: a
cached "still allowed", served after the change that revoked it, is behind several
published vulnerabilities in identity providers.

**What it means for connection pooling.** `serve` uses only advisory locks and
settings that end with their transaction. So it runs behind a transaction-mode
pooler such as PgBouncer, with `default_query_exec_mode=cache_describe`, or with
none, and `signari doctor` refuses the two query modes it does not work in. The
background workers have a pool of their own (`SIGNARI_DB_WORKER_MAX_CONNS`, three
connections by default), so requests and the outbox cannot starve each other. The
other commands mark their session with `signari.cli_write`, and
`signari migrate up` holds a lock for its whole session, so the command line must
connect directly or through a session-mode pooler.
[Connection pooling](connection-pooling.md) has the details, including a run of
four instances behind PgBouncer in November 2026.

## ADR-008: A configuration version, and no change bus

**The decision.** Every change to the configuration moves `core.config_version`
forward in the same transaction. The Admin API moves it in `mutate()` and
`mutateIf()`, in `engine/internal/adminapi/server.go`, and its `If-Match`
preconditions compare against it. `signari apply` moves it too. Every other command
moves it through a trigger on every `core` table, which fires for a session marked
`signari.cli_write` (migration 0139). `TestEveryCoreTableBumpsTheVersionOnACLIWrite`
fails for a table without the trigger.

**What was planned and never built.** This record once described a bus: each node
announcing a change with `pg_notify`, the others listening for it, polling every 5
to 15 seconds as well, and waiting a random moment before reloading. None of it
exists. It was not needed, because of ADR-007: nothing that refuses is cached, so
there is no copy of the configuration to invalidate.

**Why it stays unbuilt.** A general mechanism that nothing uses is a control that
governs nothing, and `NOTIFY` does not reach through a transaction-mode pooler. If
something ever needs a cached view of the configuration, it gets a refresh of its
own, and this record is opened again.

**What refreshes, and how fast.** Everything not in this table is read on each
request and takes effect on commit:

| What | How it refreshes | Delay |
|---|---|---|
| Signing keys | A ticker, `keys.KeyRefreshInterval` | Up to a minute |
| Remote Authentication Dial-In User Service (RADIUS) clients | A ticker in `cmd/signari/main.go` | Up to a minute |
| Cross-origin resource sharing (CORS) origins | Read again a minute after the last read (`internal/httpapi/cors.go`) | Up to a minute |
| Sign-in flows | Read again after thirty seconds, served while one reload runs (`internal/httpapi/flowdrive.go`) | Up to thirty seconds |

The CORS entry is the only one with a security edge, and it is bounded: an origin
removed from an application stays allowed for up to a minute. That widens what a
browser may read, never what it may do. `TestEveryConfigConsumerThatCachesIsDeclared`,
in `engine/internal/docsync`, lists every value the engine holds between requests
and fails when one appears without an entry.

## ADR-009: Keys are signers, never key material

**The decision.** No `*rsa.PrivateKey` or `*ecdsa.PrivateKey` reaches the code that
makes tokens. Every key is a `keys.Key`, which offers `KID()`, `Algorithm()`,
`State()`, `Signer() crypto.Signer` and `PublicJWK()`, among others.

**Why.** It cost an afternoon at the start. It made a key held in a hardware
security module (HSM) through PKCS#11, or in a key service such as Vault's transit
engine, a backend rather than a fork.
[Signing keys in a hardware module or a key service](signing-keys-in-a-module.md)
says how to use one.

**Algorithms.** ES256 signs by default. RS256 keys are always published too, because
OpenID Connect requires RS256 and some applications accept nothing else. EdDSA is
chosen per application only, because an application that cannot verify it fails
silently and completely.

## ADR-010: The licence

**Status: superseded on 24 August 2026.**

**The decision as first taken.** A permissive licence for the core, commercial
features kept apart from it, and no contributor agreement that hands over rights.

**What replaced it.** Signari is licensed under the GNU Affero General Public
License (AGPL), version 3 only. A first contribution signs a Contributor License
Agreement, so that the copyright holder can also grant other terms. The two clients
of the Admin API, `sdk/go` and `sdk/typescript`, are under the Apache License 2.0,
so a program that imports one takes on none of the AGPL's terms.
[Licensing](../NOTICE.md) gives the reasons: anyone who relies on a deployment can
read what it runs, and nobody can run a changed copy as a service and keep the
changes closed.

**What the first decision got right.** A copyleft licence with a contributor
agreement is the combination most likely to put off contributors and some adopters,
and changing licence has cost other projects many of the people who used them. The project takes that
cost knowingly. Keeping the clients under Apache-2.0 keeps it away from the
programs people write against Signari.

## ADR-011: Extensions run in your own service

**The decision.** You extend Signari by running your own service and registering it
as a "provider" for a named hook. The engine calls it over HTTP with a JSON
contract, through the same dialer that refuses private and loopback addresses, and
each provider says what happens when it does not answer. No third-party code runs
inside the engine: not as a Go plugin, not as an embedded script, and for now not as
WebAssembly.

**Why.** Go's `plugin` package works only on Linux and needs the same toolchain and
dependency graph. It cannot unload, and it shares an address space with the signing
keys. An embedded expression language on the sign-in path is remote code execution
behind a configuration screen. WebAssembly is the strongest option inside the
process, and it is deferred rather than refused: it needs a runtime, and a host
interface that must be supported for good.

Out of process is also the grain of what was already here. Every other integration
is HTTP and JSON, including System for Cross-domain Identity Management (SCIM),
webhooks, AuthZEN and outposts. Where a standard exists, the hook uses it: the
`authorize` hook speaks AuthZEN, which Signari already answers as a policy
decision point.

**The rule that makes it safe.** Each provider is registered `fail_closed`, which
stops the journey, or `fail_open`, which skips the hook. There is no default,
because the safe answer differs for each hook. An authorization hook that fails
open is not one, and an enrichment hook that fails closed locks everybody out
because a directory was slow.

**What it rules out.** A hook faster than a network round trip. A provider sees
only the fields in the contract, which is also why an upgrade cannot break one. You
run and watch a second process.

**Status: built.** Nine hooks are consulted, and every call names the contract's
version in a `Signari-Hook-Version` header. `signari provider list` reports, for
each hook, whether anything consults it.
[Extending Signari with your own service](extensibility.md) describes every hook.

## ADR-012: Administrators act with roles read on each request

**The decision.** A role is a named set of the scopes an admin token can already
hold: `org-owner`, `user-manager`, `app-manager` and `auditor`. A row of
`core.admin_role_bindings` (migration 0191) gives one to a person, or to an
application acting as itself, in one organisation. A `user-manager` binding can
name a group, and then reaches only its members.

A role is used with Signari's own access token for the audience `<issuer>/admin`.
That token is issued only to an application designated for it (`clients.admin_api`,
migration 0192). On every request the Admin API verifies the token, then reads
whether the token, its grant, its application and its holder are still live,
whether the application is still designated, and the holder's bindings. A person's
token must also come from a live session that proved a second factor.

**Why.** It is ADR-007 applied to administration. A token that carried its roles
would keep them until it expired, after the role was taken away. A token that says
only who is asking cannot. Building roles from existing scopes means every guard in
the Admin API applies to them unchanged, rather than a second permission model kept
in step with the first. The audience is the Admin API's own, because accepting an
application's ordinary audience would make every application's token an
administrator's.

**What it rules out.** Custom roles: the four are code, so a role means the same in
every deployment, and no migration can widen one. Sender-constrained tokens, which
are refused because the Admin API does not check proofs. Roles across
organisations.

Three consequences are deliberate. A role holder is a privileged target, so a
`user-manager` cannot reset an `org-owner`'s password. A designated application is
one too, so an `app-manager` cannot redirect an owner's sign-in. And a token that a
role holder mints is held to the access token's own expiry.

**Status: built in October 2026.** The console signs in through it.
