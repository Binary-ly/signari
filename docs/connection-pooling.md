# Connection pooling

## Introduction

Each Signari node keeps its own connections to PostgreSQL. With several nodes, or
one busy one, those connections can add up to more than PostgreSQL allows. A
"connection pooler", such as PgBouncer, sits in between and shares a few server
connections among many clients.

The engine's server, `signari serve`, runs behind a pooler in "transaction mode",
which hands each transaction whichever server connection is free. It needs one
setting in `SIGNARI_DSN`. `signari migrate` and every other command connect to
PostgreSQL directly instead.

## Pointing the engine at a pooler

Give `serve` the pooler's address with `default_query_exec_mode=cache_describe`,
and give every other command PostgreSQL's own address:

```sh
# serve, behind a transaction-mode pooler such as PgBouncer:
SIGNARI_DSN="postgres://signari_engine@pgbouncer:6432/signari?default_query_exec_mode=cache_describe"

# migrate and every other command: straight to PostgreSQL
SIGNARI_DSN="postgres://signari_engine@postgres:5432/signari" signari migrate up
```

## What a node opens

Each engine node opens two pools:

| Pool | Holds | Size |
|---|---|---|
| Requests | every request handler | `SIGNARI_DB_MAX_CONNS`, default the larger of 4 and the number of CPUs |
| Workers | the outbox, the janitor, the audit-sink pump, the key refresher | `SIGNARI_DB_WORKER_MAX_CONNS`, default 3, none kept idle |

A node opens up to the sum. When nothing sits in between, multiply that by the
number of nodes. Keep the result below PostgreSQL's `max_connections`, less its
reserved connections.

The workers used to share the request pool. A burst of sign-ins then left the
outbox waiting for a connection to deliver the sign-out notices that end
sessions at other applications. A long janitor pass held connections that requests were
waiting for. Since October 2026 the workers have their own pool, so neither can
starve the other.

## Behind a transaction-mode pooler

`serve` holds no state on a connection between transactions. The organisation a
request acts for is set per transaction (`set_config(…, true)`), and its advisory
locks are transaction-scoped. So it runs behind a pooler that hands each
transaction a different server connection, with one setting:
**`default_query_exec_mode=cache_describe`** in `SIGNARI_DSN`.

The engine talks to PostgreSQL through pgx, a Go driver. By default, pgx prepares
every query as a named statement, and reuses it on the same connection
(`QueryExecModeCacheStatement`, pgx v5.10.0 `conn.go:537-550`). Behind a
transaction pooler, the next transaction may reach a server connection where that
statement was never prepared.

pgx has four other modes:

| Mode | Behind a transaction pooler | The engine in it |
|---|---|---|
| `cache_describe` | **safe**: it asks for a query's parameter types once, then runs each query in one round trip that parses, binds and executes it (`conn.go:551-562`) | the whole suite passes |
| `describe_exec` | not safe: it prepares an unnamed statement and binds to it in a second round trip, which a pooler may send to another connection (`conn.go:565-569`; pgx says so at `conn.go:660-664`) | the whole suite passes |
| `exec` | safe | **fails**: JSON the engine writes as bytes is refused as invalid JSON |
| `simple_protocol` | safe | **fails**: the same, and an empty identifier sent for a uuid is refused |

`exec` and `simple_protocol` are what pgx's own comment suggests for PgBouncer
(`conn.go:38-41`). `signari doctor` reports either as critical.

`cache_describe` remembers each query's types. pgx says a query whose result
changes shape after a schema change may fail once (`conn.go:654-657`). It forgets
a cached query on any error (`conn.go:520-529`), so the next run succeeds.

No engine query selects `*`. A migration declared compatible with the release
before only adds (see [upgrading](upgrading.md)). So an existing query's result
does not change shape under it.

## What must not go through one

**`signari migrate up`** and `migrate all` hold a session-level advisory lock
while they run, so two runs take turns. They also build some indexes concurrently,
outside a transaction. Through a transaction pooler, the lock would be taken on
one server connection and released on another.

**Every other command** marks its connection as the administrator's
(`signari.cli_write`) for the whole session. That is so its writes move the
configuration version, and are audited once. Through a transaction pooler, that
mark would stay on a server connection that `serve` later receives. Request
traffic would then be recorded as administrator edits.

Connect the command line to PostgreSQL directly, or through a pooler in session
mode.

## Behind a real PgBouncer

The suite was run with each mode against PostgreSQL directly, and that is what
the table reports.

Four `serve` instances of one issuer were also run behind PgBouncer 1.26.1, in
November 2026. PgBouncer ran in `pool_mode = transaction`, with
`default_pool_size = 16`. Each instance used
`default_query_exec_mode=cache_describe`, and reached the database only through
the pooler. A round-robin TCP proxy put them behind one address.

The bench tool (`tools/bench`) then ran twelve scenarios against them, with four
workers each and eight seconds measured. The scenarios were discovery, the key
set, client credentials, introspection, sign-in, refresh, userinfo, revocation,
token exchange, device start and poll, and sign-out.

There were no errors. PgBouncer counted 321,942 transactions, no instance logged
an error, and the proxy gave each instance about 131 connections. The setup
commands connected to PostgreSQL directly, as above.

Every advisory lock `serve` takes is held for one transaction, so a transaction
pooler cannot hand it to someone else. That covers the janitor's turn, the audit
stream's pump, and key rotation. `migrate`'s is the only lock held for a session.

Refused sign-ins under load can look like a pooling failure. When more sign-ins
to one account run at once than the organisation's free attempts
(`login_free_attempts`, three by default), they are throttled, because each
attempt is charged before the password is checked, and handed back once it
proves right. With six workers on one account, about one sign-in in forty was
refused this way. That happened with the database connected directly too.
