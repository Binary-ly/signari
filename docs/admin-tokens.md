# Admin API access

## Introduction

Every program that changes Signari through the [Admin API](admin-api.md) needs a
credential. The console needs one, and so does a deployment script or a
monitoring check. A script that reads a version number has no use for a
credential that can delete people.

Signari gives each program its own "admin token". A token's "scopes" name what it
may do. It belongs to one organisation unless it is made without one, and it can
be narrowed further to named applications, groups or attributes. It expires after
ninety days unless you say otherwise, and it can be revoked at once. Every change
made with it is recorded against it in the audit trail.

You make tokens with `signari admin-token` on the command line, or over the Admin
API itself. The console can also sign its administrators in through Signari, so
that each acts with a role of their own instead of a shared token.

## Making a token

This creates a token for the console, with the scopes each of its actions needs
(see [the break-glass account](#signing-in-to-the-console-through-signari)), for
90 days:

```sh
signari admin-token create \
  -name "laravel console (prod)" \
  -org  '<org-uuid>' \
  -scopes users:write,clients:write,groups:write,organizations:write,subjects:erase,subjects:export,config:read \
  -expires-in 2160h            # 90 days
```

Keep the new token private. To find a token by name and check its ID, run:

```sh
signari admin-token list
```

To stop a program using its old token, replace `<uuid>` with that token's ID:

```sh
signari admin-token revoke -token-id '<uuid>'
```

## Why each program has its own token

One token, in an environment variable, that grants everything, in every
organisation, with no expiry, has three problems:

| | |
| --- | --- |
| **revocation** | changing it means restarting every node, so it is rarely rotated and a leaked token stays valid indefinitely |
| **attribution** | every change in the audit trail is attributed to "the admin token", so no change can be traced to a program |
| **blast radius** | the console needs to write people and applications; a monitoring script needs to read a version number. Both get the same unlimited credential, and a leak of either exposes every organisation |

## Scopes

A scope names a set of endpoints a token may call. There are deliberately few, so
that each can be understood and granted on its own.

Each scope opens these endpoints:

| scope | endpoints |
| --- | --- |
| `users:read` | `GET /admin/users`, `GET /admin/users/{id}`, and a person's sessions |
| `users:write` | `POST /admin/users`, `PATCH /admin/users/{id}`, `DELETE /admin/users/{id}`, removing second factors, and ending sessions |
| `clients:read` | `GET /admin/clients`, `GET /admin/clients/{id}` |
| `clients:write` | `POST /admin/clients`, `PATCH /admin/clients/{id}`, rotate-secret |
| `groups:read` | `GET /admin/groups`, one group, and its members |
| `groups:write` | Create, rename, delete a group; add and remove members |
| `config:read` | `GET /admin/config-version` |
| `subjects:erase` | `POST /admin/subjects/{id}/erase` |
| `subjects:export` | `GET /admin/subjects/{id}/export`: everything kept about one person. **Not implied by any other scope** (see below) |
| `organizations:write` | `POST /admin/organizations`. Grants nothing to an organisation-scoped token (see below) |
| `audit:read` | `GET /admin/audit-events`. **Not implied by any write scope** (see below) |
| `privileged-users:write` | Needed as well as the route's own scope to make changes to a person who may impersonate others, or on a group that confers it (including its membership). See [groups in the Admin API](admin-api.md#groups) |
| `relations:read` | `GET /admin/organizations/{orgID}/relations` |
| `relations:write` | Grant and revoke relations, and nothing else about the organisation, for an application that keeps its own. `organizations:write` satisfies both |
| `tokens:read` | `GET /admin/tokens` |
| `tokens:write` | `POST /admin/tokens`, rotate and revoke, each only for a token no wider than the caller (see below) |

**A write scope implies the matching read scope.** `clients:write` can read a
client without also being granted `clients:read`. A token that may change a thing
can also read it. The implication runs one way
only: a read scope never grants a write.

**Groups get their own pair rather than riding on `users:*`.** A group decides
which applications its members reach. So granting the ability to edit membership
is granting application access, which is a different decision from being able to
reset a password.

**`subjects:erase` is separate from `users:write`** because a token that may
rename a person should not thereby be able to erase one irreversibly.

**`subjects:export` is separate from `users:read`** for the reason `audit:read`
is. An export is all of one person at once: their sessions, what each application
was given and the trail of their account. A token that may look a person up
should not thereby be able to take all of that. See [exporting a person's
data](data-export.md).

**`privileged-users:write` is separate so that a lesser token cannot gain
more access.** Without it, a `users:write` token could change the email address
of someone who may [impersonate](impersonation.md). It could then recover their
account. A `groups:write` token could add the person who holds it to a group that
may impersonate. Either way, the lesser token would gain the power to
impersonate. Only a few tokens need
this scope. Most do not, and they keep working on everyone else.

## Minting, rotating and revoking over the API

`POST /admin/tokens` mints a token, `POST /admin/tokens/{id}/rotate` replaces
one's secret, and `DELETE /admin/tokens/{id}` revokes one. **A token can do this
only for a token no wider than itself**, in every way a token can be wide:

- The scopes must be ones the caller holds.
- The organisation must be the caller's.
- The clients, groups and attributes must be among the caller's, so a
  client-narrowed caller cannot mint an unnarrowed token.
- The token cannot outlive the caller.

Rotation is held to the same rule, because rotating a token hands over a working
secret for it. A narrow token able to rotate a wide one would gain the wide
one's access. Revocation is held to it too, or a token for one client could revoke the
organisation's main credential. Every token may rotate or revoke itself.

A token minted over the API **always expires**: ninety days unless
`expires_in_s` says otherwise, at most a year. A rotation leaves the old secret
working for `grace_s`, so the replacement can be deployed first. That is a day
unless told, at most a week, and 0 for none.

`signari admin-token create` gives ninety days too, unless `-expires-in` is
given. `-expires-in 0` is the deliberate way to make one that never expires.

Minting, rotating and revoking are each audited: `admin.token_created`,
`admin.token_rotated` (naming the replacement), and `admin.token_revoked`.

## Narrowing a token to named objects

You can restrict a token to particular clients, groups or attributes of people,
not only to a scope and an organisation. A continuous integration (CI) job that
deploys one application should not hold a credential able to disable the payroll
system.

Three fields narrow a token:

| | |
|---|---|
| `client_ids` | Clients this token may act on, for reads and writes alike. `GET /admin/clients` lists only these, and the token cannot create a client |
| `group_ids` | Groups it may act on, including their membership. `GET /admin/groups` lists only these, and the token cannot create a group |
| `attribute_names` | A person's attributes, by declared name, whose values it may read, set, clear or release (`-attributes` on `signari admin-token create`). `GET /admin/users/{id}/attributes` gives only these, and says nothing of the others, not even that the person has them. A name the organisation does not declare is refused when the token is made |

**Field-level access** (Application Security Verification Standard,
[ASVS](security-review-asvs.md) 5.0.0 V8.2.3). Narrowing to attributes keeps a help
desk's lookup token from reading what a payroll integration's token needs.

A token narrowed to attributes is refused what would reach the others another
way. A claim mapper releasing one, or deleting another's mapper, is refused. So
is a person's whole export (`GET /admin/subjects/{id}/export`), a configuration
file, an upstream's attribute map, and a role that reaches every attribute
(`user-manager`, say). Rotating the token keeps the narrowing.

**A narrowed token cannot create an object of the kind it is narrowed on.** The
new object would not be on its list. So the token could register an application,
with credentials and redirect URIs, that it is then forbidden to manage.
Narrowing on one kind does not affect the other: a token narrowed to named
clients can still create a group if it holds `groups:write`.

**Unset means every object.** The restriction is opt-in, for the same reason
[`If-Match`](admin-api.md#conditional-writes) is.

**An empty list means *none*, not everything.** If `[]` meant unrestricted, an
administrator who cleared a list to revoke access would grant all of it instead.

Reads are narrowed as well as writes, to the same objects.

**Client IDs match exactly.** They are case-sensitive keys, so `app` and `APP` are
two clients, and a token for one cannot touch the other. Group IDs are
universally unique identifiers (UUIDs), and they match in their canonical form,
however they are written.

**`audit:read` is not implied by any write scope.** The implication rule exists
so that a token that may change a thing can see *that thing*. The audit trail is
not that thing: it is the record of everyone who touched it. Granting
`users:write` to a provisioning script should not hand it every person's
authentication history.

**A restricted token reads only the events about its own objects.** Take a token
named to particular clients or groups that also holds `audit:read`. It sees an
event when the event's client, or the group in its detail, is one the token may
act on. An event about neither, such as a person's sign-in, is not shown to it.
Unrestricted tokens see the whole organisation.

**`organizations:write` needs an unscoped token as well as the scope.** Holding it
on a token scoped to one organisation grants nothing. Creating an organisation is
the one write with no organisation to be scoped to. An organisation's token that
could create organisations would be outside the isolation everything else
enforces. It could create a sibling, and then act on it with a token for the new organisation.
Issue the scope only to a provisioning system, and separately from the scopes that
administer the people inside an organisation.

A missing scope is **403 with the scope named**, not a bare "forbidden". This is
an administrator-facing API, and the name tells the administrator what to fix.
The answer names the scope the token lacks:

```json
{"error":"insufficient_scope","detail":"this token does not hold users:write"}
```

`*` exists but **cannot be granted to a stored token**. Scopes exist to replace a
stored credential that can do everything. `*` belongs only to the break-glass path
below.

## The organisation boundary

A token created with `-org` may act on that organisation and no other. This is the
reason the column exists. It is enforced at **both** points an organisation gets
decided:

- the request body, on a create;
- the existing row, on an update, inside the same transaction that would modify it.

Enforcing it in only one would leave a boundary that holds for new records and not
for edits, while appearing enforced.

A token created with `-org`, and an unscoped token, get these answers:

```
create in its own org        -> allowed
create in another org        -> 403
edit another org's user      -> 403
edit another org's client    -> 403, and the client is still enabled afterwards
unscoped token               -> reaches both
```

## Storage

The table holds a **SHA-256** of each token, never the token. A database backup, a
replica, or a support dump would otherwise hand over live administrative
credentials for every organisation. The secret is printed once and cannot be
recovered. If it is lost, revoke it and mint another.

SHA-256 suits a token, where a password needs Argon2. A token is a 256-bit
random value, not one a person chose, so there is nothing to brute force.
"Stretching", the deliberate slowness of a password hash, would only add cost to
the most frequent path.

Tokens carry a `sgnadm_` prefix, so a secret scanner can spot one in a commit or a
log. Whoever finds one also knows what it is.

## Break-glass

The environment token, `SIGNARI_ADMIN_TOKEN`, is kept as a "break-glass"
credential: the one for an emergency, when nothing else works. It grants
everything, and needs **no database**. It is kept for when the
database is broken, since a credential stored in the database cannot help then.

It is treated as exceptional rather than equivalent:

- every request using it is logged at `WARN`;
- `signari doctor` warns when it is the *only* way in;
- it is the only holder of `*`.

A deployment can set no environment token at all and run entirely on scoped
tokens. That is the better configuration.

## Why authentication reads the database

A constant-time comparison against one environment variable would spare the
database a query for each guess. It would also mean no revocation, no expiry, no
attribution and no organisation boundary.

The lookup is one indexed probe on a SHA-256. A 256-bit random token cannot be
guessed. The risk is a leak, and a token the database holds can be revoked.
Revocation takes effect on the **next request**, with no restart:

```
valid token          -> 200
signari admin-token revoke -token-id ...
same token           -> 401
```

Unknown, revoked and expired tokens are answered identically. Distinguishing them
tells an attacker which of their guesses was once real.

## Attribution in the audit trail

`core.audit_events.admin_token_id` names the credential behind each change. The
trail then names a credential that can be revoked, rather than one shared by every
program.

**`PATCH /admin/clients/{id}` is audited too.** Disabling a client cuts a
compromised integration off from every person at once, so the record says who did
it.

### Attribution and the hash chain

Each audit entry is hashed together with the one before it, so the entries form a
"chain" that shows any edit. The attribution is inside the chain hash. Attribution
the chain does not cover can be rewritten without breaking it, which leaves a
record that looks intact while naming the wrong credential.

But it is hashed **only when set**. Appending an empty string plus its separator
still changes the digest. So hashing it unconditionally would invalidate every
row written before the field existed. The table is append-only and those rows
cannot be rehashed, so the entire history would read as tampered, which looks the
same as a real attack.

## Moving the Laravel console onto a scoped token

No code change is needed. The console sends whatever is in its own
`SIGNARI_ADMIN_TOKEN`. The engine resolves an `sgnadm_` value from the database,
rather than matching its own environment variable. Create a token, and
put its value in the console's setting:

```sh
signari admin-token create -name "laravel console (prod)" -org '<org-uuid>' \
  -scopes users:write,clients:write,groups:write,organizations:write,subjects:erase,subjects:export,config:read \
  -expires-in 2160h
# put the printed value in the console's SIGNARI_ADMIN_TOKEN, and unset the
# engine's own if nothing else needs break-glass
```

The console reports a refusal in words rather than a status code, so the scope the
engine names is shown to the administrator:

| engine answers | administrator sees |
| --- | --- |
| `403 insufficient_scope` | `this token does not hold users:write` |
| `403 outside_token_organisation` | "this token may only act on organisation …" |
| `403 outside_token_objects` | "this token is restricted to named clients and … is not one of them", or groups, or attributes |
| `401` | "…may have been revoked or expired — run `signari admin-token list`" |

## Signing in to the console through Signari

The console can sign its administrators in through Signari itself. Each then acts
with their own [administrative role](admin-api.md#administrative-roles), instead of
a token every administrator shares. Once it is configured, a password admits only
the break-glass account.

Set it up with the engine's command-line interface (CLI) and the console's
environment:

```sh
# the console's own client, designated for the Admin API; it prints the
# client's secret once, for SIGNARI_CONSOLE_CLIENT_SECRET below
signari client create -org '<org-uuid>' -client-id console -name Console \
  -redirect https://console.example.com/signari/callback
signari client set-grants -client-id console -grant-types authorization_code,refresh_token
signari client set-admin-api -client-id console
# it is yours, so administrators are not asked to consent to it
signari client set-first-party -client-id console
# the people who administer, and what each may do
signari role grant -org '<org-uuid>' -email owner@example.com -role org-owner
# the account that works when Signari is down, in the same organisation;
# it prints the account's password once
php artisan signari:operator-create glass@example.com --break-glass --org '<org-uuid>'
```

The console reads these settings:

| console setting | |
|---|---|
| `SIGNARI_ISSUER` | The issuer administrators sign in at, as its discovery document names it |
| `SIGNARI_CONSOLE_CLIENT_ID`, `SIGNARI_CONSOLE_CLIENT_SECRET` | The console's client. Both unset, the console signs in with its local accounts |
| `SIGNARI_CONSOLE_REDIRECT_URI` | Where Signari returns to; `<console>/signari/callback` unless set |

Restart the console once they are set. Its sign-in page then offers "Sign in with
Signari".

The sign-in is the authorization code flow with Proof Key for Code Exchange
([PKCE](glossary.md#pkce)). It asks for a second factor (`acr_values=2`), for
the Admin API's audience (`resource=<issuer>/admin`), and for `offline_access`.
That last one gives the console a refresh token, so it can renew its access
token, which lasts minutes, without asking the administrator to sign in again.

The console then asks the engine who signed in (`GET /admin/me`), rather than
reading a token itself. It makes the administrator's console account from the
answer, found by their ID in Signari and never by address.

It asks again on **every** console request, Livewire's included. Each time, the
engine reads the session, the person, the client's designation and the roles. So
revoking the person's session in Signari, deactivating them or taking their role
away signs them out of the console on their next click. The console's
organisation is the one the engine names. If Signari is unreachable, the request
is refused rather than served on a sign-in that cannot be confirmed.

What they see follows their roles, as the engine names them on that request. A
screen needs the read scope for what it shows: `users:read` for people,
`clients:read` for applications, `groups:read`, `tokens:read`, and `config:read`
for the configuration screens. A person who holds no role is not an administrator
at all.

The console reads its screens from the database views under its own role, so
this is what keeps an `app-manager` out of the people screen. The engine also
checks every write. A `user-manager` delegated over a group sees that
group's members on the people screen, and nobody else. The Admin API holds what
they change to the group.

An administrator signed in this way is not asked to enrol a console time-based
one-time password ([TOTP](glossary.md#totp)) as well. Signari required the second
factor, and the engine refuses their token unless the session proved one.

Signing out of the console ends the console's own sign-in and gives its refresh
token back. It does not sign the administrator out of Signari. While their Signari
session lasts, "Sign in with Signari" lets them straight back in, without a
password or a code. On a computer others use, sign out of Signari as well, at
`<issuer>/oauth2/logout`.

The break-glass account signs in with its password and the console's own second
factor, and writes with the console's `SIGNARI_ADMIN_TOKEN`. Every change it makes
is recorded as break-glass. It can change only what that token's scopes allow. The
console offers it every action, and the engine refuses the ones the token does
not hold, naming the missing scope. For every action the console has, give the
token these scopes:

- `users:write`;
- `clients:write`;
- `groups:write`;
- `organizations:write`, for messages and the brand;
- `subjects:erase` and `subjects:export`;
- `config:read`.

Leave out any action that break-glass should not have.

If the engine itself is down, the account can still sign in, and it can open every
screen the console reads from its database. Two things are read from the engine
instead: Sign-in journeys, and the list of a person's sign-in methods. For those,
the console says the Admin API is unreachable. Nothing can be changed until the
engine is back, because every change goes through the Admin API.

A local account made before Signari sign-in was configured is refused the panel
(403). Give the person a role, and they sign in through Signari instead.
