# Client authentication

## Introduction

An application that runs on a server, such as Acme's wiki, collects its tokens
from Signari directly. Before Signari hands them over, the application has to
prove who it is. The protocols call such an application a "confidential client"
(see the [glossary](glossary.md#confidential-client)), and the address where it
collects tokens the "token endpoint".

This page is about how a confidential client proves who it is at the token
endpoint. Signari accepts a shared secret, or a signed "assertion" made with a key
that only the application holds. The second is safer, and this page explains why.

You register an application's public keys with `signari client set-keys`.

> [!NOTE]
> The application proves its own identity separately from the person who signed in.
> If you are connecting your first web application, [try the Go
> example](quickstart-go.md) before setting up keys.

## Registering keys

The keys go in a file, as a JSON Web Key Set (JWKS, see the
[glossary](glossary.md#jwks)). To register them, give the application's client ID
and the file:

```sh
signari client set-keys -client-id my-service -jwks ./client-jwks.json
```

## The methods

An application proves who it is with one of these methods:

| method | credential |
|---|---|
| `client_secret_post` / `client_secret_basic` | a shared secret |
| `private_key_jwt` | a signed assertion; we hold only the public key |
| `none` | for clients that authenticate some other way |

With `private_key_jwt`, the assertion is a short JSON Web Token (JWT) that the
application signs with its private key (see the [glossary](glossary.md#jwt)).
Signari checks the signature with the public key you registered. The assertion is
the application's whole authentication, so it sends no secret at all.

## Why private_key_jwt is better

A client secret is "symmetric": both sides hold it, so a leak on either side
lets someone authenticate as the application. It crosses the network on every
token request. It sits in environment variables, appears in `docker inspect`,
and gets pasted into support tickets. Rotating it is a coordinated change on both
sides.

With `private_key_jwt`, the private half of the key never leaves the application.
Signari's database holds only the public key. So if the database leaks, it
discloses nothing that authenticates as that application. That is not true of a
secret's hash, which can be attacked offline.

Rotation is also one-sided: register both keys, switch, remove the old one.

## What the assertion must prove

An assertion must pass every one of these checks:

| check | what goes wrong without it |
|---|---|
| signed by a **registered** key | anybody could sign one |
| `iss` == `sub` == `client_id` | one client asserts another's identity |
| **`aud` is us** | an assertion the client made for a *different* authorization server is replayable here |
| `exp` present and ≤ 5 minutes | the assertion is a bearer credential with no expiry, like a client secret |
| `jti` unique | a captured assertion is replayable within its lifetime |
| asymmetric algorithm | HMAC is `client_secret_jwt`, verified with a key both sides hold |

In this table, `iss` says who made the assertion, `sub` who it is about, and `aud`
who it is for. `exp` is when it expires, and `jti` is its unique identifier. An
"authorization server" is the protocol's word for a service that issues tokens,
as Signari does.

The application can leave `client_id` out of the form, because the assertion's
`sub` names the client. If it is sent, it has to be the same one.

An application can talk to several authorization servers. The audience check is
what stops an assertion made for one being reused at another.

Signari accepts both its issuer and its token endpoint URL as `aud`.
Implementations differ about which to use. Either value names only Signari, so
rejecting one would break applications without making anything safer.

## Example requests

Signari gives these six requests the answers shown:

```
1. valid assertion, no secret anywhere -> ACCESS TOKEN ISSUED
2. REPLAY of that same assertion       -> invalid_client
3. DOWNGRADE to a client secret        -> invalid_client
4. assertion for ANOTHER server        -> invalid_client
5. assertion valid for a year          -> invalid_client
6. BOTH assertion and secret           -> refused
```

Line 3 shows that an application configured for `private_key_jwt` cannot fall
back to a secret. That holds even if a stale hash is still in its row. Otherwise
an attacker holding the old secret could still authenticate. The method is read
from configuration and dispatched on. It is never inferred from whichever
credential the request happens to carry.

`client set-keys` also removes the secret, for the same reason. `-keep-auth` is
for keys that are not how the application authenticates, and it leaves all of
this as it was. See [signed and encrypted responses](response-encryption.md).

In line 6, two credentials in one request are refused, rather than resolved by
precedence. Accepting both would leave which one authenticated the caller up to
whichever check runs first.

## Keys are validated at registration

`client set-keys` parses the JWKS. It refuses an empty set, refuses unusable keys,
and refuses private key material, because Signari must never hold anything that
can authenticate as the application. A key set that cannot be used is refused
when you register it, not discovered at the application's first token request.

The database applies the same rule. It requires every confidential client to have
some credential, which need not be a secret. So a confidential client with no way
to authenticate cannot be stored, instead of failing at first use.

A client you register has no `jwks_uri`. Fetching a URL an administrator
supplied, on the authentication path, would open Signari to request forgery. It
would also make sign-in depend on another server being up.

The one exception is an [application known by its
URL](client-metadata-documents.md). Its metadata document may name its keys by a
`jwks_uri`, and Signari fetches that address, which must be https, under the same
outbound rules as the document itself.
