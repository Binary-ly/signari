# Proving sign-out works

## Introduction

When Ada signs out, Signari tells each of her applications from server to server.
It sends a signed token, the `logout_token`, to an address the application
registered. This is OpenID Connect's Back-Channel Logout, described in [signing
out](logout.md). If an
application accepts that token without checking it, the session it was meant to
end stays open, and nothing reports an error.

`signari logout-test` checks an application's back-channel address for you. It
sends one valid token and nine faulty ones, and reports which of the faulty
ones the application accepted. You run it against one application at a time.

## Running the check

Give the command the application's back-channel address, its client ID and the
issuer the application expects:

```sh
signari logout-test -rp-url https://app.example.com/backchannel-logout \
  -client-id app -issuer https://auth.example.com
```

In this example, `-rp-url` is the address the application registered for
Back-Channel Logout, its `backchannel_logout_uri`. When you leave out `-issuer`,
the command uses the issuer in `SIGNARI_ISSUER`.

## Why a 200 response is not enough

Back-Channel Logout is a part of OpenID Connect (OIDC). When it fails, neither
side reports an error. Signari records a 200 and considers the session ended. The
application can return that 200 from a handler that parsed nothing, verified
nothing and deleted nothing. The session is then still open.

So a 200 for a valid `logout_token` proves little. An endpoint that returns 200
unconditionally passes it.

An application that checks the token also **refuses** what it should refuse.

## What this sends

The command sends one valid token, then nine that are each wrong in exactly one
way:

| Probe | What accepting it means |
|---|---|
| wrong audience | any client's `logout_token` ends this application's sessions |
| wrong issuer | a token from another identity provider ends sessions here |
| no `events` claim | an ID token can be replayed as a sign-out |
| `events` without the Back-Channel Logout event | a token for some other event ends a session |
| contains a `nonce` | the claim is prohibited so that an ID token cannot be presented as one |
| expired | the replay window never closes |
| neither `sub` nor `sid` | success is reported for a sign-out that ended nothing |
| broken signature | anyone who can reach the endpoint can end any session |
| replayed `jti` | a captured token can be used again |

A "claim" is one statement inside a token (see the [glossary](glossary.md#claim)).
In a `logout_token`, `sub` names the person, `sid` names the session, and `jti` names
the token itself.

## What it looks like

An application that returns 200 to everything gets this result:

```
  [ok  ] a valid logout token               HTTP 200
  [FAIL] wrong audience                     HTTP 200
         expected the endpoint to refuse it. accepting this means any client's
         logout token ends this application's sessions
  [FAIL] broken signature                   HTTP 200
         expected the endpoint to refuse it. accepting this means anyone who can
         reach the endpoint can end any session, with no key material at all
  …
  1 passed, 9 failed
```

An application that verifies properly gets this result:

```
  [ok  ] a valid logout token               HTTP 200
  [ok  ] wrong audience                     HTTP 400
  [ok  ] broken signature                   HTTP 400
  …
  10 passed, 0 failed
```

The command exits non-zero on any failure, so it belongs in continuous
integration (CI).

## What it cannot tell you

**Only that the token was accepted or refused.** An application that validates
everything correctly and then forgets to delete the session passes every check
here. The command prints that limitation with the results.

## Tokens are signed with the real key

The command signs its tokens with the instance's own active signing key. RS256
(RSA with SHA-256) is preferred, falling back to ES256 (ECDSA with SHA-256). See
[rotating signing keys](key-rotation.md) for both.

An application's Back-Channel Logout endpoint may support only RS256. Testing
with a key it cannot verify would report a failure that is Signari's rather than
the application's.
