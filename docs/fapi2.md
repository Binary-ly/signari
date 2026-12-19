# FAPI 2.0 Security Profile

## Introduction

A bank needs to know that the application using a token is the one that
received it. The [FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html)
defines stricter OAuth 2.0 rules for situations like this.

You apply the profile to one [application](how-signari-works.md#application)
at a time. Acme can require it for a payments service while leaving the
wiki unchanged. A [confidential client](glossary.md#confidential-client)
proves its identity with a signed JSON Web Token (JWT) or a certificate.

Check [the requirements](#what-a-client-has-to-be) before you enable the
profile. Signari lists any missing settings when you try to apply it.

## Holding an application to the profile

To hold the `bank-api` application to the profile, run:

```sh
signari client set-profile -client-id bank-api -security-profile fapi2
```

If Signari refuses the change, update the settings it lists and run the
command again.

## Certification scope

Binary self-certified Signari v0.3.0 for four FAPI 2.0 provider profiles.
The [OpenID Foundation's record](https://openid.net/certification/certified-fapi-2-0-op-security-profile-final-message-signing-final/)
covers OpenID Connect and `private_key_jwt` with Demonstrating Proof of Possession ([DPoP](dpop.md)).
The two Message Signing profiles cover signed requests and signed authorisation responses.
The [six OpenID Connect profiles for Signari v0.5.1](https://signari.dev/certifications#oidc)
have a separate listing. The FAPI 2.0 record applies only to Signari v0.3.0.

Signari also runs the Foundation's conformance plans every week.
Those tests include mutual Transport Layer Security (TLS) with both self-signed and authority-issued certificates.
Passing a test does not extend the certification to another configuration or release.
[OIDF conformance testing](../deploy/conformance/README.md) explains how to repeat the tests.

Proof Key for Code Exchange (PKCE) ties a code to the application that
started the request. If the application omits its `code_verifier` when
exchanging a code, Signari returns `invalid_grant`.

## What a client has to be

An application held to the profile has to be all of these:

| Requirement | Set with |
|---|---|
| Confidential | `signari client create` without `-public` |
| Authenticates by `private_key_jwt` or mutual TLS | `client set-keys`, `client set-tls` |
| Access tokens sender-constrained, by DPoP or mutual TLS | `client set-dpop`, `client set-tls` |
| Pushed authorization requests required | `client set-par` |
| PKCE required | on by default |
| `response_type=code` alone | `client set-hybrid` off |
| Tokens signed with PS256, ES256 or EdDSA | `client set-alg`, which needs [a key of that algorithm](key-rotation.md) |
| No `http` redirect URI but a loopback address | `client create -redirect`, the Admin API's `redirect_uris`, or `signari apply` |

Each of these can be changed afterwards. A change that would leave the profile is
refused when it goes through:

- `client set-par` or `client set-alg`;
- the other settings written through `PATCH /admin/clients/{clientID}` or
  `signari apply`.

A change through a command that does not check the profile is not refused.
Instead, a client that no longer meets its profile is refused at the token endpoint
and the pushed authorization endpoint, with `unauthorized_client`. `signari doctor`
says which client and why.

## What changes for a client held to it

- **A client assertion is addressed to the issuer alone, as a string.** Elsewhere
  the token endpoint's URL or a list is accepted too. It is signed with PS256,
  ES256 or EdDSA.
- **A token request must prove a key.** It carries a DPoP proof signed with one of
  the same three. Or it has a client certificate on the connection. Without either, the
  request is refused. Outside the profile, an application set for certificate
  binding is given a bearer token during a cutover instead.
- **A refresh token does not rotate.** The same token goes on working, and the
  answer carries no new one. If an answer is lost on the way back, the application
  can use the same token again. It keeps the lifetime it was issued with, and ends with its
  family as any refresh token does.

## What every client already gets

These hold for all applications, and the profile asks nothing more of them:

- An authorization code lasts 60 seconds and is single use.
- `S256` is the only PKCE method.
- A pushed request must carry a `redirect_uri`, expires in five minutes and gives
  one code.
- `iss` is in every authorization response.
- A client assertion dated more than 10 seconds ahead, or a DPoP proof more than
  30, is refused.
- Codes are bound to the DPoP key.
- `none` and symmetric algorithms are refused everywhere.
- There is no password grant.

## What it does not cover

- **The resource server.** The profile has requirements on it that Signari cannot
  meet for you. It has to check the DPoP proof or the certificate binding on every
  call.
- **The whole deployment.** The discovery document still advertises everything the
  deployment does, because other applications use it. A deployment that must
  offer nothing else has to turn it off.

## FAPI 2.0 Message Signing

FAPI 2.0 Message Signing is a separate profile on top of this one. It is for when
each side has to be able to prove what the other sent. `fapi2-message-signing` is
everything above and the following.

To hold `bank-api` to it, require signed requests, set a response algorithm, and
then set the profile:

```sh
signari client set-signed-requests -client-id bank-api
signari client set-alg -client-id bank-api -response-alg ES256
signari client set-profile -client-id bank-api -security-profile fapi2-message-signing
```

It is refused until the application requires signed requests and has a response
algorithm of PS256, ES256 or EdDSA. An application that stops meeting that is
refused as above.

| | |
|---|---|
| **Requests** | [Signed](jar.md), at the pushed authorization endpoint alone, with PS256, ES256 or EdDSA. `aud` is the issuer, and `nbf` and `exp` are both required, at most 60 minutes apart |
| **Responses** | [Signed](jarm.md), with `response_mode=jwt`. Anything else is refused |
| **Introspection** | A resource server asks for [a signed answer](response-encryption.md#signed-introspection) with its `Accept` header. It is signed as the client's tokens are unless it sets otherwise, because RFC 9701's default of RS256 is one this profile rules out |
| **ID tokens** | Signed already |

Not here is `response_modes`, the client metadata that lists the modes a client
may use. It is optional, and a client held to this profile is limited to signed
ones anyway.

[The review](security-review-fapi2.md) goes through the specification requirement
by requirement. It covers the Security Profile.

For the details of each signature, see
[signed requests](jar.md) and [signed responses](jarm.md).
