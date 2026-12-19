# DPoP: sender-constrained tokens

## Introduction

An ordinary access token is a "bearer token": whoever holds it can use it. If one
leaks, the thief can use it as well as the application it was issued to.
Demonstrating Proof of Possession (DPoP), defined in RFC 9449, ties a token to a
key the application holds (see the [glossary](glossary.md#dpop)).

An application that sends a `DPoP` proof at the token endpoint gets a token bound
to its key. A "proof" is a short signed token the application makes for each
request. Every later request must carry a fresh signature from that key.

Nothing changes for applications that do not use it: send no proof, get an
ordinary bearer token. You can pin one application to DPoP with
`signari client set-dpop`, and make Signari issue nonces with
`SIGNARI_DPOP_NONCE=1`.

> [!NOTE]
> Start with [access tokens](how-signari-works.md#access-token) to see what the
> application would otherwise send on its own.

## What it changes

Every defence around a bearer token is about stopping it being obtained, because
once it is obtained there is nothing left to check. Tokens leak through referrer
headers, proxy logs, browser history, crash reports and copy-paste into support
tickets.

With DPoP, a stolen token cannot be used without the key. This was demonstrated
against a running Signari:

```
1. token_type -> DPoP
   cnf in token -> {'jkt': 'GsuFxxuSySHM37h6wjI9_mdOYeRx3k6T7am3_mMVgNM'}
2. rightful holder, valid proof -> 200
3. STOLEN token, no proof       -> 401
4. STOLEN token + thief's key   -> 401
5. REPLAY of the valid proof    -> 401
```

In line 4, the thief's proof is otherwise valid. It has a fresh `iat`, the correct
`htm` and `htu`, and the correct `ath` for the token they hold. It is signed
properly, with a key they generated.

Every check passes except the binding. Without that check, the proof would
demonstrate possession of a key rather than of the key the token was issued to.

## What is refused, and why each matters

The proof is a JSON Web Token (JWT) supplied by the caller, so every field is
attacker-chosen until checked:

| refused | otherwise |
|---|---|
| `alg: none` | the proof would be unsigned |
| HMAC | the proof carries its own verification key; with a symmetric algorithm that key is also the signing key, so anyone could mint a proof for any key |
| signature not matching the advertised `jwk` | the key named and the key used could differ |
| private key in `jwk` | the client has published its own secret; continuing authorises a request with a key everyone now holds |
| wrong `typ` | an ID token or access token would be usable as a proof |
| wrong `htm` / `htu` | a proof for `/userinfo` would authorise `/admin` |
| stale or future `iat` | a captured proof would keep working |
| missing `jti` | a replay could not be detected at all |
| missing or mismatched `ath` | a proof made while using one token would authorise another |
| two proofs in one header | which one was checked would be up to the parser |

There are 21 tests, each an entry in that table.

## Design decisions

**The request URI is rebuilt from the configured issuer**, not from the `Host`
header. Taking the host from a header would let a caller choose what their proof
authorises, by lying about where they sent it.

**Replay detection fails closed.** If the database cannot record a `jti`, the
proof cannot be shown to be fresh, and the request is refused. Failing open would
drop the protection whenever the database is failing.

**The replay key is `(jkt, jti)`, not `jti` alone.** Two applications can
legitimately choose the same identifier. A shared namespace would let either deny
service to the other by burning identifiers.

**Proof records live in their own table**, separate from `revoked_jtis`. Those
are identifiers *Signari* issued, and these are chosen by applications. A shared
namespace would let an application revoke somebody else's token by picking its
`jti`.

**`token_type` is `DPoP`, not `Bearer`**, when the token is constrained (§5).
An application told "Bearer" sends no proof, and every request it makes is
refused.

**`Authorization: DPoP <token>` is accepted** as well as `Bearer` (§7.1).
Accepting only Bearer would make every bound token unusable at the endpoint that
enforces the binding: issuance would work and every use would fail.

**Query and fragment are ignored in `htu`** (§4.3), which is what the RFC
specifies. Comparing them would fail against applications that include them, and
that interoperability failure looks like an attack in the logs.

**`htu` is compared after normalisation** (§4.3, RFC 3986 §6.2.2 and §6.2.3). The
scheme and host are compared without regard to case, the scheme's default port is
the same as none (`https://auth.example.com:443/oauth2/userinfo` is a proof for
`https://auth.example.com/oauth2/userinfo`), and an empty path is the same as `/`.
Another port, scheme or path is refused. The path is case-sensitive, and a trailing
slash makes it another path.

## Coverage

The binding is enforced at `/oauth2/userinfo`. It is carried in the token's `cnf`
claim, so any resource server that reads it can enforce the same thing. A
"resource server" is the protocol's word for an API that accepts tokens.

`dpop_signing_alg_values_supported` is advertised in discovery because it works
end to end: bound at issuance, enforced at the resource. Binding without
enforcement would let a service reading `cnf` believe a claim nothing checks.

## Server nonces

A "nonce" here is a value Signari issues, which a proof must then carry.
`SIGNARI_DPOP_NONCE=1` makes every DPoP proof carry a nonce Signari issued.
Otherwise a proof proves possession of the key at whatever time it was written. So
whoever held the key for a moment could prepare proofs for later.

It is off by default. RFC 9449 §8 makes it a MAY, and an application that cannot
retry stops working.

A proof with no nonce, or an old one, is answered with a refusal and a
`DPoP-Nonce` header:

- at the token and pushed-authorization endpoints, with `400 use_dpop_nonce`;
- at a protected resource, with `401`.

An application retries with the value it was given. Each nonce is good for five
to ten minutes. When it lapses, the same refusal gives the next one, so a
long-running application takes one extra round trip now and then.

Nonces are derived from the root key rather than stored, so any node accepts what
another issued. Rotating the root key turns away every nonce out at the moment,
which corrects itself the same way.

`DPoP-Nonce` is exposed to browser applications through Cross-Origin Resource
Sharing (CORS, see [CORS](cors.md)). Some proofs are also a client attestation's
proof of possession (see [client attestation](attestation-based-client-auth.md)).
Such a proof keeps the attestation challenge in its `nonce`, which that path
issues and checks, so it is not asked for a second one.

## Pinning a client to DPoP

By default, whether a token comes out sender-constrained is decided per request,
by whether a proof was attached. That is what RFC 9449 §5 intends: an
authorization server "MAY elect to issue access tokens that are not DPoP bound",
signalled by `token_type: Bearer`.

That leaves an application no way to say that it always uses DPoP. One request
that omits the header gets an ordinary bearer token, so a downgrade needs no
attack on DPoP itself, only a missing proof.

§5.2 defines the client registration metadata that closes it:

> `dpop_bound_access_tokens`: A boolean value specifying whether the client
> always uses DPoP for token requests. If omitted, the default value is false.
> If the value is true, the authorization server **MUST reject token requests
> from the client that do not contain the DPoP header**.

To pin an application called `payments` to DPoP, run:

```sh
signari client set-dpop -client-id payments -dpop-bound
```

Every token request from `payments` that carries no DPoP proof is then refused,
with `invalid_dpop_proof` and HTTP 400. That includes requests through the
pre-authorized code grant of OpenID for Verifiable Credential Issuance (OID4VCI,
see [OID4VCI](oid4vci.md)). That grant resolves its client from the offer rather
than from the request, and so needs the check applied separately.

A dynamically registered application pins itself at registration, which is where
§5.2 puts the field. An application registered that way, through Dynamic Client
Registration (DCR), has no administrator to run a command for it:

```json
POST /oauth2/register
{
  "redirect_uris": ["https://rp.example/cb"],
  "client_name": "payments",
  "dpop_bound_access_tokens": true
}
```

The response echoes `dpop_bound_access_tokens`, per RFC 7591 §3.2.1 ("The
authorization server MUST return all registered metadata about this client").
The echo lets the application confirm it was pinned. An application that asked
to be pinned, and was not, would believe it was sender-constrained while being
issued bearer tokens.

To unpin the application again, run:

```sh
signari client set-dpop -client-id payments
```

The default is `false` because §5.2 says it is. Any other default would refuse
every existing application's next token request.
