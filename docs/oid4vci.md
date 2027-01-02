# Issuing credentials to wallets (OID4VCI)

## Introduction

A "verifiable credential" is a signed digital document, such as a staff card or a
degree. A person keeps it in a wallet app on their phone. The person, called the
"holder", can show it to anyone who needs to check it. OpenID for Verifiable
Credential Issuance ([OID4VCI](glossary.md#oid4vci)) 1.0, **Final, 16 September
2025**, is the standard for putting one into a wallet.

Signari issues credentials this way. An administrator makes a one-time "offer",
and the holder scans it as a QR code. The wallet then collects a credential bound
to a key that only the wallet holds. A wallet can also ask first, by sending the holder to
sign in. Each credential Signari issues is built on a signed JSON Web Token
([JWT](glossary.md#jwt)).

The OpenID Foundation [lists Signari 2026.12.31 (25d07cd7) as an issuer](https://openid.net/certification/certified-oid4vci-haip-final/)
for OpenID4VCI 1.0 with the High Assurance Interoperability Profile (HAIP) 1.0.
In the [tested flow](https://www.certification.openid.net/plan-detail.html?plan=y1SMDv2KfggvG&public=true), the wallet starts the request
and Signari issues a [Selective Disclosure JWT (SD-JWT)](glossary.md#sd-jwt) credential.
The listing covers only [that build](https://github.com/Binary-ly/signari/tree/25d07cd75579ef40b9334ddccc1fd2821853684d) and flow.
Issuer-initiated offers, other formats and later releases fall outside its scope.

You define what Signari issues, and make offers, with the command line or the
Admin API.

> [!NOTE]
> To accept a credential that someone presents from a phone, use [Signing in with a wallet](wallet-sign-in.md).

## Issue a first credential

Use a test organisation with an [existing account](cli.md) for
`holder@example.com`. Replace `<uuid>` with its organisation ID,
`https://id.example.com` with your Signari issuer and the example callback
with the address your wallet uses. Choose a wallet that accepts
SD-JWT credentials and
the pre-authorized code grant.

### Registering the grant

The second command replaces the grants for this client. Register a
separate public wallet and enable the pre-authorized code grant:

```sh
signari client create -org '<uuid>' -client-id wallet -public \
  -name 'Example wallet' -redirect https://wallet.example.com/callback
signari client set-grants -client-id wallet \
  -grant-types urn:ietf:params:oauth:grant-type:pre-authorized_code
```

### Defining what this issuer mints

A configuration names one kind of credential. Here, everyone the holder
shows it to can see the subject identifier (`sub`). The holder chooses
whether to reveal the email address, verification status and username.
Define the credential with a lifetime of 30 days:

```sh
signari credential define -org '<uuid>' \
  -credential-configuration IdentityCredential \
  -vct https://example.com/identity \
  -always sub \
  -selective email,preferred_username,email_verified \
  -valid-for 720h
```

### Minting an offer

Create the offer with the same configuration name and wallet client ID:

```sh
signari credential offer -org '<uuid>' -email holder@example.com \
  -client-id wallet -credential-configuration IdentityCredential \
  -credential-issuer https://id.example.com -tx-code
```

1. Give the holder the `openid-credential-offer://` link or a QR code
   containing only that link. Keep the terminal output private.
2. Send the six-digit transaction code through a different channel.
   Anyone who has both can collect the credential.
3. Have the holder open the link in the wallet and enter the code within
   five minutes. The wallet should show one credential from your issuer.
   The offer stops working once the wallet has redeemed it.

The wallet checks the issuer's signature and that the credential belongs to
its key. See [an example credential](#an-example-credential) for the fields.
To withdraw a credential later, [enable revocation](#taking-a-credential-back)
before issuing it.

The offer lasts five minutes by default. Set `-offer-expires` to change
that, up to one hour. A front desk can use
[`POST /admin/users/{userID}/credential-offers`](admin-api.md#people)
instead. Send the code separately when using the API too.

## Send a signing certificate to wallets

Some wallets check who signed a credential using a certificate authority
(CA) they already trust. If your wallets use this method, ask that CA for
a certificate for your issuer's active ES256 signing key. Keep your
private key in Signari or its hardware module.

1. Give the CA the public key from your issuer's `/oauth2/jwks`. Check
   the key ID against the active signing key. Ask for a P-256 signing
   certificate with the exact HTTPS issuer address as a URI in the
   subject alternative names. It needs the `digitalSignature` usage
   and no restricted extended key usage.
2. Put the certificate first in a PEM file, followed by any intermediate
   certificates in order and the self-signed root last. Use only public
   certificates. Check the root with the CA and protect the file from
   changes. Signari trusts that root for this chain.
3. Set `SIGNARI_CREDENTIAL_SIGNING_CHAINS` on each issuer server to
   `[{"issuer":"https://id.example.com","file":"/etc/signari/issuer.pem"}]`.
   Replace the example address and file path with your own. Restart Signari.

Signari includes the signing certificate and any intermediates in the
protected `x5c` header of SD-JWT credentials, status lists and signed issuer metadata.
Wallets need their own trusted copy of the root. Signari leaves it out
of the header. Other issuers keep their settings. Ordinary sign-in tokens
and W3C JWT credentials keep their existing headers.

Before rotating keys, add a second entry with the same issuer and the
next key's certificate file. Restart every server before promoting
the key. With automatic rotation, do this during the publication
period described in [Rotating the signing keys](configuration.md#rotating-the-signing-keys).
If a certificate expires or a new key has no matching certificate,
the issuer fails its readiness check and stops signing these credentials
and lists. Requests for signed metadata also fail. Install a valid
chain and restart Signari.

### Ask for signed metadata

To check who provided the issuer settings, a wallet can send
`Accept: application/jwt` to `/.well-known/openid-credential-issuer`.
With a signing chain configured, Signari returns a signed document
valid for five minutes. Check the signature against a root you already
trust. Check that `sub` and `credential_issuer` both match the issuer
you requested. Wallets that require a signature must reject unsigned
responses. The default response is still JSON.

### Let a wallet renew access while the holder is signed in

By default, a wallet that asks for one credential receives no refresh
token. Set `SIGNARI_WALLET_SESSION_REFRESH=1` and restart Signari to
offer renewal during the current session. This setting applies to all
issuers on that server. The consent page explains the renewal before
the holder approves it.

The wallet must request exactly one published credential scope. Register
it as a confidential client with attestation. Enable the authorization
code and refresh token grants. Require [Pushed Authorization Requests (PAR)](glossary.md#par),
[Proof Key for Code Exchange (PKCE)](glossary.md#pkce) and
[Demonstrating Proof of Possession (DPoP)](glossary.md#dpop).
The wallet must prove it holds the same attested instance key when
it refreshes. It may choose a new DPoP key for the new access token.
Keep the original refresh token. Signari issues a new access token
after each fresh proof and keeps the refresh token valid for its
original lifetime while the session is active.
Signing out or revoking the wallet's permission stops renewal. This setting grants
no `offline_access`.

## The two roles, and which Signari plays

Signari can play both roles in [OpenID for Verifiable Credential Issuance 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html).
The authorization server checks the offer and issues an access token. The
credential issuer checks the token and the wallet's proof before signing
the credential. A wallet can also [start with sign-in](#a-wallet-that-asks-first).

## Why this grant needs extra care

§6.1: *"For the Pre-Authorized Code Grant Type, authentication of the Client is
OPTIONAL."*

So the pre-authorized code **is** the credential: whoever presents it receives a
token. Two things take the place of a client secret:

1. The code *"MUST be short lived and single use"* (§3.5).
2. The optional Transaction Code, whose purpose §3.5 states exactly: *"to bind
   the Pre-Authorized Code to a certain transaction to prevent replay of this
   code by an attacker that, for example, scanned the QR code while standing
   behind the legitimate End-User."*

That sentence describes the threat. A pre-authorized code is a QR code on a
screen, and the attacker is a person with a phone, standing behind the holder.
The transaction code travels by a different channel, so that photographing the
screen is not enough.

## An empty transaction code object still requires a code

§6.1, on `tx_code` in a token request:

> This value MUST be present if a `tx_code` object was present in the Credential
> Offer **(including if the object was empty)**.

An empty `"tx_code": {}` in an offer, with no length, no input mode and no
description, still demands a value at the token endpoint. So **"no transaction
code" and "a transaction code with nothing declared about it" are different
states**, and an implementation must not treat them as one.

`TxCode` is therefore a pointer. `StoredCode` carries an explicit `RequiresTxCode`,
instead of deriving it from whether some stored value is non-empty. Deriving it
would turn a required check into an optional one.

The converse is enforced too. A transaction code arriving for an offer that never
asked for one is refused. A wallet sending one means it and the issuer disagree
about what this offer is, and proceeding accepts the wallet's version.

## Guessing is bounded per code, not per address

A transaction code is a handful of digits. §3.5's `length` exists so a wallet can
size an input box. So unbounded guessing would remove the protection.

The limit is **per pre-authorized code**, unlike the device flow's. A device flow
user code is drawn from one space shared by every device. So an attacker guessing
there is attacking the *space*, and the limit belongs on the guesser. That is why
that one is per-address: a global limit there would be a denial of service.

A transaction code belongs to one offer. An attacker is attacking *that offer*. So
a per-address limit would let them change address, while a per-code limit ends
the offer. Five attempts, then the offer is spent.

## Storage

Pre-authorized codes are kept in `core.preauthorized_codes` (migrations 0077 and
0078). The code is stored **hashed**, for the same reason authorization codes are.
Read access to the table must not be read access to live credentials, and this
code is a bearer credential by design. The transaction code is hashed too.

`tx_code_input_mode`, `tx_code_length` and `tx_code_description` are stored so the
offer can be reconstructed. The column being NULL is what records "this offer had
no `tx_code` object", as distinct from "it had an empty one".

## Wiring: who the token is for

§6.1 again:

> For the Pre-Authorized Code Grant Type, authentication of the Client is
> OPTIONAL... and, as a consequence, the `client_id` parameter is **only needed
> when a form of Client Authentication that relies on this parameter is used**.

A public wallet sends `grant_type` and `pre-authorized_code`. It must
also send `tx_code` when the offer calls for one. A confidential client
still needs to authenticate.

There is still a client, because a token needs an audience, scopes and a lifetime.
It is chosen when the **offer** is minted, by the administrator who knows which
credential issuer the offer is for. It is read back from the code at redemption
(`client_id` on `core.preauthorized_codes`, migration 0078).

This is also safer. If the wallet named the client, the wallet would be choosing
which client's scopes its own token carries. A wallet that *does* send
`client_id` must send the one the offer was issued to. The parameter is optional,
but it is still checked.

## Order of operations at redemption

The sequence is **read, check the transaction code, then claim**. It is not the
authorization code path's claim-as-you-read.

A wrong transaction code charges an attempt, and does **not** spend the offer. If
it did, one wrong guess would destroy the holder's credential. That would turn a
shoulder-surfing defence into a denial of service, which anybody who photographed
the QR code could perform. Five wrong guesses end the offer, and the sixth attempt
fails even with the right code.

An unknown, expired or spent offer and a missing or incorrect transaction
code all return `invalid_grant`. The description can explain the reason.
A wallet should start again with a new offer after the old one expires.

## The Credential Issuer half

Everything above is the authorization server. This is the other role: Signari
**mints the credential**. It serves these endpoints:

```
POST /oid4vci/nonce                          §7  — unauthenticated
POST /oid4vci/credential                     §8  — bearer or DPoP
POST /oid4vci/notification                   §11 — bearer or DPoP
POST /oid4vci/deferred_credential            §9  — bearer or DPoP
GET  /oid4vci/offer/{handle}                 §4.1.3 — unauthenticated
GET  /.well-known/openid-credential-issuer   §12.2
```

Signari issues SD-JWT VC and [W3C credentials as JWTs](#a-w3c-credential-as-a-jwt).

### Which tokens it accepts

Use an access token issued for the credential endpoint, either from an
offer or from a sign-in that approved the requested credential.

| The token | The answer |
|---|---|
| intended for a different endpoint | `401`, `error="invalid_token"` |
| intended for this endpoint but covering no credential | `401`, `error="invalid_token"` |
| from an offer that did not name the requested configuration | `403`, `error="insufficient_scope"` |
| from an offer naming a configuration since removed | `400`, `unknown_credential_configuration` (§8.3.1.2) |
| revoked, or from a revoked grant or an ended session | `401`, read at the request as userinfo reads it |

The redemption records the access token it minted on the offer (migration 0133),
in the minting transaction. That is the binding, not an `authorization_details`
claim. Returning `openid_credential` details obliges the wallet to use the
`credential_identifiers` that come with them (§6.2), and an offer's wallet already
knows the configuration IDs. A token from the [authorization code
flow](#a-wallet-that-asks-first) carries the claim instead.

The audience runs the other way too. A redeemed token's `aud` is the credential
endpoint and nothing else, because nobody signed in to get it. So userinfo refuses
it, introspection reports it inactive to every caller, and token exchange and
transaction tokens refuse it as a subject or an actor. A wallet that wants an
ordinary token has to sign somebody in.

### Why SD-JWT rather than a plain signed credential

An ordinary credential is all-or-nothing. To prove you are over 18, you hand over a
document carrying your name, address and date of birth. The verifier learns
everything, because the signature covers everything, and removing a field breaks
it.

SD-JWT signs **digests** of individual claims. The holder gets the signed JWT,
plus one *disclosure* per claim, and presents only the ones they choose. The signature still verifies, because it was never over the
values.

An issued credential looks like:

```
<jwt>~<disclosure>~<disclosure>~<disclosure>~
```

### Hash the encoded disclosure

§4.2.3 of the SD-JWT specification says:

> The digest MUST be taken over the US-ASCII bytes of the **base64url-encoded**
> value that is the Disclosure… The input to the hash function MUST be the
> base64url-encoded Disclosure, **not** the bytes encoded by the base64url string.

Hashing the decoded JSON instead produces a plausible digest, and a credential no
verifier will accept. The specification publishes a test vector for this, and
Signari's digest matches it:

| | |
|---|---|
| Disclosure | `WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNw7ZiaXVzIl0` |
| Digest | `X9yH0Ajrdm1Oij4tWso9UzzKJvPoDxwmuEcO3XAdRC0` |

Two related details:

- **Issuance and the specification's vector share one digest function**, so the
  vector tests the path issuance takes.
- **`typ` is `dc+sd-jwt`.** draft-18 renamed it from `vc+sd-jwt` "to avoid
  conflict with the vc media type name". The test compares the header with a
  literal, not with Signari's own constant, so changing the constant fails it.

### Key binding

§8.2 requires a key proof, and the credential carries `cnf` naming the key it was
bound to. Without that, a credential is a bearer token: whoever copied it could
present it.

Appendix F.1's rules are each enforced:

| Rule | Why refusing matters |
|---|---|
| `typ` is `openid4vci-proof+jwt` | an ID token is also signed JSON with `aud` and `iat` |
| `alg` is asymmetric, never `none` | a MAC would make the verification key the forgery key |
| exactly one of `kid`/`jwk`/`x5c` | two key sources means the key *verified* and the key *bound* can differ |
| signed by the key it carries | otherwise anybody binds a credential to somebody else's public key |
| `aud` is the Credential Issuer | a proof for another issuer would be replayable here |
| `iat` present and recent | an undated proof never ages out |
| carries this issuer's `c_nonce` | a captured proof could otherwise be replayed at any time |

§F.1 also says, on `iss`:

> This claim MUST be omitted if the access token authorizing the issuance call
> was obtained from a Pre-Authorized Code Flow through **anonymous** access to
> the token endpoint.

That is Signari's flow. §6.1 lets the wallet send no `client_id`, and
Signari honours it. So `ProofContext` carries `Anonymous` separately from an empty
`ClientID`. *"We do not know the client"* and *"there deliberately was no
client"* are different states, and only the second forbids the claim.

### `c_nonce` is single use

A `c_nonce` is a fresh challenge from the issuer. The wallet includes
it in the signed proof so the issuer can tell whether the request is new.
Anyone can request a challenge. The access token identifies the account
and organisation.

One batch can share a challenge across proofs. Each credential still
needs a different holder key. Signari spends the challenges together when
it issues the batch or saves the request for approval. If signing or
encrypting the response fails before Signari saves it, the wallet can
retry while the proofs, challenges and access token are still valid.

| Wallet receives | What to do |
|---|---|
| `invalid_nonce` | Fetch a fresh challenge and sign the proofs again. The old challenge may have expired or already been used. |
| `invalid_proof` | Check that each proof includes the challenge, uses the correct issuer address and has a valid signature. |
| HTTP 202 | Keep the transaction ID and wait for the stated interval before checking for approval. |

If the connection drops after sending the request, the issuer may already
have saved it. A lost response does not undo a completed issuance. Check
the request with the issuer before starting a new one.

### An example credential

A wallet that redeems an offer for a configuration like the one above receives an
SD-JWT VC. Decoded, it reads like this:

```
c_nonce: ZvzT7BS1g4bu4dbY...
typ        : dc+sd-jwt
vct        : https://example.com/identity
cnf bound  : True
_sd_alg    : sha-256
in payload : ['cnf', 'exp', 'iat', 'iss', 'sub', 'vct']

disclosures the holder may reveal:
  email              = 'holder@example.com'  digest in _sd: True
  email_verified     = False                  digest in _sd: True
  preferred_username = 'holder@example.com'  digest in _sd: True
```

In this example, the wallet redeemed the pre-authorized code **with no
`client_id`** for its access token. That is the ordinary wallet case §6.1
describes.

## An offer too big for a QR code

An offer by value carries everything in the code a person scans. `signari
credential offer -by-reference`, or `"by_reference": true` on the Admin API, keeps
it here instead. The person scans a short address (§4.1.3):

```
openid-credential-offer://?credential_offer_uri=https%3A%2F%2Fid.example%2Foid4vci%2Foffer%2F...
```

Keep this link private. Signari encrypts the offer and tells the wallet
to skip caching it. The wallet can fetch it again until the offer expires,
the holder uses it or the transaction code runs out of attempts. After
that, the link returns HTTP 404. Ask the issuer for a new offer.

For a pre-authorized offer, send the transaction code separately. If the
issuer fails to sign the access token, the wallet can retry the same
offer while it is still valid.

## What became of a credential

A Credential Response carries a `notification_id`, and the metadata names
`POST /oid4vci/notification` (§11). A wallet may report `credential_accepted`,
`credential_failure` or `credential_deleted`, with the token that asked, and that
token only.

Each is recorded as `oid4vci.credential_notified`. Nothing depends on it, since a
wallet may never say, and the window is the token's lifetime.

## A credential somebody has to look at first

The `-by-reference` option keeps the QR code short. Use the same wallet
and holder to offer a staff badge that needs approval:

```sh
signari credential define -org '<uuid>' -credential-configuration StaffBadge \
  -vct https://example.com/staff -selective email -valid-for 720h -revocable -deferred
signari credential offer -org '<uuid>' -email holder@example.com \
  -client-id wallet -credential-configuration StaffBadge \
  -credential-issuer https://id.example.com -tx-code -by-reference
```

Give the holder the link and send the code separately. After the holder
enters the code, list the waiting requests. Check the account and
credential name, then approve the matching request by ID:

```sh
signari credential requests -org '<uuid>'
signari credential decide -org '<uuid>' -request '<id>' -decision approve
```

Signari checks the wallet's proof and returns HTTP `202` with a
`transaction_id` and an `interval` in seconds. The wallet waits that
long before calling `POST /oid4vci/deferred_credential` with the same
token and transaction ID.

| The decision | The wallet is answered |
|---|---|
| none yet | `202`, with the same `transaction_id` |
| approved | `200` with the credentials, bound to the keys it proved, once |
| denied | `400 credential_request_denied` |
| the configuration was removed, its issuance settings changed, or a required claim disappeared | `400 credential_request_denied` |
| an id not given to this token, or already used | `400 invalid_transaction_id` |

Signari records the public keys and the credential settings at the time
of the request. Changing the display name alone is fine. If the claims,
visibility, format, validity or key requirements change, start again.
Signari also checks that the account and token are still active.

If signing or response encryption fails, the wallet can retry collection
while the token is valid. Only one collection can succeed. If the connection
drops after Signari commits the result, the wallet may need a new offer.

**Upgrading to schema 0310.** Finish existing requests before updating all
issuers together. Earlier versions did not record the settings alongside
the request. Wallets must submit any unfinished requests again.

**Decide before the access token expires.** The default is five minutes.
You can set a different lifetime with `signari client set-lifetimes -access-ttl`,
up to one hour. After that, the holder needs a new offer.

## A wallet that asks first

A wallet can ask for a credential without an offer. The holder signs in
with the issuer, reviews what the wallet will receive and chooses whether
to allow it. If the holder declines, the wallet gets no authorization code.

### Set up a wallet for sign-in

Use a separate public client for this example. The first wallet only accepts
pre-authorized codes. Replace the callback address with the one your wallet
registers. If you already registered `openid_credential` in this organisation,
skip the `rar register` command.

Register the client and let it request credentials through the authorization code flow:

```sh
signari client create -org '<uuid>' -client-id badge-wallet -public \
  -name 'Badge wallet' -redirect https://wallet.example.com/issued
signari client set-grants -client-id badge-wallet -grant-types authorization_code
signari rar register -org '<uuid>' -type openid_credential -fields locations
signari rar allow -client-id badge-wallet -type openid_credential
```

**Who may ask.** The `-wallet-initiated` flag lets anyone who can sign in
to this organisation request the credential. Use a test organisation for
this example. Leave the flag off for a real staff badge that requires an
individual offer.

Define the test credential with a fixed account ID and three optional fields:

```sh
signari credential define -org '<uuid>' -credential-configuration StaffID \
  -vct https://example.com/staff-id -always sub -selective email,preferred_username,email_verified \
  -valid-for 720h -wallet-initiated -revocable
```

### Request a credential by scope

A scope is a name the wallet sends to ask for permission. Use this
option when the wallet needs every field in the credential. To ask for
fewer fields, [choose the fields](#choose-the-fields) instead.

1. Read `/.well-known/openid-credential-issuer` on the issuer's site.
   Find `StaffID` under `credential_configurations_supported` and copy
   its `scope`. For this example it is
   `https://id.example.com/oid4vci/scope/StaffID`. Treat it as a name.
   You do not need to visit that address.
2. Start the [authorization code flow](oidc-parameters.md) with a fresh
   code challenge and state. Set `scope` to the value you copied and
   `resource` to the exact `credential_issuer` from the same document.
   You can leave out `authorization_details`.
3. Sign in and check the consent page. The test badge includes the account
   ID and all three optional fields. Approve, then
   [collect the credential](#collect-the-credential-after-sign-in).

Separate multiple scopes with spaces. If you also send
`authorization_details` for the same credential, its field selection
takes precedence. Signari ignores unknown names under its credential
scope address. If none of the requested credentials are available, a
scope request returns `invalid_scope`. Other application scopes still
need to be registered.

The wallet needs the same `openid_credential` permission and any required
invitation with either method. Without `openid`, it receives no ID token.

### Choose the fields

The wallet starts an [authorization code flow](oidc-parameters.md)
with a fresh code challenge and state. It sends `authorization_details`
as a URL-encoded JSON array. Use the credential issuer's exact address in
`locations`. The wallet can leave out `scope`.

To request an email address, send this array in `authorization_details`:

```json
[{"type":"openid_credential","credential_configuration_id":"StaffID",
  "locations":["https://id.example.com"],
  "claims":[{"path":["email"],"mandatory":true}]}]
```

On the consent page, check three rows.

| Row | What it means here |
|---|---|
| Always visible | Every presentation includes the account ID (`sub`). |
| Holder chooses | The wallet receives `email`. The holder can leave it out when showing the badge. |
| Required by wallet | The wallet cannot accept this badge without an email address. |

The wallet receives neither the username nor the email verification flag.
If the wallet leaves out `claims`, it requests the configured set. Fixed
fields still accompany a shorter list. A change to the terms on the consent
page prompts the holder again. After approval, a change to those terms
requires a new authorization.

The wallet can later [present the badge](wallet-sign-in.md#use-a-staff-badge)
to a separate application. Receiving the badge does not sign the holder
in to that application.

### Invite one person to collect a credential

A visitor pass belongs to one person. Use the `badge-wallet` client you
set up above. Replace `holder@example.com` with an account in your test
organisation. Leave off `-wallet-initiated` so the pass needs an invitation.

Define the pass and create a sign-in link for the visitor:

```sh
signari credential define -org '<uuid>' -credential-configuration VisitPass \
  -vct https://example.com/visitor -always sub -selective email -valid-for 720h
signari credential offer -org '<uuid>' -email holder@example.com -client-id badge-wallet \
  -credential-configuration VisitPass -credential-issuer https://id.example.com \
  -authorization-code -by-reference
```

1. Give the visitor the line starting with `openid-credential-offer://`.
   The link lasts five minutes by default. The visitor signs in, so there
   is no transaction code.
2. The wallet fetches the offer from `credential_offer_uri`. It reads
   `issuer_state` from `grants.authorization_code`.
3. The wallet [requests the scope](#request-a-credential-by-scope) for
   `VisitPass`. It sends `issuer_state` unchanged alongside its
   own fresh `state` and code challenge. The wallet checks its own `state`
   when the visitor returns.
4. Sign in with the invited account. Decline once to check that the wallet
   receives `access_denied`. Open the same link again and approve. This
   time the wallet receives an authorization code and the link stops working.

Signing in with a different account leaves the offer available to the
visitor. When a wallet sends `issuer_state`, the account, wallet and all
requested credentials must match the offer. For an open credential such
as the test staff badge, leave out `issuer_state` to ask without an offer.

### Collect the credential after sign-in

Exchange the authorization code with the original code verifier. The
access token works only at the credential endpoint. Request any unrelated
permissions separately.

Read `credential_identifiers` in the token response's `authorization_details`.
Use the returned identifier in the credential request. For the visitor
pass it is `VisitPass`. For the staff badge it is `StaffID`.

Send the staff badge identifier with the wallet's proof:

```json
{"credential_identifier": "StaffID", "proofs": {"jwt": ["..."]}}
```

## A W3C credential as a JWT

Some verifiers read W3C Verifiable Credentials, not SD-JWT VCs. For them, define a
configuration in the `jwt_vc_json` format:

```sh
signari credential define -org '<uuid>' \
  -credential-configuration DegreeCredential -credential-format jwt_vc_json \
  -vct UniversityDegreeCredential -always email,given_name -valid-for 8760h
```

`jwt_vc_json` is Appendix A.1.1. `-vct` is the credential's own type. The metadata
gives `credential_definition.type` as
`["VerifiableCredential", "UniversityDegreeCredential"]`, with no `vct`. The
credential is a JWT with a `vc` claim, shaped as the appendix's example is, and
nothing in it is processed as JSON-LD.

The holder's key is bound as a `did:jwk`, in `sub` and `credentialSubject.id`. So
`cryptographic_binding_methods_supported` says `did:jwk`, and there is no `cnf`.
The person the credential is about is not named by an identifier of Signari's,
only by the claims you list.

It is disclosed whole. This format has no way to show one claim and hide another,
so a configuration of it naming `-selective` is refused. Use `dc+sd-jwt`, the
default, when a holder should choose. Everything else here applies to both: key
proofs, attestation, deferred issuance, wallet-initiated requests and the
notification endpoint.

## A credential only the wallet can read

If a proxy handles Transport Layer Security ([TLS](glossary.md#tls)), it
can read an ordinary JSON response. A wallet can ask Signari to encrypt
the credential directly to a wallet key. Keep using HTTPS for every step.

### Publish a key for incoming requests

Set `SIGNARI_ISSUER` to the issuer you want to configure. Run this command
once to enable encryption:

```sh
signari credential encryption-key
```

Check `/.well-known/openid-credential-issuer`. You should see two new
entries. Until a key exists, both are absent.

| Metadata entry | What the wallet uses it for |
|---|---|
| `credential_request_encryption` | Read the issuer's public key from `jwks.keys` and choose an advertised content encryption method. |
| `credential_response_encryption` | Check which key algorithms and content encryption methods the issuer accepts for replies. |

The request key is separate from the signing keys in the public
JSON Web Key Set ([JWKS](glossary.md#jwks)).
The command `signari keys rotate` leaves it alone. The command
`signari keys rewrap-root` protects it with the new root key.

### Choose when wallets must encrypt

This setting applies to every organisation on the issuer selected by
`SIGNARI_ISSUER`. Upgrade every node to a version that supports schema
0311 and this policy before requiring encryption. Older nodes ignore
the setting. Existing issuers start in `optional` mode.

Read the current policy:

```sh
signari credential encryption-policy
```

| Mode | Incoming request | Successful or pending reply |
|---|---|---|
| `optional` | JSON or encrypted | JSON unless the wallet requests encryption |
| `request` | Encrypted | JSON unless the wallet requests encryption |
| `both` | Encrypted | Encrypted with a public key supplied by the wallet |

Publish a key first. Check that your wallets can send encrypted requests
before requiring them. A change takes effect immediately, including when
a wallet returns for an approval it requested earlier.

Require encrypted requests:

```sh
signari credential encryption-policy -credential-encryption request
```

Once every wallet can also supply a reply key, require both directions:

```sh
signari credential encryption-policy -credential-encryption both
```

Check the issuer metadata again. In `both` mode, `encryption_required` is
`true` in both entries. A wallet must send its reply key inside every
encrypted request, including polls. If it forgets the key, it receives
`invalid_encryption_parameters` and can retry without losing its approval.

To allow plain requests again while keeping the key available, run:

```sh
signari credential encryption-policy -credential-encryption optional
```

### Send and collect an encrypted credential

1. Generate a wallet key pair for the response. Keep the private key
   in the wallet. Use a different key for the proof of possession.
2. Add `credential_response_encryption` to the request. Set its `jwk`
   to the wallet's public key with `use` set to `enc`, a key ID (`kid`)
   and an advertised `alg`, such as `ECDH-ES` or `RSA-OAEP-256`. Set
   `enc` to an advertised value such as `A256GCM`. Under
   [strict FIPS mode](fips.md), choose one of the advertised CBC methods.
3. Encrypt the whole request with the issuer's P-256 public key as a
   compact JSON Web Encryption (JWE) message. Use the issuer key's
   `kid` and `alg` (`ECDH-ES`). Send it with `Content-Type: application/jwt`.
4. Expect `application/jwt` for both an immediate credential (HTTP 200)
   and a pending transaction (HTTP 202). Check the reply key ID, decrypt
   with the wallet's private key and verify the signature of any issued
   credential.
5. For a pending transaction, wait for `interval` seconds. Encrypt each
   follow-up request with its transaction ID and the response settings
   for that request. The wallet can use a fresh reply key each time.

For a JSON reply, leave out `credential_response_encryption`. Sending
`null` gives an error. This also applies to follow-up requests.
Use `Content-Type: application/json` for
unencrypted requests. A wallet can encrypt the request alone. Asking
for an encrypted reply requires an encrypted request to protect the reply key.

### Rotate the issuer key

Running the command again publishes a new key. Signari can still read
requests encrypted to the previous key. After a second rotation it stops
accepting that older key. Each rotation records a `keys.rotated` event.

If the wallet receives `invalid_encryption_parameters`, fetch the metadata
again. Check both key IDs and algorithms, omit compression and encrypt
the request again with the current key. A rejected envelope leaves
a valid challenge or pending approval available. Protocol errors come
back as JSON. Signari never sends a credential in plain text after a
failed attempt to encrypt it.

## Taking a credential back

A credential is signed and handed over, and after that the holder has it. To be
able to take one back, ask for that when you define it:

```sh
signari credential define -org '<uuid>' \
  -credential-configuration Employee -vct https://example.com/employee \
  -always sub -selective email -valid-for 720h -revocable
```

Each credential then carries a place in a [Token Status
List](https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/), the
`status` claim, and is remembered. Signari remembers who it was issued to, from
which configuration, when, and where its bit is. Enabling `-revocable` covers future credentials only.
Earlier credentials have no status entry.

List the holder's credentials and find the ID of the staff badge:

```sh
signari credential issued -org '<uuid>' -email holder@example.com
```

Revocation is permanent. To revoke one credential, use its ID:

```sh
signari credential revoke -org '<uuid>' -credential '<id>'     # one
```

Only use the email address if you want to revoke **all** the holder's credentials:

```sh
signari credential revoke -org '<uuid>' -email holder@example.com   # everything they hold
```

There is no suspended state. The draft warns
(§12.8) that any status besides valid and invalid tells whoever reads the list more
than it needs to. Revoking and issuing a new one comes to the same. A new
credential gets a new place.

**A verifier fetches `GET /oid4vci/status/{list}`**, anonymously, from the `uri`
in the credential. It gets a `statuslist+jwt` signed by the issuer. It has one bit per place, 131,072 of them, and `sub` equal to that
`uri`.

The token is made from the database at each request, so the moment a revocation
commits, it is in the next fetch. It carries a `ttl` of five minutes and an `exp`
of an hour. A verifier that follows the `ttl` learns within five minutes. How far
behind a verifier is willing to be is up to it.

**The list is what keeps the holder private.** A verifier asks about one
credential by fetching all of them. So the issuer learns that somebody looked at a
list, and not which credential. That is why there are not more lists than needed.
An organisation has one filling at a time, and it stops taking credentials at half
full.

The other half are never handed out, which hides how many are real. Each place is
chosen at random, since one handed out in order says how many came before it. Each
credential of a batch gets its own (§13.2), so revoking a batch shows up as a
batch.

**A person who is deleted takes their credentials with them.** However a person
goes, by erasure, System for Cross-domain Identity Management
([SCIM](glossary.md#scim)), the Admin API or anything else, their places read as
revoked in the next fetch. That is because a place with nobody behind it counts as
revoked. Deactivating somebody does not do this. An administrator who wants it
says so with `credential revoke`.

A list goes away once it is full and everything in it expired a day ago, which the
janitor, Signari's background clean-up, sees to. One holding a credential with no
expiry stays indefinitely, so give a revocable credential a `-valid-for`.

Credentials are JWT only, as SD-JWT VC requires of a status list, so there is no
CWT form. `?time=` asks about the past (§8.4), and answers `501`: only the present
is kept.

## What is still not built

- **ISO mdoc** (`mso_mdoc`), which needs COSE, and **`ldp_vc`**, which needs JSON-LD
  canonicalization. The `format` column has a CHECK constraint listing what is
  signed, so adding one is a migration, not a rewrite.
- **Compression.** The metadata omits `zip_values_supported`. Send
  encrypted messages without compression.

## What a wallet asks to have in its credential

The `claims` of an `openid_credential` authorization detail (§5.1.1) are claims
description objects (Appendix B.1). Each is a claim path pointer, and whether the
wallet takes no credential without the claim.

They are held to Appendix B.3. Each of these refuses the request at the
authorization endpoint with `invalid_authorization_details`:

- The same credential configuration in more than one detail.
- A claim described twice.
- One array addressed whole and by an index.
- One claim taken for an array and an object.
- A path that is not one (Appendix C).
- An empty list or a selection that leaves no configured fields.

A claim marked `mandatory` must be one the configuration carries. It is named as
its format names claims: the first key for `dc+sd-jwt`, and the key under
`credentialSubject` for `jwt_vc_json`. Otherwise the request is refused before
anybody signs in, since no credential of that configuration would be one the
wallet takes.

Sometimes the configuration carries a claim, and the person's record has no value
for it, such as an address on an account that has only a username. That is refused
at the credential endpoint with `credential_request_denied`, before a proof spends
its nonce. A claim not marked mandatory and not carried is left out, as the
wallet allowed.

## `x5c` key proofs

A proof may name its key with an `x5c` chain, leaf first, instead of `jwk`. The
chain must verify, with each certificate in its validity window, to a certificate
authority (CA) the organisation registered. These commands register a root, list
the roots, and remove one:

```sh
signari credential trust-root -org '<id>' -name wallet-provider -root-cert ./ca.pem
signari credential roots
signari credential untrust-root -org '<id>' -name wallet-provider
```

With none registered, every `x5c` proof is refused. It is never accepted on its own
signature, which a self-signed certificate satisfies. The file must hold one CA
certificate and no private key. A server holding the CA's key could mint the
chains it is meant to be checking. The roots are read on every credential request,
so a withdrawal holds at the next one.

## Key attestation (Appendix D)

A key proof says "I hold this key". A **key attestation** adds "and a party you
trust vouches for how it is stored". `internal/oid4vci/attestation.go` accepts
`key_attestation` JWTs (`typ: key-attestation+jwt`), and resolves a proof's `kid`
against the attested key set.

The attester's signature is **required**. With no trusted attesters configured,
the header is refused, not ignored. Accepting an unverified attestation would
mean trusting the wallet's own claim about its security. A wallet that sends one
and receives a credential concludes the attestation was checked.

Register one with `signari attester add -org <id> -name <n> -attester-jwks <file>`.
The same registry serves attestation-based client authentication. The party that
vouches for a wallet's keys is the wallet's provider, which is the party that
vouches for the wallet.

The credential endpoint reads the organisation's attesters for every request, so
one added or removed holds at the next credential.

An attestation is accepted when it is offered. To *require* one for a credential,
define it with `-require-key-attestation`:

```sh
signari credential define -org '<uuid>' -credential-configuration IdentityCredential \
  -vct https://example.com/identity -selective email -require-key-attestation
```

The credential endpoint then refuses a proof whose key no trusted attester vouches
for. The issuer metadata lists `key_attestations_required: {}` under that
configuration's `jwt` proof type. It is empty because it puts no constraint on
`key_storage` or `user_authentication`.

It is listed for those configurations and no others. The specification says the
member "MUST NOT be present" when the issuer does not require one
(`specs/oid4vci.txt:2429`). An attestation that vouches for a key other than the
one the proof is signed with is refused, for every key source.


## SD-JWT and RFC 9901

`draft-ietf-oauth-selective-disclosure-jwt` was published as **RFC 9901,
"Selective Disclosure for JSON Web Tokens", Internet Standards Track, November
2025**. Signari checks the following parts of the format.

| RFC 9901 | |
|---|---|
| §4.2.3 digest over the base64url string, not the decoded bytes | correct, with the specification's own test vector |
| §4.1 the same digest MUST NOT appear twice | a `seen` set covering decoys, made falsifiable by an injectable decoy source |
| §4.2.1 a Disclosure name MUST NOT be `_sd` or `...` | refused, on both the always-visible and the selective side |
| §4.2.1 nor a name already permanently present | refused |
| §4.1.1 `_sd_alg` | written explicitly as `sha-256` rather than relying on the default |
| §4.2.5 decoy digests | present, with a **random** count, since a verifier can subtract a fixed one |
| §4.2.4.1 hide the original claim order | digests sorted |
| §9.3 salt entropy | 16 bytes from `crypto/rand` |
| trailing `~` when there is no Key Binding JWT | written unconditionally |

The salt is what stops a verifier confirming a withheld claim by hashing
candidate values until one matches a digest. For a claim with few possible
values, such as a date of birth, a postcode or a boolean, that search is short.
Each salt holds at least 128 bits, and salts do not repeat.

Disclosures are JSON-encoded with HTML escaping **off**, so `<`, `>` and `&` stay
as they are. Go's default encoder would rewrite each as a Unicode escape. Hashing
would still agree, because Signari hashes the encoding it sends, and a conformant
verifier hashes the string as received. Escaping is off for anything that
re-serialises a Disclosure before hashing, and for somebody reading a credential
by hand.

For the checks Signari makes when a holder presents a credential, see
[Signing in with a wallet](wallet-sign-in.md).
