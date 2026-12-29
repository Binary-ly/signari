# Backchannel authentication (CIBA)

## Introduction

Sometimes an application needs a person's approval while that person is not in
front of it. A call-centre agent confirms a transaction on the customer's phone. A
point-of-sale terminal asks for a payment to be approved. A bank asks whether the
person really tried to move £4,000.

Client-Initiated Backchannel Authentication (CIBA, see the
[glossary](glossary.md#ciba)) handles this. The application asks Signari to
authenticate someone on a different device. The application can check for
the answer itself or receive a message from Signari. See the
[OpenID Connect CIBA specification](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html).

An application can use CIBA only once you give it the grant with
`signari client set-grants`. The grant is off by default.

> [!NOTE]
> If the person instead sees a code on a television and types it into their phone,
> use the [device flow](device-flow.md).

## How a request travels

The application starts a request, then polls the token endpoint for the answer:

```
POST /oauth2/backchannel          → auth_req_id
     client authenticates; scope=openid; login_hint=alice@example.com

POST /oauth2/token                → authorization_pending
     grant_type=urn:openid:params:grant-type:ciba                (…wait…)
     auth_req_id=…                → access_token, id_token
```

In this example, `login_hint` names the person, and `auth_req_id` is the
request's identifier. The person answers at **`/account/requests`**.

To give an application the grant, run:

```sh
signari client set-grants -client-id call-centre \
    -grant-types urn:openid:params:grant-type:ciba
```

An application without it is refused with `unauthorized_client`.

## All three delivery modes

Choose one mode for each confidential application. The discovery field
`backchannel_token_delivery_modes_supported` lists the available modes.

| Mode | How the application gets the answer |
|---|---|
| `poll` (default) | Ask the token endpoint at the interval Signari gives you. |
| `ping` | Wait for Signari to send the request ID. Then authenticate at the token endpoint to collect the result. |
| `push` | Receive the tokens or the refusal directly. Calling the token endpoint for this request returns `unauthorized_client`. |

## Set up a callback

A callback is an HTTPS address on your application where Signari sends a
message. For example, to receive results directly, run
`signari client set-ciba -client-id call-centre -delivery push -notification-endpoint https://app.example.com/ciba`.
Replace the example address with one your application controls. For a
notification that carries only the request ID, use `-delivery ping`.

For both modes, generate a fresh random `client_notification_token` for
each request and include it when calling `/oauth2/backchannel`. Keep it
with the returned `auth_req_id` until the request expires. Omit the
notification token in poll mode.

When a message arrives, follow these steps.

1. Check the bearer token in the `Authorization` header against the
   notification token saved for this request ID. Reject a mismatch with
   HTTP 401. Never log the token.
2. For a ping, use the request ID to collect the result. For a push, read
   the result in the message. A refusal carries `access_denied` and the
   request ID. It contains no tokens.
3. For a successful push, verify the ID token's signature, issuer,
   audience and expiry. Match its `urn:openid:params:jwt:claim:auth_req_id`
   to the request. Check `at_hash` against the access token and, if you
   receive a refresh token, `urn:openid:params:jwt:claim:rt_hash` against
   that token. See [the push validation rules](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#push_callback).
4. Record the result once and reply with HTTP 204. Signari retries a
   failed delivery with the same result. Acknowledge a valid repeat
   without carrying out the action twice.

If the request expires while you wait, start a new one. If Signari cannot
save the decision and queue the response together, it asks the person to
try again. Changing the callback address while a request is pending can
prevent delivery. Start a new request after changing it.

The [test application](../interop/ciba-e2e.mjs) shows both modes with
synthetic accounts. It checks a successful sign-in, a refusal and a
temporary delivery failure over HTTPS.

The discovery field `backchannel_user_code_parameter_supported` is an explicit `false`,
rather than an omitted field, so an application does not have to guess. The
endpoint refuses a `user_code`.

## What it shares with the device flow

A CIBA request is stored in `core.device_authorizations` with `flow = 'ciba'`. In
poll and ping modes, it uses the same `PollDeviceCode` as the [device flow](device-flow.md).

CIBA §11 and RFC 8628 §3.5 specify the same polling discipline in the same words.
They share the four error codes, `authorization_pending`, `slow_down`,
`expired_token` and `access_denied`, and
"the interval MUST be increased by at least 5 seconds". One implementation serves
both flows, so the two cannot drift apart.

Because the two share a table, they must be told apart. Both keep their secret in
`device_code_hash`, so `PollDeviceCode` takes the flow and filters on it.
Otherwise a `device_code` would be redeemable through the CIBA grant.
`TestADeviceCodeCannotBeRedeemedThroughTheCIBAGrant` fails if the filter is
removed.

## What Signari enforces

The endpoint always requires the application to authenticate. A request makes a
prompt appear on the named person's phone. Without authentication, anyone could
send prompts to anybody's device, and a person who receives many prompts may
approve one that was not theirs.

§7.1 requires the application's registered authentication method. Public clients
are refused outright, rather than falling through to a secret check that would
pass on an empty string.

Only the named subject can approve. The application names a person, and
Signari resolves them. The person's ID goes into the `WHERE` clause of the
approval statement, not into a check the handler has to remember. Another
signed-in person cannot approve a request naming somebody else, and a failed
attempt does not consume it.

The `auth_req_id` is single use and bound to its application. Redeeming it twice
gets `expired_token`. Presenting it as a different application gets
`invalid_grant`, and does not use up the real application's approval.

`slow_down` raises the polling interval. Signari increments the interval and
stores it, so it can tell an application that obeys from one that ignores it.

The binding message cannot change the layout of the approval screen. The "binding
message" is a short text the application sends, shown on both devices so the
person can tell the request is theirs. CIBA §7.1 asks for "a limited set of plain
text characters". Signari enforces that, refusing line breaks, control characters and
bidirectional overrides with the dedicated `invalid_binding_message` code.

The string is shown beside "do you want to allow this", to a person about to
approve access to their own account. A right-to-left override in it could make the
screen read as something other than what it says.

The approval must meet the request's `acr_values`. §8 has the provider
authenticate the person "in line with the Client's requests regarding acr_values".
So a request asking for multi-factor is not approved from a session that signed in
with a password alone. The request stays pending, and the person is told to sign
in again with their second factor and approve it.

An acr value Signari does not implement is never treated as met.

## Limits

- **`login_hint` only.** `login_hint_token` and `id_token_hint` are parsed and
  refused with `invalid_request`. Treating them as a `login_hint` would resolve an
  opaque token as an email address and find nobody. It would then report
  `unknown_user_id` for a request that was in fact unsupported.
- **No `user_code`**, as above.
- `requested_expiry` is honoured **downwards only**, capped at 15 minutes. A
  longer pending authorization is a longer window in which a forgotten prompt can
  still be approved. The response says what expiry the application got.
- **Five prompts per person per ten minutes from each application.** A sixth from
  the same application is refused with `403 access_denied`. That is the code CIBA
  §13 gives for a request the identity provider has decided to deny.

Without that last limit, any application allowed CIBA could keep filling one
person's queue until they approved something to make it stop. The count is per
application, so one application spending the allowance does not deny that person
CIBA from every other application.

## See also

- [Devices with no browser](device-flow.md), the sibling flow, and where the
  polling discipline is documented
