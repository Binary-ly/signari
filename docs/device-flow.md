# Device authorization grant

## Introduction

Some devices cannot show a browser: a television, a command-line tool, a box with
no screen at all. The "device authorization grant", defined in RFC 8628, lets
them sign a person in anyway. People often call it the "device flow" (see the
[glossary](glossary.md#device-flow)).

The device shows a short code. The person types it somewhere with a browser, such
as their phone, and the device polls Signari until they approve. This page
explains how Signari keeps that flow safe, because it is open to abuse.

An application must be registered for this grant before it can use it. You do
that with `signari client set-grants`, as shown in [The client must be registered
for the grant](#the-client-must-be-registered-for-the-grant).

> [!NOTE]
> For an approval sent directly to a person's device, see [approving on
> another device](ciba.md).

## The three steps

The flow uses three addresses, one for each step:

```
POST /oauth2/device_authorization    the device asks
GET|POST /device                     the person approves
POST /oauth2/token                   the device polls
```

When the device asks, Signari answers with the codes and where to type them:

```json
{
  "device_code": "zf1iW_ZV_sSkUpybCsTcYWm9JVShqPKYjRtYpPjfecU",
  "user_code": "VEUY-LEJF",
  "verification_uri": "https://auth.example.com/device",
  "verification_uri_complete": "https://auth.example.com/device?user_code=VEUY-LEJF",
  "expires_in": 600,
  "interval": 5
}
```

In this example, `user_code` is the code the person types, and the standard calls
it the "user code". The device keeps `device_code` to itself and polls with it.
`expires_in` is how many seconds the codes last, and `interval` is how many
seconds to wait between polls.

Both URI forms are returned. The plain one is what a person types. The
`_complete` variant carries the code, so a person who scans a QR code on the
screen does not type anything.

Check the application name and the permissions it asks for. Choose **Allow**
only if you started this sign-in. Otherwise, choose **Refuse**.

If you open the same request in two tabs, only the first decision counts.
Refusing in the second tab cannot undo an approval. If the page says the
request is no longer waiting, check whether the device signed in.

## When the device should check

In the example above, the TV waits five seconds before asking for tokens.
If Signari answers `authorization_pending`, the TV waits another five
seconds from the response. A `slow_down` reply adds five seconds to
every remaining wait. If a connection times out, double the wait.
Stop on success, refusal, expiry or any other error.

Some TVs already have a secure connection to a paired phone. After
choosing **Allow** or **Refuse**, the person can tap **I've finished**
in the phone application. The TV can wait for that message before its first
request. Only Signari's token response tells the TV whether it can sign
the person in. Keep the device code and tokens on the TV.

The [example client](../interop/device-poll.mjs) waits at least one
interval even if the message arrives early. If the message never arrives,
it starts polling after two intervals. An early approval can take longer
in that case. Without a paired phone, use ordinary polling from the start.
Your application provides the connection, as described in
[RFC 8628 §3.5](https://www.rfc-editor.org/rfc/rfc8628.html#section-3.5).

## Device code phishing

An attacker starts the flow on their own device and gets
a code. They send it to a victim with a plausible story. The victim types it into
the *real* identity provider, sees a *real* consent screen, and approves. Then the
attacker's device receives the tokens. Nothing in the protocol is violated. The
victim authorised the wrong device.

Signari cannot prevent that outright, so it narrows it:

- **Ten-minute expiry.** Typing eight letters takes far less than ten minutes,
  and each extra minute gives a phishing attempt more time.
- **The confirmation screen names the application**, and says that a
  *device* is being authorised, with the scopes it will get. That screen is the
  only place a phished person is told what they are approving.
- **Refusing is a first-class button**, and refusing says that somebody may have
  tried to phish them.
- **The screen also says so explicitly**: *"Nobody legitimate will ask you to
  enter a code they sent you."*

## The user code

Enter the eight letters shown on your device. You can type `VEUY-LEJF` as
`veuy lejf`. Signari ignores case, hyphens, spaces and underscores. Codes never
contain digits or the letters **B, I, O, S or Z**, which can look like digits
on a distant screen.

## Rate limiting

A code expires ten minutes after the device requests it. If Signari says
you have tried too many times, wait for the limit to reset. Ask the device
for a new code if the old one has expired.

Signari counts submissions in fixed ten-minute windows. A window can end
while a code is still valid. Each window allows the following.

- Each account can enter a code eight times. Typos count.
- Each account can confirm or refuse eight requests. The built-in page
  sends proof that you already entered that code in this session. Clicking
  **Allow** or **Refuse** then uses a confirmation, leaving your remaining
  code attempts available.
- Each address can submit 20 forms in total. Both steps count, even when
  several people share an address.

If you maintain a custom theme, keep the hidden `device_receipt` field from
the built-in confirmation form. Older forms that omit it still work. Each
decision on those forms uses another code attempt.

If you sign out before clicking **Allow**, sign in again and enter the code.
If the form expires during a key change, open the device sign-in page again.
You can still use the same code while the request is pending and the code
has time left.

Each server also limits verification to 200 submissions per second with
a burst of 400. [RFC 8628 §5.1](https://www.rfc-editor.org/rfc/rfc8628.html#section-5.1)
recommends limiting guesses. Its example uses a 20-symbol alphabet.
Signari uses 21 letters.

Starting a sign-in has a separate limit. Public applications can start 60
sign-ins per minute from one address. An authenticated confidential application
can start 6,000 per minute. If the device receives HTTP `429`, it should wait
for the time in `Retry-After` before starting again.

## What is checked, in what order

The order matters.

The client ID is verified **inside the polling transaction, before anything is
consumed**. `PollDeviceCode` marks an approved code redeemed. Checked after it,
anyone holding a leaked device code could present any client ID and have the
approval burned. The legitimate device would then receive only `expired_token`: a
denial of service against a completed sign-in.

The full order: client ID → expiry → already-redeemed → polling interval →
status.

The polling interval is checked *before* the status. So a device that hammers the
endpoint is slowed whether or not the person has approved yet. Checking it after
would apply the rule only while approval is still pending.

After `slow_down`, wait five seconds longer between polls for the rest of
that request, as described in [RFC 8628 §3.5](https://www.rfc-editor.org/rfc/rfc8628.html#section-3.5).
An approval lasts only while the approving session is active. If two servers
try to collect it at once, only one can succeed.

## The client must be registered for the grant

An application runs a device flow only when it is registered for the device
grant. The column default, `{authorization_code,refresh_token}`, does not
include it. RFC 6749 §5.2 names the error for an application that is not
registered. `unauthorized_client` is *"The authenticated client is not
authorized to use this authorization grant type"*.

The check lives in one place that every grant passes through, plus the device
**authorization** endpoint. Gating each grant in the handler that serves it
would let one be missed.

Both are needed. The token-endpoint check alone would let an application that may
not finish a device flow still start one. It could therefore still display a code
to a person, and ask them to approve it, which is the step device code phishing
relies on.

Token exchange is excluded from the shared check on purpose. It is authorised by
its own `may_exchange` column, together with the audiences the client may
exchange *for*, which a grant-type list cannot express.

To register the device grant for an application, alongside the authorization code
grant, run:

```sh
signari client set-grants -client-id '<id>' \
  -grant-types authorization_code,urn:ietf:params:oauth:grant-type:device_code
```

## Answers to a device waiting for approval

| Request | Result |
|---|---|
| poll before approval | `authorization_pending` |
| poll again immediately | `slow_down` |
| **another client presents the code** | `invalid_grant`, nothing consumed |
| unknown device code | `expired_token` |
| enter the code while signed in | Signari shows the application's name and the permissions it requests |
| refuse, then poll | `access_denied` |
| approve, then poll after the waiting period | tokens issued |
| **replay the same device code** | `expired_token`, single use |

In the ID token, `sub` identifies the person who approved the request.
The `amr` claim lists how they signed in. For example, `["pwd"]` means
they used a password. An application that requires a second factor
must wait until the person signs in with that extra protection and
approves the request. The `sid` claim identifies that browser session.

## Single credential path

Tokens are minted through `mintSet`, the same function every other grant uses. So
a device grant gets the same Demonstrating Proof of Possession ([DPoP](dpop.md))
binding, [resource indicators](resource-indicators.md), group claims and audit
trail. A second minting path could leave one of them out.

Unknown, expired and already-redeemed device codes all answer `expired_token`.
Telling a caller that a code once existed would help them guess.

Abandoned authorizations are swept by the janitor, Signari's clean-up job, an hour
after expiry. Each row holds two code hashes, so an unfinished sign-in does not
leave them behind.
