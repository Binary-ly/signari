# Dynamic client registration

## Introduction

Usually an administrator registers each application in Signari before it can sign
anybody in. Some ecosystems do not work that way. Model Context Protocol
([MCP](mcp-authorization.md)) servers, agent tooling and dynamic deployments
create applications as they go, with no administrator registering each one.

"Dynamic client registration" lets such an application register itself, as RFC
7591 defines. It can then read, change and remove its registration, as RFC 7592
defines.

Signari keeps it off by default, because an open registration endpoint lets
anybody create applications. You turn it on for one organisation at a time with
`signari registration enable`. You then hand out "initial access tokens", which
let a caller register, with `signari registration token`.

> [!NOTE]
> For one application you control, you can [register it
> yourself](first-application.md#5-register-an-application-of-your-own). Use dynamic
> registration when software needs to do this for you.

## Turning it on

To turn registration on for an organisation, with a ceiling of 100 applications,
and to make a token that can register three of them, run:

```sh
signari registration enable -org '<uuid>' -max-clients 100
signari registration token  -org '<uuid>' -name "ci pipeline" -uses 3
```

Replace `<uuid>` with your organisation's ID. Save the initial access token
when the command prints it. Send it as `Authorization: Bearer <token>`
with the registration request. Send the application details as JSON with
`Content-Type: application/json`.

This token can register three applications.
If Signari refuses a redirect address or cannot save the application, you
can correct the problem and try again with the same token. Deleting an
application frees a place in the organisation but does not restore a token
use. If you lose the response, check whether the application was created
before trying again.

Signari returns the new application's ID, its management address
(`registration_client_uri`) and its own `registration_access_token`. Save
this second token too. Use it to manage this application.

| What you want to do | Request | Bearer token |
|---|---|---|
| Register an application | `POST /oauth2/register` | Initial access token |
| Read its settings | `GET /oauth2/register/{client_id}` | Registration access token |
| Replace its settings | `PUT /oauth2/register/{client_id}` | Registration access token |
| Remove it | `DELETE /oauth2/register/{client_id}` | Registration access token |

For an update, send `client_id`, `redirect_uris`, `client_name` and `scope`.
Signari checks the new addresses against the same rules as before and
applies the organisation's current scope limits.

You cannot choose a client secret. Reading or replacing an application
shows the saved settings, including its sign-out addresses, token
authentication method and signing algorithm. Neither response repeats
the registration access token or the client secret. Save both when issued.

## Let someone start sign-in from another site

If your application can start sign-in from a link, send its HTTPS
address in `initiate_login_uri`. For example, a wiki can register
`https://wiki.example.com/start`. The wiki starts the sign-in process
there. Its redirect address is where it receives the result.

Signari returns the address when you register, read or replace the
application. Include it again on each update to keep it. Leaving it out
removes it. An HTTP address, even on localhost, returns
`invalid_client_metadata`. Leave out credentials, fragments and the
parameters `iss`, `login_hint` and `target_link_uri`.

An administrator chooses the [portal link](app-portal.md#registering-an-application-for-the-portal)
separately. Registering an address cannot change that link.

## The name in other languages

An application can name itself in several languages, alongside the untagged
`client_name`. RFC 7591 section 2.2 writes this as
`"client_name#ja": "クライアント名"`. For example:

```json
{"redirect_uris": ["https://rp.example/cb"], "client_name": "My Client",
 "client_name#ja-Jpan-JP": "クライアント名", "client_name#de": "Mein Client"}
```

Each tag is a BCP 47 language tag, compared without regard to case. So `#de` and
`#DE` are one name, and sending both is refused (`invalid_client_metadata`). So is
a tag that is not a language tag, or a member that is not a string.

At most 32 languages are allowed. Each name is cleaned as `client_name` is, and cut
to sixty characters. The registration, the read and the update answer with the
members as they were sent. An update replaces them, so a name it leaves out is
gone.

Every page that names an application shows the name in a language the person
asked for. Those pages are:

- the consent screen;
- the device and back-channel approvals;
- the User-Managed Access ([UMA](uma.md)) claims page;
- the application portal;
- the connected applications page.

The language is the application's `ui_locales` first, then the language the
person chose at Signari, then their browser's. The language must be the same: a
reader asking for `pt` gets `pt-BR`, never another language because it is the
closest there is.

With no such name, the untagged one is shown as it is. That is what the section
says a value with no tag must be. A language does not need these pages to be
translated into it.

Only the name is used. The other fields the section lists are `logo_uri`,
`tos_uri`, `policy_uri` and `client_uri`. They are not shown anywhere here, so they
are ignored with or without a tag, as RFC 7591 section 2 has unknown metadata
ignored.

An administrator names an application the same way with `signari client name`,
the Admin API's `localized_names`, or `localized_names:` in a configuration file.

## Off by default, and why

An open registration endpoint lets anybody create applications in Signari:

- **Unbounded rows**, created by anyone who can reach it.
- **A phishing surface.** The registrant chooses `client_name`, and that name
  goes on a consent screen. "Microsoft 365 wants access to your account" is
  convincing, and it came from whoever registered. Control characters are taken
  out of the name, and so are the marks that reverse the text around them
  (U+202A to U+202E, U+2066 to U+2069). So it cannot rearrange the screen it is
  shown on, and the screen shows the `client_id` beside it. Neither makes the name
  trustworthy.
- **Enumeration.** Register, read back what was accepted, and learn what the
  deployment supports.

So it is opt-in per organisation, and even then normally requires an **initial
access token**. Open registration exists because some ecosystems need it. Read
the limits below before you turn it on.

`registration_endpoint` is advertised in discovery **only when some organisation
has enabled it**. A discovery document that named an endpoint answering 401 to
every caller would make an application try, fail, and look for the fault in its
own configuration.

## The limits

Registration is held to these limits:

| | |
|---|---|
| ceiling per organisation | 100 by default, configurable |
| scopes | intersected with an allow-list, default `openid profile email` |
| client type | public unless `-allow-confidential` |
| initial access tokens | optional use count, optional expiry, revocable with `registration revoke` |
| rate limit | 20 attempts per address per hour, counted before anything else, then a shared allowance of three a second that only a caller allowed to register can spend |

At the ceiling, registration is **refused**. If two requests arrive together
for the last place, only one can take it. Signari keeps every existing
application. A refused request still counts towards the rate limit.

If you omit `scope`, the organisation's allowed scopes apply. If you ask
for specific scopes, Signari returns the ones the organisation allows.
With the default policy, asking for `openid profile email admin` returns
`openid profile email`. Asking for `admin` alone gives
`invalid_client_metadata`. A rejected update leaves the existing settings
in place. Check the scope in the response before you start a sign-in.

Registered applications are **public by default**. A secret given to a caller
that cannot be identified does not prove who that caller is.

Where registrants are identified, by an initial access token you issued them,
`registration enable -allow-confidential` gives them secrets. A registrant that
asks for a `token_endpoint_auth_method` other than `none` gets a client secret in
the response.

The whole policy is written each time `registration enable` runs, so leaving the
flag off turns it off again.

## Redirect URIs are held to the same standard

A self-registered application gets no leniency that an application an
administrator registered would not. Signari answers these redirect URIs like
this:

```
http://evil.test/cb        refused — must be https, loopback, or private-use
https://app.test/*         refused — wildcard
https://app.test/cb#frag   refused — fragment
com.example.app:/cb        accepted — RFC 8252 private-use scheme
http://127.0.0.1:9000/cb   accepted — RFC 8252 loopback
https://ok.test/cb         accepted
```

## Pairwise subjects

A registrant can ask with `subject_type: pairwise` for subjects that mean nothing
to any other application. A "subject" is the identifier a token uses for a
person. Its "sector" is the one host of its redirect URIs.

Where there are several hosts, or a loopback address, it must name a
`sector_identifier_uri`. That document is fetched once, through the outbound
checks, and has to list every redirect URI. An update cannot move the redirect
URIs out of the sector the application already has.

[Pairwise subjects](pairwise-subjects.md#clients-that-register-themselves) has the
rules. Every response says the application's `subject_type`.

## Managing a registration

The registration access token manages **that application and nothing else**. The
lookup requires both a matching token *and* `dynamically_registered = true`.
Without the second condition, a leaked registration token could be pointed at the
client ID of an application an administrator created, and read it back.

These are the answers to each kind of read:

```
read with the right token            -> 200, metadata
read with the wrong token            -> 401
that token, aimed at an operator's
  client id                          -> 401
```

Wrong token, wrong application and never-registered all answer identically. So
this cannot be used to discover which client IDs exist.

At registration, "not enabled here", "no token" and "bad token" also answer
identically. Distinguishing them would let a caller map where registration is
open.

## How a self-registered application signs in

The application requests `openid profile email admin` during registration.
It asks the person for only `openid profile` when they sign in. After the
person signs in and approves, Signari sends a code to the application.

The application uses [Proof Key for Code Exchange (PKCE)](glossary.md#pkce).
It creates a random value called a verifier before sign-in and sends a
hash of it with the first browser request. Signari checks the verifier
when the application asks for tokens.

| Request | Expected result |
|---|---|
| `POST /oauth2/register` | HTTP 201, a new `client_id`, scope `openid profile email` and `token_endpoint_auth_method` set to `none` |
| `GET /oauth2/authorize` | The browser shows the sign-in page |
| `POST /login` | The browser shows the application's name and the permissions it requested |
| `POST /consent` | After approval, the browser returns to the registered address with `code`, the original `state` and the issuer in `iss` |
| `POST /oauth2/token` | The application sends the code and its verifier. It receives an access token for `openid profile` and an ID token whose audience is the new `client_id` |

The [browser test](../interop/registration-e2e.mjs) also exercises a
change of address. It registers the translated names above, replaces
the example address with a local one, signs in and removes the application.

## A note on the parked-return redirect

The `authz` value is HTML-escaped in the form. A browser unescapes it before
submitting, but `curl` does not. A script that posts the escaped text gets `&amp;`
back in the `Location` header, because Signari echoes what it was sent.

The path does put data a person can influence into a `Location` header, so it
is guarded by `parkedReturn`. It requires a same-origin path, and refuses `//host`, `/\host`, backslashes anywhere,
and any value carrying its own scheme or host.
