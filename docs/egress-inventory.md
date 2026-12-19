# Outbound communication inventory

## Introduction

This page lists every place Signari connects to, and every third-party address a
browser fetches from one of its pages. It says which destinations are fixed,
which an administrator configures, and which a client can choose.

Use the lists below when deciding which destinations your network should allow.
Check both the engine’s connections and the browser’s requests.

## What the inventory covers

OWASP ASVS 5.0.0 **V13.1.1** requires this inventory:

> "Verify that all communication needs for the application are documented. This
> must include external services which the application relies upon and cases
> where an end user might be able to provide an external location to which the
> application will then connect."

There are two audiences. An administrator writing egress firewall rules needs the
first table. Anyone assessing exposure to server-side request forgery (SSRF)
needs the section on [destinations a client can
choose](#destinations-a-client-can-choose), which answers the last part of the
requirement.

## Fixed destinations

These are vendor endpoints, compiled in as constants in the source. Nothing a
client, a person or a request can change reaches them.

| Destination | Package | Why | Reached when |
|---|---|---|---|
| `api.pwnedpasswords.com/range/` | `passwords/breached` | breached-password check, k-anonymity prefix only, so the password never leaves | a password is set or changed, if configured |
| `challenges.cloudflare.com/turnstile/v0/siteverify` | `captcha` | challenge verification | a challenge is submitted |
| `hcaptcha.com/siteverify` | `captcha` | as above | as above |
| `www.google.com/recaptcha/api/siteverify` | `captcha` | as above | as above |
| `verifiedaccess.googleapis.com/v2` | `posture/chrome` | Chrome device-posture attestation | a posture policy demands it |
| `admin.googleapis.com` | `provision/google`, `directory/google` | directory sync | a sync runs. The token request goes to the service-account key's `token_uri`, normally `oauth2.googleapis.com`. It is data, not a constant, so both clients dial through `safedial`, and a key naming an internal address is refused |
| `graph.microsoft.com`, `login.microsoftonline.com` | `provision/entra` | directory sync | a sync runs |

Each is optional: none is contacted unless an administrator configures the
feature.

## Destinations the browser reaches

Everything above is the engine opening a connection. This section is different.
It is the person's browser fetching something from a third party, while they
are on one of Signari's pages.

That is a separate exposure. A server-to-vendor call reveals the
deployment. A browser-to-vendor call reveals the person: their IP address, and the
fact that they were signing in to this provider at that moment. An egress firewall
does not touch it.

| Destination | Page | Why it is there |
|---|---|---|
| `challenges.cloudflare.com/turnstile/v0/api.js` | any page with a captcha | Turnstile's challenge |
| `hcaptcha.com/1/api.js` | as above | hCaptcha's challenge |
| `www.google.com/recaptcha/api.js` | as above | reCAPTCHA's challenge |

These scripts are the only items here that cannot be self-hosted, because the
script is part of the service. A captcha works by the provider forming a judgement
about the visitor and signing it. The engine then verifies that judgement against
the same provider.

Serving a copy of the script from Signari's origin would produce a challenge that
nothing could verify.

A captcha is off unless an administrator configures one, and it is never on the
sign-in path by default. The provider is the administrator's choice, including the
choice not to have one. [CAPTCHA](captcha.md) has the CSP each provider needs,
which also lists the origins each provider adds.

Nothing else on any page is off-origin: no fonts, no analytics, no CDN scripts and
no remote images. The thirty-three engine pages use a system font stack. The
console serves Instrument Sans from `admin/public/fonts/instrument-sans/` so that
Filament's default font provider, which resolves to the Bunny Fonts CDN, is not
used.

To check this, render a page and look for any `src` or `href` with a scheme in it.

The console draws the administrator's avatar as a data URI, so that Filament's
default avatar provider, which puts their initials in an address at
ui-avatars.com, is not used. The console's content policy is `default-src 'self'`
with `data:` images, so the browser refuses any other default of this kind. None
of its 23 screens violates that policy or requests anything from another origin.

## Destinations an administrator configures

An administrator names these. That does not make them safe to dial wherever they
point. A stored setting can be changed by anyone holding the right Admin API scope,
and a name can start resolving somewhere else after it was saved.

So every HTTP destination here goes through `safedial` too. A destination that is
meant to be internal is named in `SIGNARI_OUTBOUND_ALLOW_PRIVATE` (see
[configuration](configuration.md#internal-destinations)). The table uses three
abbreviations: Lightweight Directory Access Protocol (LDAP), System for
Cross-domain Identity Management (SCIM), and Transport Layer Security (TLS).

| Destination | Package | Notes |
|---|---|---|
| SMTP host | `mail` | refuses to send if the mail server does not offer STARTTLS. Not HTTP; dialled directly |
| LDAP/AD directory | `directory/ldapsource`, `delegated/ldapbind` | TLS with `MinVersion` 1.2; `InsecureSkipVerify` deliberately absent. Not HTTP; a directory is internal by nature and is dialled directly |
| SMS gateway | `sms/gateway` | `safedial`; a loopback webhook URL is allowed because an administrator wrote that address down |
| Duo API host | `duo` | `safedial` |
| SCIM target | `scim/client` | `safedial`, with `SIGNARI_SCIM_CA_BUNDLE` as its roots when set |
| SSF transmitter keys | `ssf/receive` | `safedial`; fetched when a token names a key id not yet seen, which the sender chooses |
| Upstream identity provider | `httpapi/federation` | `safedial` for the token endpoint and userinfo |
| jwt-bearer issuer keys | `httpapi/jwtbearer` | `safedial`; fetched before anyone has authenticated |
| Old provider behind delegated sign-in | `delegated` | `safedial`; the request carries a password |
| FIDO metadata mirror | `fidomds` | `safedial` |
| OpenID Federation trust anchors | `oidfed/fetch` | `safedial`, plus intermediates discovered while resolving a chain |
| A Security Assertion Markup Language (SAML) application's artifact resolution service | `httpapi/samlartifactrequest` | `safedial`, https only, no redirect followed. Anybody can bring an artifact, which is what makes the call, so it goes only to the address registered under the index the artifact names, for the provider whose SourceID it carries, and once per artifact. See [saml](saml.md#requests-by-artifact) |
| Outpost callbacks | `outpost` | the outpost agent calling its own engine; not a request the engine makes |
| A URL passed to `signari proxycheck` / sign-out test | `proxycheck`, `logouttest` | diagnostics, run by hand, not by the engine |
| Vault or OpenBao transit engine | `keys` | named only by `SIGNARI_VAULT_ADDR`, and not `safedial`, as that server is the administrator's own, usually on their network. Plain http is refused except to loopback, since the token goes with every request. Makes and reads signing keys and asks for signatures; nothing private comes back. See [signing keys in a module](signing-keys-in-a-module.md) |
| OpenTelemetry collector | `tracing` | named only by `SIGNARI_OTLP_TRACES_ENDPOINT`, and not `safedial`, as a collector is usually on loopback or the cluster network. Receives spans, which carry no identifier, and nothing is read back but a status. See [tracing](tracing.md) |
| guacd, for remote access | `rac` | named only by `SIGNARI_GUACD_ADDR`, and not `safedial`, as guacd is the administrator's own daemon, usually beside the engine. Not HTTP. The connection carries a target's credentials, so set `SIGNARI_GUACD_TLS` for a guacd on another machine: without it the connection is plain TCP, to whatever address is named. guacd, not the engine, connects to the desktops and shells. See [remote access](remote-access.md) |
| Audit webhook | `auditsink` | named only by `SIGNARI_AUDIT_WEBHOOK_URL`; `safedial`, and refused if it resolves into the private network. See [streaming the audit trail](audit-streaming.md) |
| Audit syslog collector | `auditsink` | named only by `SIGNARI_AUDIT_SYSLOG_ADDR`, and not `safedial`, as a collector is the administrator's own. Not HTTP. Plain TCP unless `SIGNARI_AUDIT_SYSLOG_TLS` is `1`, so set it for a collector on another machine. See [streaming the audit trail](audit-streaming.md) |

The build keeps this true. A client built anywhere outside `safedial` fails the
build, unless it is listed with the reason its destination cannot come
from configuration or a request.

## Destinations a client can choose

This is the SSRF surface, the part V13.1.1 asks about. Like any identity
provider, Signari connects to addresses that its applications name.

| Destination | Chosen by | Fetched when |
|---|---|---|
| `backchannel_logout_uri` | the client, at registration | a session ends |
| Webhook endpoint | an administrator, per subscription | an event fires |
| Federation entity statements | the trust chain | resolving a chain |

### What bounds it

Registration is not open by default. `/oauth2/register` requires either a
registration token, or an organisation that has explicitly opened registration.
It is open only when exactly one organisation has opened it, because with several
open organisations Signari could not tell which one a stranger meant. It also has
its own rate limiter, not shared with the device flow.

`internal/safedial` checks the address, not the name. These paths refuse
private, loopback, link-local and IPv4-mapped-IPv6 addresses at dial time. So
a hostname that resolves to 169.254.169.254 is refused, even though the name
looked fine. Each redirect hop is dialled through the same check, so a 302 into
the private range is refused like a direct attempt.

The check also covers the special-purpose ranges that Go's address predicates
treat as ordinary public unicast:

- `0.0.0.0/8`;
- the shared address space `100.64.0.0/10`, where some clouds put their metadata
  service;
- `192.0.0.0/24`;
- the benchmarking range `198.18.0.0/15`;
- `240.0.0.0/4`, with broadcast;
- the IPv6 discard prefix.

An IPv6 address that carries an IPv4 one is judged by that IPv4 address: NAT64's
well-known prefix, 6to4 and the deprecated IPv4-compatible form. So
`64:ff9b::a9fe:a9fe` is refused as the metadata service it reaches through a
translator. Teredo and NAT64's local-use prefix are refused outright.

No allowance reopens a cloud metadata endpoint: `169.254.169.254`,
`fd00:ec2::254`, the container credentials range `169.254.170.0/24` and
`100.100.100.200`. That covers each one in every form that carries it, and the two
translators whose destination cannot be read.

This holds for `SIGNARI_OUTBOUND_ALLOW_PRIVATE`, a per-client allowance and
`SIGNARI_ALLOW_PRIVATE_DELIVERY` alike.

Webhooks are checked at save time and in the dialler. Sign-out delivery, whose
destination the client chooses, uses `safedial.Transport()`, with
`SIGNARI_ALLOW_PRIVATE_DELIVERY` as an explicit opt-out for deployments whose
applications are internal.

The address check is a denylist, not an allowlist. ASVS V13.2.4 asks for an
allowlist of permitted external systems, and at the address level Signari denies
rather than allows.

In practice, registration acts as the allowlist. Every destination above comes
from a registered client or an administrator-configured subscription. So the
reachable set is bounded by what has been enrolled, not by what an arbitrary
request asks for.

If you want a strict allowlist, enforce it at the egress firewall, using the
tables on this page.

## Limits and timeouts

| | |
|---|---|
| SMTP | 15 s default, connection closed after each message |
| Captcha verification | 5 s |
| guacd handshake | 10 s |
| Back-Channel Logout / webhooks | retried with capped backoff, up to 10 attempts, then parked, so an undelivered event stays visible instead of being dropped |
| Admin token touch | 3 s, out of band |
| Span export | 10 s a batch; a batch the collector does not take is dropped, not retried |
| Transit engine | 10 s a call, a minute to make a key; a signature that fails fails the request that needed it, and is not retried |

`V13.1.2` and `V13.1.3` ask for documented connection-pool limits and per-service
resource strategies. Each node holds two database pools, one for requests and one
for background work, each with its own limit (`SIGNARI_DB_MAX_CONNS` and
`SIGNARI_DB_WORKER_MAX_CONNS`). Their defaults are in [the security
inventories](security-inventories.md#connections-and-resources-v131), and
[connection pooling](connection-pooling.md) explains how to size them.
