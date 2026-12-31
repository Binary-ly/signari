# UMA 2.0

## Introduction

Sometimes a person wants to share something they own, such as a document, with
someone else. User-Managed Access ([UMA](glossary.md#uma)) 2.0 is a standard for
that, built on [OAuth 2.0](glossary.md#oauth-20). The application that holds the
document asks Signari what a caller would need. The caller then comes back to
Signari for a token that carries exactly that.

Signari implements the User-Managed Access 2.0 Grant for OAuth 2.0 Authorization
(Kantara Recommendation, 7 January 2018). It also implements Federated
Authorization for the permission endpoint. Every request is decided by the same
policy engine as the rest of Signari.

You give an application the UMA grant with the command line. Approval by the
owner of a resource is set for each organisation.

> [!NOTE]
> Start with a document Ada owns. She decides who can read it. For a rule an
> administrator sets for everyone, see [access policy](policy.md).

## What it adds to OAuth, in one sentence

A resource server can ask this server what a caller would need, hand the caller
an opaque ticket describing it, and let the caller come back with that ticket for
a token scoped to exactly those permissions, so the resource server never holds
the policy.

The "resource server" (RS) is the API that holds the protected resource. The
"authorization server" (AS) is Signari. The messages go like this:

```
client -> RS        (no token, or not enough)
RS     -> AS        POST /uma2/permission   {resource, scopes}  -> ticket
RS     -> client    401 + WWW-Authenticate: UMA as_uri=..., ticket=...
client -> AS        grant_type=urn:...:uma-ticket, ticket=...   -> RPT
client -> RS        Authorization: Bearer <RPT>
```

The client exchanging the ticket needs the grant, which defaults to off. To give a
client the grant:

```sh
signari client set-grants -client-id '<id>' -grant-types urn:ietf:params:oauth:grant-type:uma-ticket
```

## The decision comes from the existing policy engine

Each decision is made by `internal/authzen`, the same policy decision point that
answers `/access/v1/evaluation`. UMA is a way of *asking*, not a second set of
rules about who may do what. A separate engine behind this endpoint could give a
different answer to the same question.

For the same reason, Client-Initiated Backchannel Authentication
([CIBA](ciba.md)) shares the device flow's polling code.

## The requesting party

The "requesting party" is whoever is asking for access. Treating the **client**
as the requesting party would make the UMA grant a client-credentials exchange
with extra steps, which works but is not what UMA is for. In UMA, a "resource
owner" writes policy about a **person** Signari may never have provisioned.

There are three ways a request can carry one:

| | |
|---|---|
| nothing | the requesting party is the client itself. Where every flow starts |
| interactive claims gathering (§3.3.2) | the person is redirected here, signs in, and confirms |
| pushed claims (§3.3.1) | the client sends `claim_token`, an ID token this server issued |

Once a requesting party is established, the policy decision is made about
**them**, as `subject: {type: "user", id: ...}`. The requesting party token (RPT),
the access token this grant issues, then has their `sub`. Leaving the client ID in
`sub`, after finding out who was asking, would produce a token saying the
application asked for itself.

## Pushed claims (§3.3.1)

A client pushes an ID token with these two parameters:

```
claim_token=<id token>
claim_token_format=http://openid.net/specs/openid-connect-core-1_0.html#IDToken
```

**Only ID tokens this server issued, to this client**. UMA's §3.3.1 notes that "the
client and authorization server together might need to establish proper audience
restrictions for the claim token prior to claims pushing". It provides no protocol
for doing so with a third party. Accepting an assertion from an arbitrary issuer
would mean accepting whoever the client chose to believe. And the client is the
party asking for access.

So the audience check is that restriction. An ID token whose `aud`
is a different client is refused. Without that, a client could push a token it
picked up from a log, a referrer header, or another application it also operates.
It would then be treated as acting for that person.

Expiry **is** enforced here, although `VerifyIDTokenAudience` deliberately does
not enforce it. That function exists for `id_token_hint` at
sign-out, where an expired token is the normal case. Here it is not. An expired ID
token proves somebody authenticated at some point, and this grant is about who is
asking now.

### The encoding

§3.3.1: "It MUST be base64url encoded unless specified otherwise by the claim
token format."

The ID Token format specifies nothing, so strictly the value is a
base64url-encoded JSON Web Token ([JWT](glossary.md#jwt)). In practice, clients
send the raw compact serialisation.

Both are accepted, and they are **distinguishable rather than guessed at**. A
compact JSON Web Signature (JWS) has exactly two dots, and base64url has no dot in
its alphabet. So no input is validly both, and Signari does not try one and fall
back to the other on failure.

## Interactive claims gathering (§3.3.2, §3.3.3)

In claims gathering, the client sends the person's browser to Signari, which asks
them to sign in and confirm. It takes two requests:

```
GET  /uma2/claims?client_id=&ticket=&claims_redirect_uri=&state=
POST /uma2/claims        (the confirmation)
```

### Why it is two requests

§5.1 is specific about cross-site request forgery (CSRF):

> The authorization server **MUST** implement CSRF protection for its claims
> interaction endpoint **and ensure that a malicious client cannot obtain
> authorization without the awareness and involvement of the requesting party.**

A CSRF token alone does not satisfy the second half. If the `GET` redeemed the
ticket and redirected, an image like this in an email would spend the victim's
identity while the page loads:

```html
<img src="https://as.example/uma2/claims?client_id=...&ticket=...">
```

The person would see only a broken image.

So the `GET` renders what is being asked, and the `POST` acts on it. That is the
"awareness and involvement" half. The CSRF token is the other half, and neither
substitutes for the other.

The ticket is **read** on the `GET`, not redeemed. UMA's §3.3.1 spends a ticket
when the client "presents" it here, and the presentation that counts is the one
the person acts on. Spending it on the `GET` would mean that a page reload, or a browser
prefetching the link, spends the ticket before the person has decided anything.

The confirmation form carries only a **handle** and the CSRF token. The ticket and
the redirect URI come from the interaction row. So a submission cannot carry
values the person was never shown.

### `claims_redirect_uris` are not `redirect_uris`

§3.3.2:

> Claims redirection URIs are different from the redirection URIs defined in
> [RFC6749] ... Therefore, authorization servers **MUST NOT** redirect requesting
> parties to pre-registered redirection URIs defined in [RFC6749] unless such
> URIs are also pre-registered specifically as claims redirection URIs.

A client's claims redirection URIs are registered with their own command:

```sh
signari client set-claims-redirects -client-id web \
  -claims-redirect-uris https://app.example/uma/return
```

They are a separate column and a separate list, even when they are the same host.
An RFC 6749 redirect URI carries a resource **owner** back from authorizing their
own resources. This one carries a **requesting party**, a stranger to the resource
owner, back to a client that may belong to neither of them.

**Every client must pre-register.** §3.3.2 makes that a SHOULD for all clients and
a MUST for public ones. Signari requires it of every client, with no
configuration to relax it.

The specification's "REQUIRED if the client has pre-registered no claims
redirection URI" describes a server that will accept an unregistered URI. Such a
server has an open redirect that carries a permission ticket bound to whoever
signed in a moment before.

Matching is RFC 3986 §6.2.1 Simple String Comparison, as §3.3.2 names. There is no
normalisation, and **no loopback exception**. RFC 8252's ephemeral-port allowance
is about native applications receiving an authorization code. It does not cover
this parameter, and applying it here would widen a redirect target under a rule
that does not apply.

Omitting `claims_redirect_uri` is permitted only when exactly one is registered.
Registering a second changes that, and `set-claims-redirects` says so. A client
relying on the single-URI default starts being refused the moment a second is
added.

### Errors before the redirect

§3.3.3: if the request fails "due to a missing, invalid, or mismatching claims
redirection URI, or if the client identifier is missing or invalid, the
authorization server SHOULD inform the requesting party of the error and **MUST
NOT** automatically redirect the user agent to the invalid redirection URI."

Both faults render a page on this origin. Nothing is redirected.

The person is also asked to sign in **after** those checks, not before. Somebody
who signs in and is then told the request was invalid has typed their password
for an attacker's benefit.

### `state`

§3.3.3: it "MUST be present if and only if the client provided it". So a client
that sent an empty `state` gets an empty one back, and one that sent none gets
none. That is why the interaction row records *whether* there was a state, not
only its value.

## The three refusals (§3.3.6)

§3.3.4 leaves the choice to the implementation. The rule here is this:

| situation | answer |
|---|---|
| nobody identified, and this client **can** identify somebody | `need_info`: gathering claims could change the answer |
| nobody identified, and it **cannot** | `request_denied` |
| identified, and an owner can still decide this request | `request_submitted` |
| the owner refused, or the approved access no longer applies | `request_denied` |
| identified, and it does not | `request_denied`, which is **final** |

`request_denied` is final by design. Asking the same question again cannot produce
a different answer. A client told to poll for a decision no one will be asked to
make would wait for nothing, while a refusal is something it can act on.

### "Can identify somebody" is a per-client fact

A simpler rule would be that *unidentified always means `need_info`*. That is
wrong for machine-to-machine deployments. There, policy is written about
**clients**, and the client is
the requesting party. Sending one of those a `redirect_user` hint invites it to
redirect a person who does not exist, and §3.3.6 says so itself:

> If the requesting party is not an end-user, then no client action is possible
> on receiving the hint.

**Registered claims redirection URIs are the switch.** They are the deployment
saying, per client, "this one acts for people". They are set explicitly with
`signari client set-claims-redirects`, not inferred.

### Both hints, when there are hints at all

`need_info` carries **both** `required_claims` and `redirect_user`. §3.3.6
requires "either ... or both". This server cannot tell whether a client with
claims redirection registered has a browser in front of it right now. So sending
only the redirect would leave a headless retry with nothing to act on.

### A bad claim token is `need_info`, not `invalid_grant`

§3.3.6's own definition:

> The authorization server needs additional information in order for a request to
> succeed, for example, **a provided claim token was invalid or expired, or had an
> incorrect format**.

So an expired or wrongly-formatted `claim_token` is answered with a fresh ticket,
and `required_claims` naming what would work. `invalid_grant` would tell the client
its **ticket** was bad, when the ticket was fine.

Two faults deliberately do **not** get that treatment: a token whose signature
does not verify, and one whose audience is another client. Those mean a client
presented a credential it should not have, not that more information is needed,
so they are not answered with an invitation to retry.

### Ticket chaining and single use

§3.3.6 says every `need_info` and `request_submitted` response carries a ticket
whose "value MUST NOT be the same as the one the client used to make its
request". And §3.3.1 says tickets are single-use.

Each poll **spends** its ticket. While you wait for a decision, each
`request_submitted` response gives you a new ticket for the next poll.

Successors carry the predecessor's permissions **verbatim**. Re-deriving them
would let what is being asked for change between a refusal and the retry it
invites. A client told "you need X" could then return and be granted Y.

A ticket that carries an identity is also **bound to the client that gathered
it**. The interaction proved who the requesting party is *to one client*. Letting
a second client present the successor would hand it somebody else's proof.

## Resource-owner intervention

By default, Signari refuses a request when the person lacks access. Turn on
owner intervention if someone will review requests for your organisation.
Use the organisation ID in both commands:

```sh
signari uma settings -org '<id>' -owner-intervention -poll-interval 30s
signari uma requests -org '<id>'
```

The second command lists who asked, which document they want and which
roles would give them access. Check the other permissions each role grants
in your [authorization model](authorization.md). To let someone read the
document, use the **request ID** and a listed relation such as `viewer`:

```sh
signari uma approve -uma-request '<id>' -relation viewer
```

To refuse a request, use its ID in this command instead:

```sh
signari uma deny -uma-request '<id>'
```

### How the application checks the decision

1. When the token endpoint returns HTTP 403 with `request_submitted`,
   save the new `ticket`. Wait at least `interval` seconds. The example
   above sets the interval to 30 seconds.
2. Send the UMA grant to the token endpoint again with the new ticket
   and the same client credentials. The ticket already identifies the
   person, so leave out the original `claim_token` and its format.
3. Repeat only while you receive `request_submitted`. Use the latest
   ticket and interval each time.

| Response | What the application should do |
|---|---|
| HTTP 200 with an access token | Present the token to the document API. |
| HTTP 403 with `request_denied` | Stop polling. Tell the person they do not have access. |
| HTTP 400 with `invalid_grant` | Stop polling. A used or expired ticket cannot be used again. If the person still wants access, ask the API for a fresh ticket. |

For each person, application and resource server in an organisation,
Signari keeps one request open at a time. Asking again for the same
permissions shares that decision. A different request receives
`request_denied` while the first one is open.

Most tickets last two minutes. If the poll interval exceeds one minute,
the polling ticket lasts for the interval plus one minute. The request
itself expires seven days after submission. Polling never resets that
deadline. Once it passes, the administrator cannot approve the request.

### Approval grants a relation

Approval gives the person a relation, such as `viewer`, on each requested
resource. Signari checks that the relation covers every requested scope.
You can check the resulting access with `signari authz check`. Add
`-expires-in 720h` to the approval command to grant access for 30 days.
Otherwise the relation lasts until you revoke it.

Signari checks the current policy before it issues a token. If you remove
access before the next poll, the application receives `request_denied`.
Once you deny a request, a later approval for a separate request cannot
change the first answer.

## Discovery

Signari publishes its UMA discovery document at this address:

```
GET /.well-known/uma2-configuration
```

§2 requires the document at that exact path, and requires it to conform to
RFC 8414. It is built from the **same builder** that answers
`/.well-known/openid-configuration`, plus:

- `claims_interaction_endpoint`, §2's static value. §3.3.2 assumes it is
  declared, because that is what lets a client redirect a requesting party
  *before* being told to.
- `permission_endpoint` and `resource_registration_endpoint`, Federated
  Authorization §2's two required values, from the shared builder, so the OpenID
  document carries them too.
- `uma_profiles_supported`, the one claim token format this server acts on.

## Single use is a MUST

§3.3.1: *"Permission tickets MUST be single-use. This prevents susceptibility to
a session fixation attack."* And the ticket is invalidated *"when the client
presents the permission ticket to either the token endpoint or the claims
interaction endpoint, or when the permission ticket expires, whichever occurs
first."*

Three consequences are implemented deliberately:

1. The `UPDATE … WHERE redeemed_at IS NULL AND expires_at > now() RETURNING` is
   the read. The row is spent by the same statement that discovers it, so two
   concurrent presentations cannot both succeed.
2. **A refused request spends the ticket too.** Presentation invalidates, not
   *successful* presentation. Otherwise a client could keep retrying one ticket
   against policy while claims change underneath it.
3. The claims interaction endpoint spends it as well, which is the clause's other
   half. It spends it on the `POST`, not the `GET`. See above.

Tickets are stored as SHA-256, like every other credential here. A ticket is a
bearer credential from the moment the resource server receives it until the
client spends it. It travels through a 401 header and back through a token
request, so it passes any number of proxies and logs.

## Registering resources (Federated Authorization §3)

A resource server puts a resource under this server's protection at the resource
registration endpoint. A permission then names it by the ID it was given alone.
These are the requests:

```
POST   /uma2/resource_set        {"resource_scopes": ["read"], "type": "document", "name": "Q3 report"}
                                  -> 201, Location, {"_id": "...", "user_access_policy_uri": "..."}
GET    /uma2/resource_set        -> ["_id", ...]
GET    /uma2/resource_set/{id}   -> the description, with _id
PUT    /uma2/resource_set/{id}   the whole description again -> {"_id": "..."}
DELETE /uma2/resource_set/{id}   -> 204
POST   /uma2/permission          {"resource_id": "<_id>", "resource_scopes": ["read"]}
```

Each needs a **protection API access token** (PAT): an access token with the scope
`uma_protection`, issued to the resource server. Whoever granted it is the
**resource owner**.

A person who signed in to the resource server and agreed owns what it registers
with their PAT. A PAT by the client credentials grant registers for the
organisation. A resource server reads, replaces and deletes only what it
registered for that owner. Anything else is a 404, as a resource that is not there
is.

To register documents for the organisation, use a separate confidential
client for the document API. In the [Admin API](admin-api.md), declare
`uma_protection` with `PUT /admin/organizations/{orgID}/scopes`. Include
it in the document API client's `scopes` with
`PATCH /admin/clients/{clientID}`. Keep the other scopes that client
still needs. Enable the `client_credentials` grant for that client.
Use its credentials to request a token with `scope=uma_protection`
and send that token as a bearer token on both POST requests above.

**`type` is required here**, and names a type of the organisation's authorization
model. The model is what decides who may reach a resource, and `"document 42"` and
`"invoice 42"` are different things. Every scope must be an action the model
defines for that type. Otherwise no permission on it could ever be given, and
nothing would say why.

A registered resource keeps its type, since what it has been shared as is
relations on an object of that type. Deregistering it removes those relations with
it. Other HTTP methods are answered `405` with `unsupported_method_type`.

At the permission endpoint, a `resource_id` with no `resource_type` must be one
this resource server registered. Each scope must be one it registered for it.
Otherwise the answer is `invalid_resource_id` or `invalid_scope` (§4.3).

One request names one owner's resources (§4), the owner its PAT stands for. A
person's PAT asks about what that person registered, and an organisation's about
what the organisation did.

The endpoint takes a PAT and nothing else, as §1.3 has it ("MUST use OAuth and
require a valid PAT to secure its protection API endpoints"). A client's own
credentials are answered `401`. A resource server that has only those gets an
organisation's PAT by the client credentials grant, with the same credentials,
and sends that instead.

`resource_type` is this server's own, and not in the specification. When it is
given, it names an object of the model that was never registered. It is for a
resource server that keeps its resources to itself.

### What a person shares

A person's registered resources are listed at `/account/resources`, which their
account page links to. That page is also the `user_access_policy_uri` a
registration answers.

Each resource can be shared with somebody by address, as one of the relations the
model gives its type, and the sharing can be stopped. A share is a relation on the
resource's object. So the requesting party's decision at the token endpoint is the
model's, as for anything else.

The model's author decides what each relation lets somebody do. The owner decides
who holds one. A share made by an administrator to a group or a client is listed
nowhere on that page, and is not the owner's to remove. Each share and its removal
are audited (`uma.resource_shared`, `uma.resource_unshared`).

## Upgrading an RPT (§3.3.5.1)

A client holding an RPT can send it along with a new ticket as `rpt`, and the
token it gets holds both. The response says `"upgraded": true` when that happened.

Without it, the client treats the new RPT as not holding the old one's
permissions, as §3.3.5 requires. So a token that cannot be upgraded is not an
error. The client gets its new RPT, and is told nothing was carried.

§3.3.1 says the RPT presented "MAY be expired", which is why this needs care. An upgrade gives everything it carries a new lifetime. So copying
permissions forward would let one that was taken away go on being renewed, for as
long as the client kept asking.

**So each is decided again**, by the same decision point as the ticket's. If any is
refused, nothing is upgraded: §3.3.5.1 has the authorization server add the
previous RPT's permissions, and part of them is not that.

It has to be this client's RPT, for this requesting party and this resource
server. It must be bound to the same key if it is bound to one, and not revoked.
UMA's §1.2 has an RPT unique to all of those, and a token moved between them has proved
nothing to the second. The RPT replaced is revoked, as §3.3.5.1 says it SHOULD be.

## Binding an RPT with DPoP

§5.3 leaves proof of possession to a profile. A Demonstrating Proof of Possession
([DPoP](dpop.md)) proof on the token request binds an RPT as it binds any other
token: `cnf.jkt`, and `token_type` `DPoP`.

## Remembering a person (§3.3.5)

The claims interaction has a box: remember this for the application for a month.
A person who ticks it gets a **persisted claims token** (PCT), issued to the client
alongside the next RPT. The client can send it as `pct`, to say who is asking
without sending them through the screen again.

A person who does not tick it gets none, which is what §6.2 recommends: ask before
keeping anything across authorization processes.

A PCT works as a refresh token works, with no interaction behind the next token,
so it is kept the same way. It is stored as a hash, and holds no claims, only who
it was about. That is because those are this server's own records, and are read
when it is used. It is good for the client it was issued to and no other, as §5.2
requires.

A PCT stops at the end of its month. It also stops when the client revokes it
(`token_type_hint=pct`, §3.7), and when the person is deactivated. It stops when
they are signed out everywhere, too. They are told that happened, which would not
be true with one of these left over.

The person sees the application on their connected applications page
(`/account/connected`), with the day it stops acting for them. Removing it there
ends its PCTs with its other grants. An administrator sees the same as
`persisted_claims_until` from the Admin API, and can remove it the same way.

It says who is asking, and nothing else. Every permission is still decided, and
the resource owner's policy applies to a remembered person as to anybody.

A request that gathers one identity and presents a PCT for another is refused. It
has named two people, and Signari does not choose between them. UMA's §5.2 has the client make a
best effort that the person using it now is the person the token was issued for.
Only the client can do that.

## Still not implemented

- **`claim_token` formats** beyond an ID token this server issued.
