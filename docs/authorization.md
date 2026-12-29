# The authorization layer

## Introduction

Signing in tells an application who somebody is. It does not tell the
application what that person may do. Acme's wiki still has to decide whether
Ada may edit a page, and whether she may delete one.

Signari can answer those questions for an application. The application asks
"may this person take this action on this resource?", and Signari answers yes or
no. It decides from relations you store, such as "Ada owns this wiki page".
It can also use the person’s groups and the session they signed in with.

The question and the answer follow the
[OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0-final.html),
Final on 11 January 2026. You describe your relations in a model file, install
it with `signari authz set-model`, and grant relations with `signari authz grant`
or through the Admin API.

> [!NOTE]
> The [access policy](policy.md) decides who reaches an application at all. This
> page is about what a person may do inside one.

## Asking a question

An application asks its questions at these five addresses:

```
POST /access/v1/evaluation
POST /access/v1/evaluations
POST /access/v1/search/subject
POST /access/v1/search/resource
POST /access/v1/search/action
```

The first asks one question, and the second asks several at once. The three
searches ask who may do something, what somebody may do it to, and which
actions are allowed.

The specification has a name for each side. The application that asks, and then
acts on the answer, is the "policy enforcement point" (PEP). Signari, which
decides, is the "policy decision point" (PDP).

Callers authenticate with a `pdp` outpost token, which is scoped to one
organisation. You make one with `signari outpost create -kind-outpost pdp`, as
for any [outpost](outposts.md), and give its token to the application that asks.

The organisation comes from the token, never from the request, so a caller cannot
ask about another organisation by naming it in the body.

Always send the subject's type. A person and a service can have the same
ID. For example, `user:billing` and `service:billing` have separate
permissions. Only a subject of type `user` can inherit a person's groups
or use their sign-in session. Give a service its own relations.

## Why this belongs in the identity provider

A standalone policy decision point has to be told about the subject by the
calling application, because it has no other source. It believes an application
that says "this person is in group finance, and they used multi-factor
authentication (MFA)".

Signari has these facts itself. Groups come from its own directory. Whether a
second factor was proved comes from the `amr` on the session Signari issued. That
claim lists how the person proved who they are. Device posture comes from
evidence Signari checked. The application is not asked, so it cannot inflate
them.

For example:

- An application passing a session that proved only a password is refused for
  an action requiring MFA.
- The same subject with a session that proved `otp` is allowed.
- A **revoked** session supplies no facts at all.

## The model

A "model" names your kinds of object, the relations a person can hold on each,
and the permissions each relation brings. This model has documents with owners,
editors and viewers, and one test:

```yaml
types:
  document:
    relations:
      owner: []
      editor: [owner]      # an owner is also an editor
      viewer: [editor]     # an editor is also a viewer
    permissions:
      read:   [viewer]
      write:  [editor]
      delete: [owner]
    require:
      delete: {mfa: true}
tests:
  - name: an owner may read, through editor and viewer
    subject: user:alice
    action: read
    resource: document:1
    relations: [owner]
    allow: true
```

In this example, a viewer may read, an editor may write, and an owner may
delete. Deleting also requires a second factor. The test says that an owner may
read, because an owner is an editor and an editor is a viewer.

Save the example as `model.yaml`. Replace `<uuid>` with your organisation's
ID. Test the model, then install it for that organisation:

```sh
signari authz test -model-file model.yaml               # no database, for CI
signari authz set-model -org '<uuid>' -model-file model.yaml
```

Parsing runs the tests. A model whose own tests fail does not load, so a wrong
model cannot be stored and found wrong in production. The access policy follows
the same rule. `authz test` runs the same parse without a database, so a model
that passes it also loads.

These are refused at parse time, because each would otherwise load and give
wrong answers without an error:

| | |
|---|---|
| A permission granted by no relation | Not a restriction but a permission nobody can hold, usually from a half-finished edit |
| A permission granted to a relation that does not exist | Grants to nobody, but reads as if it grants to somebody |
| A condition on an action that does not exist | Never runs, reads as a restriction that is in force |
| A relation cycle | Refused rather than bounded: a bound turns a broken model into a slow one instead of a rejected one |
| `parent->viewer` through a relation the type does not have, or to one no type has | Would read as an inheritance and carry nothing |
| `also` or `except` on an action that does not exist, or naming a relation that does not | Same as a condition: never runs, reads as in force |
| A misspelled key | `permisions:` ignored without an error leaves a type granting nothing, which at a glance looks like one granting everything |

## Relations held through something else

A relation does not have to name the person. A document in a folder, a team and
a deny list all need a relation held through something else. This model shows
the four things the model and the rows can say:

```yaml
types:
  folder:
    relations:
      owner: []
      viewer: [owner]
  document:
    relations:
      parent: []                      # its subject is the folder
      owner: []
      banned: []
      viewer: [owner, parent->viewer] # a viewer of the parent is a viewer here
      cleared: []
    permissions:
      read:   [viewer]
      delete: [owner]
    except:
      read: [banned]                  # whatever else they hold
    also:
      delete: [cleared]               # on top of the permission
  team:
    relations:
      member: []
```

Save this second model as `folders.yaml`. Installing it replaces the
organisation's previous model. Try it in a test organisation. Put document
42 in the `reports` folder, make members of the `eng` team viewers and
add Alice to that team. The last command should say `ALLOWED`:

```sh
signari authz set-model -org '<uuid>' -model-file folders.yaml
signari authz grant -org '<uuid>' -principal folder:reports -relation parent -object document:42
signari authz grant -org '<uuid>' -principal team:eng#member -relation viewer -object document:42
signari authz grant -org '<uuid>' -principal user:alice@example.com -relation member -object team:eng
signari authz check -org '<uuid>' -principal user:alice@example.com -action read -object document:42
```

**`parent->viewer`** means whoever holds `viewer` on the document's parent holds it
here. The row with relation `parent` names the folder as its subject, and `viewer`
is looked for on the folder's own type. So a hierarchy is rows, not model.

**`team:eng#member`** as a subject is everybody who holds `member` on `team:eng`.
`group:finance#member` is a directory group's members, read from the groups the
person is in, as `group:finance` always was.

**`also`** asks for one of its relations on top of the permission. **`except`**
refuses anybody holding one of its relations, whatever else they hold. Either
can be reached through something else in the same way, and a model's own tests
see them both.

A direct grant is answered as it always was, in one read, and a batch of a
hundred is still five statements. Only somebody with no row of their own costs a
walk. Even then, it costs one only where the model has a "rewrite" or the object
has a "set" on it. A rewrite is an entry such as `parent->viewer`, and a set is a
subject such as `team:eng#member`.

The walk reads one statement a level, with the whole level in it. So its cost is
the depth of the graph, not the number of paths through it. It visits nothing
twice, which makes a folder that is its own parent an answer rather than a hang.
Only the data can make that loop, so the model cannot refuse one. An expired link
carries nothing, at any depth.

A walk past sixteen levels, or past two thousand rows in one level, is an error
and not a denial. The caller is told the decision could not be made, as for any
other failure, rather than told something false about the graph.

A search has to agree with a decision, and a document held through its folder
has no row naming the person. So where a model walks, or an organisation has any
set at all, a search takes every candidate and decides each. It is the same
answer and slower, bounded per page as every search is.

`authz check` and `authorization/explain` show the way a relation was reached:

```
ALLOWED user:bo may read document:42
  via relation: viewer, held by folder:a#owner
  through: document:42#viewer <- folder:reports#viewer <- folder:a#owner
```

## Paging through search results

Each search asks for one kind of result. Include any properties and
context the decision needs, such as a document's classification.

| To find | Send | Each result contains |
|---|---|---|
| Subjects | A subject type, an action and a resource with its type and ID | `type` and `id` |
| Resources | A subject with its type and ID, an action and a resource type | `type` and `id` |
| Actions | A subject and a resource, each with its type and ID | `name` |

Set `page.limit` to the number of results you want at a time. To continue,
copy `page.next_token` from the response into `page.token` on the next
request. Leave the rest of the question unchanged. If your first request
omitted `page`, add a page object containing only the token.

Continue even if a page has no results. Stop when `next_token` is empty
or there is no page object. A token tells Signari where to resume.
Signari checks permissions again on each request, so changes to grants
can affect later pages.

## PDP metadata

Signari publishes its PDP metadata, as §9 defines it, at this address:

```
GET /.well-known/authzen-configuration
```

It lists the five endpoints, and their presence declares the capabilities. The
spec says "the absence of any of these parameters is sufficient for the PEP to
determine that the PDP is not capable".

The `policy_decision_point` identifier exists "to prevent Policy Decision Point
mix-up attacks". It is built from the configured issuer, never from the request's
Host header. The spec requires it to match the identifier the well-known URI was
derived from (§9.2.3), and a Host header an attacker controls is how a mix-up
attack starts.

Signari is only ever a PDP, never a PEP. So §9.2.3's obligation on whoever reads
this metadata does not apply to it: "If these values are not identical, the data
contained in the response MUST NOT be used".

## Conditions, and a trust boundary you can see

A permission can carry conditions under `require`. Signari checks some of them
itself, and the caller asserts the rest. The file keeps the two apart, so you can
see where the trust boundary is:

```yaml
types:
  invoice:
    relations: {owner: []}
    permissions: {post: [owner]}
    require:
      post:
        # Signari checks the account, session and clock.
        mfa: true
        subject_active: true
        email_verified: true
        any_group: [finance]
        user_attributes: {cost_centre: ["4100", "4200"]}
        time:
          days: [mon, tue, wed, thu, fri]
          from: "09:00"
          to: "17:00"
          zone: "Europe/London"
        # The calling application supplies these values.
        asserted:
          resource: {classification: [internal, restricted]}
          context: {purpose: [accounting]}
          networks: ["10.0.0.0/8"]
tests:
  - name: post an invoice during office hours
    subject: user:alice
    resource: invoice:42
    action: post
    relations: [owner]
    at: "2026-01-12T12:00:00Z"
    mfa: true
    email_verified: true
    groups: [finance]
    attributes: {cost_centre: "4100"}
    resource_properties: {classification: internal}
    context: {purpose: accounting}
    ip: 10.1.2.3
    allow: true
```

You can run this example with `signari authz test -model-file model.yaml`.
Before installing it, declare `cost_centre` as a non-personal account
attribute. Only trust the values under `asserted` when you trust the
application to check them.

For example, suppose the `owner` relation is intact, and the caller asserts
`"subject_active": true` in the resource properties. Deactivating the account in
Signari's directory still turns the decision to deny. The forgery is ignored
because the requirement is never read from the caller's half.

The trade-off is that conditions are a fixed set of checks, not a programming
language.

### Time windows are on Signari's clock

A time window is checked against Signari's clock, not a time the application
sends. `zone` is required whenever `from`/`to` are set, because "09:00" without a
zone does not name one moment. Windows can wrap midnight: `22:00` to `06:00` is
one window, not none.

A model with a time window does not load unless its tests pin the clock with
`at:`, so a test does not pass or fail depending on when continuous integration
(CI) runs.

### An omitted assertion is not a satisfied one

If a policy requires `classification` and the caller does not send it, the
decision is deny. Otherwise a caller could bypass any rule by leaving the field
out.

### Refused at parse time

Signari refuses these when it parses the model:

- a zone that does not exist;
- a CIDR (Classless Inter-Domain Routing) range, such as `10.0.0.0/8`, that does
  not parse;
- a day that is not a day;
- a `HH:MM` that is not one;
- an `asserted:` block requiring nothing;
- a resource requirement allowing no values.

At evaluation time, a broken condition could only refuse. Refusing it at parse
time stops a typo from being deployed and denying every request.

### What the session showed

A condition can also ask what the person's sign-in showed about their device and
their risk:

```yaml
types:
  document:
    relations: {owner: []}
    permissions: {read: [owner], edit: [owner]}
    require:
      read: {max_risk: 10}
      edit: {device_managed: true}
tests:
  - subject: user:alice
    resource: document:42
    action: edit
    relations: [owner]
    device_managed: false
    allow: false
```

`device_managed`, `device_compliant` and `max_risk` read what a sign-in showed,
kept with the session it made. A decision comes from an application, with no
browser behind it to ask. Pass the session in the request, as for `mfa`:

```json
{
  "subject": {"type": "user", "id": "alice@example.com"},
  "action": {"name": "edit"},
  "resource": {"type": "document", "id": "42"},
  "context": {"sid": "<sid>"}
}
```

With no live session of that subject named, all three refuse: a missing score is
not treated as a low one, and a missing device is not treated as a managed one.

The score runs from 0 to 100 and has two rungs today. **50** is the first sign-in
from a country, for a person whose history is elsewhere. **80** is a sign-in that
could not have followed the last one in time, which is
[impossible travel](impossible-travel.md).

Both need a GeoIP source (see [configuration](configuration.md)). Without one, or
with no history, it is 0. A cap below 50 refuses both, and a cap from 50 to 79
refuses only the second.

These are what was true **at sign-in**. A session does not get riskier, and a
device that falls out of compliance afterwards is not noticed until the next
sign-in. For a check on each request, the access policy
[asks the device itself](device-posture.md).

## Relations, not roles

These commands grant, check and revoke relations, show the model, and list and
expand what is stored:

```sh
signari authz grant  -org '<uuid>' -principal user:alice@example.com -relation owner -object document:42
signari authz grant  -org '<uuid>' -principal group:finance -relation viewer -object document:99
signari authz grant  -org '<uuid>' -principal user:bob@example.com -relation viewer -object document:42 -expires-in 72h
signari authz check  -org '<uuid>' -principal user:alice@example.com -action read -object document:42
```

To remove the ownership grant for Alice, run:

```sh
signari authz revoke -org '<uuid>' -principal user:alice@example.com -relation owner -object document:42
```

Inspect the model and the remaining grants:

```sh
signari authz show-model -org '<uuid>'
signari authz list   -org '<uuid>' -principal user:alice@example.com
signari authz list   -org '<uuid>' -object document:42
signari authz expand -org '<uuid>' -action read -object document:42
```

`check`, `list`, `expand` and the Admin API's `authorization/explain` answer from
relations, the same way a decision walks them. They start from the subject as
asked about, then the person that resolves to, then their groups. They name what
a session would also have to show, rather than guess at it. They do not call a
[provider](glossary.md#provider).

A grant with `-expires-in` stops counting at that moment. The expiry is checked
in the query that reads it, rather than swept up later. So temporary access ends
without anyone having to remove it. Granting the same tuple again
replaces the expiry, and granting it without `-expires-in` removes it.

A grant to an address or a username means the person who held it. When they
change it, the grant moves to their ID. So the access stays with them, and
whoever takes the old name up next starts with nothing. Deleting a person, or a
group, takes their grants with them.

The Admin API stores the model, and grants, revokes and lists relations, the
same way. It does so under `/admin/organizations/{orgID}/authorization-model` and
`/admin/organizations/{orgID}/relations`; see [the Admin API](admin-api.md).

An application can keep its own relations, such as writing an owner when
somebody creates a document. It needs a token from an administrator and nothing
else:

```sh
signari admin-token create -name documents -org '<uuid>' -scopes relations:write

curl -X PUT https://auth.example.com'/admin/organizations/<uuid>/relations' \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"subject": "user:alice@example.com", "relation": "owner", "object": "document:42"}'
```

The next decision sees it. `relations:write` reaches nothing else about the
organisation. Several writes that must stand or fall together go through
[`POST /admin/batch`](admin-api.md).

A relation is `(subject, relation, object)`. Roles are the special case where the
object is the whole application, and they cannot answer "who can edit this
document". The shape is Zanzibar's.

Relations compose transitively: `owner` grants `read` through editor → viewer,
without that edge being written. Expansion goes upward only: `delete: [owner]`
does not become "every viewer may delete".

Grants can expire (`expires_at`). An expired grant stops working at the moment
it expires, because the check is in the query rather than in a sweep. With a
sweep, temporary access would last until the next pass.

Deleting a person or a group deletes their grants, in the same statement,
however the deletion happens. That covers the Admin API, `signari apply`, an LDAP
(Lightweight Directory Access Protocol) write, a directory or SCIM (System for
Cross-domain Identity Management) source, and [erasure](erasure.md).

A person's grants go whether they were made to their ID, their address or their
username. So do grants made *on* them as an object. A grant names its subject by
text, so nothing else would remove it. Without this, a group created later under
a deleted group's name would hold every grant the old one had.

A grant made to a group that does not exist yet is kept. That is also how access
is granted ahead of the sync that creates the group. `signari doctor`
warns about each one, since a group created under that name receives it.

Signari looks up group membership itself. When you search for subjects
of type `user`, Signari expands a group grant to its members. To find
the group itself, search for subjects of type `group`.

Every search result is one an evaluation of the same question allows. Each
candidate the relation graph finds is evaluated in full, through the same
function. That covers the action's `require` condition, `subject_active`, the
administrator's provider veto, and everything `/access/v1/evaluation` checks.

A PEP renders the list it gets, and then acts on it. A search that answered from
the relation graph alone would list a document whose `can_edit` requires MFA for
a subject with no second factor. It would also list a deactivated account under
an action requiring an active one.

One page evaluates **at most 200 candidates**, because each costs what an
evaluation costs, and a provider veto is a network call. A page can therefore
come back short, or empty, with a `next_token`. The token resumes after the last
candidate *evaluated*, not the last one returned. So following tokens to the end
visits every candidate exactly once.

## Roles in an application

A role in an application is a relation on `application:<client_id>`. It is
granted like any other, to a person or a group, with an expiry if you want one.
These commands give Alice the `admin` role and the `finance` group the `auditor`
role, then name the claim the roles travel in:

```sh
signari authz grant -org '<uuid>' -principal user:alice@example.com -relation admin -object application:web-app
signari authz grant -org '<uuid>' -principal group:finance -relation auditor -object application:web-app

signari client set-roles-claim -client-id web-app -claim roles
```

The application's ID tokens, access tokens and userinfo then carry
`"roles": ["admin"]`. The roles are read for each token, so a role taken away is
gone from the next one. Somebody with no role gets no claim, not an empty one.

The claim's name is yours, and it is refused if it is one an application reads
for something else (`sub`, `acr` and the like). A claim mapper that took the same
name for this application keeps it.

To refuse a sign-in without one, say so in the [access policy](policy.md):

```yaml
- name: staff-only
  when: {client: web-app}
  require:
    application_roles: [admin, auditor]   # any of these
```

That holds at every grant the policy is asked about, so a role taken away stops a
refresh too.

## Relations another organisation hands out

A company whose application its customers use owns the objects, and does not
know the customers' people. A "delegation" lets a customer decide who holds what,
for its own people, on what the company owns:

```sh
signari authz delegate -org '<owner>' -grantee-org '<customer>' -object application:wiki -relations viewer,editor
signari authz delegations -org '<owner>'
signari authz undelegate -org '<owner>' -delegation '<id>'
```

`-object application:*` covers every object of the type. Only a deployment-wide
caller makes or removes one, through these commands or
`POST /admin/organizations/{orgID}/relation-delegations`. No organisation reaches
another on its own say, the owner included.

Under a delegation, a token of the customer's with `relations:write` writes
through the Admin API:

```sh
curl -X PUT $ADMIN/admin/organizations/$CUSTOMER/relation-delegations/$ID/relations \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"subject": "user:<their user id>", "relation": "viewer", "object": "application:wiki"}'
```

The relation is stored in the owner's relations and nowhere else. So the owner's
decisions read what they always read, and nothing about a decision crosses from
one organisation to another. Everything else is held to what the delegation
says. The relation and the object have to be ones it names.

The subject has to be a person of the customer, by ID. A person of the owner, a
person of a third organisation, or an address is refused with
`403 outside_delegation`. So is a group, because a group is resolved in the
organisation that holds the relation.

The customer reads back what it handed out, and nothing else of the owner's. A
relation the owner gave the same person itself stays the owner's. Neither a
revocation nor removing the delegation takes it away.

Removing the delegation removes everything handed out under it, and a person who
is deleted loses what they held. A person who is deactivated in their own
organisation still has a row in the owner's, as anybody does. What stops them is
their sign-in.

They hold a relation rather than an account. So a decision about them has no
session facts, and a condition that wants one fails. These relations go into no
token. A person signs in to their own organisation's applications, and an
application's `roles` claim is read from the organisation it belongs to.

## The wire format

**A denial is `200 {"decision": false}`.** Not 403. The HTTP status says whether
the request was processed, and the body says what the answer was.

A 403 for "no" would look the same as a refusal of the caller's own credentials.
A client could not tell a denial from expired credentials, and might retry, or
treat it as a transport error and fall back to allowing.

**A malformed request is `400`, not a denial.** "No" and "that question was
malformed" are different answers. Returning false for both would leave a caller
unable to tell a denial from a request of the wrong shape.

An evaluation without `resource.id` is malformed, because the specification
marks the field REQUIRED, and its answer is a `400` naming the field. A question
about a type rather than one resource belongs to the resource search.

**Unknown JSON fields are ignored**, as §10.1.1 requires, so a PEP speaking a
later revision of the specification is still answered. A caller who sends
`subjects` instead of `subject` is told that `subject` is missing, with a `400`,
rather than receiving a denial about a subject Signari never saw. The cost is
that a typo in an optional field is ignored without an error, a trade-off the
specification makes deliberately.

**A body with a duplicate member is refused** with a `400`, at any depth: at the
top level, inside an entity, inside `context` or inside an array element. Go's
decoder would merge a repeated object into the one before it. So
`{"subject":{"type":"user","id":"alice"},"subject":{}}` would be decided about
`alice`, while a proxy, firewall or audit shipper that takes the last occurrence
would see an empty subject. The decision and the record of it would describe
different requests.

§10.1.1 says implementations "MUST NOT assume a particular ordering of JSON
object members". So a body whose meaning depends on that ordering has no reading
Signari is entitled to pick. The [pushed authorization request](par.md) endpoint
refuses a duplicate parameter for the same reason. The check lives in
`internal/jsonstrict`, and the [Shared Signals receiver](shared-signals-receiver.md)
applies it to every Security Event Token too.

**An error is a `500`, with no decision.** Every path through the decision that
is not an explicit grant answers `false`, and every error answers nothing. A
condition that cannot be evaluated, because no live session was named, is
refused rather than assumed satisfied.

These bodies are answered as shown:

| Body | Answer |
|---|---|
| Empty, truncated, `[]`, `null`, a bare string or number | refused |
| Entities as scalars or arrays rather than objects | refused |
| Any required attribute missing or empty | `400`, **not** a denial |
| Unknown fields, top level and nested | ignored (§10.1.1) |
| Duplicate members at any depth | refused |

**Action search results carry `name`, not `type`/`id`** (spec §8.6.2), unlike
subject and resource results (§8.5.2). Getting this wrong means a client looking
for `name` finds nothing.

Signari echoes an `X-Request-ID` of up to 200 bytes, including on error
responses. Each request can contain up to 1 MiB of JSON, or 4 MiB for a
batch. Larger requests return HTTP 400 without a decision.

## Denial reasons

The first model requires a second factor to delete a document. If the
caller names no session, the owner receives a denial. Show only
`reason_user` to the person. Keep `reason_admin` for administrators:

```json
{
  "decision": false,
  "context": {
    "reason_admin": {"403": "the subject holds owner but the action requires a second factor, and no live session for this subject was named, so nothing could be shown -- pass the session's sid in `context`"},
    "reason_user":  {"403": "You need to sign in again with additional verification."}
  }
}
```

With a single reason, either the person is told which policy refused them, which
tells an attacker what to change, or the administrator is told only
"insufficient privileges".

## Batch

A batch asks several questions in one request. Its top-level fields apply to
every entry:

```json
{
  "subject":  {"type": "user", "id": "alice@example.com"},
  "resource": {"type": "document", "id": "42"},
  "options":  {"evaluations_semantic": "deny_on_first_deny"},
  "evaluations": [{"action": {"name": "read"}}, {"action": {"name": "delete"}}]
}
```

Top-level fields are **defaults**, merged field by field. An entry naming only
`resource.id` still inherits `resource.type`. An all-or-nothing merge would leave
it with no type, and deny it.

Short-circuit semantics stop after appending the deciding entry, so the answer
that ended the batch is in the response. A batch is bounded at 256 entries, so
one request cannot carry an unbounded amount of work.

One malformed entry does not fail the batch. The others are answerable, and
refusing all of them hides which one was wrong.

Under `deny_on_first_deny`, an entry that fails, because it is malformed or its
decision errored, counts as a denial and stops the evaluation. §7.1.2.1 defines
the semantic as stopping on "any denial (error, or `"decision": false`)", and
likens it to `&&` in a programming language. So a PEP that checks A, then B, then
C, and stops at the first no, gets an answer it can read that way.
`TestTheBatchLoopHasNoContinuePastTheShortCircuit`, in
`internal/httpapi/authzsemantics_test.go`, fails if the batch loop gains a path
that skips that check.

A batch reads the model, each subject and the relations it could turn on once. So
a hundred questions about one person cost five statements rather than six
hundred.

Walks are shared the same way. One question's walk settles a relation as held
along the path it found, or not held anywhere it looked. That answers the next
question of the same subjects. So a hundred documents in one folder walk the
folders above it once, and not a hundred times.

The questions a batch has to walk take their first step together, in one
statement. Some questions have nothing behind them: no row of their own, and
nothing a rewrite goes through. Such a question is settled there and walks no
further. Take a hundred questions under a model with a rewrite, half of them
about documents that none of the subjects asked about hold. That half no longer
costs a statement each.

The rest take their first level from the rows that statement read, and ask only
what lies beyond it. So a hundred documents in one deep folder cost that
statement and one walk up the folders.

Nothing read for a request outlives it, so a grant revoked is refused on the next
one. A provider veto is still one call per allowed entry.

## Recording decisions

Changes are always recorded: `admin.relation_granted`, `admin.relation_revoked`,
and `admin.cli_command` for the same thing from the command line.

A decision is a different matter. One can be asked for thousands of times a
second, and each recorded one is a link in the audit chain. So
`SIGNARI_AUTHZ_DECISION_LOG` sets the share of evaluations recorded. They are
recorded as `authz.decision` events, which reach the trail and any sink
streaming it. `0.01` records one in a hundred, and absent or `0` records none.
Searches are left out, since a search is a walk over candidates.

Each record has the decision, the action, the resource and the subject's type.
The trail outlives an erasure. So a person appears only as their ID in
`subject_id`, never as the address the caller may have asked about them with. An
address nobody in Signari holds is left out altogether.

A subject of another type, such as `service:billing`, is named. A resource of
type `user` is left out of a decision the same way, and a relation's own records
follow the same rule.

## No model means nothing is permitted

An organisation with no model denies everything, with an administrator reason
naming the command to fix it. If it allowed everything instead, an application
would act as if it were protected before any model existed.

## Conformance with Authorization API 1.0

Signari implements Authorization API 1.0, Final on 11 January 2026, as a PDP.
These are the requirements it meets, and how:

| Requirement | Section | In Signari |
|---|---|---|
| The information model | §5 | as specified, with `resource.id` required |
| Evaluation request and response | §6 | as specified |
| Top-level `subject`, `action` and `resource` inherited by each evaluation | §7.1.1 | merged field by field, so an entry setting only `resource.id` still inherits `resource.type` |
| The three semantic values, spelled exactly | §7.1.2.1 | pinned by a test |
| `execute_all` is the default | §7.1.2.1 | yes |
| `deny_on_first_deny` stops at an error as at a denial | §7.1.2.1 | yes, as [Batch](#batch) describes |
| Transitive search through groups | §8.1, RECOMMENDED | a group grant is expanded to the group's members |
| A response without the entire result set carries `next_token` | §8.2.2 | yes, as [Paging through search results](#paging-through-search-results) describes |
| Item shapes: `type` and `id`, or `name` for an action | §8.4–8.6 | as specified |
| `policy_decision_point` identical to the identifier the well-known URI was derived from | §9.2.3 | built from the configured issuer, never the `Host` header |
| Unknown fields ignored | §10.1.1 | yes |
| No ordering of JSON object members assumed | §10.1.1 | a duplicate member is refused, at any depth |
| A missing required attribute is a "Bad Request" | §10.1.1 | `400`, naming the attribute |
| Error status codes | §10.1.2 | as specified |
| `X-Request-ID` | §10.1.3 | echoed |

## Currency of the emerging standards, August 2026

This table compares the version of each standard that Signari implements with the
published text. One row is built on a JSON Web Token (JWT) with selective disclosure, a Selective Disclosure JWT
([SD-JWT](glossary.md#sd-jwt)). It is SD-JWT VC, SD-JWT-based Verifiable Digital
Credentials:

| | version we implement | published | verdict |
|---|---|---|---|
| AuthZEN Authorization API | 1.0 | **Final, 11 Jan 2026** | current |
| SD-JWT VC | draft-18 | draft-18, 3 Aug 2026 | current |
| Transaction Tokens | draft-11 | draft-11, 30 Jul 2026 (WG Last Call) | current |
| Attestation-Based Client Auth | draft-10 | draft-10, 6 Jul 2026 | current |
| FAPI 2.0 Security Profile | Final 22 Feb 2025 | unchanged, no errata | current |

All five are the current published text. The `internal/authzen` package names
the version it implements, so the package can be checked against that text.
