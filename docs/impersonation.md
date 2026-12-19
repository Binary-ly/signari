# Support access

## Introduction

Sometimes an administrator needs to see exactly what a person sees, such as when
Ada reports that the wiki shows her the wrong page. "Support access", also called
"impersonation", lets an administrator act as Ada for a short time, **visibly**.

Signari puts the administrator's identity in every token made during support
access, so each application can tell who acted. Its rules are enforced by
refusing requests, not by logging them, and each episode is recorded against both
people.

An administrator starts support access from their own signed-in session. They
can do so only if they are in a group that holds the capability, and by default
no group does.

> [!NOTE]
> Before granting support access, decide who may use it and how you will review [the
> audit trail](glossary.md#audit-trail).

## Starting and stopping

These two requests start support access as a person, with the reason for it, and
stop it again:

```
POST /admin/impersonate        user=<uuid>  reason=<why>
POST /admin/impersonate/stop
```

In this example, `<uuid>` is the ID of the person to act as. The administrator
doing the acting is taken from the session that sends the request, never from
the request itself.

## Every token names the administrator

Suppose support access were marked only for applications given a claim mapper
for it. An application that was never given one would see a token
indistinguishable from Ada's own. Its audit trail would then record **Ada** as
having acted, and she could not prove otherwise.

So a session started here carries the administrator's identity in **every token
minted from it**, as the `act` claim, whatever each application is configured
with:

```json
{ "sub": "387ba966-…", "act": { "sub": "551049cd-…" } }
```

In this example, `sub` is the person being acted as, and `act` names the
administrator acting for them.

`act` is on the access token as well as the ID token, regardless of scope, so an
API that receives a call made during support access can tell. An application can
refuse the request, label the record, or write its own log entry naming the
administrator, without having to trust Signari's log.

An ordinary sign-in by the same administrator carries no `act`.

## The rules

Each rule below is enforced by refusing. One of them mentions row-level security
([RLS](glossary.md#rls)), the database rule that keeps organisations apart.

| | |
|---|---|
| **Nobody may, by default** | A capability on a group (`may_impersonate`), granted to nobody. Had it arrived switched on for a group called "admins", an upgrade alone would have raised its members' privileges |
| **Granting it takes database credentials** | `signari group impersonation -org <uuid> -group <name> -grant`. It is **not** in the Admin API: a `groups:write` token is issued for day-to-day administration, and if one could confer impersonation, every such token could be used to act as any person. The API reports which groups hold it and refuses to set it, on create and on patch alike. Joining or leaving such a group through the API, and writes on its members, need `privileged-users:write` as well ([groups in the Admin API](admin-api.md#groups)) |
| **Never another administrator** | Nobody who may impersonate can be impersonated. Acting as another administrator gives the actor that administrator's reach too, and the episode would be recorded as a support visit when it was a takeover |
| **A reason is required** | And stored, so the organisation can answer "why was this account accessed" |
| **Never yourself** | Impersonating yourself would turn your own action into one that cannot be attributed |
| **Never across organisations** | RLS does *not* catch this: the engine is exempt by design, and this runs as the engine |
| **Never chained** | An impersonated session cannot start another, or the actor recorded is the person being impersonated |
| **It ends by itself** | 30 minutes, enforced by the janitor. Support access left open would be a live administrative session under another person's name |
| **It changes no way in** | An impersonated session cannot add, replace, move or remove a factor, register or delete a passkey, link or unlink an external account, or regenerate recovery codes. It is refused with 403 on every one of those routes. Support access is for seeing what the person sees, and a credential the administrator enrolled would outlast the episode |

## Session handling

The `acr` and `amr` claims describe how the **administrator** authenticated. The
`acr` is the Authentication Context Class Reference ([ACR](glossary.md#acr)), and
`amr` lists the methods used.

Copying the subject's would claim a factor that was not used. A step-up
requirement, which asks for a stronger sign-in, would then be satisfied by an
authentication that never took place.

The cookie is bounded by the **episode**, not the ordinary session lifetime. An
eight-hour cookie would outlast the thirty minutes that support access is
authorised for.

The administrator signs in again as themselves rather than being restored.
Restoring automatically would mean keeping an administrative session alive
throughout, dormant in a browser an attacker might reach.

## Audit

`impersonation.started` is recorded against **both** people, so an investigation
can start from either name, and the person can find out what happened to their
own account.

`impersonation.refused` is recorded too, so attempts that fail the capability
check can be reviewed.
