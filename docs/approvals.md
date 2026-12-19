# A second person for the highest-value changes

## Introduction

Some changes through the Admin API cannot be taken back, or hand over everything
at once. A single stolen or mistaken credential should not be enough to make
them.

An organisation can have those changes wait until somebody else approves them.
This meets requirement V2.3.5 of the Application Security Verification Standard
([ASVS](security-review-asvs.md)) 5.0.0, on approval by more than one person for
high-value flows. You turn it on in the organisation's settings, with `approvals_required`.

For example, one administrator can request a change and a second can review it.
Check [which changes can wait](#which-changes-can-wait) before relying on
approval.

## Which changes can wait

Two kinds of change can wait for a second person:

| Kind | The change |
|---|---|
| `subject_erasure` | `POST /admin/subjects/{id}/erase`: a person erased, their key destroyed. It cannot be undone |
| `owner_grant` | `POST /admin/organizations/{id}/role-bindings` with `"role": "org-owner"`: every other permission at once |

To make both kinds wait, name them in the organisation's settings:

```sh
signari api PATCH '/admin/organizations/<org>/settings' -data '{"approvals_required": ["subject_erasure", "owner_grant"]}'
```

## What happens

Such a request answers `202` with an `approval_id`, and nothing changes yet. It
waits a day.

You can list what is waiting, and approve or reject a request as somebody else:

```sh
signari api GET  '/admin/organizations/<org>/approvals'            # what is waiting
```

To approve a request, use its ID from the list:

```sh
signari api POST '/admin/approvals/<id>/approve'                    # as somebody else
```

To reject a request, use the same ID in this command instead:

```sh
signari api POST '/admin/approvals/<id>/reject'                     # or turn it down
```

The approver makes the change, as themselves. Approving replays the request
through the API as the approver. Their token, scopes and organisation apply, and
so do the checks on privileged people, as if they had sent it. The change's own
audit record names the approver, and `admin.approval_granted` names who asked.

So an approval can never reach further than its approver could alone. An approver
without the scope gets the change's own refusal, and the request stays waiting
for somebody who has it.

The one who asked cannot approve it. A person signed in to the console counts as
one asker, whichever role binding they hold. Each token counts as one asker too, so
somebody who holds two tokens counts as two askers. Give each person their own credential.

Turning a request down takes the scope the change needs. Otherwise a token with no
right to erase anybody could stop every erasure. The one who asked can always
withdraw it.

Relaxing the rule waits too. A request that takes a kind out of
`approvals_required` answers `202`, and waits for a second person. The rest of
the request waits with it. Otherwise one token could turn the rule off and
then act alone. Adding a kind takes effect at once.

A request's body is kept only while it waits (an erasure's is the person's ID).
It is cleared when the request is decided or expires. Decided requests stay
listed for thirty days.

## What it does not cover

The `signari` command on the host works on the database directly, where an
administrator can already do anything, so the rule is not applied there.
Organisation deletion is one of those commands, and already takes two steps.

## An example

Here, an organisation has erasure wait and three tokens, and each request is made
with `signari api`:

| | Answer |
|---|---|
| The asker erases a person | `202`, an approval id; the person still active |
| The asker approves it | `403 approval_by_requester` |
| A `config:read` token approves it | its replay refused `insufficient_scope`; still pending |
| A second `subjects:erase` token approves it | `200 approved`; the person gone |
| Taking `subject_erasure` away, even with the break-glass token | `202`, waiting |

The trail reads `admin.approval_requested`, `admin.approval_failed`,
`admin.subject_erased` (by the approver) and `admin.approval_granted`.
