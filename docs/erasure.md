# Erasing a person

## Introduction

A person can ask for their data to be erased, or an organisation can decide to
remove someone permanently. [Deactivating](glossary.md#deactivate) them stops them
signing in, but keeps their account and everything Signari holds about them.

Erasing goes further. Signari destroys the key the person's data is encrypted
with, and removes their account, in one transaction. It cannot be undone.

You erase a person with `signari erase subject`, or through the Admin API. A
person can also erase their own account, unless the organisation has closed
that.

> [!NOTE]
> If the person needs a copy of their records, arrange [the export](data-export.md)
> before erasing the account.

## Erase a person

> [!WARNING]
> Check the person's ID, email address and organisation in the console
> before running this command. It does not pause for a second confirmation.
> Copies already exported and backups made earlier can still contain
> personal data.

This command erases one person, and ends their account in the same transaction:

```sh
signari erase subject -subject-id '<uuid>' -confirm '<uuid>' -deactivate
```

In this example, `<uuid>` is the person's subject ID, the identifier their
account and their encryption key are kept under. You give it twice, to
`-subject-id` and to `-confirm`. `-deactivate` ends an account that is still
active, as part of the erasure.

Signari erases a person in two parts, in one transaction.

First, it destroys the key their data is encrypted with. Everything sealed with
it becomes permanently unreadable in the database, and in every backup taken
after the erasure. Destroying the key this way is called a "shred".

A backup taken before the erasure is different. It still holds the person's key,
wrapped under the root key, and the root key opens it. It also holds their
account, in the clear. The erasure reaches that backup only when the backup is
deleted, so keep backups no longer than your promises about erasure allow.

Second, it removes their account. They are signed out everywhere, and each
application they used is told. Then the account, and every row keyed by it, is
deleted. The address, the username and the names are in the account in the
clear, and a key shred does not reach them.

Notices still waiting to be sent to the person are deleted too. One about a
changed address carries the old address, and there is no account left to send it
to.

A person can also erase their own account at `/account/delete`, through the
organisation's [unenrolment flow](flows.md). It is the same erasure, from a
recent sign-in, confirmed by typing their address. It is audited as
`account.deleted`, with one last message to the address. An organisation closes
it with `stages: [deny]`.

No one can undo an erasure, including the people who make Signari. An erased
subject can never hold a key again: `LoadOrCreateSubjectKey` refuses to mint a
replacement. Minting one would make new data readable under the same subject
identifier, and undo the erasure.

## The confirmation

Repeat the same subject ID in `-subject-id` and `-confirm`. If either is
missing or the IDs differ, Signari refuses the request. Matching IDs
only tell Signari which record you chose. Check the person first.

## Why an active account is refused

Without `-deactivate`, Signari refuses to erase an active account. If you
already deactivated it, you can omit that flag. With `-deactivate`, Signari
ends the sessions and deletes the account in the same transaction. It
queues [Back-Channel Logout](glossary.md#back-channel-logout) notices
for applications that support them.

## A person who never enrolled a second factor

A person can have an encryption key even if they never set up a second
factor. For example, Signari also uses that key for personal attributes.
If the account never needed a key, Signari still removes the account and
creates a `core.subject_keys` row marked as erased.

That row is the same evidence a shred leaves, and it makes the engine refuse ever
to mint them a key. Only an identifier with neither a key nor an account is
refused, as unknown.

The command line changes the database directly. If your organisation
requires [a second person to approve erasure](approvals.md), use the
Admin API to send the request through that approval process.

## What survives, and why

The `core.subject_keys` row stays, with `erased_at` set and `wrapped_dek` NULL. A
database constraint enforces that pairing, so a half-erasure cannot commit.

The account does not survive. A test erases a person, and then searches every
text column of every table in `core` for their address, username and names. It
fails on any it finds.

The row that stays is the evidence the erasure happened, and when. A deleted row
would leave nothing to show an auditor.

The audit chain also survives. A shred destroys the subject's key and rewrites no
audit row. Audit rows name people by subject ID only, never by address. So there
is nothing personal in them for a shred to remove, and no link it breaks.

The chain hashes the plaintext `detail`. There is no ciphertext column. Anything
personal written into `detail` would therefore survive a shred, which is why
nothing personal is written there.

A test follows a person through the Admin API from creation, through a change of
name and address and deactivation, to erasure. It fails if any of their
identifiers is left in the trail.

## Erasing a subject with no account

This is supported, and it is the reason erasure is keyed on the subject rather
than on the account. A subject key outlives the account it was made for. If the
account is gone and the key is not, the ciphertext it protects is still
readable, and should still be destroyed.

## Over the Admin API

Send an erasure request through the Admin API with a token that holds the
[`subjects:erase` scope](admin-tokens.md#scopes):

```
POST /admin/subjects/{subjectID}/erase
Authorization: Bearer <token with subjects:erase>
Content-Type: application/json

{"confirm_subject_id": "<the same uuid>", "deactivate": true}
```

If approval is required, the API returns HTTP 202 and an `approval_id`.
The request leaves the account unchanged while it waits for approval.

The body must repeat the identifier in the path. A request replayed
against a different path erases nothing.

`subjects:erase` is its own scope. It is not folded into `users:write`, because a
token that may rename a person should not thereby be able to destroy one
irreversibly. Most tokens that need the first do not need the second.
