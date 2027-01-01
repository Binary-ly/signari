# Exporting a person's data

## Introduction

Someone who wants a copy of their data can download it from their account
page. An administrator can also provide a copy.

Signari creates a JSON document for one person. It includes the person's
account, sign-in history and profile. It leaves out passwords, recovery
codes and other sign-in secrets.

> [!NOTE]
> If the person also wants to [erase their account](erasure.md), make the
> copy first. Erasure cannot remove a file you already downloaded.

## Who can export it

| Who | How |
|---|---|
| The account holder | Open `/account/export` from the account page and confirm the download. Signari requires a recent sign-in and refuses impersonated sessions. It sends a notice when the download starts. |
| An administrator in the console | Choose **Export their data** on the person's row and confirm. This requires `subjects:export`. The filename uses the person's ID. |
| An administrator with database access | Use [the command line](#save-a-copy-from-the-command-line) with the deployment's root key. |
| An application | Call `GET /admin/subjects/{subjectID}/export` with a [token](admin-tokens.md) that has `subjects:export`. A token limited to named attributes cannot export a whole account. |

Before sending the data, Signari records `account.exported` for account
holders or `admin.subject_exported` for administrators. The event includes
the number of rows. It omits the contents of the download.

## Save a copy from the command line

Check the account and organisation first. Replace `<uuid>` with the person's
subject ID. Choose a private directory and a new file name for each export.
Signari needs its configured root key to read personal attributes.

`signari export subject -subject-id '<uuid>' -out person.json`

Signari creates `person.json` with owner-only permissions. If the name
already exists, it refuses the export and leaves the file untouched.
Without `-out`, the command sends the JSON to standard output. Avoid
sending personal data to a shared terminal or log.

## What is in it

This example shows a few fields for a fictional account. A real export
includes more tables and columns.

The document looks like this, and each part is described below it:

```json
{
  "format": "signari-subject-export/1",
  "subject_id": "9c70a4e2-0734-4003-b85c-be3c6ec53fa6",
  "exported_at": "2026-10-22T09:14:00Z",
  "tables": {
    "users": [{"id": "9c70a4e2-0734-4003-b85c-be3c6ec53fa6", "email": "ada@example.test"}],
    "password_credentials": [{"user_id": "9c70a4e2-0734-4003-b85c-be3c6ec53fa6"}],
    "sessions": []
  },
  "attributes": [],
  "withheld": {"password_credentials": ["hash"]}
}
```

`tables` groups the person's records by table. It includes sign-in
methods, sessions, applications, consents, group memberships, permissions
and audit events about this account. An empty list means Signari checked
the table and found no matching rows.

`attributes` lists profile values. Signari uses the person's key to read
encrypted attributes. A value marked `readable: false` could not be read.

## What is withheld, and why

A credential appears as being there, never as its value. These are left out:

- the hash of a password, of a session cookie, or of a recovery or one-time code;
- a sealed secret for an authenticator application;
- the wrapped key itself.

`withheld` names each column left out of each table.

That a password is set, when it was changed and that two recovery codes remain
are all still there. What is not there is anything that could be used to sign in
as them. Nor is anything that could attack their password offline, from wherever
the file ends up.

The rule is by type rather than by list. Every binary column is withheld except
public key material: a passkey's credential ID, public key and authenticator
model, and the account's WebAuthn `userHandle`.

A text column that holds a credential, such as a password hash, is withheld by
name. A test fails when a column whose name sounds like a credential is neither
withheld nor explained.

## Rows about the person, not by them

Some rows name a person as the one who acted:

- the invitations they sent;
- the memberships and permissions they granted;
- the sessions of someone they impersonated;
- the audit entries for what they did to other accounts.

Those rows belong to the people they are about, and an invitation carries the
invitee's address. A person's export does not include them. A person's own
entries in the trail, the ones about their account, are included.

## How every table is found

A test holds the list of places the export looks to the database schema. It
derives every place a person's rows can be kept:

- every foreign key to the accounts table;
- every table whose rows are deleted along with one of those;
- every column named for a person that has no foreign key at all.

A new table that keeps a person's rows fails the build. It passes once the export
takes the rows from it, or says the column names the one who acted.
