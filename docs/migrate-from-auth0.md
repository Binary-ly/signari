# Migrating from Auth0

## Introduction

An Auth0 export contains account details without passwords. Before you import
people, decide how they will sign in on their first visit. Try that route with
a test account before switching everyone over.

`signari import auth0` reads Auth0's JSON export of the people in it, and creates
each person in one Signari organisation. Their password can be checked with Auth0 at
their first sign-in, or they can be linked to a provider they already sign in
through.

You run the import from the command line, after setting up a [migration
source](password-migration.md) or a provider.

## Export and import the people

In the Auth0 dashboard, use `Import/Export Users` to export the accounts
as JSON. You can also call `POST /jobs/users-exports` with `"format": "json"`.
Save the result as `tenant.json` and set up a [migration source](password-migration.md).

The export contains private data. Keep it in a restricted folder on the Signari host.
[Load your settings](cli.md#before-you-run-a-command) and open that folder.
Replace `<uuid>` with the destination organisation ID from Signari.
Use `-dry-run` to preview the import without saving changes:

```sh
signari import auth0 -file tenant.json -org '<uuid>' -dry-run
```

Check the destination and the accounts in the report. Resolve any unexpected
omissions before you continue. When you are ready to save the changes, run:

```sh
signari import auth0 -file tenant.json -org '<uuid>'
```

A dry run is the import itself, run in a transaction that is rolled back. So its
report is what the import would do.

Run it again after registering a provider or declaring an attribute. It duplicates
nothing.

## No password comes across

Auth0's bulk export holds no password. Its hashes come only through a support
request, as a file encrypted with Pretty Good Privacy (PGP), whose layout Auth0 does
not document. So this import does not read one.

That decides how people arrive. A person here with no password and no way to sign
in is refused, not created. So a person comes across in one of these ways:

- **Checked at their first sign-in.** Where the organisation has a [migration
  source](password-migration.md), everybody comes in "pending": waiting for their
  first sign-in. The first time each signs in here, the source checks the password
  they type against Auth0. When Auth0 accepts it, a hash is kept here. Nobody has
  to choose a new password. The report says whether the source is enabled yet:
  test it with `signari migration-source test` before you enable it.
- **An identity the export names.** A person in Auth0 can be linked to a social or
  enterprise connection. Where a provider is registered here under the slug the
  connection's name makes, the person is linked to it by their identifier there.
  The slug is lower case, with other characters as hyphens: `Google Workspace`
  becomes `google-workspace`.
- **Auth0 itself, with `-via`.** Every person who is not blocked is linked to the
  provider you registered for Auth0, by their Auth0 `user_id`. They sign in
  through Auth0 while the move lasts. To stop, each sets a password here through
  account recovery, or registers a passkey from their account page.

Anyone with none of these is skipped and named.

**Check one link before relying on them.** A link matches only if Auth0 sends the
person's `user_id` as the ID token's `sub`. Auth0 decides that, and it was not
tested here. Sign in once, as one imported person, through the provider.

A link that does not match finds nobody. Sign-in never matches an account by
address. So a wrong link refuses that person, and it never lets anyone into someone
else's account.

## What comes across

Each part of the export becomes this in Signari:

| In Auth0 | Here |
|---|---|
| People | Their address and whether it was verified, username, given and family name, and `name` as the display name. Blocked people are skipped and named |
| Identities | Links, as above |
| `user_metadata` | Each text value, where the organisation declares an attribute of that name. Needs `SIGNARI_ROOT_KEY` |

## What does not, and why

Some things cannot come across:

- **Passwords**, as above.
- **`app_metadata`.** It decided what a person could do there. Nothing is granted
  here by having had it: grant groups instead. The report counts the people who had
  any.
- **Second factors.** The export holds no secret of a person's. They enrol again.
- **The subject.** An account here has an ID of its own, a universally unique
  identifier (UUID), which is what applications are sent as `sub`. An application
  that keyed its accounts on the identifier Auth0 gave a person treats them as a
  new account until it is told the new one. The report says how many people this
  applies to.
- **Other fields.** A nickname, picture or phone number, and any `user_metadata`
  value that is not text. Each is counted in the report.
- **The CSV export.** A comma-separated values (CSV) file cannot hold the
  identities that link a person, or metadata as objects, so it is refused. Export
  as JSON.
