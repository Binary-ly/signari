# Migrating from Okta

## Introduction

Okta's API supplies account details without passwords. Decide how people will
sign in before saving the account list. Try that route with a test account
before switching everyone over.

`signari import okta` reads the people from a file you save from Okta's API, and
creates them in one Signari organisation. Their password can be checked
with Okta at their first sign-in, or they can sign in through Okta while the move
lasts.

You run the import from the command line, after setting up a [migration
source](password-migration.md) or a provider.

## Save the people and import them

Request each page of `GET /api/v1/users` from Okta. Save the pages one after
another in `okta-users.json`. Set up a [migration source](password-migration.md)
so Okta can check each person's password at first sign-in.

The export contains private data. Keep it in a restricted folder on the Signari host.
[Load your settings](cli.md#before-you-run-a-command) and open that folder.
Replace `<uuid>` with the destination organisation ID from Signari.
Use `-dry-run` to preview the import without saving changes:

```sh
signari import okta -file okta-users.json -org '<uuid>' -dry-run
```

Check the destination and the accounts in the report. Resolve any unexpected
omissions before you continue. When you are ready to save the changes, run:

```sh
signari import okta -file okta-users.json -org '<uuid>'
```

The file holds Okta's `User` objects as `GET /api/v1/users` lists them: the pages
one after another, or one `User` to a line.

A dry run is the import itself, run in a transaction that is rolled back. Run it
again whenever you like. It duplicates nothing.

## No password comes across

Okta answers a password as a bare `{}`, which says that one exists and nothing
more. A person here with no password and no way to sign in is refused, not
created. So a person comes across in one of two ways:

- **Checked at their first sign-in.** Where the organisation has a [migration
  source](password-migration.md), everybody comes in "pending": waiting for their
  first sign-in. The first time each signs in here, the source checks the password
  they type against Okta. When Okta accepts it, a hash is kept here. Nobody has to
  choose a new password. The report says whether the source is enabled yet: test it
  with `signari migration-source test` before you enable it.
- **Okta itself, with `-via`.** Everybody is linked to the provider you registered
  for Okta (see [federated sign-in providers](social-login.md)), by their Okta
  `id`. They sign in through Okta while the move lasts. To stop, each sets a
  password here through account recovery, or registers a passkey from their
  account page.

With neither, everybody is skipped and named.

**Check one link before relying on them.** A link matches only if Okta sends the
person's `id` as the ID token's `sub`. Okta decides that, and it was not tested
here. Sign in once, as one imported person, through the provider.

A link that does not match finds nobody. Sign-in never matches an account by
address. So a wrong link refuses that person, and it never lets anyone into someone
else's account.

## What comes across

Each field of a `User` becomes this in Signari:

| In Okta | Here |
|---|---|
| `profile.login` | The username |
| `profile.email` | The address. The export does not confirm ownership, so Signari marks it unverified |
| `profile.firstName`, `lastName`, `displayName` | The names |
| `status` | `ACTIVE`, `PASSWORD_EXPIRED`, `RECOVERY`, `LOCKED_OUT`, `STAGED` and `PROVISIONED` people come across. `SUSPENDED` and `DEPROVISIONED` people are skipped and named, since importing them would turn on an account somebody turned off |

## What does not, and why

Some things cannot come across:

- **Passwords**, as above.
- **People who sign in against a directory or another provider there**. Their
  `credentials.provider` is Active Directory, [Lightweight Directory Access
  Protocol (LDAP)](glossary.md#ldap), a federation or a social provider. The
  report counts them by provider. Connect the directory here with
  `signari dir add`, or register the provider with `signari idp add`.
- **The subject.** An account here has an ID of its own, which is what
  applications are sent as `sub`. An application that keyed its accounts on the
  `id` Okta gave a person treats them as a new person, until it is told the new ID.
- **Other profile fields**, such as `mobilePhone`, `title` or a custom one. Each is
  counted in the report by name.
- **Groups, factors and applications.** `GET /api/v1/users` does not list them
  with a person.
