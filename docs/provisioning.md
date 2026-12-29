# Provisioning to other services

## Introduction

When Acme hires Ada, she needs an account in the tools her team uses. When she
leaves, those accounts must stop working. Creating and removing accounts in other
systems as people join and leave is called "provisioning". A person may still need
[single sign-on](glossary.md#single-sign-on) to reach those accounts.

Signari writes accounts into three kinds of target: any System for Cross-domain
Identity Management ([SCIM](glossary.md#scim)) 2.0 server, Google Workspace, and
Microsoft Entra ID. SCIM is a standard for creating and removing accounts in
other applications. Every change is planned first, and nothing is
written until you approve the changes.

You register a Google Workspace or Entra target with `signari provision add`, or
through the [Admin API](admin-api.md).

> [!NOTE]
> To provision into a SCIM 2.0 server, see [SCIM provisioning](scim.md).

## How Signari compares accounts

Google Workspace and Entra targets are part of Signari, not an add-on. They use
the same "reconciliation" as SCIM, which compares what a target holds with what it
should hold. Each target implements one small interface.

## Registering

These commands register a Google Workspace target and a Microsoft Entra ID
target:

```sh
# Google Workspace
signari provision add -org '<uuid>' -slug workspace -kind-outpost google \
  -credentials ./service-account.json \
  -impersonate admin@acme.com -target-domain acme.com

# Microsoft Entra ID
signari provision add -org '<uuid>' -slug entra -kind-outpost entra \
  -credentials ./entra-credentials.json -target-domain acme.com
```

In this example, `-credentials` is the Google service account's JSON file or the
Entra client credentials. `-impersonate` names the administrator the service
account acts as, and `-target-domain` is the domain new accounts are created
under.

Credentials are sealed with the [root key](glossary.md#root-key). A service
account's JSON file gives access to a whole directory, so a read of the database
must not reveal one.

The Admin API registers these targets too, at
`POST /admin/organizations/{orgID}/scim-targets`. It takes `"kind": "google"` or
`"entra"`, and the file's contents as `credentials`. See
[the Admin API](admin-api.md).

## Which API Signari uses

The Google Workspace target uses Google's [Directory API](https://developers.google.com/workspace/admin/directory/reference/rest/v1/users/list).
The Entra target uses Microsoft Graph. Microsoft also offers a separate
[Entra SCIM API](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/entra-id-scim-api-reference).
You do not need to enable it for Signari's native Entra target.

## Preview changes

Run `signari scim sync -org '<uuid>' -slug workspace` to see what would
change at the Google target above. Replace `workspace` with `entra` for
the Microsoft target. A preview may read remote accounts and groups.
It leaves them unchanged. Look at the `deactivate` and `delete` counts
separately before you apply the changes.

By default, Signari suspends an account when the person loses access.
Use `-on-deactivate delete` only if you want to remove the account and
have checked how the service handles its data.

## The safety limit

Signari asks for confirmation when **at least five linked accounts** would
lose access and they represent **more than 25%** of the accounts it manages
at that target. Both conditions must hold.

| Accounts losing access | Share | Needs confirmation |
|---|---|---|
| 4 of 4 | 100% | No |
| 5 of 20 | 25% | No |
| 6 of 20 | 30% | Yes |

For suspensions, Signari counts linked accounts it previously intended to
keep active. It retries earlier suspensions without counting them as new
departures. For deletion, it counts all linked accounts, including suspended
ones. Unlinked accounts never count toward the limit.

If the limit stops a sync, check which groups the target includes.
An empty group could leave everyone outside the target's scope.
Correct the scope if necessary and run another preview. No accounts or
groups at that target change until the check passes or you confirm the run.

To confirm an intentional change, add `-apply -force` to the preview command
for **one organisation and one target**. Both `-org` and `-slug` are required.
Confirmation applies to the current run. It cannot turn off a target's
dry-run setting or override a failed account listing.

Through the [Admin API](admin-api.md), a preview reports
`confirmation_required` when the limit applies. An unconfirmed write
returns `409 bulk_removal_refused`. To confirm, send
`{"apply":true,"force":true}` to the same target's sync endpoint.

## Check who has access

Run these checks after a sync. Each command reads the accounts at one
service and checks the status of each linked account.

| Service | Command |
|---|---|
| Google Workspace | `signari scim verify -org '<uuid>' -slug workspace` |
| Microsoft Entra ID | `signari scim verify -org '<uuid>' -slug entra` |

Google reports suspended and archived accounts separately. Both count
as inactive. Microsoft Graph reports whether the account is enabled.
If a service omits a linked account's status, verification reports
`UNKNOWN` and exits with an error.

See [what each result means](scim.md#check-the-target-with-scim-verify)
and [how to restore group access](scim.md#when-someone-returns).

## Missing accounts

With [account recreation](scim.md#an-account-that-vanished-at-the-target) enabled,
Signari needs a complete list of remote accounts. It follows each service's
paging rules. A short page may have more results after it. If Signari
cannot finish the list, it reports a failure and skips recreation.
A person already linked to an account can still lose access when they leave.

## Passwords at creation

Both providers require a password when an account is created. A long random
password is generated and discarded without being recorded. Sign-in happens
through Signari, so no person needs that password. A fixed placeholder password
would be the same across a whole "tenant", the provider's word for an
organisation's whole directory.

## What the tests cover

The [target tests](../engine/internal/provision/paging_test.go) use simulated
Google and Microsoft services. The [verification tests](../engine/cmd/signari/cli_provision_verify_test.go)
check both services with test accounts and simulated replies. The [SCIM tests](../engine/internal/adminapi/scimrecreate_test.go)
use a test service and PostgreSQL. They cover short pages, failed reads,
dry runs, suspension and deletion. Testing with live Google Workspace
and Entra organisations remains open.
