# Directory sync: Google Workspace, Microsoft Entra ID and LDAP

## Introduction

Acme already keeps its people in a company directory, such as Google Workspace,
Microsoft Entra ID or Active Directory. Entering them all again in Signari would
be slow, and the two lists would soon disagree.

A "directory sync" reads people from that directory and makes Signari match it.
It creates the people who joined, updates the people who changed, and
deactivates the people who left. A mistake here can deactivate everybody at
once, so a new source changes nothing until you have read what it would do.

You add a source with `signari dir add`, or through the
[Admin API](admin-api.md). A source can be Google Workspace, Entra, or a
Lightweight Directory Access Protocol ([LDAP](glossary.md#ldap)) directory.
Before scheduling a sync, check [how accounts
match](#matching-is-on-the-remote-id-never-on-email) and [what happens when
records disappear](#guard-against-mass-deactivation).

> [!NOTE]
> To read OpenLDAP, Active Directory or FreeIPA, see
> [LDAP as a source](ldap-source.md).

## Add a source and sync it

Choose one source. For Google Workspace, name the Google administrator the
service account acts as with `-impersonate`:

```sh
signari dir add -org '<uuid>' -kind google -slug workspace \
  -file service-account.json -domain example.com -impersonate admin@example.com
```

For Microsoft Entra ID, give the settings file and a short name for this source:

```sh
signari dir add -org '<uuid>' -kind entra -slug tenant -file entra.json
```

For Active Directory or FreeIPA, follow [LDAP as a source](ldap-source.md).

Use the source name you chose above in both commands. For example, preview
what would change for `workspace` without saving anything:

```sh
signari dir sync -org '<uuid>' -slug workspace
```

A new source stays in preview mode even if you pass `-apply`. Read the plan
first. If you already set a [schedule](#on-a-schedule), check when it will
run. Turning off preview mode also allows scheduled changes.

Check which accounts would change. When you are ready to save the changes, run:

```sh
signari dir set -org '<uuid>' -slug workspace -dry-run=false
signari dir sync -org '<uuid>' -slug workspace -apply
```

You only need the first command once per source. A manual sync without
`-apply` still shows a preview. To pause writes again, set `-dry-run=true`.

The Admin API registers, tunes, maps and syncs sources the same way, under
`/admin/organizations/{orgID}/directories`. It runs the same sync as the
command. See [the Admin API](admin-api.md).

## Guard against mass deactivation

A filter can match fewer people than intended. A paginated fetch can stop early,
or an API can return an empty page during an outage. Each of those looks the same
as "everybody left the company", and a sync that trusts it deactivates them all.

So the defaults are cautious:

| | |
|---|---|
| `dry_run` | **true**: the source can only preview changes |
| `on_missing` | **report**: lists missing people and keeps their accounts active |
| `max_deactivate_percent` | **20**: above this the whole sync is refused |

You can keep the missing-person rule and the ceiling when you enable writes.
If a directory explicitly marks someone as suspended, Signari can deactivate
that account even in `report` mode. This setting covers missing records only.

### Refused, not truncated

A plan that would deactivate more than the ceiling is refused **entirely**. It is
not applied in part, and not trimmed to the first N. A number that large means
the input is probably wrong, so none of it is applied.

This is the message a refused sync prints:

```
this sync would deactivate 50 of 50 active users, over the 20% ceiling.
Nothing has been applied. A cliff like this is almost always a bad fetch -- a
filter matching too little, a truncated page, an upstream outage -- rather than
that many people leaving at once.
```

The ceiling is enforced in `Apply` as well as in the caller. `Apply` is the
function that makes the changes, so a future caller cannot skip the check.

At 20%, removing 20 out of 100 is allowed. Removing 20 out of 99 exceeds
the limit. Signari checks account deactivations and group removals
separately. If either exceeds its limit, the sync saves no account,
attribute or membership changes. Setting the ceiling to zero prevents
any removal. Reactivating an account does not count toward the limit.

## Matching is on the remote id, never on email

Suppose Ada changes her surname, and her email address with it. Matching on
email reads that as a departure plus an arrival: one account deactivated, one
created, and the person locked out of everything they owned.

`core.directory_links` is keyed on the upstream's immutable ID. A remote record
without one is skipped, rather than matched by address.

Each link also keeps the display name the directory last sent, and the next sync
compares against it. So a second sync of an unchanged directory proposes nothing.

A new remote record whose address matches an existing local account adopts it,
which links the record to that account instead of creating another. The
exception is a person who may act as other people through
[impersonation](impersonation.md). Such a person is never adopted, and a linked
person who later came to administer is never re-addressed by the directory.

Each skip is recorded as `directory.privileged_skipped`, and the rest of the run
carries on. Deactivation is never skipped, because a departed administrator must
stop getting in.

Somebody a paged fetch returns twice is one person, and the later entry is the
one kept. Two different entries with one address are two people claiming one
account. A source links a person once, so the run stops, names the address and
changes nothing. Fix it upstream and sync again.

Signari fetches the directory before it starts writing. It then saves
accounts, mapped attributes and group memberships in one transaction.
If a write fails, Signari rolls back all three. Use `signari dir list`
to see the error and the time of the last successful sync.

## A failed page is an error

The Google and Entra adapters both treat a failure part-way through pagination
as an **error**, never as a shorter list. The reconciler cannot tell "these are
all the people" from "these are the ones read before something broke". So the
fetch must not return a partial list.

- **Google** paginates with `nextPageToken`. A service account also needs
  domain-wide delegation and an administrator to impersonate. That is checked up
  front, because Google's 403 does not say what is missing.
- **Entra** paginates with an absolute `@odata.nextLink` carrying an opaque skip
  token, followed *as given*. Rebuilding the query from parts loses the token,
  and reads page one again in a loop.

Both cap pagination at 500 pages rather than looping without bound.

Google's scope is `admin.directory.user.readonly`. A sync only reads the
directory, so it is not given write access to Workspace.

## On a schedule

A source can sync itself, so that somebody who left stops signing in without a
cron job:

```sh
signari dir set -slug corp -sync-interval 3600    # hourly; 300 to 604800 seconds, 0 stops it
```

`signari serve` looks every minute for what is due, and runs `dir sync -apply`
with every rule that has. The first run is one interval after the setting is
made, so setting it applies nothing at once.

A plan past the ceiling is refused. A scheduled run has no terminal, so the
refusal goes on the source as its last error. `dir list` and the Admin API
show it there. It also goes into the audit trail as `directory.scheduled_sync`.

A failed sync waits for its next turn, rather than being asked again every
minute. A disabled source, one in dry run, and any in a suspended organisation
are left alone. So a schedule is safe to set before a source is trusted.

When Signari runs on several nodes, one node takes each source. A sync that runs
past thirty minutes loses its turn.

## What a sync does in each case

A sync handles each of these cases as shown:

| | |
|---|---|
| create, then re-sync unchanged | second run proposes nothing |
| a person missing from the source directory | reported by default. With `-on-missing deactivate`, Signari deactivates the account and ends its sessions if the plan stays within the limit |
| a person still present | untouched |
| all 50 linked accounts missing, with deactivation enabled | **refused** at the default 20% limit |
| two leavers out of fifty, with deactivation enabled | allowed at the default limit |
| a rename | one update, not a delete plus a create |
| suspended or archived upstream | deactivated here |
| a page failing mid-fetch | error, and no partial list returned |
| `mail` empty in Entra | falls back to `userPrincipalName` |

## Groups

A sync reconciles group membership only when the source fetches groups, and only
for groups an administrator mapped. These commands turn on fetching groups, and
map a remote group to a [group](groups.md) in Signari:

```sh
signari dir set -org '<uuid>' -slug corp -fetch-groups
signari dir group-map -org '<uuid>' -slug corp \
  -remote-group 'cn=engineering,ou=groups,dc=example,dc=com' -group engineering
```

Each kind of source names a group its own way. An LDAP group is named by its
distinguished name (DN), its full name in the directory:

| Source | What a group is called | Nesting | Needs |
|---|---|---|---|
| LDAP | its DN, from `memberOf` or `-group-attribute` | Active Directory: resolved for each mapped group with the in-chain matching rule; elsewhere, direct only | read access to the attribute |
| Entra | its object id | transitive (`transitiveMemberOf`) | `GroupMember.Read.All` |
| Google | its address | direct only | `admin.directory.group.readonly` delegated |

The names are chosen so that a mapping cannot be claimed from upstream. A display
name is not unique, and anybody able to create a group could give one the name
of a mapped group. An ID, an address or a DN cannot be reused that way.

A source that does not fetch groups changes no membership. That is different
from a source saying somebody is in no groups. Removals are bounded by the same
ceiling as deactivations.

The preview checks memberships for people already linked to the source.
When you apply the plan, Signari checks again after linking new people
and before saving the changes.

Fetching is off by default, because it needs more of the upstream than reading
people does.

## Compatibility

The **LDAP** source works with OpenLDAP, over Transport Layer Security
([TLS](glossary.md#tls)) with a private certificate authority (CA). That includes
a rename across organisational units and a server-side size limit. See
[LDAP as a source](ldap-source.md).

The Google and Entra adapters follow the documented response shapes. Pagination,
error handling, credential exchange and the reconciler work against those shapes.
**Whether real Google and real Microsoft match them is not yet known.** Run a dry
run first, and read it.
