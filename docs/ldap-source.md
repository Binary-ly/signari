# LDAP as a source: OpenLDAP, Active Directory, FreeIPA

## Introduction

Acme keeps its people in Active Directory, and does not want to enter them all
again in Signari. Signari can read that directory instead, and keep its own list
of people in step with it.

Signari connects to the directory with the Lightweight Directory Access
Protocol ([LDAP](glossary.md#ldap)). The directory supplies the records.
Signari updates the accounts in your organisation.

You add an LDAP source with `signari dir add -kind ldap`. It uses the same sync,
dry run and safety limits as every [directory sync](directory-sync.md).

> [!NOTE]
> To let applications check passwords against Signari over LDAP, see
> [LDAP](ldap.md).

## Add a source and test it

Save the directory reader's password in a private file on the machine
where you run Signari. Use mode `0400` or `0600`. The file holds one
nonempty line of at most 64 KiB, including any final newline. Signari
keeps spaces in the password and removes the final line ending.

These commands add an Active Directory source, check that Signari can read it,
and preview the changes:

```sh
signari dir add -org '<uuid>' -kind ldap -slug corp \
  -ldap-url ldaps://dc01.corp.example:636 \
  -ldap-bind-dn "cn=signari,ou=service,dc=corp,dc=example" \
  -ldap-password-file /etc/signari/corp-password \
  -ldap-base-dn "ou=people,dc=corp,dc=example" \
  -ldap-flavour ad \
  -ldap-ca /etc/signari/corp-ca.pem

signari dir test -slug corp            # connect, bind, read a few people
signari dir sync -slug corp            # preview, writes nothing
```

Each new source starts in preview mode. The first command below enables
writes for this source, including any scheduled runs. The second saves
the changes. On later runs, use the second command alone. Omitting
`-apply` always gives you a preview.

Check the preview. When the changes match what you expect, apply them:

```sh
signari dir set -slug corp -dry-run=false
signari dir sync -slug corp -apply
```

In this example, `-ldap-bind-dn` is the account Signari binds as when it reads,
and `-ldap-base-dn` is where it searches. A "bind" is LDAP's request that checks
a name and a password. A "DN", or distinguished name, is an entry's full name in
the directory. `-ldap-flavour ad` says the directory is Active Directory, and
`-ldap-ca` holds the certificate authority (CA) roots that verify the directory
server. Keep credentials out of the URL. Give the bind name and password
in their own options. Use only one of `-ldap-password-file` and
`-ldap-password`. The file keeps the password out of the process list.
Signari reads the file when you register the source and stores the
password encrypted. Editing the file later does not rotate the password.

Without `-ldap-bind-dn`, Signari binds anonymously, and reads only what the
directory shows to anyone. A bind DN with an empty password is refused. On most
servers that is an "unauthenticated bind": it succeeds, and leaves the connection
anonymous, with none of the access the account would have.

Through the Admin API, an LDAP source is registered only by a deployment-wide
token. The engine dials its URL from inside the deployment's network. So
choosing the URL is choosing where the engine connects, and that is not a
setting for one organisation's administrator. See [the Admin API](admin-api.md).

## Import a team from FreeIPA

Use a [FreeIPA system account](https://www.freeipa.org/page/HowTo/LDAP.html#system-accounts)
that can read the people and groups you need. Save its password as
described above. Copy the FreeIPA CA certificate to the Signari machine.

Start with the [commands above](#add-a-source-and-test-it). Keep the
organisation ID and source name the same in all three commands. For
FreeIPA, use these settings on `dir add`. Replace the example host,
domain and reader with your own.

| Option | Example value |
|---|---|
| `-ldap-url` | `ldaps://ipa.example.test` |
| `-ldap-bind-dn` | `uid=signari-sync,cn=sysaccounts,cn=etc,dc=example,dc=test` |
| `-ldap-password-file` | `/etc/signari/ipa-password` |
| `-ldap-base-dn` | `cn=users,cn=accounts,dc=example,dc=test` |
| `-ldap-flavour` | `freeipa` |
| `-ldap-ca` | `/etc/signari/ipa-ca.crt` |
| `-filter` | `'(&(objectClass=posixAccount)(uid=staff*))'` |

The example selects people whose `uid` starts with `staff`. Add
`-fetch-groups` to read their groups.

The [LDAP filter](https://www.rfc-editor.org/rfc/rfc4515) replaces the
default filter. Keep the object class in the expression. Include disabled
people so Signari can read `nsAccountLock`. A person excluded by the
filter counts as missing. The default missing-person rule leaves their
account active.

Check the number of people in the preview. To grant access through a
group, [map the group's full DN](directory-sync.md#groups) before you
enable writes. A person can then leave the group and stay in scope for
the next sync.

## Several servers, and asking one before trusting it

`-ldap-url` can name replicas, separated by spaces, tried in order:

```sh
signari dir add -org '<uuid>' -kind ldap -slug corp \
  -ldap-url "ldaps://dc01.corp.example:636 ldaps://dc02.corp.example:636" \
  ...
```

The next server is tried only when one cannot be reached, or its Transport Layer
Security ([TLS](glossary.md#tls)) fails. TLS is the encryption behind
`ldaps://`.

A server that answers and refuses the bind is not passed over. The password is
wrong for all of them, and trying each one in turn would lock the service
account on every replica. Each URL is held to the
[rule below](#no-insecureskipverify) on its own. So one plaintext entry in a list
is refused, however good the others are.

`signari dir test` (`POST .../directories/{slug}/test`) reads the directory as a
sync would, and changes nothing, in the directory or in Signari. It works on a
disabled source, so a source can be checked before it is turned on. It says
where it stopped:

| Step | Means |
|---|---|
| `connect` | No server could be reached, or TLS failed |
| `bind` | The directory answered and refused the credentials |
| `search` | The bind worked and the search failed or found nobody, so the base DN or the filter is wrong |
| `identity` | Check the directory flavour and the reader's access to identifiers and account status. |

The test checks up to five people, even if the directory sends more.
Run `dir sync` without `-apply` to preview the full directory. If the
directory reports a size limit during a sync, Signari stops without
saving a partial list.

## Reading more than a flavour names

A flavour says where a person's identifier, address and name are kept. An
attribute map says what else to read, and where those three are kept when the
convention is wrong for this directory:

```sh
signari dir set -slug corp \
  -attribute-map "employeeNumber=employee_number,department=department,userPrincipalName=email"
signari dir sync -slug corp            # shows how many values would change
```

The left of each pair is an LDAP attribute, matched in any case. The right is a
declared attribute, or `email` or `name`, which replace what the flavour reads
for those two.

An attribute has to be [declared](admin-api.md#attributes-of-people) first, through
the Admin API or a configuration file. Its declaration decides its type, and
whether it is sealed. `-attribute-map ""` clears the map, and
`PATCH .../directories/{slug}` takes the same thing as `attribute_map`. Only an
LDAP source has one: Google and Entra report what their APIs do.

A mapped attribute belongs to the directory. Each sync writes what the directory
says, so a value changed in Signari goes back at the next sync. A value the
directory no longer holds is cleared in Signari. There are limits on that:

- If no entry at all carries an attribute, nobody's is cleared and the report
  says so. A bind account that cannot read an attribute looks exactly like a
  company with no departments. This is the same rule a short list gets.
- A required attribute is never cleared.
- A value the attribute's type refuses, or one that is not text, is reported by
  person and attribute and left out. The rest of the sync goes on.
- A person who may act as others keeps their values, and the trail records
  `directory.privileged_skipped`. These values can feed claims, and
  administering the directory does not make anybody an administrator in Signari.
- A person with several values gets the first the directory server returns.

Values are never printed. The report and the audit record give counts and names.

## It reuses the Google/Entra reconciler on purpose

An LDAP source has the same plan, the same dry run, the same 20% deactivation
ceiling and the same refusals as Google and Entra. They are described in
[directory sync](directory-sync.md). A separate implementation would need its own
copy of those safety rules, and could miss one.

## Tracking people by an immutable identifier

A DN is not stable. Moving somebody between organisational units (OUs) rewrites
it, and so does a rename. Email is not stable either. Both are the obvious key.
Both make a rename look like a departure plus an arrival: one account
deactivated, one created, and the person locked out of everything they owned.

So each flavour tracks people by an identifier that does not change:

| Flavour | Identifier | Sign-in name | Name | Disabled |
|---|---|---|---|---|
| `openldap` | `entryUUID` | `uid` | `cn` | — |
| `ad` | `objectGUID` (hex) | `sAMAccountName` | `displayName` | `userAccountControl & 0x2` |
| `freeipa` | `ipaUniqueID` | `uid` | `displayName` | `nsAccountLock` |

An entry without its flavour's identifier is **refused**, never imported under
the DN. Importing under the DN would lock out everyone in an OU tree on the day
it is reorganised.

## Check an Active Directory source

Choose `-ldap-flavour ad` and set the base DN to include the places
where people may move. The default filter excludes computers. Signari
uses the [16-byte identifier](https://learn.microsoft.com/en-us/windows/desktop/ad/naming-properties)
to follow a person across a move or a rename.

Make sure the directory reader can read both `objectGUID` and
[`userAccountControl`](https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/useraccountcontrol-manipulate-account-properties)
for everyone in scope. If either value is missing or invalid, Signari
stops the sync. Fix the reader's permissions and preview again before
you enable writes.

For [mapped groups](directory-sync.md#groups), Signari also checks
membership through nested groups. If a membership refers to a person
missing from the initial search, or two entries have the same identifier,
retry the preview after directory changes have settled.

## An example with OpenLDAP

The [OpenLDAP test](../engine/cmd/signari/cli_openldap_test.go) uses a
private CA. It checks both `ldaps://` and `ldap://` with StartTLS.
The certificate for each replica must match the hostname or IP address
in its URL.

| | |
|---|---|
| three people, first sync | 3 creates |
| immediate re-sync | **proposes nothing**, no churn |
| rename + move to another OU (`uid`, `cn`, `mail`, DN all change) | **one update**, not a delete plus a create |
| server `sizelimit` smaller than the directory | **error**, not a short list |
| two of three people missing | reported by default. With deactivation enabled, **refused** at the default 20% limit |
| 501 people over StartTLS | the preview reads both pages and leaves local accounts unchanged |
| certificate issued by an untrusted CA | connection refused on both transports |

In the rename case, `uid=ada,ou=people` becomes
`uid=ada.new,ou=engineering,ou=people`, with a new address and a new
display name. Only `entryUUID` is unchanged, and that is enough:

```
update         ada.new@example.test: "ada@example.test" -> "ada.new@example.test"
```

## No `InsecureSkipVerify`

`InsecureSkipVerify` turns off the check of a server's certificate. There is
no flag for it, and none will be added. A directory sync carries every
employee's identity. Without the check, a machine in the middle could feed
Signari a directory of its own choosing. Signari refuses a plan in which everybody
left, but not one that adds new administrators.

Internal directories use internal CAs, so `-ldap-ca` takes the bundle. It is
parsed at `dir add`, not at first sync. So a wrong path is reported when you add
the source, not by a scheduled sync that fails later.

`ldap://` without StartTLS is refused at configuration:

```
refusing a plaintext bind to "ldap://dc01.corp.example": the bind password can
usually read the whole directory. Use ldaps:// or leave StartTLS on
```

## Paged, because unpaged searches truncate

Signari uses [paged results](https://www.rfc-editor.org/rfc/rfc2696.html)
to read large directories. A server can return some entries before it reports
a size limit. Treating those entries as the whole directory would make
everyone else look like they had left.

With the directory's `sizelimit` below the number of people in it, the sync
errors, instead of reporting that 13 of 15 people left the company.

The bind matters when you test this. `slapd`'s `rootdn` is exempt from
`sizelimit`. So a test that binds as that administrator account does not reach
the limit.
