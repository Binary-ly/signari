# SCIM provisioning

## Introduction

When Acme hires Ada, her account in the chat application should exist before
she first signs in. More importantly, when she leaves, it should stop existing.

Signari pushes people into downstream applications over the System for
Cross-domain Identity Management ([SCIM](glossary.md#scim)). Each application it
pushes to is a "target". Signari compares what a target holds with what it
should hold, and fixes the difference.

You register a target with `signari scim add`, or through the
[Admin API](admin-api.md).
Here Signari sends changes to another application. If a directory sends changes to
Signari, see [Receiving accounts](scim-source.md).

> [!NOTE]
> For the native Google Workspace and Microsoft Entra ID targets, see [Provisioning to other services](provisioning.md).

## Register a target and sync it

Register the target and preview which accounts would change:

```sh
signari scim add -org '<uuid>' -slug slack \
  -base-url https://api.slack.com/scim/v2 -token '<bearer>'

signari scim sync -org '<uuid>' -slug slack
```

Check the planned changes, especially any accounts due to lose access.
If at least five linked accounts and more than 25% would lose access,
review [the safety limit](provisioning.md#the-safety-limit) before confirming.
Apply the changes to this target and check the result:

```sh
signari scim sync -org '<uuid>' -slug slack -apply
signari scim verify -org '<uuid>' -slug slack
```

In this example, `-base-url` is the target application's SCIM base URL, and
`-token` is the bearer token the target issued.

The Admin API registers targets, changes their settings, provisions groups and
syncs the same way, under `/admin/organizations/{orgID}/scim-targets`. It runs
the same pass as the command. See [the Admin API](admin-api.md).

## Why deprovisioning matters most

When provisioning fails, somebody cannot get into Slack, and says so within the
hour.

**When deprovisioning fails, nobody reports it.** The person it affects has left,
and the administrator who deactivated them saw a success message. The account
stays live until an audit finds it.

The rest of this page is designed around that difference.

## Reconciliation, not a queue

An event queue (person deactivated → enqueue a deprovision) can lose a
deprovision with no error.

An event can be dropped during a restart, exhausted after its last retry, or
enqueued while the target was misconfigured. Each leaves a live account for
someone who has left. Nothing tries again, because the event is gone.

`signari scim sync` reconciles from **desired state** instead: what each target
should hold. Whatever went wrong last time, the next pass sees the same
disagreement and fixes it.

## Check the target with `scim verify`

Signari's own tables record what was *intended*. A row saying
`should_be_active = false` means an administrator pressed deactivate and the
request did not return an error. It does not mean the account is gone.

Between those two sit:

- a target that answered `200` and ignored the patch;
- a change that failed after its last retry;
- an account recreated by a local administrator at the target;
- an integration disabled months ago that nobody re-enabled.

Each leaves a live account, and **none is visible from Signari's own tables**.

So verify asks the target. Here it runs against a target that accepts the
deactivation and does nothing:

```
sync:   slackish: did create 0, deactivate 1, delete 0, failed 0
verify: slackish: 1 user(s) retain access they should not have
          [CRITICAL] alice   was deactivated here and is STILL ACTIVE at the target
                     -> Deactivate them at the target now, then find out why the
                        change did not arrive.
exit status 1
```

It exits non-zero, so it can gate a deploy, or run from cron and be noticed.

Findings are ranked by severity:

| severity | meaning |
|---|---|
| **CRITICAL** | deactivated here, still active there: someone has access they should not |
| warning | should have access and does not; or deactivated at the target but active here |
| info | linked but never confirmed; or an account at the target Signari did not create |

A clean run says so, so that a real finding stands out.

Unrecognised remote accounts are reported as **info and left alone**. A target
can hold service accounts and people who predate the integration. Deleting what
Signari does not recognise could remove a production service account.

`"I could not check"` and `"everything is fine"` are never the same answer: an
unreachable target is reported as `UNREACHABLE` and exits non-zero.

## Details that are decisions

**Deactivation uses PATCH, never PUT.** A PUT replaces the whole resource. So it
erases every attribute the target holds that Signari did not send: group
memberships, profile fields, anything a local administrator set. Deactivating
someone must not also erase their record.

**Deprovisioning is by the id the target assigned**, recorded at creation.
Deleting by username or email could remove the wrong account after somebody
changes their address, and leave the right one active.

**A 409 on create is distinguished from a failure.** It means the account already
exists. So its id is looked up and recorded, rather than retried.

**Permanent failures are not retried.** A 400 from a target that rejects an
attribute will not start working on the fifth try. Retrying hides the real
problem behind a growing backlog. Only 429 and 5xx are retryable.

**Deleting an account that is already gone succeeds.** An account that is
already gone is in the desired state. Treating it as a failure would retry
without end.

**`-on-deactivate`** is `deactivate` (reversible, keeps history), `delete`, or
`nothing`. The default is `deactivate`.

**Dry run** makes every sync of the target a preview, `-apply` or not: it reports
what would be sent, sends nothing and changes nothing here, so you can see what a
new integration will do to a production target before it does it.

**`SIGNARI_SCIM_CA_BUNDLE`** adds a certificate authority (CA) for these
requests. Internal targets often sit behind a private CA, and this lets them be
reached without turning verification off. It *adds* to the
system pool, so trusting an internal CA does not stop public targets from
verifying.

## Groups at Entra and Google

A group is provisioned to an Entra or Google target exactly as to a SCIM one. It
is created when you ask, and every sync follows its members. It is only ever a
group this deployment made, never one matched by name.

Both need more than provisioning people does:

| Target | Needs | Created as |
|---|---|---|
| Entra | `Group.ReadWrite.All` on the application registration | A security group, not mail-enabled. Its description names it as managed here |
| Google | The `admin.directory.group` scope on the service account's delegation, asked for only by group calls, so account provisioning keeps working where it is not granted | `<name>@<domain>`, the group's name made fit for an address |

A group whose name has nothing an address can hold, such as one written wholly
in another script, is refused rather than sent. Group members are added one
request at a time, so a first sync of a large group takes one request for each
person.

This has been run against fakes of both APIs, and not against a real Google or
Entra organisation.

## A target that issues its own tokens

Some targets take OAuth 2.0 [client credentials](glossary.md#client-credentials)
instead of a long-lived bearer token. Such a target is registered with where to
ask, and `-token` is then the client secret:

```sh
signari scim add -org '<uuid>' -slug billing \
  -base-url https://billing.example.com/scim/v2 \
  -oauth-token-url https://billing.example.com/oauth/token \
  -oauth-client-id signari -oauth-scope scim.write -token '<client secret>'
```

The token URL is held to what the base URL is: `https`, and refused if it points
inside this network, because the secret goes there. The secret is sealed at rest
like a bearer token, and never read back.

It is sent by HTTP Basic, which RFC 6749 requires every token endpoint to
accept. A token endpoint that refuses Basic, and takes the id and secret only in
the form, gets `-oauth-client-auth client_secret_post`. Through the Admin API or
a configuration file, that is `oauth_client_auth`.

The secret then goes in the form and nothing goes in a header, since a client
uses one way to authenticate a request. The RFC calls the form NOT RECOMMENDED,
so use it only where Basic is refused.

A token is asked for when a pass first needs one, and kept in memory for that
pass. It is replaced 30 seconds before it expires, and asked for once more if
the target answers 401 anyway. Changing the grant through a configuration file
needs the secret in the same file, for the reason a new base URL does.

## A target that asks a person to agree

Some targets issue tokens only to somebody who has signed in there and agreed,
and not to a client alone. That is OAuth's "authorization code grant". Register
one with where to send that person, from the same client:

```sh
signari scim add -org '<uuid>' -slug billing \
  -base-url https://billing.example.com/scim/v2 \
  -oauth-token-url https://billing.example.com/oauth/token \
  -oauth-authorize-url https://billing.example.com/oauth/authorize \
  -oauth-client-id signari -oauth-scope 'scim.write offline_access' -token '<client secret>'

signari scim authorize -org '<uuid>' -slug billing
```

`scim authorize` prints an address to open in a browser. Sign in there as
somebody who may administer the target, and agree. The target sends the browser
back to a loopback port the command opens for that one request.

The command then redeems the code with a Proof Key for Code Exchange
([PKCE](glossary.md#pkce)) verifier that never left it. It keeps the refresh
token, sealed under the [root key](glossary.md#root-key).

A target that allows only fixed addresses is given one with `-redirect`. A
loopback address with its port is listened on. Anything else is the address to
copy from the browser back into the terminal, whatever the page there shows. The
authorization waits ten minutes.

Each sync asks for an access token with the refresh token, and keeps the one it
is given back. An authorization server that rotates refresh tokens treats a
spent one coming back as stolen, and ends the grant. So two syncs of one target
at once take turns: the second waits for the first's new token, rather than
spending the old one.

A response carrying a new refresh token that is lost on the way leaves the spent
one kept. The target refuses it with `invalid_grant`, the sync says so, and the
target is authorized again. The same happens when somebody revokes the grant at
the target, or it expires unused.

A target that answers the sign-in with no refresh token is refused there, rather
than working for an hour. Ask for the scope it gives one for, often
`offline_access`. A new grant or base URL forgets the authorization, since it
was given for the old one, and a configuration file's plan
(`oauth_authorize_url`) says so. The Admin API does the same in two steps, for a
console that sends the browser itself. See [the Admin API](admin-api.md).

This has been run against another deployment of Signari as the target's
authorization server. That deployment rotates refresh tokens, and ends a grant
whose spent token comes back. It sat behind a SCIM API that checked every token
there. It has not been run against a commercial target.

## A target that does not quite speak SCIM

`-compatibility`, or `compatibility` through the Admin API or a configuration
file, names what a target needs that the protocol does not say it should.

The settings are named for what they do, rather than which product needs them.
That changes with the product's version, and a target can need several. A
target that answers PATCH with a 405 is `no-patch`, whatever it is.

| | What changes |
|---|---|
| `no-patch` | A change reads the resource and puts it back whole, changed only where it had to be: `active`, or exactly the members that moved. An attribute this engine knows nothing about, and a member added at the target by hand, go back as they came. Somebody else's change between the read and the write is lost, which no PUT can avoid. |
| `no-filter` | Finding an account after a 409 walks the target's list instead of asking `userName eq`, about a page per hundred accounts. |
| `typed-members` | A group member carries `"type": "user"`. |

## An account that vanished at the target

By default, `sync` leaves it alone. Verify reports it as a warning (*"should have
access and the remote account does not exist"*). Somebody may have deleted the
account at the target on purpose, so Signari does not re-create it unless you
ask.

To ask, set `-recreate-missing` on `scim add` or `provision add`. Through
the Admin API or a configuration file, that is `recreate_missing`.

Each sync then lists the target. If a page is incomplete or repeats an account,
Signari stops the read and skips recreation. Somebody active in Signari whose linked account
is not on the list gets a new one. A preview counts that as `recreated`, without
sending anything.

A list that came back wrong looks exactly like everybody having been deleted. So
when five or more accounts and over a quarter of those linked are missing, nobody
is recreated. The sync reports it as a failure for an administrator to look at.

Somebody deactivated in Signari whose account has already gone needs nothing
done: the target's 404 ends the link, rather than failing on every sync.
