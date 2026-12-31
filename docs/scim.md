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

A sync records the decision to suspend an account before sending the
request. A service can even accept the request and leave the account
active. Run `signari scim verify` after each sync to read the result
back from the service.

The command matches each linked account by the ID the service assigned.
A change of email address leaves that link intact. Verification checks
account status. Use a sync preview to check group membership.

| Result | What to do |
|---|---|
| `CRITICAL` | The account should be inactive but still has access. Suspend it at the service now. Check the sync result and the target's settings. |
| `UNKNOWN` | The service listed the linked account without its status. Check the account directly and make sure the integration can read its status. |
| `UNREACHABLE` | Signari could not read the complete list. Check the connection and credentials, then run verification again. |
| `warning` | Someone should have access but their account is missing or suspended. Check why before restoring access. |
| `info` | Check an unconfirmed link or an account outside Signari's control. It may belong to another service. Signari leaves it alone. |

The first three results give a nonzero exit status. You can use that
status to send an alert from a scheduled job. Check the sync command's
exit status too. A failed account change or unreadable group makes the
sync fail even if other changes succeeded.

## When someone returns

Suppose Ada leaves the team that gives her access to a chat application.
She still belongs to Engineering. The next sync suspends her chat account
and removes her from the Engineering group in that application. Her
Engineering membership in Signari stays intact.

If Ada rejoins the team, review her original account in the application.
A local administrator may have suspended it for another reason. Signari
keeps her out of the groups it manages there until the application
reports that the same account is active again.

Once you approve her return, enable the original account in the application.
Preview the sync, check which groups Ada will rejoin, then apply and verify.
A different account with the same email address cannot take over her link.
Even with `-recreate-missing`, a return after suspension needs the original
linked account.

## Details that are decisions

**Deactivation uses PATCH by default.** This changes only the account status.
If the target needs `no-patch`, Signari reads the account before sending
the full replacement with PUT.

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
Signari stops the read and skips recreation. If the service lost an account
that Signari intended to keep active, the person can get a new one.
A preview counts it as `recreated` and leaves the account unchanged.
[Returning after suspension](#when-someone-returns) needs a separate review.

A list that came back wrong looks exactly like everybody having been deleted. So
when at least five and over a quarter of the linked accounts that should
stay active are missing, nobody
is recreated. The sync reports it as a failure for an administrator to look at.

Somebody deactivated in Signari whose account has already gone needs nothing
done: the target's 404 ends the link, rather than failing on every sync.
