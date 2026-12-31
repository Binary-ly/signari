# Terraform provider for Signari

## Introduction

The Terraform provider lets you describe Signari resources in Terraform
and apply changes through the [Admin API](../docs/admin-api.md). Start with
[the available resources](#resources-and-data-sources) to see which settings
you can manage.

## Try the provider

You'll need Go, Terraform or OpenTofu, and a test organisation in Signari.
The [example](examples/getting-started/main.tf) registers an application,
creates a user and a group, then adds the user to the group. Pick an
organisation without an `engineering` group or an `ada@example.test` user.
The application ID `guide-web` must be available across the deployment.

Use a [dedicated token](../docs/admin-tokens.md) for the test organisation.
Give it `clients:write`, `groups:write` and `users:write`. Supply the token
through `SIGNARI_ADMIN_TOKEN` in your environment. Set
`SIGNARI_ADMIN_ENDPOINT` to the final HTTPS address of the Admin API and
`TF_VAR_org_id` to the organisation's ID. If you use a private certificate
authority, also set `SIGNARI_ADMIN_CA_FILE` to its PEM file.

## Build the provider

In a new shell, start in `terraform-provider-signari`. Use a private working
directory outside the repository. Saved plans and state can contain secrets.

```sh
umask 077
work=$(mktemp -d)
mkdir "$work/override"
go build -o "$work/override/terraform-provider-signari" .
cp examples/getting-started/main.tf "$work/main.tf"
cd "$work"
export TF_CLI_CONFIG_FILE="$work/dev.tfrc"
cat > "$TF_CLI_CONFIG_FILE" <<EOF
provider_installation {
  dev_overrides {
    "binary-ly/signari" = "$work/override"
  }
}
EOF
```

The override tells the CLI to use your local build. The development
override warning is expected. Skip `init` for this example. Your usual
provider settings still apply in other shells.

## Review the changes

The commands below use OpenTofu. If you use Terraform, replace `tofu`
with `terraform`. Use the same CLI for every step.

```sh
tofu validate
tofu plan -out=reviewed.plan
```

Look for four additions with no changes or deletions. Check the organisation
ID before continuing. Applying a saved plan starts the work immediately.

```sh
tofu apply reviewed.plan
tofu plan
```

The next plan should show no changes. If another administrator has edited
the configuration, review a fresh plan before applying again.

To remove the test resources, review the deletion plan first:

```sh
tofu plan -destroy -out=remove.plan
```

Check that only the four test resources appear. Then remove them:

```sh
tofu apply remove.plan
```

Close the test shell and delete the temporary directory, including the plans
and any state backups. Revoke the test token when you finish.

## Resources and data sources

| Resource | Changed in place | Replaced by a change of | Imported as |
|---|---|---|---|
| `signari_client` | `enabled`, `display_name`, `redirect_uris`, `localized_names` (its name by BCP 47 tag; left out, kept) | `client_id`, `org_id`, `public` | the client id |
| `signari_organization` | `status` (`active` or `suspended`) | `slug`, `display_name`, `instance_id` | the id |
| `signari_group` | `display_name`, `description` | `org_id`, `name` | the id |
| `signari_user` | `email`, `username`, the names, `locale`, `active`, `password` | `org_id` | the id |
| `signari_group_member` | nothing | `group_id`, `user_id` | `<group_id>/<user_id>` |
| `signari_group_member_group` | nothing: `member_group_id` is put inside `group_id`, so everybody in it is in that group and every group above | `group_id`, `member_group_id` | `<group_id>/<member_group_id>` |
| `signari_client_group_release` | `only_groups` (left out, every group) | `client_id` | the client id |
| `signari_scope` | `display_name`, `description`, `advertise` | `org_id`, `name` | `<org_id>/<name>` |
| `signari_proxy_host` | `enabled` | `org_id`, `host` (in lower case) | `<org_id>/<host>` |
| `signari_relation` | `expires_at` | `org_id`, `subject`, `relation`, `object` | `<org_id>\|<subject>\|<relation>\|<object>` |
| `signari_organization_configuration` | `document`, `prune` | `org_id` | the organisation id |
| `signari_admin_token` | nothing | every attribute | the id (its `secret` is then empty) |

A `signari_admin_token` is minted for another automation and can be no wider
than the provider's own token, as the API refuses any wider. Its `secret` is in
state from the apply that minted it, because the server keeps only a hash. A
destroy revokes it, and one revoked outside Terraform is dropped at the next
refresh so the plan after it mints another.

A `signari_group_member_group` needs the provider's token to reach every group: the
engine refuses a nesting to a token narrowed to named groups, since the members it adds
to the groups above are people that token never names, and asks `privileged-users:write`
when a group above may impersonate. A loop is refused by the engine, whichever writer
made the rest of it.

`signari_organization_configuration` applies an organisation's configuration
file, as `signari apply` does (see [config-as-code.md](../docs/config-as-code.md)).
It declares everything the file format does, each part checked by its own
writer's rules: attributes, claim mappers, identity providers, SAML providers,
the access policy, the sign-in flow and the rest.

```hcl
resource "signari_organization_configuration" "acme" {
  org_id   = var.org_id
  document = file("${path.module}/signari.yaml")
}
```

- **The plan shows the engine's plan.** `changes` is the dry run of the planned
  document, one line per change, so `terraform plan` lists what will be
  created, updated and deleted, and which of those are destructive.
- **The apply checks the plan by default.** `planned_at` records the version
  you reviewed. Signari checks `If-Match` before it makes the change.
  If someone else edits the configuration, run a new plan and review it.
- **Drift is put back.** A refresh runs the dry run of the document in state.
  Anything the deployment holds differently is `drift`, and drift plans an
  apply that restores the document.
- **Secrets are minted, not chosen.** A token or secret the apply generated is
  in `minted`, keyed `<kind>/<name>`, because the server shows it once. A
  document that names a secret by reference is refused, because the server
  cannot read the operator's environment. Set those parts with their own
  commands.
- **A destroy deletes nothing it declared.** It forgets the document and warns.
  A destroy that pruned the organisation empty would be the most destructive
  thing a provider could do by accident. To remove what it declared, apply a
  smaller document with `prune = true` first.

Data sources: `signari_organization` (by `id` or `slug`), `signari_group` (by
`id`, or `org_id` and `name`) and `signari_user` (by `id`, or `email`, with
`org_id` when the address is held in several organisations).

- **An organisation is never deleted by Terraform.** Deleting one erases every
  person in it, and the Admin API does not offer it. A destroy refuses and
  names `signari instance org-delete`, which does it with the database in
  front of you. Run `terraform state rm` after it. Managing organisations needs
  a token scoped to no organisation.
- **A user's password is write-only.** It is sent when the person is made and
  whenever the configuration changes it, and never read back. Left out, the
  person signs in through recovery. An update sends only the fields that
  changed. Sending the address back unchanged used to clear its verified mark,
  and an engine from before that fix still does.
- **`may_impersonate` on a group is read-only.** It is set only with
  `signari group impersonation`, so that no token can grant itself the power.
  Joining such a group needs a token holding `privileged-users:write`.
- **A membership has no read of its own.** The group's members are paged to
  find it. One removed outside Terraform is dropped from state, and the next
  plan adds it back.

## When someone edits a resource after you plan

By default, the provider records the configuration version when it reads
a resource. When it updates or deletes that resource, it sends the version
in the `If-Match` header. Signari checks the version in the same transaction
as the write. This also protects an admin token when you revoke it.

A new object usually has no earlier read. Its creation can proceed without
a version. This includes the first write to a resource that can create or
replace an entry, so import existing entries before you manage them.
A configuration file always has a preview, even on its first apply.

If you see `412 Precondition Failed`, Signari refused that write. Earlier
writes in the same Terraform run may have succeeded. Run `terraform plan`
again and review the changes before you apply.

If the provider reports a missing version, check that your proxy passes
through a single strong `ETag` header such as `"42"`. Refresh the resource
with a new plan. Do this after upgrading if your saved state has no
`config_version` for an admin token. If a list changes version between
pages, the provider stops the read. Wait for other edits to finish and
plan again.

### Many writes in one apply

The version belongs to the whole deployment. Suppose you plan two edits at
version 42. Your first edit advances the version to 43. The provider can
send the second edit with version 43 because it made the first change.
If someone else changed the deployment in between, Signari refuses the
second edit. The provider never retries a conflict with a newer version
it cannot account for.

### Waiting out the arrival limit

The Admin API turns away requests beyond its arrival limit with `429` and
`Retry-After`, before it authenticates them, so nothing was done. The provider
waits as long as the server asks, up to thirty seconds a time, and sends the
same request again, up to eight times. An apply of a few dozen objects used to
fail on a request the server had never read.

### Turning it off

```hcl
provider "signari" {
  conditional_writes = false
}
```

Defaults to `true`; a safety property that has to be opted into is one most
deployments never get. Turning it off gives ordinary last-write-wins behaviour,
and exists for a server too old to honour the header.

## `config_version`

A computed attribute, on every resource, recording the version each read
observed. It is deliberately **not** tracked for drift: it moves whenever any
configuration in the deployment changes, so treating a change in it as a change
to *this* resource would produce a permanent diff on every plan. It is state
that exists to be sent back on the next write, not a property of the object.

## What an apply changes in place, and what replaces the client

`enabled`, `display_name` and `redirect_uris` change in place, in one
conditional request. A change to `client_id`, `org_id` or `public`
**replaces** the client, and the plan says so: the client is deleted and
created again, with a new secret, and every token issued under the old one
stops working.

Reordering `redirect_uris` leaves the registration alone. If someone changes
a redirect address outside Terraform, the next refresh shows the difference.
Review the address before applying the plan.

## Destroying a client

`terraform destroy` deletes the client, conditional on the version the last
read observed, like any other write. Every code, token, refresh family and
consent issued under it goes with it. The audit trail keeps the record that
it existed and what was done with it, because audit events carry the client id
without a foreign key.

## Configuration

| Provider argument | Environment variable | Notes |
|---|---|---|
| `endpoint` | `SIGNARI_ADMIN_ENDPOINT` | Final HTTPS base URL of the Admin API. |
| — | `SIGNARI_ADMIN_CA_FILE` | PEM file of trusted issuers for this connection. Omit to use system trust. |
| — | `SIGNARI_ADMIN_CLIENT_CERT`, `SIGNARI_ADMIN_CLIENT_KEY` | Client certificate and key for mutual TLS. Set both together. |
| `token` | `SIGNARI_ADMIN_TOKEN` | From `signari admin-token create`. |
| `conditional_writes` | — | Defaults to `true`. |

When you set a CA file, only the issuers in that file are trusted for this
connection. The certificate must match the endpoint's hostname. The provider
refuses redirects. Local tests can use HTTP on loopback when no certificate
settings are present.

The token needs the read and write scopes of what the configuration manages:
`clients:read` and `clients:write` for clients, `groups:read` and
`groups:write` for groups and memberships, `users:read` and `users:write` for
users, and `config:read` and `organizations:write`, on a token scoped to no
organisation, for organisations:

```sh
signari admin-token create -name terraform \
  -scopes clients:read,clients:write,groups:read,groups:write,users:read,users:write
```

## Tests

Run the unit tests in the provider directory:

```sh
go test ./...
```

Unit tests run against an in-process fake and need nothing else.

CI runs the [configuration guide](../docs/config-as-code.md#planning-and-applying)
and exercises the provider against a temporary Signari instance over HTTPS.
[OpenTofu runs the example](../interop/provider-cli.py) with the local
provider binary. It checks saved plans, conflicts, token revocation and
cleanup. Separate tests exercise the Go framework and HTTP client.

To run the same client and provider tests locally, use a disposable test
organisation and application. Set `SIGNARI_E2E_ENDPOINT` to the HTTPS Admin
API address, `SIGNARI_E2E_ORG_ID` to the organisation ID and
`SIGNARI_E2E_CLIENT_ID` to the application ID. Supply `SIGNARI_E2E_TOKEN`
through your environment. See [the CI setup](../interop/config-clients.sh)
for the scopes. The tests change records and skip when the required settings
are missing.

```sh
go test -p 1 -count=1 -run '^TestE2E' ./internal/signari ./internal/provider
```
