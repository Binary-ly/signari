# Admin API clients

## Introduction

A program that calls the [Admin API](admin-api.md) has to build each request, send
the configuration version back, and read each refusal. Signari has two client
libraries that do this for you, in Go and TypeScript.

Both are generated from the Admin API's OpenAPI document, a standard
machine-readable description of the API. The document is
[the Admin API's OpenAPI description](admin-openapi.json), `admin-openapi.json`,
drawn from the router itself. Each library has one method per operation the
engine registers, typed by the schemas the document carries.

A route added to the engine, or a field added to one, is in the document from
then on. A test fails until the clients are made again. The same document is
rendered as the [Admin API reference](admin-api-reference.md): every operation,
the scope it needs, and the fields it takes and answers.

> [!NOTE]
> Create [a token for your program](admin-tokens.md#making-a-token) before running
> the examples. Grant only the permissions that program needs.

## Where they are

Each library lives in the repository, and needs only this:

| | Where | Needs |
|---|---|---|
| Go | `sdk/go`, the module `signari.dev/sdk/go`, package `signariadmin` | Go 1.22, nothing outside the standard library |
| TypeScript | `sdk/typescript`, the package `@signari/admin` | `fetch`; Node 23.6 or later runs the source as it is |

Neither is published yet: `signari.dev` does not serve Go module paths, and the
TypeScript package is not on npm. So use them from a clone of the repository, here
one beside your own project:

```sh
# Go, from your module's directory
go mod edit -require=signari.dev/sdk/go@v0.0.0 -replace=signari.dev/sdk/go=../signari/sdk/go
# TypeScript, from your package's directory
npm install ../signari/sdk/typescript
```

Both are licensed under the Apache License 2.0, unlike the rest of Signari, so a
program that imports one takes on none of the Affero General Public License's
terms.

## Go

This reads a group, then changes its display name, held to the version it read.
If anything else wrote in between, the write is refused as a conflict:

```go
c := &signariadmin.Client{Endpoint: "https://admin.internal.example.com", Token: os.Getenv("SIGNARI_ADMIN_TOKEN")}

group, version, err := c.GetGroupsGroupID(ctx, groupID)
if err != nil {
	return err
}
_, _, err = c.PatchGroupsGroupID(ctx, groupID,
	signariadmin.PatchGroupsGroupIDRequest{DisplayName: signariadmin.Ptr("Platform")},
	signariadmin.IfMatch(version))
if signariadmin.IsConflict(err) {
	// Something else wrote since the read. Read again, and decide again.
}
```

## TypeScript

The same change in TypeScript reads the group, then sends its version with the
write:

```ts
import { SignariAdmin, SignariAdminError } from "@signari/admin"

const c = new SignariAdmin("https://admin.internal.example.com", process.env.SIGNARI_ADMIN_TOKEN!)
const { body: group, version } = await c.getGroupsGroupID(groupID)
try {
  await c.patchGroupsGroupID(groupID, { display_name: "Platform" }, { ifMatch: version })
} catch (e) {
  if (e instanceof SignariAdminError && e.isConflict) {
    // Something else wrote since the read.
  }
}
```

## What every method does

- **It is named for the operation.** `operationId` `patch_users_userID`
  becomes `PatchUsersUserID` in Go and `patchUsersUserID` in TypeScript. Path
  parameters come first and are escaped. The body follows, then the options.
- **It answers the configuration version.** The engine reports it as the
  `ETag`. Send it back with `IfMatch` / `ifMatch`. Then a write over a
  deployment that moved since is refused with `412`, instead of overwriting the
  other change. See [conditional writes](admin-api.md#conditional-writes).
- **A request's fields are all optional.** That lets one type serve a partial
  update. In Go each field is a pointer, set with `Ptr`. A field left nil is not
  sent, so a `PATCH` changes only what it names.
- **A refusal is an error carrying the engine's reason.** It holds the status,
  the `error` code, the `detail`, and on a `412` both versions.
- **It waits out the arrival limit.** The engine answers `429` with
  `Retry-After` before it authenticates a request, so nothing was done. The
  client waits as asked, up to thirty seconds a time, and sends the same request
  again, up to eight times.
- **List filters, `limit` and `cursor` go in the query option.** In Go that is
  `Query("email", "ada@example.com")`. In TypeScript, it is
  `{ query: { email: ... } }`.

## Making them again

Make the document first, then the clients and the reference:

```sh
cd engine
go test ./internal/adminapi -run ThePublishedOpenAPIDocumentIsCurrent -openapi-out ../docs/admin-openapi.json
go test ./internal/sdkgen -run TheClientsAreCurrent -sdk-out ..
```

`TestThePublishedOpenAPIDocumentIsCurrent` and `TestTheClientsAreCurrent` fail
whenever either is out of date. Each client has its own tests. They run against a
real Admin API when `SIGNARI_E2E_ENDPOINT`, `SIGNARI_E2E_TOKEN` and
`SIGNARI_E2E_ORG_ID` are set:

```sh
cd sdk/go && go test ./...
cd sdk/typescript && node --test test/client.test.ts
```
