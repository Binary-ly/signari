# Admin API clients

## Introduction

You can manage Signari from Go or TypeScript with the [Admin API](admin-api.md).
Both libraries have a method for each operation in the [Admin API reference](admin-api-reference.md).
The examples below change a group's display name to `Platform`. Choose one language and use a test group.

## Where they are

Both libraries use the Apache License 2.0. They are available in the repository.
Start in an empty project directory beside your local copy of `signari`.

| Language | Directory | Requirement |
|---|---|---|
| Go | `sdk/go` | Go 1.22 or later |
| TypeScript | `sdk/typescript` | Node.js 24 or later for this example |

Set three environment variables for your program. Keep the token out of your source files.

| Variable | Value |
|---|---|
| `SIGNARI_ADMIN_URL` | Your private Admin API address, such as `https://admin.internal.example.com`, without `/admin` |
| `GROUP_TOKEN` | [A token for your program](admin-tokens.md#making-a-token) with `groups:read` and `groups:write` for the test organisation |
| `GROUP_ID` | The ID of an ordinary test group from [the group list](admin-api.md#groups) |

Both examples read the group's current configuration version before writing.
If another administrator changes the configuration, Signari refuses the update.
Read the group again and check the changes before trying again.

## Go

In your project directory, create a module and point it at the local library:

```sh
go mod init example.com/group-editor
go mod edit -require=signari.dev/sdk/go@v0.0.0 -replace=signari.dev/sdk/go=../signari/sdk/go
```

Save this program as `rename.go` and run `go run rename.go`:

```go
package main

import (
	"context"
	"fmt"
	"log"
	"os"

	"signari.dev/sdk/go/signariadmin"
)

func main() {
	c := &signariadmin.Client{
		Endpoint: os.Getenv("SIGNARI_ADMIN_URL"),
		Token:    os.Getenv("GROUP_TOKEN"),
	}
	id := os.Getenv("GROUP_ID")
	if c.Endpoint == "" || c.Token == "" || id == "" {
		log.Fatal("Set SIGNARI_ADMIN_URL, GROUP_TOKEN and GROUP_ID.")
	}

	ctx := context.Background()
	_, version, err := c.GetGroupsGroupID(ctx, id)
	if err != nil {
		log.Fatal(err)
	}
	_, _, err = c.PatchGroupsGroupID(ctx, id,
		signariadmin.PatchGroupsGroupIDRequest{DisplayName: signariadmin.Ptr("Platform")},
		signariadmin.IfMatch(version))
	if signariadmin.IsConflict(err) {
		log.Fatal("The configuration changed. Read the group again before editing.")
	}
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Renamed the group to Platform.")
}
```

## TypeScript

Create a project and link the library from the neighbouring checkout.
The link lets Node.js read the TypeScript source outside `node_modules`:

```sh
npm init -y
npm install --install-links=false ../signari/sdk/typescript
```

Save this program as `rename.mts` and run `node rename.mts`:

```ts
import { SignariAdmin, SignariAdminError } from "@signari/admin"

const { SIGNARI_ADMIN_URL, GROUP_TOKEN, GROUP_ID } = process.env
if (!SIGNARI_ADMIN_URL || !GROUP_TOKEN || !GROUP_ID) {
  throw new Error("Set SIGNARI_ADMIN_URL, GROUP_TOKEN and GROUP_ID.")
}

const c = new SignariAdmin(SIGNARI_ADMIN_URL, GROUP_TOKEN)
const { version } = await c.getGroupsGroupID(GROUP_ID)
try {
  await c.patchGroupsGroupID(GROUP_ID, { display_name: "Platform" }, { ifMatch: version })
  console.log("Renamed the group to Platform.")
} catch (error) {
  if (error instanceof SignariAdminError && error.isConflict) {
    throw new Error("The configuration changed. Read the group again before editing.")
  }
  throw error
}
```

On success, either program prints `Renamed the group to Platform.`
If you get a permission error, check the token's scopes and organisation.

## What every method does

- **Names** follow the operation in [the OpenAPI description](admin-openapi.json).
  For example, `patch_users_userID` becomes `PatchUsersUserID` in Go and
  `patchUsersUserID` in TypeScript. Pass the path parameters first, followed by
  the body and any options.
- **Versions** come from Signari's `ETag` header. The clients return zero
  when they cannot read a single strong version. TypeScript also returns zero
  if the number exceeds `Number.MAX_SAFE_INTEGER`. Passing zero to `IfMatch`
  or `ifMatch` stops the write locally. Omitting the option allows an
  [unconditional write](admin-api.md#conditional-writes).
- **Partial updates** send only the fields you set. In Go, use `Ptr` to set a
  field. A field left nil stays out of the request.
- **Errors** from the API include the status, error code and detail. A version
  conflict returns status `412` and both versions.
- **Retries** follow a `429` response when Signari asks the client to slow down.
  Each library waits up to 30 seconds per retry and tries up to eight more times.
- **List filters** go in the query option. For example, use
  `Query("email", "ada@example.com")` in Go or
  `{ query: { email: "ada@example.com" } }` in TypeScript.

## Making them again

Signari generates the clients and reference from the Admin API's OpenAPI
description. To regenerate them, use a test database and run these commands
from the repository root:

```sh
go -C engine test ./internal/adminapi -run ThePublishedOpenAPIDocumentIsCurrent -openapi-out "$PWD/docs/admin-openapi.json"
go -C engine test ./internal/sdkgen -run TheClientsAreCurrent -sdk-out "$PWD"
```

Run the client tests from the same directory. To include the tests that
create, rename and delete a temporary group, set `SIGNARI_E2E_ENDPOINT`,
`SIGNARI_E2E_TOKEN` and `SIGNARI_E2E_ORG_ID` for a test deployment:

```sh
go -C sdk/go test -count=1 ./...
node --test sdk/typescript/test/client.test.ts
```
