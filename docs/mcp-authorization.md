# Connect an MCP client to Signari

## Introduction

The Model Context Protocol (MCP) lets an application such as an AI
assistant call tools. The application is the **client**. The service
offering the tools is the **MCP server**. Signari signs the person in
and gives the client an access token for that server.

In this example, Tools desktop needs permission to list the available
tools. It asks for `tools.read`. It can do this without asking for the
person's profile or an ID token.

## Registering an MCP server

Use a test organisation. The example assumes you have Signari at
`https://localhost:8443`, an MCP server at `https://127.0.0.1:8779/mcp`
and a client listening for the sign-in result at
`https://127.0.0.1:8780/callback`. Each needs a certificate the client
and browser trust. Replace these addresses with your own when you set up
a different application.

Save [mcp-guide.yaml](../interop/mcp-guide.yaml) in your working
directory. This [configuration](config-as-code.md) registers Tools
desktop as a public client. It gives the client `tools.read` and
`offline_access`. The second permission lets the client refresh the token
without asking the person to sign in again.

Run these commands in order. Replace `<uuid>` with your organisation ID.

| Step | Command |
|---|---|
| Register the client | `signari apply -org '<uuid>' -f mcp-guide.yaml` |
| Allow code exchange and refresh | `signari client set-grants -client-id tools-desktop -grant-types authorization_code,refresh_token` |
| Register the MCP server | `signari resource add -org '<uuid>' -resource https://127.0.0.1:8779/mcp -name Tools -scopes tools.read` |
| Find its metadata address | `signari resource list -org '<uuid>' -o json` |

Copy the `metadata_url` for Tools. The `-scopes` flag tells clients which
permissions the MCP server offers. It gives no application access by
itself. Signari checks the client's permissions separately.

## How a client finds Signari

When the client has no token, the MCP server can point it to the
metadata in an HTTP 401 response. Use the full address you copied in
place of `<metadata_url>`.

`WWW-Authenticate: Bearer resource_metadata="<metadata_url>", scope="tools.read"`

1. The client reads the [resource metadata](https://www.rfc-editor.org/rfc/rfc9728.html).
   It checks that `resource` identifies the MCP server it wants to reach.
   The `authorization_servers` list points it to Signari.
2. The client reads Signari's [discovery document](glossary.md#discovery-document). It
   remembers the issuer, creates a random `state` and starts the
   authorization code flow with Proof Key for Code Exchange ([PKCE](glossary.md#pkce)) using `S256`.
   It sends the MCP address as `resource` and requests
   `tools.read offline_access` with `prompt=consent`.
3. The person signs in and approves the permissions. The client checks
   the returned `state` and issuer (`iss`) before exchanging the code.
   It sends the same `resource` and its PKCE verifier to the token endpoint.
4. Signari returns an access token for the MCP server and a refresh token.
   There is no ID token because the client did not request `openid`.
   The client sends only the access token to the MCP server.

The MCP server must check the access token's signature, issuer, expiry,
[audience](resource-indicators.md) and scope before it returns the tool
list. It must not forward that token to other services. When the client
refreshes, it should save the replacement refresh token.

## If it does not work

| Result | What to check |
|---|---|
| `invalid_scope` | Check that the client has `tools.read`. An API request without `openid` needs a resource and an application scope. |
| `invalid_target` | Use the exact address you registered, including the path and any trailing slash. Use the same address when exchanging the code or refreshing. |
| Signari asks for a new sign-in | Check whether the client stored the replacement refresh token. |

This example uses a client registered in advance. The
[MCP authorization specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
also describes [clients identified by a URL](client-metadata-documents.md)
and the older [dynamic registration](dynamic-registration.md) option.
Neither needs to be enabled for this example.
