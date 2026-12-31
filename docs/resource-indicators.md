# Resource indicators

## Introduction

An access token says which API it is for, in its `aud` claim, its "audience". An
API, which the protocols call a "resource server", checks that claim before it
serves a request. By default, the audience is the application's own client ID.

An application can ask for a token meant for one API instead, by sending RFC
8707's `resource` parameter. Signari accepts a resource only when the
application's organisation has registered it. You register one with
`signari resource add`. For a client that needs API access without an
ID token, follow the [Model Context Protocol (MCP) example](mcp-authorization.md).

For Acme's wiki, the resource identifies the API the token should reach. The
[scope](glossary.md#scope) describes what the application wants to do there.

## Asking for a resource

An application can send `resource` at `/oauth2/authorize`, at `/oauth2/par`, at
`/oauth2/device_authorization`, or at the token endpoint with the
`client_credentials` grant. The values it sends become the token's `aud`, which is
what a resource server checks before it serves the request. With no `resource`,
the audience is the application's own client ID.

Because the audience is what makes a token acceptable to an API, an application
can only name a resource server **its organisation has registered**. Register the billing API
and check that it appears in the list:

```sh
signari resource add -org '<uuid>' -resource https://api.example.com -name "Billing API"
signari resource list -org '<uuid>'
```

To remove this registration, run:

```sh
signari resource remove -org '<uuid>' -resource https://api.example.com
```

With nothing registered, `signari resource list` says so. An application that
sends `resource` is then refused.

The Admin API has the same three: `GET`, `PUT` and `DELETE` on
`/admin/organizations/{orgID}/resource-servers` (see
[the Admin API](admin-api.md)).

A resource is an absolute `http` or `https` URI with no fragment. It is compared
byte for byte, exactly as a resource server compares the audience. Register it as
the API will check it: `https://api.example.com` and `https://api.example.com/`
are different audiences.

## Choose one API when exchanging a code

Suppose a person approved access to billing and shipping. To get an
access token for billing alone, send only the billing address as
`resource` when you exchange the code. When you refresh, you can request
shipping instead. A refresh token keeps the original list of approved
resources. Omitting `resource` asks for the full list.

If you did not ask for a resource during sign-in, you cannot add one
when you exchange the code or refresh. Start a new sign-in to ask for
another API. Signari checks that all originally approved resources are
still registered each time it issues a token.

## What is refused, and where

Signari refuses these requests in these places:

| | |
|---|---|
| A `resource` the organisation has not registered | `invalid_target`: redirected to the client from `/oauth2/authorize`, answered directly from `/oauth2/par` and `/oauth2/device_authorization` |
| A malformed one, or more than eight | `invalid_target`, at the same places |
| An API outside the original grant | `invalid_target` on code exchange or refresh. Correct the request and try again with the same code or refresh token. |
| A resource removed after a code or refresh token was issued for it | `invalid_target` at `/oauth2/token`: the check runs again as each token is minted, so removing a resource stops new tokens for it, refreshes included |

The registration is per organisation, not per application. The resource is the
API being protected, and the organisation decides which of its APIs Signari issues
tokens for. Any of its applications can then ask for one.

That is what lets a [dynamically registered](dynamic-registration.md)
application, such as a Model Context Protocol ([MCP](mcp-authorization.md))
client, ask for the MCP server it was pointed at. It can do so once an
administrator has registered that MCP server.

Token exchange keeps its own, narrower allow-list. The audiences an application
may exchange for are set per application with `signari client set-exchange`.
