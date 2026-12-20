# Compare identity providers

## Introduction

Compare Signari, Keycloak, authentik, ZITADEL and Ory Hydra side by side.
Select a linked answer to see the test, code or documentation for that release.
The table covers the self-hosted releases below. A separate service or plugin may add other features.

| Feature | Signari v0.5.1 | Keycloak 26.8.3 | authentik 2026.11.1 | ZITADEL v4.22.1 | Ory Hydra v26.2.0 |
| --- | --- | --- | --- | --- | --- |
| Local accounts | [Built in](https://github.com/Binary-ly/signari/blob/3f9131bb118dee53b8b81614b010e679c7c4206b/engine/internal/httpapi/enrolflow_test.go#L188-L202) | [Built in](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/docs/documentation/server_admin/topics/users/proc-creating-user.adoc#L6-L19) | [Built in](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/website/docs/users-sources/user/user_basic_operations.mdx#L6-L27) | [Built in](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/README.md#L142-L145) | [External](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/README.md#L69-L75) |
| Passkeys | [Built in](https://github.com/Binary-ly/signari/blob/3f9131bb118dee53b8b81614b010e679c7c4206b/engine/internal/httpapi/passkeye2e_test.go#L145-L198) | [Built in](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/docs/documentation/server_admin/topics/authentication/passkeys.adoc#L3-L10) | [Built in](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/website/docs/add-secure-apps/flows-stages/stages/authenticator_webauthn/index.mdx#L2-L9) | [Built in](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/README.md#L119-L121) | [External](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/README.md#L69-L75) |
| Sign in with [Security Assertion Markup Language (SAML)](glossary.md#saml) | [Built in](https://github.com/Binary-ly/signari/blob/3f9131bb118dee53b8b81614b010e679c7c4206b/engine/internal/httpapi/samlartifact_test.go#L89-L159) | [Built in](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/docs/documentation/server_admin/topics/clients/saml/proc-creating-saml-client.adoc#L3-L14) | [Built in](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/website/docs/add-secure-apps/providers/saml/index.mdx#L7-L12) | [Built in](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/apps/docs/content/apis/saml/endpoints.mdx#L2-L18) | [External](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/README.md#L49-L75) |
| Connect to a directory with [Lightweight Directory Access Protocol (LDAP)](glossary.md#ldap) | [Import](https://github.com/Binary-ly/signari/blob/3f9131bb118dee53b8b81614b010e679c7c4206b/engine/internal/directory/ldapsource_test.go#L85-L109) | [Federation](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/docs/documentation/server_admin/topics/user-federation/ldap.adoc#L3-L10) | [Import](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/website/docs/users-sources/sources/protocols/ldap/index.mdx#L5-L10) | [Sign-in](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/README.md#L120-L123) | [External](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/README.md#L65-L75) |
| Serve LDAP to applications | [Built in](https://github.com/Binary-ly/signari/blob/3f9131bb118dee53b8b81614b010e679c7c4206b/engine/internal/httpapi/ldapdirectory_test.go#L109-L164) | [Federation only](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/docs/tests.md#L200-L239) | [Outpost](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/website/docs/add-secure-apps/outposts/index.mdx#L6-L14) | [Connects only](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/internal/idp/providers/ldap/session.go#L145-L172) | [No built-in server found](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/cmd/serve_all.go#L16-L21) |
| [Remote Authentication Dial-In User Service (RADIUS)](glossary.md#radius) server | [Built in](https://github.com/Binary-ly/signari/blob/3f9131bb118dee53b8b81614b010e679c7c4206b/engine/internal/radius/radius_test.go#L183-L206) | [No built-in server found](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/quarkus/runtime/pom.xml#L340-L368) | [Outpost](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/website/docs/add-secure-apps/outposts/index.mdx#L6-L14) | [No built-in server found](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/cmd/start/start.go#L774-L791) | [No built-in server found](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/oryx/networkx/listener.go#L17-L31) |
| Receive accounts via [System for Cross-domain Identity Management (SCIM)](glossary.md#scim) | [Built in](https://github.com/Binary-ly/signari/blob/3f9131bb118dee53b8b81614b010e679c7c4206b/engine/internal/httpapi/scimdeactivate_test.go#L24-L79) | [Per `realm`](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/docs/documentation/server_admin/topics/scim/enabling-scim.adoc#L4-L12) | [Built in](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/website/docs/users-sources/sources/protocols/scim/index.mdx#L5-L13) | [Per organisation](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/apps/docs/content/apis/scim2.mdx#L14-L29) | [External](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/README.md#L69-L75) |
| Send accounts via SCIM | [Built in](https://github.com/Binary-ly/signari/blob/3f9131bb118dee53b8b81614b010e679c7c4206b/engine/cmd/signari/cli_federation_out2_test.go#L360-L438) | [Experimental bridge](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/federation/ipatuura/src/main/java/org/keycloak/ipatuura_user_spi/Ipatuura.java#L308-L371) | [Built in](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/website/docs/add-secure-apps/providers/scim/index.mdx#L7-L11) | [Incoming only](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/internal/api/scim/server.go#L45-L62) | [External](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/README.md#L65-L75) |
| Access control example | [Group and second factor](https://github.com/Binary-ly/signari/blob/3f9131bb118dee53b8b81614b010e679c7c4206b/engine/internal/policy/policy_test.go#L9-L46) | [Group policy](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/docs/documentation/authorization_services/topics/policy-group-policy.adoc#L1-L11) | [Application policy](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/website/docs/customize/policies/index.mdx#L8-L14) | [Project roles](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/apps/docs/content/guides/integrate/retrieve-user-roles.mdx#L1-L20) | [Consent and scopes](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/consent/strategy_default.go#L560-L568) |
| OpenID Connect discovery | [Yes](https://github.com/Binary-ly/signari/blob/3f9131bb118dee53b8b81614b010e679c7c4206b/engine/internal/httpapi/discoverycache_test.go#L19-L47) | [Yes](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/services/src/main/java/org/keycloak/protocol/oidc/OIDCWellKnownProvider.java#L111-L134) | [Yes](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/authentik/providers/oauth2/urls.py#L59-L63) | [Yes](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/apps/docs/content/apis/openidoauth/endpoints.mdx#L10-L15) | [Yes](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/oauth2/handler.go#L115-L118) |
| Authorization code | [Yes](https://github.com/Binary-ly/signari/blob/3f9131bb118dee53b8b81614b010e679c7c4206b/engine/internal/httpapi/token_test.go#L213-L229) | [Yes](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/docs/documentation/server_admin/topics/sso-protocols/con-oidc-auth-flows.adoc#L9-L20) | [Yes](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/website/docs/add-secure-apps/providers/oauth2/index.mdx#L21-L36) | [Yes](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/apps/docs/content/apis/openidoauth/endpoints.mdx#L178-L191) | [Yes](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/oauth2/handler.go#L529-L536) |
| [Proof Key for Code Exchange (PKCE)](glossary.md#pkce) methods | [S256](https://github.com/Binary-ly/signari/blob/3f9131bb118dee53b8b81614b010e679c7c4206b/engine/internal/oauth/authorize_test.go#L30-L175) | [S256, plain](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/docs/documentation/server_admin/topics/clients/oidc/con-basic-settings.adoc#L79-L88) | [S256, plain](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/authentik/providers/oauth2/views/provider.py#L120-L125) | [S256](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/apps/docs/content/apis/openidoauth/endpoints.mdx#L82-L89) | [S256, plain](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/oauth2/handler.go#L535-L547) |
| Device sign-in | [Yes](https://github.com/Binary-ly/signari/blob/3f9131bb118dee53b8b81614b010e679c7c4206b/engine/internal/httpapi/devicepoll_test.go#L23-L77) | [Yes](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/docs/documentation/server_admin/topics/sso-protocols/con-oidc-auth-flows.adoc#L96-L104) | [Yes](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/website/docs/add-secure-apps/providers/oauth2/device_code.mdx#L2-L12) | [Yes](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/README.md#L123-L124) | [Yes](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/oauth2/handler.go#L535-L536) |
| Client credentials | [Yes](https://github.com/Binary-ly/signari/blob/3f9131bb118dee53b8b81614b010e679c7c4206b/engine/internal/httpapi/adminaudience_test.go#L83-L134) | [Yes](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/docs/documentation/server_admin/topics/sso-protocols/con-oidc-auth-flows.adoc#L69-L78) | [Yes](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/website/docs/add-secure-apps/providers/oauth2/index.mdx#L21-L25) | [Yes](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/apps/docs/content/apis/openidoauth/endpoints.mdx#L340-L355) | [Yes](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/oauth2/handler.go#L535-L536) |
| Sign out from an application | [Yes](https://github.com/Binary-ly/signari/blob/3f9131bb118dee53b8b81614b010e679c7c4206b/engine/internal/httpapi/postlogout_test.go#L20-L78) | [Yes](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/services/src/main/java/org/keycloak/protocol/oidc/OIDCWellKnownProvider.java#L120-L126) | [Yes](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/authentik/providers/oauth2/views/provider.py#L62-L71) | [Yes](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/apps/docs/content/apis/openidoauth/endpoints.mdx#L621-L631) | [Yes](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/oauth2/handler.go#L541-L546) |
| Database examples | [PostgreSQL](https://github.com/Binary-ly/signari/blob/3f9131bb118dee53b8b81614b010e679c7c4206b/engine/internal/migrate/server_test.go#L13-L32) | [PostgreSQL, MySQL](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/quarkus/config-api/src/main/java/org/keycloak/config/database/Database.java#L153-L200) | [PostgreSQL](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/website/docs/core/architecture.mdx#L6-L10) | [PostgreSQL](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/README.md#L147-L149) | [PostgreSQL, MySQL](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/README.md#L160-L170) |
| Core licence | [AGPL-3.0](https://github.com/Binary-ly/signari/blob/3f9131bb118dee53b8b81614b010e679c7c4206b/LICENSE#L1-L5) | [Apache-2.0](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/README.md#L85-L87) | [MIT](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/LICENSE#L3-L8) | [AGPL-3.0](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/README.md#L197-L199) | [Apache-2.0](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/LICENSE#L1-L5) |

## What you need to run

**If you already have a sign-in system**, Ory Hydra can use it to sign people in.
Hydra handles OAuth 2.0 and OpenID Connect. You supply a [sign-in and consent application](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/README.md#L65-L75).
The table covers Hydra alone. **External** means your other system handles that task.

**If an application asks for an LDAP server**, check which way the connection goes.
Reading an existing directory and answering queries from an application are separate jobs.
Signari can do both. For authentik, run an [outpost](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/website/docs/add-secure-apps/outposts/index.mdx#L6-L14),
a separate service that answers LDAP or RADIUS requests.

**If you want to keep accounts in sync**, check both directions.
For example, to create accounts in your provider from an HR system, use the row for receiving accounts via [SCIM](scim.md).
To create those accounts in another application, use the row for sending accounts.

## What the source shows

**Keycloak** connects to a directory. Its [embedded LDAP server](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/docs/tests.md#L200-L239) is a test tool.
For RADIUS, a [separate plugin](https://vzakharchenko.github.io/keycloak-radius-plugin/) exists. We have not tested it with this release.
The [IPA-Tuura provider](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/common/src/main/java/org/keycloak/common/Profile.java#L166-L169) is experimental.
It writes accounts through a [specific bridge](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/federation/ipatuura/README.md#L3-L5).
The separate [SCIM client library](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/scim/client/src/main/java/org/keycloak/scim/client/ScimClient.java#L20-L28) is for testing and integration.
We found no built-in service that sends changes to arbitrary SCIM applications.

**ZITADEL** can [check a password with another directory](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/internal/idp/providers/ldap/session.go#L145-L222) and receive SCIM requests.
The [outgoing client](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/internal/integration/client.go#L134-L147) we found belongs to the integration tests.
We found no built-in outgoing sync service.

**Ory Hydra** can [check which scopes a person has granted](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/consent/strategy_default.go#L560-L568).
A scope names a permission an application can request.
The [consent service](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/consent/handler.go#L692-L705) tells Hydra which permissions to grant.
Another service handles directory connections, SAML sign-in and account provisioning.

For each entry about a missing server, we checked the release source for the protocol implementation,
the code that starts listeners and the difference between test tools and the shipped service.
Each link shows the relevant part of the product. A single file cannot prove that a feature is absent.

## How to read the table

We checked the self-hosted releases above on 20 December 2026.
**Built in** means the product provides the feature. You may still need to turn it on.
For example, in Keycloak you enable SCIM separately for each `realm`, a collection of accounts and applications.

The access control row gives one example per product. A second factor is another way to prove who you are.
The PKCE row lists ways an application can prove it started a sign-in request.
A setting for the application can restrict which method it can use.
The licence row covers the core server. Some projects have [separate terms for enterprise features](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/LICENSE#L3-L8).

The feature table describes the release source. The measurements below cover specific requests.

## Find the document

OpenID Connect discovery tells an application where to send people to sign in and where to exchange a code for tokens.
It starts with the provider's public address, called the [issuer](glossary.md#issuer).
Replace the example names with your own.
Each path starts at the public address of the installed service.

| Software | Version | Discovery path | Evidence |
|---|---|---|---|
| Signari | v0.5.1 | `/.well-known/openid-configuration` | [Engine test](https://github.com/Binary-ly/signari/blob/3f9131bb118dee53b8b81614b010e679c7c4206b/engine/internal/httpapi/discoverycache_test.go#L19-L47) |
| Keycloak | 26.8.3 | `/realms/example/.well-known/openid-configuration` | [Issuer and endpoints](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/services/src/main/java/org/keycloak/protocol/oidc/OIDCWellKnownProvider.java#L111-L134) |
| authentik | 2026.11.1 | `/application/o/example/.well-known/openid-configuration` | [Application route](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/authentik/providers/oauth2/urls.py#L59-L63) |
| ZITADEL | v4.22.1 | `/.well-known/openid-configuration` | [Issuer domain](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/apps/docs/content/apis/openidoauth/endpoints.mdx#L10-L15) |
| Ory Hydra | v26.2.0 | `/.well-known/openid-configuration` | [Public route](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/oauth2/handler.go#L115-L118) |

For Keycloak, `example` is the value of `realm-name`. For authentik, it names an application.
Check the configured issuer before measuring. If the published issuer and the address used to find the document differ, the check below stops.

## Reproduce the check

Use your own isolated test deployment. Never run a load test against a public sign-in service.
Set `TEST_ISSUER` to the exact issuer and `TEST_VERSION` to the software version you installed.
Your machine must trust the test server's certificate.

Run five rounds with two workers from the repository root:

```sh
go -C tools/bench run . run -issuer "$TEST_ISSUER" -discovery-version "$TEST_VERSION" \
  -c 2 -warmup 1s -d 2s -repeat 5 discovery > discovery.jsonl
```

Verify the recorded method and all five rounds:

```sh
python3 tools/bench/check_discovery.py discovery.jsonl "$TEST_VERSION"
```

Before each round, the tool checks the issuer and the addresses for sign-in, tokens and public keys.
It warms up for one second, then measures document requests for two seconds.
Each line records one round. Review `errors` and `shed` separately.
The latter counts requests the service asked the client to slow down.

## Read the results

| Measurement | What you can conclude |
|---|---|
| Five short rounds | Check that a deployment responds and the method can be repeated. |
| Relative performance | No ranking is available. The five versions above have yet to run under the same conditions. |

For a comparison, record the test date, machine, processor and memory limits, database, network and configuration.
Alternate the order of deployments on the same machine. Keep the five records, including failures.
Report the spread across rounds. The 99th percentile shows how long 99% of successful requests took at most.
A fast discovery response says nothing about the time a person waits to sign in.

The [Signari rehearsal](https://github.com/Binary-ly/signari/actions/runs/50626913806/job/156216889515)
shows all five records on a Linux runner, including the settings, processor count and memory.
It checks the method on a single test instance.

See [Performance under load](performance.md) for measurements of other operations.
