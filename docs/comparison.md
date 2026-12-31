# Compare identity providers

## Introduction

Compare sign-in speed, token requests and features across five self-hosted providers.
We tested [Signari build `b7c1f9390cb3`](https://github.com/Binary-ly/signari/commit/b7c1f9390cb3262e2c2ea78ed0325b76ac22b09d) on 28 December 2026.

## Performance results

Higher rates mean more successful requests per second. Lower times are faster.
In each run, 99% of successful requests finished within the time marked p99.

### Password sign-in

Compare Signari with Keycloak and authentik with ZITADEL. Each pair ran on a different machine.

| Password sign-in | Signari b7c1f9390cb3 | Keycloak 26.8.3 | authentik 2026.11.1 | ZITADEL v4.22.1 | Ory Hydra v26.2.0 |
| --- | --- | --- | --- | --- | --- |
| **Reused connection** | 123.83 | 145.13 | 5.31 | 5.71 | External |
| p99 in ms | 176.08 | 128.19 | 2,939.48 | 2,962.20 | — |
| **New connection** | 114.47 | 131.07 | 5.29 | 5.71 | External |
| p99 in ms | 164.95 | 138.19 | 2,820.27 | 2,875.82 | — |

Keycloak completed more sign-ins per second in both runs with each provider's own password settings.
On reused connections, Signari had longer median times for the sign-in form, token exchange and checks, and profile request.
On those connections, authentik returned two server errors across both runs.

### Service requests

| Service requests | Signari b7c1f9390cb3 | Keycloak 26.8.3 | authentik 2026.11.1 | ZITADEL v4.22.1 | Ory Hydra v26.2.0 |
| --- | --- | --- | --- | --- | --- |
| **Discovery** | 5,028.54 | 4,383.47 | 100.23 | 2,714.73 | 789.26 |
| p99 in ms | 1.52 | 3.50 | 87.96 | 3.43 | 9.51 |
| **Public keys** | 5,006.54 | 4,371.80 | 110.06 | 2,156.39 | 1,332.00 |
| p99 in ms | 1.32 | 3.44 | 82.18 | 4.44 | 6.64 |
| **Tokens, 4 workers** | 934.80 | 1,126.89 | 34.03 | 270.44 | 268.62 |
| p99 in ms | 8.61 | 8.38 | 181.33 | 23.83 | 24.20 |
| **Tokens, 8 workers** | 1,335.80 | 1,625.05 | 39.30 | 412.04 | 365.32 |
| p99 in ms | 11.88 | 12.17 | 347.56 | 31.98 | 37.93 |
| **Tokens, 12 workers** | 1,671.82 | 1,784.72 | 41.07 | 493.02 | 394.87 |
| p99 in ms | 14.83 | 15.85 | 543.03 | 40.75 | 50.64 |
| **Tokens, 32 workers** | 2,373.70 | 1,981.40 | 39.13 | 501.31 | 0.24 |
| p99 in ms | 26.59 | 37.73 | 2,145.79 | 88.01 | 160.21 |

Keycloak issued more tokens per second on average with 4, 8 and 12 workers. The ranges overlapped at 12. Signari led at 32.
Signari refused 129,804 public key requests at its rate limit.
With 12 workers, authentik returned one server error.
With 32 workers, Ory Hydra completed 22 token requests. Another 119 timed out and nine returned server errors.

[Download the 114 measurements](../tools/bench/results/2026-12-28.jsonl).

## Features

Select an answer to see its source. **External** means another service handles that task.

| Feature | Signari b7c1f9390cb3 | Keycloak 26.8.3 | authentik 2026.11.1 | ZITADEL v4.22.1 | Ory Hydra v26.2.0 |
| --- | --- | --- | --- | --- | --- |
| Local accounts | [Built in](https://github.com/Binary-ly/signari/blob/b7c1f9390cb3262e2c2ea78ed0325b76ac22b09d/engine/internal/httpapi/enrolflow_test.go#L188-L202) | [Built in](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/docs/documentation/server_admin/topics/users/proc-creating-user.adoc#L6-L19) | [Built in](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/website/docs/users-sources/user/user_basic_operations.mdx#L6-L27) | [Built in](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/README.md#L142-L145) | [External](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/README.md#L69-L75) |
| Passkeys | [Built in](https://github.com/Binary-ly/signari/blob/b7c1f9390cb3262e2c2ea78ed0325b76ac22b09d/engine/internal/httpapi/passkeye2e_test.go#L145-L198) | [Built in](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/docs/documentation/server_admin/topics/authentication/passkeys.adoc#L3-L10) | [Built in](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/website/docs/add-secure-apps/flows-stages/stages/authenticator_webauthn/index.mdx#L2-L9) | [Built in](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/README.md#L119-L121) | [External](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/README.md#L69-L75) |
| Sign in with [Security Assertion Markup Language (SAML)](glossary.md#saml) | [Built in](https://github.com/Binary-ly/signari/blob/b7c1f9390cb3262e2c2ea78ed0325b76ac22b09d/engine/internal/httpapi/samlartifact_test.go#L89-L159) | [Built in](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/docs/documentation/server_admin/topics/clients/saml/proc-creating-saml-client.adoc#L3-L14) | [Built in](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/website/docs/add-secure-apps/providers/saml/index.mdx#L7-L12) | [Built in](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/apps/docs/content/apis/saml/endpoints.mdx#L2-L18) | [External](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/README.md#L49-L75) |
| Connect to a directory with [Lightweight Directory Access Protocol (LDAP)](glossary.md#ldap) | [Import](https://github.com/Binary-ly/signari/blob/b7c1f9390cb3262e2c2ea78ed0325b76ac22b09d/engine/internal/directory/ldapsource_test.go#L85-L109) | [Federation](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/docs/documentation/server_admin/topics/user-federation/ldap.adoc#L3-L10) | [Import](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/website/docs/users-sources/sources/protocols/ldap/index.mdx#L5-L10) | [Sign-in](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/README.md#L120-L123) | [External](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/README.md#L65-L75) |
| Serve LDAP to applications | [Built in](https://github.com/Binary-ly/signari/blob/b7c1f9390cb3262e2c2ea78ed0325b76ac22b09d/engine/internal/httpapi/ldapdirectory_test.go#L109-L164) | [Federation only](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/docs/tests.md#L200-L239) | [Outpost](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/website/docs/add-secure-apps/outposts/index.mdx#L6-L14) | [Connects only](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/internal/idp/providers/ldap/session.go#L145-L172) | [No built-in server found](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/cmd/serve_all.go#L16-L21) |
| [Remote Authentication Dial-In User Service (RADIUS)](glossary.md#radius) server | [Built in](https://github.com/Binary-ly/signari/blob/b7c1f9390cb3262e2c2ea78ed0325b76ac22b09d/engine/internal/radius/radius_test.go#L183-L206) | [No built-in server found](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/quarkus/runtime/pom.xml#L340-L368) | [Outpost](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/website/docs/add-secure-apps/outposts/index.mdx#L6-L14) | [No built-in server found](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/cmd/start/start.go#L774-L791) | [No built-in server found](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/oryx/networkx/listener.go#L17-L31) |
| Receive accounts via [System for Cross-domain Identity Management (SCIM)](glossary.md#scim) | [Built in](https://github.com/Binary-ly/signari/blob/b7c1f9390cb3262e2c2ea78ed0325b76ac22b09d/engine/internal/httpapi/scimdeactivate_test.go#L24-L79) | [Per `realm`](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/docs/documentation/server_admin/topics/scim/enabling-scim.adoc#L4-L12) | [Built in](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/website/docs/users-sources/sources/protocols/scim/index.mdx#L5-L13) | [Per organisation](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/apps/docs/content/apis/scim2.mdx#L14-L29) | [External](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/README.md#L69-L75) |
| Send accounts via SCIM | [Built in](https://github.com/Binary-ly/signari/blob/b7c1f9390cb3262e2c2ea78ed0325b76ac22b09d/engine/cmd/signari/cli_federation_out2_test.go#L360-L438) | [Experimental bridge](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/federation/ipatuura/src/main/java/org/keycloak/ipatuura_user_spi/Ipatuura.java#L308-L371) | [Built in](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/website/docs/add-secure-apps/providers/scim/index.mdx#L7-L11) | [Incoming only](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/internal/api/scim/server.go#L45-L62) | [External](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/README.md#L65-L75) |
| Access control example | [Group and second factor](https://github.com/Binary-ly/signari/blob/b7c1f9390cb3262e2c2ea78ed0325b76ac22b09d/engine/internal/policy/policy_test.go#L9-L46) | [Group policy](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/docs/documentation/authorization_services/topics/policy-group-policy.adoc#L1-L11) | [Application policy](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/website/docs/customize/policies/index.mdx#L8-L14) | [Project roles](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/apps/docs/content/guides/integrate/retrieve-user-roles.mdx#L1-L20) | [Consent and scopes](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/consent/strategy_default.go#L560-L568) |
| OpenID Connect discovery | [Yes](https://github.com/Binary-ly/signari/blob/b7c1f9390cb3262e2c2ea78ed0325b76ac22b09d/engine/internal/httpapi/discoverycache_test.go#L19-L47) | [Yes](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/services/src/main/java/org/keycloak/protocol/oidc/OIDCWellKnownProvider.java#L111-L134) | [Yes](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/authentik/providers/oauth2/urls.py#L59-L63) | [Yes](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/apps/docs/content/apis/openidoauth/endpoints.mdx#L10-L15) | [Yes](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/oauth2/handler.go#L115-L118) |
| Authorization code | [Yes](https://github.com/Binary-ly/signari/blob/b7c1f9390cb3262e2c2ea78ed0325b76ac22b09d/engine/internal/httpapi/token_test.go#L213-L229) | [Yes](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/docs/documentation/server_admin/topics/sso-protocols/con-oidc-auth-flows.adoc#L9-L20) | [Yes](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/website/docs/add-secure-apps/providers/oauth2/index.mdx#L21-L36) | [Yes](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/apps/docs/content/apis/openidoauth/endpoints.mdx#L178-L191) | [Yes](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/oauth2/handler.go#L529-L536) |
| [Proof Key for Code Exchange (PKCE)](glossary.md#pkce) methods | [S256](https://github.com/Binary-ly/signari/blob/b7c1f9390cb3262e2c2ea78ed0325b76ac22b09d/engine/internal/oauth/authorize_test.go#L30-L175) | [S256, plain](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/docs/documentation/server_admin/topics/clients/oidc/con-basic-settings.adoc#L79-L88) | [S256, plain](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/authentik/providers/oauth2/views/provider.py#L120-L125) | [S256](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/apps/docs/content/apis/openidoauth/endpoints.mdx#L82-L89) | [S256, plain](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/oauth2/handler.go#L535-L547) |
| Device sign-in | [Yes](https://github.com/Binary-ly/signari/blob/b7c1f9390cb3262e2c2ea78ed0325b76ac22b09d/engine/internal/httpapi/devicepoll_test.go#L23-L77) | [Yes](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/docs/documentation/server_admin/topics/sso-protocols/con-oidc-auth-flows.adoc#L96-L104) | [Yes](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/website/docs/add-secure-apps/providers/oauth2/device_code.mdx#L2-L12) | [Yes](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/README.md#L123-L124) | [Yes](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/oauth2/handler.go#L535-L536) |
| Client credentials | [Yes](https://github.com/Binary-ly/signari/blob/b7c1f9390cb3262e2c2ea78ed0325b76ac22b09d/engine/internal/httpapi/adminaudience_test.go#L83-L134) | [Yes](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/docs/documentation/server_admin/topics/sso-protocols/con-oidc-auth-flows.adoc#L69-L78) | [Yes](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/website/docs/add-secure-apps/providers/oauth2/index.mdx#L21-L25) | [Yes](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/apps/docs/content/apis/openidoauth/endpoints.mdx#L340-L355) | [Yes](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/oauth2/handler.go#L535-L536) |
| Sign out from an application | [Yes](https://github.com/Binary-ly/signari/blob/b7c1f9390cb3262e2c2ea78ed0325b76ac22b09d/engine/internal/httpapi/postlogout_test.go#L20-L78) | [Yes](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/services/src/main/java/org/keycloak/protocol/oidc/OIDCWellKnownProvider.java#L120-L126) | [Yes](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/authentik/providers/oauth2/views/provider.py#L62-L71) | [Yes](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/apps/docs/content/apis/openidoauth/endpoints.mdx#L621-L631) | [Yes](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/oauth2/handler.go#L541-L546) |
| Database examples | [PostgreSQL](https://github.com/Binary-ly/signari/blob/b7c1f9390cb3262e2c2ea78ed0325b76ac22b09d/engine/internal/migrate/server_test.go#L13-L32) | [PostgreSQL, MySQL](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/quarkus/config-api/src/main/java/org/keycloak/config/database/Database.java#L153-L200) | [PostgreSQL](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/website/docs/core/architecture.mdx#L6-L10) | [PostgreSQL](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/README.md#L147-L149) | [PostgreSQL, MySQL](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/README.md#L160-L170) |
| Core licence | [AGPL-3.0](https://github.com/Binary-ly/signari/blob/b7c1f9390cb3262e2c2ea78ed0325b76ac22b09d/LICENSE#L1-L5) | [Apache-2.0](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/README.md#L85-L87) | [MIT](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/LICENSE#L3-L8) | [AGPL-3.0](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/README.md#L197-L199) | [Apache-2.0](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/LICENSE#L1-L5) |

## Test setup

We tested each provider twice, reversing the order. The tables average the two rates and the two p99 times.
Rates count only successes and include the time to finish outstanding requests.
For public keys, we counted only full responses. The download lists conditional requests separately.
Each machine had 16 virtual cores. The providers and database shared eight. The test client used the other eight.
Two runs give a rough comparison. Small differences may change if you repeat the test.

**Sign-in.** Twelve clients used 2,400 test accounts. Each sign-in ended after the application checked the tokens and fetched the profile.
Ory Hydra needs a separate sign-in service.
We measured six minutes after two minutes of warm-up. The new connection test ran for 65 seconds after a ten-second warm-up.

**Service requests.** All five providers shared one machine.
Four workers fetched discovery documents or public keys. Each worker sent one request at a time.
After eight seconds of warm-up, we measured discovery and public keys for 25 seconds each and token requests for 30 seconds.
We used the client credentials grant and checked each signature.

**Limits.** We raised Signari's sign-in and token limits for the test. We kept its limit of 5,000 public key requests per second.
[Check the results](../tools/bench/README.md#check-the-published-measurements) or see [why device polling is a separate test](performance.md#what-a-device-poll-measures).

### Discovery addresses

Applications use these paths to find the sign-in and token addresses.
For Keycloak, replace `example` with the value of `realm-name`. For authentik, use the application's `slug`.

| Software | Version | Discovery path | Evidence |
|---|---|---|---|
| Signari | b7c1f9390cb3 | `/.well-known/openid-configuration` | [Engine test](https://github.com/Binary-ly/signari/blob/b7c1f9390cb3262e2c2ea78ed0325b76ac22b09d/engine/internal/httpapi/discoverycache_test.go#L19-L47) |
| Keycloak | 26.8.3 | `/realms/example/.well-known/openid-configuration` | [Issuer and endpoints](https://github.com/keycloak/keycloak/blob/877a59c2b810b774b743818e805d132983803b0c/services/src/main/java/org/keycloak/protocol/oidc/OIDCWellKnownProvider.java#L111-L134) |
| authentik | 2026.11.1 | `/application/o/example/.well-known/openid-configuration` | [Application route](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/authentik/providers/oauth2/urls.py#L59-L63) |
| ZITADEL | v4.22.1 | `/.well-known/openid-configuration` | [Issuer domain](https://github.com/zitadel/zitadel/blob/1b27e35f3973b17da0ce04e6bbef114264401837/apps/docs/content/apis/openidoauth/endpoints.mdx#L10-L15) |
| Ory Hydra | v26.2.0 | `/.well-known/openid-configuration` | [Public route](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/oauth2/handler.go#L115-L118) |
