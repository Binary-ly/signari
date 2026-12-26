# Compare identity providers

## Introduction

Compare Signari, Keycloak, authentik, ZITADEL and Ory Hydra side by side.
Compare [password sign-in times](#password-sign-in) or [performance under load](#performance-results).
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

## Performance results

[Password sign-in](#password-sign-in) measures the whole trip from the sign-in form to the profile.
[Service requests](#service-requests-at-a-fixed-rate) measure jobs such as getting a token or checking a public key.
If you want to know how much work each installation handled, see [continuous requests](#continuous-requests).

On 25 December 2026 we tested each workload twice, reversing the order of the providers.
Each rate is the average of the two successful rates.
For timing, p50 is the median, and p99 is the time within which 99% of successful requests finished.
We averaged the two results for each percentile. All times are in milliseconds (ms).

### Password sign-in

A test application opened a fresh sign-in form, submitted a password, exchanged the code and checked the tokens.
It then fetched the person's profile from `UserInfo`. Twelve clients repeated the trip with 2,400 test accounts.
Each provider ran twice for 20 minutes after three minutes of warm-up per run.

**Compare the pairs separately.** Signari and Keycloak shared one machine. On that machine Keycloak completed more sign-ins per second in both runs.
On a second machine, ZITADEL completed slightly more than authentik. Ory Hydra needs an external sign-in application, so we left it out of this test.

| Password sign-in | Signari v0.5.1 | Keycloak 26.8.3 | authentik 2026.11.1 | ZITADEL v4.22.1 | Ory Hydra v26.2.0 |
| --- | --- | --- | --- | --- | --- |
| **Sign-ins per second** | 108.88 | 126.44 | 5.38 | 5.75 | External |
| Low to high | 108.28–109.49 | 122.75–130.14 | 5.38–5.38 | 5.71–5.79 | — |
| Successful sign-ins | 261,341 | 303,486 | 12,929 | 13,820 | — |
| p50 in ms | 105.40 | 91.75 | 2,231.07 | 2,029.81 | — |
| p95 in ms | 154.00 | 135.13 | 2,653.72 | 2,676.81 | — |
| p99 in ms | 188.15 | 159.33 | 2,863.78 | 2,881.42 | — |
| Server errors | 0 | 0 | 3 | 0 | — |
| HTTP 429 responses | 0 | 0 | 0 | 0 | — |
| Sign-in form p99 in ms | 160.93 | 143.00 | 2,456.31 | 2,737.67 | — |
| Token exchange and checks p99 in ms | 38.70 | 20.08 | 335.51 | 443.74 | — |
| Profile request p99 in ms | 13.17 | 9.62 | 206.56 | 113.08 | — |
| **Sign-ins/s, new connection** | 102.47 | 123.14 | 5.42 | 5.70 | External |
| p99 in ms | 199.57 | 151.82 | 2,638.10 | 2,882.10 | — |

The main test reused network connections. We also tried a new connection for each sign-in. That test ran for 65 seconds after ten seconds of warm-up.
The last two rows show that shorter test. Neither provider pair had a failure in it.
Times for the individual steps describe the main test. You cannot add their p99 values to get the p99 for the whole trip.

### Mixed sign-in traffic

What happens when some people return with a session while others enter a password?
For every password sign-in we ran three sign-ins with a session, 15 profile requests and ten requests for a service token.
Each run lasted 65 seconds after 15 seconds of warm-up. We used a lower request rate on the second machine.

| Mixed sign-in traffic | Signari v0.5.1 | Keycloak 26.8.3 | authentik 2026.11.1 | ZITADEL v4.22.1 | Ory Hydra v26.2.0 |
| --- | --- | --- | --- | --- | --- |
| **Target requests/s** | 116 | 116 | 29 | 29 | External |
| Password p99 in ms | 122.70 | 55.11 | 1,330.04 | 1,212.32 | — |
| Existing session p99 in ms | 44.50 | 15.54 | 379.59 | 101.48 | — |
| Profile request p99 in ms | 4.03 | 3.41 | 110.64 | 12.21 | — |
| Client credentials p99 in ms | 15.93 | 6.45 | 159.92 | 25.61 | — |

### Service requests at a fixed rate

All five providers ran on the same machine for these tests. The first row of each group shows successful requests per second.
Timing starts when a request was due to start, so it includes any wait for a free worker.

- **Mixed traffic** sent 45 requests per second. For every 20 requests, 12 asked for a service token, five for public keys and three for discovery.
- **Token** tests sent 35 requests per second, first reusing connections and then opening a new connection for every request.
- **Discovery and public keys** each sent 120 requests per second. Discovery returns the addresses an application needs to sign people in.
- **Token introspection** asks the provider whether a token is active. Two installations passed the setup check. We tested them at 35 requests per second. A missing result says nothing about support in another configuration.

| Fixed request rate | Signari v0.5.1 | Keycloak 26.8.3 | authentik 2026.11.1 | ZITADEL v4.22.1 | Ory Hydra v26.2.0 |
| --- | --- | --- | --- | --- | --- |
| **Mixed traffic** | 45.00 | 45.00 | 44.97 | 45.00 | 45.00 |
| p50 in ms | 5.99 | 6.78 | 66.83 | 15.75 | 19.20 |
| p95 in ms | 7.19 | 8.82 | 95.07 | 20.34 | 20.57 |
| p99 in ms | 7.61 | 10.37 | 122.00 | 21.36 | 23.37 |
| **Token, reused connection** | 35.00 | 35.00 | 34.88 | 35.00 | 35.00 |
| p50 in ms | 6.46 | 7.34 | 103.81 | 19.17 | 21.11 |
| p95 in ms | 7.33 | 9.24 | 171.54 | 21.79 | 22.87 |
| p99 in ms | 7.76 | 10.73 | 222.14 | 22.66 | 25.48 |
| **Token, new connection** | 35.00 | 35.00 | 34.92 | 35.00 | 35.00 |
| p50 in ms | 18.22 | 16.57 | 140.67 | 27.28 | 40.18 |
| p95 in ms | 19.65 | 20.42 | 330.74 | 41.88 | 42.74 |
| p99 in ms | 20.59 | 22.26 | 420.66 | 43.06 | 43.87 |
| **Discovery** | 120.00 | 120.00 | 94.94 | 120.00 | 120.00 |
| p50 in ms | 1.60 | 2.01 | 2,865.58 | 2.29 | 4.09 |
| p95 in ms | 2.07 | 2.52 | 7,552.25 | 2.78 | 4.74 |
| p99 in ms | 2.21 | 2.84 | 8,247.55 | 3.01 | 7.20 |
| **Public keys** | 120.00 | 120.00 | 119.68 | 120.00 | 120.00 |
| p50 in ms | 1.43 | 1.92 | 97.00 | 2.61 | 4.05 |
| p95 in ms | 1.90 | 2.43 | 505.49 | 3.12 | 4.81 |
| p99 in ms | 2.02 | 2.73 | 598.11 | 3.32 | 6.85 |
| **Check for key changes** | 120.00 | 120.00 | 112.66 | 120.00 | 120.00 |
| p50 in ms | 1.51 | 2.05 | 1,223.03 | 2.79 | 4.14 |
| p95 in ms | 2.01 | 2.62 | 2,109.71 | 3.40 | 5.11 |
| p99 in ms | 2.15 | 2.87 | 2,315.36 | 3.69 | 7.29 |
| HTTP 304 responses | 7,680 | 0 | 0 | 0 | 0 |
| Response bodies in MiB | 0.0 | 21.4 | 12.3 | 6.3 | 9.0 |
| **Token introspection** | 35.00 | Not tested | 35.00 | Not tested | Not tested |
| p50 in ms | 4.01 | — | 25.69 | — | — |
| p95 in ms | 4.71 | — | 59.70 | — | — |
| p99 in ms | 5.55 | — | 80.70 | — | — |

Signari had the lowest p99 in both runs for mixed traffic and both token tests.
At 120 requests per second, requests queued up on authentik. The timing includes that backlog.

An application can ask whether public keys changed by sending an earlier `ETag` in `If-None-Match`.
Signari returned HTTP 304 with no body for all 7,680 checks.
The other installations supplied no `ETag`, so the application fetched the full keys each time.
The size row totals the response bodies in mebibytes (MiB), excluding headers.

### Continuous requests

Each worker sent another request as soon as the previous one finished.
Four workers fetched discovery documents or public keys. We tested service tokens with four workers, then with twelve.
Each token request included the time to check the signature.

| Continuous requests | Signari v0.5.1 | Keycloak 26.8.3 | authentik 2026.11.1 | ZITADEL v4.22.1 | Ory Hydra v26.2.0 |
| --- | --- | --- | --- | --- | --- |
| **Discovery per second** | 5,618.59 | 3,991.37 | 93.20 | 3,134.86 | 612.84 |
| Low to high | 5,485.37–5,751.81 | 3,823.17–4,159.56 | 89.58–96.83 | 3,032.97–3,236.75 | 606.44–619.23 |
| p50 in ms | 0.66 | 0.88 | 39.07 | 1.18 | 6.32 |
| p95 in ms | 0.92 | 1.46 | 76.49 | 1.63 | 9.25 |
| p99 in ms | 1.42 | 3.80 | 89.54 | 3.04 | 10.97 |
| HTTP 429 responses | 0 | 0 | 0 | 0 | 0 |
| **Public keys per second** | 5,005.12 | 4,315.09 | 113.06 | 2,582.54 | 1,417.40 |
| Low to high | 5,005.10–5,005.14 | 4,105.99–4,524.20 | 111.38–114.74 | 2,457.35–2,707.73 | 1,364.77–1,470.04 |
| p50 in ms | 0.45 | 0.83 | 31.37 | 1.46 | 2.59 |
| p95 in ms | 0.71 | 1.26 | 70.74 | 1.91 | 4.49 |
| p99 in ms | 1.72 | 2.88 | 80.09 | 3.95 | 5.95 |
| HTTP 429 responses | 204,330 | 0 | 0 | 0 | 0 |
| **Tokens with 4 workers per second** | 845.59 | 850.23 | 30.46 | 258.21 | 253.78 |
| Low to high | 840.81–850.36 | 814.92–885.55 | 29.14–31.78 | 251.03–265.40 | 247.82–259.73 |
| p50 in ms | 4.49 | 4.45 | 130.30 | 15.11 | 15.47 |
| p95 in ms | 6.89 | 6.87 | 172.39 | 19.22 | 19.85 |
| p99 in ms | 8.57 | 9.96 | 198.18 | 24.32 | 22.45 |
| HTTP 429 responses | 0 | 0 | 0 | 0 | 0 |
| **Tokens with 12 workers per second** | 1,522.62 | 1,632.24 | 46.33 | 508.47 | 383.96 |
| Low to high | 1,473.31–1,571.93 | 1,476.71–1,787.76 | 43.97–48.68 | 451.74–565.20 | 346.45–421.47 |
| p50 in ms | 7.52 | 6.86 | 253.45 | 23.13 | 31.00 |
| p95 in ms | 12.33 | 12.93 | 374.51 | 33.68 | 42.70 |
| p99 in ms | 15.39 | 16.99 | 447.03 | 40.01 | 50.43 |
| HTTP 429 responses | 0 | 0 | 0 | 0 | 0 |

Signari returned the most discovery documents per second. For service tokens, the ranges for Signari and Keycloak overlapped at both worker counts.
Signari asked the client to slow down 204,330 times on public keys. Those HTTP 429 responses do not count as successes.

### Check the December 25 results

[Download the 128 measurements](../tools/bench/results/2026-12-25.jsonl) or [check the four tables](../tools/bench/check_visits.py).
From the repository root, run `python3 tools/bench/check_visits.py` with Python 3.11 or later.
The checker matches the release numbers, order, counts, timing and every cell above. It runs offline.

The file uses A through E in the same order as the columns. Each line covers one provider and one run.
The 128 runs recorded 2,999,829 successes. We counted the three server errors on authentik and the HTTP 429 responses separately.

We used three Linux machines, each with 16 virtual cores and 32 GB of memory.
Eight virtual cores ran the test application. The other eight ran the providers, nginx and PostgreSQL 16.
Only one provider received test traffic at a time.

- **First sign-in pair** (`pair`, AMD EPYC 7713). Signari used Argon2id with 19 MiB and two passes. Keycloak used 7 MiB and five passes. We set Signari's organisation budgets to 30,000 sign-ins and 30,000 tokens per minute.
- **Second sign-in pair** (`peers`, AMD EPYC 7702P). All five services were running. Those cores were already 31% busy before the test. We used the built-in first-generation sign-in page on ZITADEL. We kept the installed password settings for both products.
- **Service requests** (`five`, another AMD EPYC 7702P). All five services were running. We used the [five service configurations](#repeat-the-comparison), including Signari's higher token budget and its usual public-key limit.

The defaults in Signari are 1,200 sign-ins and 6,000 tokens per minute.
The higher test budgets let us measure busy installations. The results do not predict the capacity of a default installation or rank security.

For fixed rates we used eight workers for mixed traffic and tokens, and four workers for the other requests.
Mixed traffic ran for 70 seconds after 15 seconds of warm-up. Service tokens ran for 35 seconds after eight seconds of warm-up.
The other tests ran for 32 seconds after five seconds of warm-up.
Continuous requests used eight seconds of warm-up and the same measurement times as the corresponding fixed-rate tests.

### Earlier results from December 20

The original test ran on a different machine. It checked a sample token before timing each run.
The December 25 tests checked each service token during the timed run. Compare providers within each test.

The bold rows give the median number of successful requests per second across five rounds.
The range shows the lowest and highest rates. The p99 row gives the median of the five 99th percentiles.
Within one round, 99% of successful requests finished in that time or less.
HTTP 429 counts requests the provider asked us to slow down, across all five rounds.

| Measurement | Signari v0.5.1 | Keycloak 26.8.3 | authentik 2026.11.1 | ZITADEL v4.22.1 | Ory Hydra v26.2.0 |
| --- | --- | --- | --- | --- | --- |
| **Discovery per second** | 23,636 | 14,009 | 189 | 7,607 | 1,692 |
| Low to high | 19,969–25,028 | 13,768–15,003 | 167–201 | 7,512–7,776 | 1,537–1,740 |
| p99 in ms | 0.45 | 0.67 | 64.38 | 1.26 | 3.67 |
| HTTP 429 responses | 0 | 0 | 0 | 0 | 0 |
| **Public keys per second** | 5,000 | 14,008 | 203 | 6,207 | 2,993 |
| Low to high | 5,000–5,002 | 13,719–14,676 | 195–220 | 6,107–6,376 | 2,868–3,186 |
| p99 in ms | 1.25 | 0.63 | 61.34 | 1.81 | 2.87 |
| HTTP 429 responses | 613,793 | 0 | 0 | 0 | 0 |
| **Client credentials per second** | 2,103 | 2,592 | 67 | 546 | 547 |
| Low to high | 2,069–2,137 | 2,415–2,828 | 58–72 | 539–604 | 533–560 |
| p99 in ms | 3.41 | 2.69 | 109.96 | 12.43 | 10.82 |
| HTTP 429 responses | 0 | 0 | 0 | 0 | 0 |

[Download the 75 measurements](../tools/bench/results/2026-12-20.jsonl) or
[check the results yourself](#repeat-the-comparison).

**Discovery** was fastest on Signari in this run. **Client credentials** were fastest on Keycloak.
Signari issued about 19% fewer tokens per second than Keycloak.
The test measures the whole request. It does not isolate the reason for the difference.

**Public keys** reached Signari's [configured limit](https://github.com/Binary-ly/signari/blob/3f9131bb118dee53b8b81614b010e679c7c4206b/engine/internal/httpapi/server.go#L387-L395)
of 5,000 requests per second. Signari returned 613,793 HTTP 429 responses in these five windows.
Keycloak and ZITADEL served more successful requests per second.
Leave the limit in place when repeating this test. We did not measure how fast Signari could serve keys without it.

The run recorded 2,028,957 successful requests and no errors apart from throttling.
The results describe these installations, including the slower responses from authentik with four web workers.
They cannot predict the speed of an entire deployment or establish a security ranking.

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

We looked for the code that handles each protocol and starts its listener.
We checked whether it runs in the shipped service or only in tests.
Each link shows the relevant part of the product. A single file cannot prove that a feature is absent.

## How to read the table

We checked the self-hosted releases above on 20 December 2026.
**Built in** means the product provides the feature. You may still need to turn it on.
For example, in Keycloak you enable SCIM separately for each `realm`, a collection of accounts and applications.

The access control row gives one example per product. A second factor is another way to prove who you are.
The PKCE row lists ways an application can prove it started a sign-in request.
A setting for the application can restrict which method it can use.
The licence row covers the core server. Some projects have [separate terms for enterprise features](https://github.com/goauthentik/authentik/blob/c306447fdeff77b34c2600f70bc0c47d5edec516/LICENSE#L3-L8).

The feature table describes the release source. The measurements above cover specific requests.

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

## Repeat the comparison

These steps reproduce the three operations measured on 20 December 2026.
We used one Linux machine with 16 virtual cores and 32 GB of memory on an AMD EPYC 9655P.
All five services, nginx and PostgreSQL 16.16 shared four physical cores with two threads each.
The load generator had four other physical cores. Only one provider received benchmark traffic at a time.
Each provider had its own database in the same PostgreSQL cluster.
The cluster used the container disk, 2 GB of shared buffers, `fsync` and `synchronous_commit`.
Other workloads on the same host can affect these short runs.

We used one nginx process group with two workers on the loopback interface.
The client verified the certificate for each name. nginx passed requests to the local services
over HTTP with persistent connections and no response cache.
We used the same signing method and key size for all five services.
Each client used a secret and HTTP Basic authentication.

Prepare five disposable installations for the versions in the table.
Use test accounts and fresh keys. Never point a benchmark at a public sign-in service.
Give your local proxy a certificate trusted by the benchmark machine for the five names below.
Use a separate client with the client credentials grant in each installation.

| File order | Issuer | Settings for this run |
|---|---|---|
| A · Signari | `https://a.test` | The signed Linux release. Set the client's algorithm to `RS256`. We raised the organisation's token budget to 1,000,000 per minute. |
| B · Keycloak | `https://b.test/realms/example` | The release archive with OpenJDK 21, an optimised PostgreSQL build, local cache and a service account. |
| C · authentik | `https://c.test/application/o/example/` | The official server image with four web workers and a separate background worker. We set the base address, attached a signing certificate and used the application's client secret. |
| D · ZITADEL | `https://d.test` | The release binary with external Transport Layer Security ([TLS](glossary.md#tls)) termination and a machine account issuing signed access tokens. |
| E · Ory Hydra | `https://e.test` | The release binary with `strategies.access_token` set to `jwt`. We registered the client on the private administration interface. |

We requested `profile` for A, B, C and E, and `openid profile` for D.
Claims, key set sizes and database work differ between products.
For example, the key sets contained three, two, one, two and two keys respectively.
The first request for each sample token and the signature check are outside the timed window.

Prepare the input as described in [Five local providers](../tools/bench/README.md#five-local-providers).
The [runner](../tools/bench/compare.go) checks the issuer and endpoints and verifies a sample signed token for each provider.
It then runs five rounds. Each measures discovery, public keys and client credentials in that order.
The starting provider moves forward one place each round.
Each window uses four workers, two seconds of warm-up and five seconds of measurement.

Build from the repository root and use a private input file outside the checkout:

```sh
go -C tools/bench build -o ./bench .
./bench compare -check < "$FIXTURES"
./bench compare < "$FIXTURES" > rounds.jsonl
```

To verify the published records without starting any servers, run the [checker](../tools/bench/check_comparison.py)
from the repository root. Use `rounds.jsonl` as the input instead to check a new run:

```sh
python3 tools/bench/check_comparison.py tools/bench/results/2026-12-20.jsonl \
  v0.5.1 26.8.3 2026.11.1 v4.22.1 v26.2.0
```

The checker rejects missing, failed or reordered windows. It reports throttling separately.
For measurements on a larger database, see [Performance under load](performance.md).
