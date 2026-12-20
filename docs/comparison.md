# Compare discovery support

## Introduction

An application needs to know where to send people to sign in and where to exchange their sign-in codes.
OpenID Connect discovery lets it look up these addresses from a single starting address called the [issuer](glossary.md#issuer).

Use the table to find the discovery document for a test installation.
Each link points to a specific revision. A source check tells you how a product implements discovery.
It does not tell you how fast the product runs.

## Find the document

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
