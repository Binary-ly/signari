# Quickstart: a Spring Boot application

## Introduction

This guide connects a [Spring Boot](https://spring.io/projects/spring-boot)
application to Signari, so that people sign in to it with their Signari account.
The [example](../examples/spring-quickstart/src/main/java/dev/signari/quickstart/SecurityConfig.java)
uses Spring Security's OAuth 2.0 client for the protocol.

You need a Signari account on a running installation. On your computer, use Git,
Java 17 and Maven.
Run the commands in Bash. Use port 8096 on the computer where you open your browser.

> [!NOTE]
> To try the example without registering an application yourself, use
> [the local Docker tutorial](first-application.md) instead.

## 1. Register the application

On the Signari host, [load your settings](cli.md#before-you-run-a-command).
Copy the `Organisation` value from the [setup summary](installation.md#what-you-have-now)
when prompted. The [redirect URI](glossary.md#redirect-uri) is where
Signari sends your browser back after sign-in.

Register a [confidential client](glossary.md#confidential-client), an application
that can keep a secret on its own server:

```sh
(
set -e
read -r -p 'Organisation ID: ' org_id
signari client create -org "$org_id" -client-id quickstart-spring -name Quickstart \
  -redirect http://127.0.0.1:8096/login/oauth2/code/signari
)
```

Copy the `client_secret` into a password manager now. Signari shows it once.
Keep it out of source control. The return address must match exactly,
including the port and any final slash.

Spring builds its callback from the address you open and the registration
name `signari`. Port 8096 leaves port 8080 free for Signari.

## 2. Run it

On your development computer, open a Bash terminal. If you already have the
repository, go to its root folder. Otherwise, download a copy and enter it:

```sh
git clone --depth 1 https://github.com/Binary-ly/signari.git && cd signari
```

Run the example from the repository root. At the first prompt, enter
the exact [issuer](glossary.md#issuer) from setup, such as `https://login.example.com`.
At the second, paste the secret from step 1 and press Enter. Bash hides the secret as you type.
Copy the whole block so the prompts run together:

```sh
(
set -e
cd examples/spring-quickstart
mvn package
read -r -p 'Signari issuer: ' issuer
read -r -s -p 'Client secret: ' secret; printf '\n'
SIGNARI_ISSUER="$issuer" CLIENT_ID=quickstart-spring CLIENT_SECRET="$secret" \
  PORT=8096 java -jar target/spring-quickstart-1.0.0.jar
)
```

Open [`http://127.0.0.1:8096/`](http://127.0.0.1:8096/), follow the link, sign in, and `/me` says who signed in.
For a certificate your machine does not trust, import it into a
truststore with `keytool -importcert` and start Java with
`-Djavax.net.ssl.trustStore=<file> -Djavax.net.ssl.trustStorePassword=<password>`.

## In compose

The `demo` profile of `deploy/docker-compose.yml` runs this example from its
[Dockerfile](../examples/spring-quickstart/Dockerfile) as `demo-spring`, the public client
`demo-spring` of [deploy/demo/client.yaml](../deploy/demo/client.yaml), with
`CLIENT_AUTH=none`, at [`http://localhost:8094/`](http://localhost:8094/). With the settings that [Your
first application](first-application.md#1-start-signari-and-the-example-applications)
writes to `deploy/.env`, run this from the Signari repository root:

```sh
cd deploy && docker compose --profile first-run --profile demo up -d demo-spring
```

Given `SIGNARI_CA_FILE`, the image imports that certificate into a truststore of its
own each time it starts, under a password made then, and Java trusts only it; the demo
gives it the development CA under `deploy/tls`. Spring reads the discovery document as
it starts, so it exits until the engine answers, and compose starts it again.

## What it does, and the two settings Signari needs

`application.properties` names Signari by `issuer-uri`. Spring reads the discovery
document at start and refuses one naming another issuer. The registration uses
`client_secret_basic`, scopes `openid email profile`, and Spring's redirect pattern.

`SecurityConfig` adds the two things Spring does not assume:

1. **Proof Key for Code Exchange (PKCE) for a confidential client.** Signari requires
   it of every client and
   accepts only `S256`. Spring adds it by itself only for public clients, so the
   authorization request resolver is given `OAuth2AuthorizationRequestCustomizers.withPkce()`.
2. **The ID token's algorithm.** Spring checks the ID token's signature against the
   published keys, then its issuer, audience, expiry and nonce. It expects RS256
   unless told otherwise, and Signari signs with ES256 by default. The
   `OidcIdTokenDecoderFactory` bean names ES256. A client set to another algorithm
   with `signari client set-alg` names that one there instead.

A [public client](glossary.md#public-client) has no secret: leave `CLIENT_SECRET` unset, set `CLIENT_AUTH=none`, and
register it with `-public`. A refused sign-in sends the browser to Spring's
`/login?error`; the engine's own message is in its log and in
[Troubleshooting](troubleshooting.md).

## Next steps

- Check that the page shows the email address you signed in with. Stop the
  example with **Ctrl+C** in its terminal when you finish.
- If the sign-in fails, compare the callback address and client ID with
  the registration in step 1. See [Troubleshooting](troubleshooting.md).
- Follow [the code exchange](first-application.md#what-happens-when-you-click-sign-in)
  to see what the application checks.
