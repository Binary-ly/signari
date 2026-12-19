# Quickstart: an Express application

## Introduction

This guide connects an [Express](https://expressjs.com) application to Signari, so
that people sign in to it with their Signari account. The [example](../examples/express-quickstart/server.js) uses
[openid-client](https://github.com/panva/openid-client) for the protocol.

You need a Signari account on a running installation. On your computer, use Git,
Node.js 24 and npm.
Run the commands in Bash. Use port 3000 on the computer where you open your browser.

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
signari client create -org "$org_id" -client-id quickstart-express -name Quickstart \
  -redirect http://127.0.0.1:3000/callback
)
```

Copy the `client_secret` into a password manager now. Signari shows it once.
Keep it out of source control. The return address must match exactly,
including the port and any final slash.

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
cd examples/express-quickstart
npm ci
read -r -p 'Signari issuer: ' issuer
read -r -s -p 'Client secret: ' secret; printf '\n'
SIGNARI_ISSUER="$issuer" CLIENT_ID=quickstart-express CLIENT_SECRET="$secret" \
  REDIRECT_URI=http://127.0.0.1:3000/callback npm start
)
```

Open [`http://127.0.0.1:3000/login`](http://127.0.0.1:3000/login), sign in, and the page says who signed in. The
versions are pinned in `package.json`, and everything under them in
`package-lock.json`, which `npm ci` installs exactly.

If the engine's certificate is one your machine does not trust, as on a laptop, give
Node the certificate with `NODE_EXTRA_CA_CERTS=<file.pem>`. Never turn certificate
checking off.

## In compose

The `demo` profile of `deploy/docker-compose.yml` runs this example from its
[Dockerfile](../examples/express-quickstart/Dockerfile) as `demo-express`, the public
client `demo-express` of [deploy/demo/client.yaml](../deploy/demo/client.yaml), at
[`http://localhost:8091/login`](http://localhost:8091/login). With the settings that [Your first
application](first-application.md#1-start-signari-and-the-example-applications)
writes to `deploy/.env`, run this from the Signari repository root:

```sh
cd deploy && docker compose --profile first-run --profile demo up -d demo-express
```

It trusts the development CA under `deploy/tls` through `NODE_EXTRA_CA_CERTS`.

## What it does, and why each step is there

1. **Discovery.** `client.discovery` reads `/.well-known/openid-configuration` and
   refuses an issuer there that is not the one configured.
2. **The redirect out.** `/login` makes a fresh `state`, `nonce` and Proof Key for
   Code Exchange (PKCE) verifier for this one sign-in, puts the `state` in a cookie
   for the callback's path, and sends `code_challenge_method=S256`. Signari requires
   PKCE of every client by default, confidential ones included.
3. **The callback.** It takes the `state` back once, and only from the browser
   whose cookie holds it. Without the cookie, somebody could begin a sign-in, stop
   at the callback and send that link to you, and you would be signed in as them.
   `authorizationCodeGrant` sends the code and the verifier, authenticating
   with `client_secret_basic`, and checks the ID token's issuer, audience, expiry
   and nonce.
4. **The signature too.** openid-client does not check an ID token's signature by
   default. OpenID Connect lets a client trust the Transport Layer Security (TLS)
   connection to the token
   endpoint instead (Core, section 3.1.3.7). This example turns on
   `enableNonRepudiationChecks`, so the signature is checked against `jwks_uri` as
   well.

A [public client](glossary.md#public-client) has no secret: leave `CLIENT_SECRET` unset, register it with
`-public`, and the example authenticates with its `client_id` alone. PKCE ties the code exchange to the request that started it.

When something is refused, the message is Signari's own. What each one means is in
[Troubleshooting](troubleshooting.md).

## Next steps

- Check that the page shows the email address you signed in with. Stop the
  example with **Ctrl+C** in its terminal when you finish.
- If the sign-in fails, compare the callback address and client ID with
  the registration in step 1. See [Troubleshooting](troubleshooting.md).
- Follow [the code exchange](first-application.md#what-happens-when-you-click-sign-in)
  to see what the application checks.
