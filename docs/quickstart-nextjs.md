# Quickstart: a Next.js application

## Introduction

This guide connects a [Next.js](https://nextjs.org) application, using the App
Router, to Signari, so that people sign in to it with their Signari account. The [example](../examples/nextjs-quickstart/lib/signari.js)
uses [openid-client](https://github.com/panva/openid-client) in two route
handlers: `/login` and `/callback`.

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
signari client create -org "$org_id" -client-id quickstart-nextjs -name Quickstart \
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
cd examples/nextjs-quickstart
npm ci && npm run build
read -r -p 'Signari issuer: ' issuer
read -r -s -p 'Client secret: ' secret; printf '\n'
SIGNARI_ISSUER="$issuer" CLIENT_ID=quickstart-nextjs CLIENT_SECRET="$secret" \
  REDIRECT_URI=http://127.0.0.1:3000/callback npm start
)
```

Open [`http://127.0.0.1:3000/login`](http://127.0.0.1:3000/login), sign in, and the page says who signed in. The
versions are pinned in `package.json`, and everything under them in
`package-lock.json`, which `npm ci` installs exactly. For a certificate your machine does not trust,
give Node the certificate with `NODE_EXTRA_CA_CERTS=<file.pem>`.

## In compose

The `demo` profile of `deploy/docker-compose.yml` runs this example from its
[Dockerfile](../examples/nextjs-quickstart/Dockerfile) as `demo-nextjs`, the public client
`demo-nextjs` of [deploy/demo/client.yaml](../deploy/demo/client.yaml), at
[`http://localhost:8092/login`](http://localhost:8092/login). With the settings that [Your first
application](first-application.md#1-start-signari-and-the-example-applications)
writes to `deploy/.env`, run this from the Signari repository root:

```sh
cd deploy && docker compose --profile first-run --profile demo up -d demo-nextjs
```

The image runs `next build` once; the settings are read when the container starts,
since both routes are dynamic. It listens on `PORT` (8092 here) and trusts the
development CA under `deploy/tls` through `NODE_EXTRA_CA_CERTS`.

## What it does, and why each step is there

1. **Discovery,** once per process, in `lib/signari.js`. The issuer the document
   names has to be the one configured. A discovery that failed, because Signari
   was not answering yet, is not kept, so the next sign-in tries again.
2. **`/login`** makes a fresh `state`, `nonce` and Proof Key for Code Exchange (PKCE)
   verifier and keeps them in a
   cookie of their own: httpOnly, for `/callback` alone, ten minutes. A route handler
   cannot rely on memory between two requests. Signari requires PKCE of every client,
   and `S256` only. Both handlers are `force-dynamic`. Prerendered, `/login` would
   hand everybody the one state it was built with.
3. **`/callback`** takes that cookie once, refuses a `state` it does not match, and
   exchanges the code with the verifier over `client_secret_basic`. It checks the ID
   token's issuer, audience, expiry and nonce, and its signature against `jwks_uri`.
   openid-client checks the signature only when told to (`enableNonRepudiationChecks`),
   since OpenID Connect lets a client trust the Transport Layer Security (TLS)
   connection instead.

A [public client](glossary.md#public-client) has no secret: leave `CLIENT_SECRET` unset and register it with
`-public`.

## Next steps

- Check that the page shows the email address you signed in with. Stop the
  example with **Ctrl+C** in its terminal when you finish.
- If the sign-in fails, compare the callback address and client ID with
  the registration in step 1. See [Troubleshooting](troubleshooting.md).
- Follow [the code exchange](first-application.md#what-happens-when-you-click-sign-in)
  to see what the application checks.
