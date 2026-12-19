# Quickstart: a Go application

## Introduction

This guide connects a Go application to Signari, so that people sign in to it
with their Signari account. The [example](../examples/go-quickstart/main.go) uses nothing outside
Go's standard library.

It uses Proof Key for Code Exchange (PKCE) to protect the sign-in code.
It checks the signed [ID token](glossary.md#id-token) before showing your email address.

You need a Signari account on a running installation. On your computer, use Git
and Go 1.22 or later.
Run the commands in Bash. Use port 8090 on the computer where you open your browser.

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
signari client create -org "$org_id" -client-id quickstart-go -name Quickstart \
  -redirect http://127.0.0.1:8090/callback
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
cd examples/go-quickstart
read -r -p 'Signari issuer: ' issuer
read -r -s -p 'Client secret: ' secret; printf '\n'
SIGNARI_ISSUER="$issuer" CLIENT_ID=quickstart-go CLIENT_SECRET="$secret" \
  REDIRECT_URI=http://127.0.0.1:8090/callback go run .
)
```

Open [`http://127.0.0.1:8090/login`](http://127.0.0.1:8090/login), sign in, and the page says who signed in.

## In compose

The `demo` profile of `deploy/docker-compose.yml` runs this example from its
[Dockerfile](../examples/go-quickstart/Dockerfile) as `demo`, the public client `demo` of
[deploy/demo/client.yaml](../deploy/demo/client.yaml), at [`http://localhost:8097/login`](http://localhost:8097/login).
[Your first application](first-application.md) gives the commands. It trusts the development CA
under `deploy/tls` through `SSL_CERT_FILE`. To run the other examples too, follow [Sign in to the others](first-application.md#6-sign-in-to-the-others).

## What it does, and why each step is there

1. **Discovery.** It reads `/.well-known/openid-configuration` and refuses to
   start when the issuer there is not the one configured. An application that
   took another issuer would accept tokens minted for someone else.
2. **The redirect out.** `/login` makes a fresh `state`, `nonce` and PKCE
   verifier for this one sign-in, keeps them, puts the `state` in a cookie for
   the callback's path, and sends the browser to the
   authorization endpoint with the verifier's SHA-256 as `code_challenge` and
   `code_challenge_method=S256`. Signari requires PKCE of every client by
   default, confidential ones included, and accepts only `S256`.
3. **The callback.** It takes the `state` back once, and only from the browser
   whose cookie holds it. Without the cookie, somebody could begin a sign-in, stop
   at the callback and send that link to you, and you would be signed in as them.
   It sends the code, the same `redirect_uri` and the verifier to the token
   endpoint, authenticating with `client_secret_basic`, each half form-encoded
   first, as Signari decodes them.
4. **The ID token.** It checks the signature with the key the token's `kid`
   names, from `jwks_uri` (ES256 by default; RS256 for a client set to it), then
   `iss`, `aud`, `exp` and `nonce`. Only then does it believe who signed in.

A public client, such as a single-page or native application, has no secret.
Leave `CLIENT_SECRET` unset and register it with `-public`, and it sends its
`client_id` with the code instead. PKCE ties the code exchange to the original request.

## Next steps

- Check that the page shows the email address you signed in with. Stop the
  example with **Ctrl+C** in its terminal when you finish.
- If the sign-in fails, compare the callback address and client ID with
  the registration in step 1. See [Troubleshooting](troubleshooting.md).
- Follow [the code exchange](first-application.md#what-happens-when-you-click-sign-in)
  to see what the application checks.
