# Quickstart: a Django application

## Introduction

This guide connects a [Django](https://www.djangoproject.com) application to
Signari, so that people sign in to it with their Signari account. The [example](../examples/django-quickstart/quickstart/views.py)
uses [Authlib](https://authlib.org)'s Django client for the protocol.

You need a Signari account on a running installation. On your computer, use Git,
Python 3.14, `venv` and pip.
Run the commands in Bash. Use port 8000 on the computer where you open your browser.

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
signari client create -org "$org_id" -client-id quickstart-django -name Quickstart \
  -redirect http://127.0.0.1:8000/callback/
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
cd examples/django-quickstart
python3 -m venv venv
./venv/bin/pip install --require-hashes -r requirements.txt
read -r -p 'Signari issuer: ' issuer
read -r -s -p 'Client secret: ' secret; printf '\n'
SIGNARI_ISSUER="$issuer" CLIENT_ID=quickstart-django CLIENT_SECRET="$secret" \
  DJANGO_SECRET_KEY="$(./venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(48))')" \
  REDIRECT_URI=http://127.0.0.1:8000/callback/ \
  ./venv/bin/python manage.py runserver 127.0.0.1:8000
)
```

Open [`http://127.0.0.1:8000/login/`](http://127.0.0.1:8000/login/), sign in, and the page says who signed in. The
versions are pinned in `requirements.in`, and `requirements.txt`, compiled from it, pins
everything under them with their hashes. `runserver` is Django's development server;
serve it as you serve any Django application. For a certificate your machine does not
trust, give requests the certificate with `REQUESTS_CA_BUNDLE=<file.pem>`.

## In compose

The `demo` profile of `deploy/docker-compose.yml` runs this example from its
[Dockerfile](../examples/django-quickstart/Dockerfile) as `demo-django`, the public client
`demo-django` of [deploy/demo/client.yaml](../deploy/demo/client.yaml), at
[`http://localhost:8093/login/`](http://localhost:8093/login/). With the settings that [Your first
application](first-application.md#1-start-signari-and-the-example-applications)
writes to `deploy/.env`, run this from the Signari repository root:

```sh
cd deploy && docker compose --profile first-run --profile demo up -d demo-django
```

The image makes a `DJANGO_SECRET_KEY` each time it starts unless it is given one, so
none is built into it. It trusts the development certificate authority (CA) under
`deploy/tls` through
`REQUESTS_CA_BUNDLE`.

Python 3.13 and later hold a CA certificate to RFC 5280, which says one MUST carry
`keyUsage`. A CA without it is refused with "CA cert does not include key usage
extension", whatever else is right about the chain. The development CA carries it. A
CA of your own may not, and reissuing it with `keyUsage = critical, keyCertSign,
cRLSign` from the same key keeps every certificate it signed valid.

## What it does, and why each step is there

1. **Discovery.** Authlib reads the document from the configured issuer, and holds the
   ID token to the issuer that document names. It does not compare that issuer with
   the one configured, so `/login/` does, and refuses a document naming another.
2. **The redirect out.** `authorize_redirect` makes the `state`, `nonce` and Proof Key
   for Code Exchange (PKCE) verifier (`code_challenge_method` `S256`, which Signari requires of every client)
   and keeps them in the session. The session is a signed cookie, so the quickstart
   needs no database.
3. **The callback.** `authorize_access_token` takes the state back once and refuses
   one this browser never began. It exchanges the code with the verifier over
   `client_secret_basic`. It checks the ID token's signature against `jwks_uri`, then
   its issuer, audience, expiry and nonce.

A [public client](glossary.md#public-client) has no secret: leave `CLIENT_SECRET` unset, register it with `-public`,
and it authenticates with `none`, and uses PKCE to tie the exchange to the original request.

## Next steps

- Check that the page shows the email address you signed in with. Stop the
  example with **Ctrl+C** in its terminal when you finish.
- If the sign-in fails, compare the callback address and client ID with
  the registration in step 1. See [Troubleshooting](troubleshooting.md).
- Follow [the code exchange](first-application.md#what-happens-when-you-click-sign-in)
  to see what the application checks.
