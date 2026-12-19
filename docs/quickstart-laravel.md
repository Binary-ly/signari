# Quickstart: a Laravel application

## Introduction

This guide connects a [Laravel](https://laravel.com) application to Signari, so
that people sign in to it with their Signari account. The [example](../examples/laravel-quickstart/routes/web.php) uses
[jumbojett/openid-connect-php](https://github.com/jumbojett/OpenID-Connect-PHP) for
the protocol. You copy its routes and settings into a new Laravel project.

You need a Signari account on a running installation. On your computer, use Git,
PHP 8.4 and Composer.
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
signari client create -org "$org_id" -client-id quickstart-laravel -name Quickstart \
  -redirect http://127.0.0.1:8000/callback
)
```

Copy the `client_secret` into a password manager now. Signari shows it once.
Keep it out of source control. The return address must match exactly,
including the port and any final slash.

The PHP library expects an RSA signature. Select RS256 for this application
before signing in:

```sh
signari client set-alg -client-id quickstart-laravel -alg RS256
```

With the default ES256 algorithm the library reports "No support for
signature type: ES256".

## 2. Run it

On your development computer, open a Bash terminal. If you already have the
repository, go to its root folder. Otherwise, download a copy and enter it:

```sh
git clone --depth 1 https://github.com/Binary-ly/signari.git && cd signari
```

Create a new Laravel project alongside the repository and copy the example
files into it. Use an empty destination because this replaces its routes:

```sh
(
set -e
example="$PWD/examples/laravel-quickstart"
cd ..
composer create-project laravel/laravel:13.11.0 myapp
cd myapp
composer require jumbojett/openid-connect-php:1.0.2
cp -R "$example/app" "$example/config" "$example/routes" .
)
```

Back at the repository root, edit `../myapp/.env`. Replace the example issuer with your Signari address
and `<client-secret>` with the secret from step 1:

```text
SIGNARI_ISSUER=https://login.example.com
SIGNARI_CLIENT_ID=quickstart-laravel
SIGNARI_CLIENT_SECRET="<client-secret>"
SIGNARI_REDIRECT_URI=http://127.0.0.1:8000/callback
```

From the repository root, run `cd ../myapp` and then `php artisan serve`. Open [`http://127.0.0.1:8000/login`](http://127.0.0.1:8000/login), sign in, and the page
says who signed in. For a certificate your machine does not trust, set
`SIGNARI_CA_FILE=<file.pem>`. Never turn certificate checking off.

## In compose

The `demo` profile of `deploy/docker-compose.yml` runs this example from its
[Dockerfile](../examples/laravel-quickstart/Dockerfile) as `demo-laravel`, at
[`http://localhost:8095/login`](http://localhost:8095/login). With the settings that [Your first
application](first-application.md#1-start-signari-and-the-example-applications)
writes to `deploy/.env`, run this from the Signari repository root:

```sh
cd deploy && docker compose --profile first-run --profile demo up -d demo-laravel
```

The image does what step 2 does, with the settings taken from the container's
environment instead of an `.env`, and sessions kept in files, so there is no database.
It makes an `APP_KEY` each time it starts unless it is given one, so none is built into
it, and runs `php artisan serve`. Its client, `demo-laravel` in
[deploy/demo/client.yaml](../deploy/demo/client.yaml), is public and set to RS256 there,
for the reason step 1 gives. The library authenticates a client with no secret by its
`client_id` and the Proof Key for Code Exchange (PKCE) verifier alone. It trusts the
development CA under
`deploy/tls` through `SIGNARI_CA_FILE`.

## What it does, and why each step is there

1. **The client, made to live in Laravel.** The library keeps a sign-in's state,
   nonce and PKCE verifier in PHP's own session, and sends a redirect by writing a
   header and calling `exit`. `exit` would skip Laravel saving its session.
   `SignariClient` keeps them in Laravel's session instead and hands the redirect back
   to the route as a response. `S256` is set, since Signari requires PKCE of every
   client, confidential ones included.
2. **The callback checks the state first.** The library compares the `state` only
   after it has spent the code at the token endpoint. The route compares it before,
   so a code nobody here asked for is never redeemed.
3. **Then the library** exchanges the code with the verifier over
   `client_secret_basic`, each half form-encoded as Signari decodes them. It checks
   the ID token's signature against `jwks_uri`, then its issuer, audience, expiry and
   nonce.

A [public client](glossary.md#public-client) has no secret: leave `SIGNARI_CLIENT_SECRET` empty and register it with
`-public`.

## Next steps

- Check that the page shows the email address you signed in with. Stop the
  example with **Ctrl+C** in its terminal when you finish.
- If the sign-in fails, compare the callback address and client ID with
  the registration in step 1. See [Troubleshooting](troubleshooting.md).
- Follow [the code exchange](first-application.md#what-happens-when-you-click-sign-in)
  to see what the application checks.
