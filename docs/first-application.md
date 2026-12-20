# Your first application

## Introduction

Sign in to a local example with a Signari account. You will see your email
address in the example without giving the application your password.

You need Git, Docker with Compose, and a Bash terminal. The example uses
ports 8097 and 8099. Docker runs the database, Signari and the example for
you. Use a private development machine and a password you do not use elsewhere.

> [!NOTE]
> Already installed Signari on a server? Connect the
> [Go example](quickstart-go.md) to it instead of starting a second copy.

## 1. Start Signari and the example applications

The example uses Docker's host networking so that it can reach the same
sign-in address as your browser. On Linux with Docker Engine, this works
without a settings change. On Docker Desktop 4.34 or later, sign in and open
**Settings → Resources → Network**. Turn on **Enable host networking** and
select **Apply and restart**.

If you have done this before, open your existing `signari/deploy` folder.
Keep the original `.env` file and skip to the start command below.

Docker needs to read files from the folder where you download Signari.
On a Mac with Colima, use your home folder, which Colima shares by default.
A temporary folder such as `/private/tmp` may be invisible to Docker.

For a first run, download Signari into your home folder and enter `deploy`:

```sh
git clone --depth 1 https://github.com/Binary-ly/signari.git "$HOME/signari" &&
  cd "$HOME/signari/deploy"
```

For this local example, keep `you@example.com` or use another test address.
You do not need an inbox. Signari prints the invitation in your terminal.
Use the same address when you sign in.

Run this in `deploy` to create a private settings file. It stops if the file already exists:

```sh
(umask 077; set -C; cat > .env <<EOF
SIGNARI_ROOT_KEY=$(head -c 32 /dev/urandom | base64)
SIGNARI_FIRST_EMAIL=you@example.com
SIGNARI_TLS_CERT=/tls/engine.crt
SIGNARI_TLS_KEY=/tls/engine.key
EOF
)
```

The file contains four settings:

- `SIGNARI_ROOT_KEY` is a new random "root key", the secret Signari encrypts its
  own keys with;
- `SIGNARI_FIRST_EMAIL` is the address of the first person who may sign in;
- `SIGNARI_TLS_CERT` and `SIGNARI_TLS_KEY` let Signari serve HTTPS, with a
  certificate made for development.

Keep the file. Signari cannot read its own keys under a different root key, so
every later start needs this one.

Start the Go example, called `demo`, and the services it needs:

```sh
docker compose --profile first-run --profile demo up -d demo
```

The first build can take several minutes. Check which services are running:

```sh
docker compose --profile first-run --profile demo ps -a
```

Look for `postgres`, `engine` and `demo` running. The setup jobs
`migrate`, `bootstrap` and `demo-client` finish with exit code 0.
If a service exits with code 1, [check the Docker logs](#if-something-goes-wrong)
before continuing.

## 2. Accept the development certificate

On the computer running Docker, open the readiness check in your browser.
Keep this guide open in another tab.

[`https://localhost:8099/readyz`](https://localhost:8099/readyz)

Your browser may warn that the connection is not private. The local example
uses a development certificate, which lets it serve HTTPS on your computer.
Your browser does not know who issued it.

Check that you started the example yourself and that the address is exactly
`https://localhost:8099/readyz`. If your browser offers a temporary exception,
limit it to that address. Chrome can label the choice **Proceed to localhost (unsafe)**.
If you use that choice for this local demo, use a disposable browser profile
and delete it when you finish. Never install the demo certificate in your
computer's trust store. If your browser blocks the connection, leave the protection
in place. Use the [server installation](installation.md) with a trusted
certificate instead.

> [!WARNING]
> The development keys are public. Never trust the example certificate authority
> system-wide or use these keys for a real deployment.

When you see `{"status":"ready"}`, Signari can reach the database and is
ready for sign-in. Continue to step 3. If you see `not_ready`, wait a few
seconds and refresh the page.

If you see `404 page not found`, check that the address ends in `/readyz`.
Signari has no home page at `/`.

## 3. Create your account

An "organisation" holds the people and applications that belong together.
On the first run, Signari creates one for you and prints a private invitation.
If you already created your account, [go to step 4](#4-sign-in-to-the-example-application).

Find your invitation in the setup log:

```sh
docker compose logs bootstrap
```

Among the lines it prints, after the name of the service, is a message like this
one:

```text
The first person, you@example.com, finishes setting up here, once, within 72h0m0s:

  https://localhost:8099/signup?invite=...
```

Open the link in your browser. The page is called **Create your account**. Choose
a password of at least 15 characters, such as four unrelated words, and press
**Create account**. When you see **Account created**, skip the **Sign in**
link on that page. Start from the example in step 4 so Signari knows
which application to send you back to.

## 4. Sign in to the example application

In the same browser, open the Go example.

[`http://localhost:8097/login`](http://localhost:8097/login)

Your browser takes you to Signari's **Sign in** page on port 8099.
Under **Username or email**, enter your email address. Enter the password you
chose, and press **Sign in**.

Signari then asks whether the **Demo application** may have access to your
account. Press **Allow**.

Your browser goes back to the application, which says:

```text
Signed in as you@example.com.
```

That is a real sign-in. The application never saw your password. It learned
your email address from an "ID token", a signed statement from Signari about who
you are. Before it believed the token, it checked Signari's signature, that the
token was meant for it, and that it had not expired.

## What happens when you click Sign in

You have completed your first sign-in. You can [try single sign-on](#6-sign-in-to-the-others),
[stop the demo](#7-stop-when-you-are-done) or follow the exchange below.

The example uses OpenID Connect, a protocol that lets an application check
who signed in. The browser carries a short-lived code back to the application.
The application exchanges it directly with Signari for tokens.

![Your browser takes you to Signari and back. The application exchanges the code and checks the ID token.](img/first-sign-in.svg)

The four arrows in the diagram show who sends each message.

1. **The application sends your browser to Signari.** You opened
   `http://localhost:8097/login`. The example sent you to
   `https://localhost:8099/oauth2/authorize`. It gave Signari its
   [client ID](glossary.md#client-id), `demo`, and the address for your
   return, `http://localhost:8097/callback`. This address is the
   [redirect URI](glossary.md#redirect-uri).

   Signari checked that the application and return address matched its
   records. A mistake here would have stopped the sign-in before the browser
   could go to the wrong address.

2. **Signari sends you back with a code.** You entered your password on
   Signari's page and allowed the example to see your details. Signari
   started a [session](glossary.md#session) so you could sign in again
   without entering your password. Your browser returned to the application
   with an [authorization code](glossary.md#authorization-code).
   The code works once and expires after 60 seconds.

3. **The application exchanges the code.** Before sending you to Signari,
   the application made a random value called a "verifier". It kept the
   verifier and sent Signari a fingerprint of it. The application now sends
   the code and the verifier directly to `https://localhost:8099/oauth2/token`.

   Signari checks that the code belongs to `demo` and that the verifier
   matches the fingerprint. Someone who copies the code alone cannot use it.
   This check is called [Proof Key for Code Exchange (PKCE)](glossary.md#pkce).
   Signari requires it by default.

4. **Signari returns a signed answer.** One part of the answer is an
   [ID token](glossary.md#id-token). The application checks its signature
   using Signari's published keys. It checks who issued the token, which
   application it names and when it expires. It then shows your email address.
   A detail like your email address in a token is called a [claim](glossary.md#claim).

The application also checks that this answer belongs to the sign-in you started.
It creates two fresh values each time you open `/login`:

- The [state](glossary.md#state) ties the returning browser to the one
  that started signing in. The application compares it with a cookie before
  exchanging the code.
- The [nonce](glossary.md#nonce) ties the ID token to this request.
  The application compares it with the value it saved before showing your details.

[How Signari works](how-signari-works.md) explains sessions, tokens and claims in
more detail.

## 5. Register an application of your own

This step is optional. It creates a registration, without starting another application.

Signari registered the examples from `deploy/demo/client.yaml`. The first entry looks like this:

```yaml
version: 1
clients:
  - client_id: demo
    name: Demo application
    public: true
    redirect_uris: [http://localhost:8097/callback]
```

You can also register an application with one command. Signari's commands call
an application a "client", which is the protocols' word for it. To register a new one, run this once in `deploy`:

```sh
docker compose exec engine /signari client create -client-id my-first-app \
  -name "My first application" -redirect http://localhost:8090/callback
```

In this example:

- `-client-id` is the name the application gives when it talks to Signari;
- `-name` is the name people see when Signari asks them to allow it;
- `-redirect` is the address Signari sends people back to. It must match exactly,
  so `http://localhost:8090/callback/` with a final slash is a different address.

Signari answers with the registration, and a secret:

```text
client my-first-app (confidential)
  redirect_uri http://localhost:8090/callback
  client_secret ...
  (shown once)
```

The application uses this secret to identify itself to Signari. Save it in a
password manager now. Signari shows it only once. An application that runs in a browser or on a phone cannot
keep a secret. Register that kind with `-public`, and it relies on PKCE alone.

This registration reserves `http://localhost:8090/callback` for your application.
Opening that address only works when you run an application there.
Each framework guide registers its own example with its own client ID.

## 6. Sign in to the others

Keep the browser from step 4 open and leave the Go example running.
You only need one more application to try "single sign-on".
This means you can sign in to a second application without entering your password again.

### Try Express

Check that port 8091 is free. In `deploy`, start the Express example:

```sh
docker compose --profile first-run --profile demo up -d demo-express
```

Open Express in the same browser, using the same profile.

[`http://localhost:8091/login`](http://localhost:8091/login)

When Signari asks for permission, select **Allow**. Express shows the
same email address as the Go example. If you had to enter your password
again, sign in to the Go example and try Express without closing the browser.

### Try all six examples

This is optional. To run the other frameworks too, make sure nothing else
is using ports 8091 to 8095. The first build downloads each framework and can take
several minutes. Run this in `deploy`:

```sh
docker compose --profile first-run --profile demo up -d
```

Once the build finishes, choose an address to open in the same browser.
The framework names link to the guides for building your own application.

| Framework guide | Open on this computer |
|---|---|
| [Go](quickstart-go.md) | [`http://localhost:8097/login`](http://localhost:8097/login) |
| [Express](quickstart-express.md) | [`http://localhost:8091/login`](http://localhost:8091/login) |
| [Next.js](quickstart-nextjs.md) | [`http://localhost:8092/login`](http://localhost:8092/login) |
| [Django](quickstart-django.md) | [`http://localhost:8093/login/`](http://localhost:8093/login/) |
| [Spring Boot](quickstart-spring.md) | [`http://localhost:8094/`](http://localhost:8094/) |
| [Laravel](quickstart-laravel.md) | [`http://localhost:8095/login`](http://localhost:8095/login) |

In the Spring Boot example, select **Sign in with Signari** to begin.

## 7. Stop when you are done

Stop everything you started:

```sh
docker compose --profile first-run --profile demo down
```

This keeps the database. Keep `.env` too. Without its root key, Signari
cannot open the keys in the database. To return later, run the start
command from step 1 and sign in with your existing account.

> [!WARNING]
> Adding `-v` to `down` deletes the database volume and your account.
> Use it only when you want to discard this example.

## If something goes wrong

- **Docker reports exit code 1.** In `deploy`, run `docker compose --profile first-run --profile demo ps -a`.
  Find the first service that failed. If PostgreSQL stopped, run `docker compose logs postgres`.
  Services waiting for it may have empty logs. For the engine or demo client,
  use `docker compose logs engine` or `docker compose logs demo-client`.
  If Docker cannot find `/demo/client.yaml`,
  [check which folders Docker can read](troubleshooting.md#docker-cannot-find-the-demo-files).
  The same problem can cause a database password error.
- **The browser cannot connect or keeps showing `not_ready`.** Check the services in step 1
  and run `docker compose logs engine`. Return to [the readiness check](#2-accept-the-development-certificate)
  once the engine is listening.
- **Express refuses the connection.** Run `docker compose logs demo-express`.
  A container can start and then restart before the application accepts requests.
  For a permission error, check that the application can read the files named in the error.
- **A build cannot verify a certificate.** If your network uses a proxy, ask
  your administrator for the trusted certificate bundle for container builds.
  Keep certificate verification enabled.
- **The invitation is missing.** If you already used it, use the account
  you created. Restarting with the same database keeps your account.
- **The application shows a sign-in error.** Find the message in
  [Troubleshooting](troubleshooting.md#when-an-application-cannot-sign-in).
  Start again from [the Go example](#4-sign-in-to-the-example-application) after the fix.

## Next steps

- Connect a real application with the guide for its framework: [Go](quickstart-go.md),
  [Express](quickstart-express.md), [Next.js](quickstart-nextjs.md),
  [Django](quickstart-django.md), [Spring Boot](quickstart-spring.md) or
  [Laravel](quickstart-laravel.md).
- Read [How Signari works](how-signari-works.md), now that you have seen it
  work.
- [Install Signari](installation.md) on a server, for people other than you.
