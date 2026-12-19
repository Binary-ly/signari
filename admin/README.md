# The Signari console

## Introduction

The console is the web application administrators use to manage people,
groups and applications. If you already have a running console, start with
[the configuration screens](../docs/console-configuration.md).

This guide covers the Laravel and Filament console. It reads through
`core_v1`, a set of PostgreSQL views that show only records for the selected
organisation. The `signari_admin` database role cannot write the engine's
tables. The console sends changes to [the Admin API](../docs/admin-api.md).

## Run it with Docker Compose

The compose stack in `deploy/` runs the console on request, beside the engine:

```sh
cd deploy
CONSOLE_APP_KEY=base64:$(head -c 32 /dev/urandom | base64) \
SIGNARI_ADMIN_ADDR=:8081 SIGNARI_ADMIN_INSECURE=1 \
  docker compose --profile console up -d
docker compose exec engine /signari admin-token create -name console -org '<org-uuid>' \
  -scopes users:write,clients:write,groups:write,organizations:write,subjects:erase,subjects:export,config:read
# set SIGNARI_ADMIN_TOKEN to the token it printed, and run the first command again
docker compose exec console php artisan signari:operator-create you@example.com --break-glass --org '<org-uuid>'
```

It is then at `http://localhost:8098/admin`. The last command makes the
break-glass account and prints its password once; that account's first sign-in
sets up its second factor. [Deployment artefacts](../docs/deployment-artefacts.md)
says what the images hold, and the Helm chart runs the console too, when
`console.enabled` is set.

## Run it for development

You need PHP 8.3 or later, Composer, Node.js and a PostgreSQL database the engine has
migrated, with a password set on `signari_admin`.

```sh
composer install && npm install && npm run build
cp .env.example .env && php artisan key:generate
# in .env: DB_* as signari_admin, never a superuser, and SIGNARI_ADMIN_URL and
# SIGNARI_ADMIN_TOKEN for the engine's Admin API
php artisan migrate                 # the console's own tables, in the admin schema
php artisan signari:operator-create you@example.com --break-glass --org '<org-uuid>'
composer dev                        # the server, the queue, the logs and Vite together
```

## Signing in

Administrators sign in through Signari itself, with a second factor, once
`SIGNARI_ISSUER` and the console's own client, `SIGNARI_CONSOLE_CLIENT_ID`, are
set. [Signing in to the console through Signari](../docs/admin-tokens.md#signing-in-to-the-console-through-signari)
sets that up. A password then admits only the break-glass account, the way in
when Signari is what is down.

Without those settings, administrators sign in with the console's own accounts.
Every account that signs in with a password has a second factor, an authenticator
app, and recovery codes, and an account without one is sent to set it up before
any other screen. Setting the factor up, replacing it or removing it ends every
other session that account holds, and every remember-me cookie issued before. The
session doing it is kept. Open sessions are ended this way only with the default
`SESSION_DRIVER=database`; with another driver, remember-me cookies are still
ended, but open sessions run to their expiry.

## Settings

The console reads its settings from its environment. `.env.example` lists them.
These are the ones particular to Signari:

| | |
|---|---|
| `DB_USERNAME`, `DB_PASSWORD` | `signari_admin` and its password. As a superuser, every boundary check would pass for the wrong reason |
| `SIGNARI_ADMIN_URL`, `SIGNARI_ADMIN_TOKEN` | The engine's Admin API, and the token the console writes with |
| `SIGNARI_ADMIN_CLIENT_CERT`, `SIGNARI_ADMIN_CLIENT_KEY` | A client certificate for the Admin API, when it asks for one |
| `SIGNARI_ISSUER`, `SIGNARI_CONSOLE_CLIENT_ID`, `SIGNARI_CONSOLE_CLIENT_SECRET`, `SIGNARI_CONSOLE_REDIRECT_URI` | Signing in through Signari, as above |
| `TRUSTED_PROXIES` | The proxies in front that end TLS, as addresses or CIDR ranges. Only a named proxy is believed when it says a request came over HTTPS |
| `SESSION_SECURE_COOKIE` | The session cookie is `Secure` whenever `APP_URL` is `https://`; this overrides it either way |

`.env.example` ships with `APP_DEBUG=false`, because a debug page shows the
environment and the database password to whoever triggers an error.
[Configuration screens in the console](../docs/console-configuration.md) describes
what each screen shows.

## Tests

Run the console tests from the `admin` directory:

```sh
composer test
```

The suite runs against PostgreSQL as `signari_admin`, never SQLite and never a
superuser: row-level security, the `core_v1` views and the grants are what is most
likely to be wrong, and none of them exist on SQLite or bind a superuser.
`phpunit.xml` has the detail. Two commands check the boundary from the console's
side, against a real database:

```sh
php artisan signari:verify-boundary --org='<uuid>'    # signari_admin, core denied, core_v1 scoped
php artisan signari:read-model-smoke --org='<uuid>'   # every write path refused before it reaches the database
```

## What every response carries

A `Content-Security-Policy` that loads everything from the console's own origin
(`default-src 'self'`, `connect-src 'self'`, `img-src 'self' data:`) and forbids
framing, `<base>`, foreign form targets and plugins (`frame-ancestors 'none';
base-uri 'self'; form-action 'self'; object-src 'none'`), with
`X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: same-origin` and, over HTTPS,
HSTS for a year, without `includeSubDomains`.

An inline script runs only when it carries the nonce of the response it came in,
so a `<script>` injected into a screen does not run. Filament's views that write
inline scripts are copied under `resources/views/vendor/` to carry it, and a test
fails when they fall out of step with Filament
([why and how](resources/views/vendor/README.md)).

Two allowances remain, each because Filament needs it. `script-src` allows
`'unsafe-eval'`: the Alpine that Livewire bundles compiles every expression with
`new Function`, so an injected attribute that Alpine reads as an expression is not
stopped by the nonce. Alpine's CSP build was tried in its place and failed on all
23 screens. Styles allow `'unsafe-inline'`, because Filament writes `style`
attributes, which no nonce covers. `app/Http/Middleware/SecurityHeaders.php` has
the detail.

## How a request is scoped to an organisation

`App\Http\Middleware\ScopeToOrganisation` wraps each request in a transaction and
sets the organisation with `SELECT set_config('app.org_id', ?, true)`:

- `set_config` and not `SET LOCAL app.org_id = ?`, because PostgreSQL takes no bind
  parameters in `SET`, and writing the value into the statement would make the
  organisation's id an injection point on the one call whose purpose is isolation.
- In a transaction, because `is_local = true` lasts until the transaction ends.
  Without one there is nothing for it to be local to, and the next request on the
  pooled connection would inherit the scope.
- From the administrator's own record, never a query string or header. A selector
  the caller could set would be no boundary.
- No organisation means no scope, and no scope means no rows. A missing scope never
  widens what is visible.

Filament's own create, edit and delete pages are switched off for the engine's
people and applications, since the database would refuse those writes. What the
console changes, such as disabling an application or erasing a person, it changes
with an action that calls the Admin API. The clients' view leaves out `client_secret_hash`:
a secret's hash has no reason to reach the console, and the surest way to keep it
out of a screenshot or an export is for it never to arrive.
