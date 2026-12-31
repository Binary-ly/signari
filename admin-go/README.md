# The console on Laravel Go

This module is the administration console being rebuilt on [Laravel Go](https://laravel.com/go), Laravel's
Go framework, to replace the PHP console in `admin/`. It is a preview, separate from the release. The PHP
console stays the one that ships until this one does everything it does, test for test.

The console uses [Laravel Go v0.7.0](https://github.com/laravel/go-framework/tree/v0.7.0)
and requires Go 1.27.5 or newer. The engine keeps its own Go version.

## Where it is

Phase 0: six spikes, each a test that passes or fails, decide whether the framework can keep the console's
boundary before anything is ported.

| Spike | Question | Test |
|---|---|---|
| S1 | Does the row-level-security transaction wrap the whole request? | `internal/tenancy` |
| S2 | Can the ORM read the engine's views, and only read them? | `models` |
| S3 | Does sign-in let only a person with a second factor in? A password alone cannot open Users. An owner with a passkey can. | `internal/signin` and `interop/console-passkey.sh` |
| S4 | Does the suite run as `signari_admin`, and refuse a superuser? | `internal/boundary` |
| S5 | Does every response carry the strict policy, and does no view need what it blocks? | `internal/headers` |
| S6 | Does a screen render right to left in Arabic, with every string translated? | `internal/locale` |

The console-go job starts a separate database, the engine and the console on loopback.
Chrome uses a virtual authenticator in a temporary profile. The check reads the protected Users screen
after both sign-in attempts. It requires no physical security key or operator account.

Phase 1: the first real screens. Signing in through Signari, the console's layout, and the Users screen
(search, the status, rehash and passwordless filters, cursor paging, and a delegated user manager's narrowing
to their groups). `tests/` walks them end to end as an operator does, against a fake engine
(`internal/spiketest/engine.go`) that checks the console's PKCE, second-factor and audience requests as the
real one does.

Phase 2: the read-only screens. The Audit trail and Sessions, under Activity, and Attributes, Claim mappers,
Directories, Inbound SCIM and Scopes, under Configuration, each with the PHP screen's role, columns, search,
sortable column, default order and empty state. `internal/kit` builds every list the same way from a
declaration in `handlers/lists`, and one view renders them all. The menu shows an operator only the screens
their roles read, and signing in lands on the first of them. Sessions' End session action is a write, so it
comes with the Admin API client in phase 3.

Phase 3: the writes. Sessions' End session, Groups' Add and Remove a member, Messages' Reword and Use the
catalogue's, Clients' New client, Disable, Enable and Rotate secret, and the Users screen's actions. Each goes
through the Admin API's Go SDK as the person signed in, held to the configuration version the page was shown
at, so a page someone else has changed since is refused rather than written over.

Phase 4: the two pages, the three commands and the break-glass account.

- Brand, under Configuration: an organisation's own product name, links and four colours, set and given back
  through the Admin API. The engine's checks (https links, all four colours or none, readable contrast) are
  shown in its words, with the form kept as typed.
- Sign-in journeys: every path the organisation's sign-in flow can take, as the engine walks it.
- `signari:operator-create`, `signari:verify-boundary` and `signari:read-model-smoke` print what the PHP
  commands print, line for line.
- The break-glass account, made with `signari:operator-create --break-glass`, signs in when Signari itself is
  down: its password, then a six-digit code from its authenticator app or one of its recovery codes. Its first
  sign-in sets the app up and shows the recovery codes once. It writes with the deployment's
  `SIGNARI_ADMIN_TOKEN`, which the engine records as break-glass. With Signari sign-in unset, every account of
  the console's own signs in this way, as on the PHP console. An account set up on the PHP console signs in
  here with the same password, app and recovery codes, given the same `APP_KEY`.

Where this console differs from the PHP one, on purpose:

- A user manager delegated over groups sees only those groups' members' sessions, as on the Users screen.
- Times are shown in UTC in digits (`2026-12-03 08:04:05 UTC`), the same in every language. The PHP screens
  write Filament's `Dec 3, 2026 08:04:05`, with the month's name in the operator's language.
- The columns PHP hides until the operator toggles them on (the audit trail's Request, a session's Browser)
  are shown with More columns, all at once.
- A brand's colours are typed as hex, each beside a swatch of what it holds, where Filament shows a colour
  picker.
- An authenticator code is taken once: the console records the last one used, where Filament takes a code
  again for as long as it is in the window. Codes are limited for each account to five a minute, twenty an
  hour and fifty a day, each a token bucket as Laravel Go's `rate` keeps it: a limit spent at once comes
  back steadily over its span, one code every three minutes for the hour.
- A new account sets its app up before it is signed in, and a new secret is 160 bits where Filament's are
  80. A secret Filament made is still taken.
- There is no Remember me, and the recovery codes are shown once without copy or download buttons.
- Sign out signs a person who signed in through Signari out of Signari too. The console sends the browser to
  Signari's end-session endpoint with the sign-in's ID token, so Signari ends its session without asking and
  sends them back to the sign-in page, which their next sign-in then asks for again. The PHP console ends its
  own session only. Signari sends the browser back only to an address the console's client registers
  (`signari client set-logout -client-id <id> -post-logout-redirects <console>/sign-in`).
- An operator who signs in through Signari is not kept as an account in `admin.users`. Their session holds
  who they are, and each write names them to the engine as `signari-user:<their Signari id>`. The
  break-glass account, which is kept there, is `console-user:<its id>`.
- A client's Disable and Enable are two actions, each sent for the state the page showed: a Disable confirmed
  after somebody else disabled the client is not sent. The PHP screen has one action that flips whatever the
  client is when it is confirmed, which the configuration version then refuses.
- A list shows 25 rows a page, where Filament shows 10. Authorization models and Access policies page too,
  where the PHP screens show every row on one page.
- An admin token's Last used and a SCIM target's Last sync are UTC times like every other, where the PHP
  screens write how long ago, such as `3 days ago`.
- A person's status is shown by the label its filter gives it (Active, Locked, Deactivated), in every
  language. The PHP screen shows the stored value (`active`), and its Arabic has no word for `locked` or
  `deactivated`.
- A yes-or-no column reads Yes or No, to a screen reader too. The PHP screens' icons are read out as the
  column's tooltip when it has one, and the SAML providers' Encrypted tooltip says the assertions are
  encrypted whether they are or not.
- A logout notice's Wrong for is to the second (`00:00:03`), where the PHP screen prints PostgreSQL's
  interval with its microseconds. A description cut short ends in an ellipsis (…), where Filament's ends in
  three dots.
- When the engine refuses an operator's own Signari sign-in, the console says that sign-in has ended and to
  sign in again. The PHP console points every refusal at `signari admin-token list`, which is the answer
  only for the deployment's admin token, and the console still says that for it.
- There is no inline script, so no page needs a nonce, and the content security policy is stricter than the
  PHP console's (below).
- There is no avatar beside the operator's name.
- The screens are at the root, `/users` rather than `/admin/engine-users`. `/` is the sign-in page for
  anyone not signed in and the dashboard for an operator; the health check is `/up`.

## Running the console

```sh
export APP_URL=https://console.example.com # requests for any other host are refused with a 400
export DATABASE_URL=postgres://signari_admin@localhost/signari_console
export APP_KEY=base64:...                  # encrypts the Signari tokens kept in each session
export SIGNARI_ISSUER=https://id.example.com
export SIGNARI_CONSOLE_CLIENT_ID=...
export SIGNARI_CONSOLE_CLIENT_SECRET=...
export SIGNARI_CONSOLE_REDIRECT_URI=https://console.example.com/signari/callback
export SIGNARI_ADMIN_URL=http://127.0.0.1:8090      # the Admin API; the default
export SIGNARI_ADMIN_CLIENT_CERT=... SIGNARI_ADMIN_CLIENT_KEY=...   # when it asks for a client certificate
export TRUSTED_PROXIES=10.0.0.0/8          # proxies in front, comma-separated, whose X-Forwarded-* headers are believed

go -C admin-go run . migrate
go -C admin-go run . serve
```

These are the PHP console's variable names, so one environment serves either console. Outside `APP_ENV=local`
the session cookie is marked `Secure`, so the console must be reached over HTTPS; `SESSION_SECURE_COOKIE`
overrides that. Behind a proxy that ends TLS, name it in `TRUSTED_PROXIES` so the console knows the request
came over HTTPS and sends `Strict-Transport-Security`; a forwarded scheme from anyone else is not believed.
`SIGNARI_ADMIN_CLIENT_CERT` and `SIGNARI_ADMIN_CLIENT_KEY` go together: the console refuses to start with one
set and not the other, or with a pair it cannot read.

Sessions are kept in the database, in `admin.console_sessions`, never in a cookie: signing out deletes the
session and gives the refresh token back to Signari. `migrate` creates that table and records it in
`admin.migrations`, beside the PHP console's own rows. Never run `migrate:fresh` against a database the PHP
console uses: it drops every table in schema `admin`, theirs included.

## Running the tests

The tests run against a PostgreSQL database with the engine's schema at head, as the console's own role.
Fixtures are planted through a second connection, as a superuser, which no code under test uses.

```sh
createdb signari_console
SIGNARI_DSN=postgres://postgres@localhost/signari_console signari migrate bootstrap
SIGNARI_DSN=postgres://signari_engine@localhost/signari_console signari migrate up

export DATABASE_URL=postgres://signari_admin@localhost/signari_console
export CONSOLE_MAINTENANCE_URL=postgres://postgres@localhost/signari_console
go -C admin-go test ./...
```

With either variable unset, a database test fails rather than skips: a suite that passes having run nothing
proves nothing.

### Compare the two consoles

Install the locked PHP dependencies in `admin/`. You need PHP 8.4 with
`pdo_pgsql`, Go and the PostgreSQL server tools, including `pg_config`.
Run these scripts from the repository root as an ordinary user.

```sh
bash admin-go/scripts/parity-commands.sh
bash admin-go/scripts/parity-screens.sh
```

Each script creates a temporary PostgreSQL cluster with a private Unix
socket and a separate copy of the PHP console. The first compares commands
and both migration orders. The second checks the list views with two
organisations. Both scripts remove their temporary files on exit. To keep
the reports, set `PARITY_OUT` to a directory. Each run creates a new
subdirectory there.

## What it keeps from the PHP console

- Reads go through the `core_v1` views as `signari_admin`, inside a transaction that sets `app.org_id` with
  `set_config(?, ?, true)`. Writes go through the engine's Admin API only.
- Sign-in is Signari's own, with PKCE and a second factor; the engine's answer to `GET /admin/me` decides who
  is signed in, on every request.
- `lang/ar.json` is the PHP console's file, byte for byte, and a test keeps the two the same. Strings only
  this console uses are in `lang/ar.kit.json`: most are Filament's own Arabic, and the few written for this
  console wait for a native speaker's review before release.

The content security policy is stricter than the PHP console's: `default-src 'none'`, with no `'unsafe-eval'`
and no inline styles, since no page here has a client framework or an inline style.
