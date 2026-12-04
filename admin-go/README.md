# The console on Laravel Go

This module is the administration console being rebuilt on [Laravel Go](https://laravel.com/go), Laravel's
Go framework, to replace the PHP console in `admin/`. It is not deployed and not part of a release. The PHP
console stays the one that ships until this one does everything it does, test for test.

It needs Go 1.27, which Laravel Go requires. The engine keeps its own Go version.

## Where it is

Phase 0: six spikes, each a test that passes or fails, decide whether the framework can keep the console's
boundary before anything is ported.

| Spike | Question | Test |
|---|---|---|
| S1 | Does the row-level-security transaction wrap the whole request? | `internal/tenancy` |
| S2 | Can the ORM read the engine's views, and only read them? | `models` |
| S3 | Does sign-in let only a person with a second factor in? The console's half, against a fake engine | `internal/signin` |
| S4 | Does the suite run as `signari_admin`, and refuse a superuser? | `internal/boundary` |
| S5 | Does every response carry the strict policy, and does no view need what it blocks? | `internal/headers` |
| S6 | Does a screen render right to left in Arabic, with every string translated? | `internal/locale` |

S3's other half, a real engine refusing a password-only session and admitting a passkey one, and S5's browser
half, a page loading in Chrome with no console error, run with the first real screens.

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

go -C admin-go run . migrate
go -C admin-go run . serve
```

These are the PHP console's variable names, so one environment serves either console. Outside `APP_ENV=local`
the session cookie is marked `Secure`, so the console must be reached over HTTPS; `SESSION_SECURE_COOKIE`
overrides that.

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

## What it keeps from the PHP console

- Reads go through the `core_v1` views as `signari_admin`, inside a transaction that sets `app.org_id` with
  `set_config(?, ?, true)`. Writes go through the engine's Admin API only.
- Sign-in is Signari's own, with PKCE and a second factor; the engine's answer to `GET /admin/me` decides who
  is signed in, on every request.
- `lang/ar.json` is the PHP console's file, byte for byte, and a test keeps the two the same. Strings only
  this console uses are in `lang/ar.kit.json`: most are Filament's own Arabic, and the few written for this
  console wait for a native speaker's review before release.

The policy is stricter than the PHP console's: `default-src 'none'`, with no `'unsafe-eval'` and no inline
styles, since no page here has a client framework or an inline style.
