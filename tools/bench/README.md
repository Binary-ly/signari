# bench

## Introduction

Use `bench` to measure how many requests a test deployment can serve
per second and how long they take. These measurements are called
"throughput" and "latency". Each scenario produces one JSON result per round.

Use a separate test instance with test accounts. Keep the machine,
concurrency and measurement windows the same when comparing deployments.

## Choose a scenario

Build the tool at the repository root and list the scenarios. Before running
the last command, set the test issuer, client secret (`SECRET`) and test
account password (`PW`) for your deployment:

```sh
cd tools/bench && go build .
./bench scenarios
./bench run -issuer https://id.example.com -client-id bench -client-secret "$SECRET" -cc-scope api \
  -username bench-1@bench.invalid -password "$PW" -c 8 -d 20s \
  discovery jwks client-credentials introspect signin refresh userinfo
```

| scenario | what one operation is |
|---|---|
| `discovery`, `jwks` | GET the discovery document, the key set |
| `client-credentials` | a token by the client credentials grant; `-cc-scope` names what to ask for |
| `introspect` | introspect one token (RFC 7662), issued before the window opens. Where a provider serves introspection off its discovery document or only to another client, `-introspect-url` and `-introspect-client-id`/`-introspect-client-secret` name them. The token is the client's own, by client credentials, unless `-introspect-person` makes it a signed-in person's, one sign-in per worker, for a provider that keeps nothing behind a client's own token to introspect |
| `signin` | a person's password sign-in through Signari's login and consent forms, to a redeemed code (PKCE). With `-signin-people`, each sign-in is the next seeded person in a fresh browser, and so is the one sign-in each worker of `refresh`, `userinfo`, `token-exchange` and `end-session` makes: one person signed in by every worker at once, or again and again for minutes, is throttled by design, each attempt being charged to the account before the password is checked |
| `refresh` | one refresh in a chain that spends each token, after one `signin` per worker |
| `userinfo` | userinfo with that person's access token |
| `saml-sso` | a SAML response to a service provider's AuthnRequest in the redirect binding, for a person already signed in (one `signin` per worker, in a browser of its own): `-saml-sso` the provider's single sign-on URL, `-saml-sp` the service provider's entity id, `-saml-acs` its assertion consumer URL, which the provider must have registered. The request is unsigned, so the provider must accept unsigned requests from it |
| `ldap-bind`, `ldap-search` | a simple bind on an open connection; a subtree search for one person, by `-ldap-filter` (`(uid=%s)` unless a directory keeps the name elsewhere, such as `(cn=%s)`) |
| `radius-pap` | an Access-Request with PAP and a Message-Authenticator, answered Access-Accept |
| `scim-list` | the first hundred SCIM users |
| `revoke` | an access token issued and revoked (RFC 7009), the pair, as a token revokes once |
| `par` | a pushed authorization request (RFC 9126), which nothing redeems. Signari paces these at 6,000 a minute per client, so a longer window measures the pacing and `shed` says so |
| `admin-list` | a page of the Admin API's people, with `-admin` and `-admin-token` |
| `device-start` | a device authorization started (RFC 8628), which nobody approves |
| `device-poll` | one poll of a pending code, at full speed |
| `token-exchange` | a person's access token exchanged for another (RFC 8693), after one `signin` per worker |
| `ciba-start` | a person's approval asked for over the back channel (CIBA), taking turns through `-people`, as a provider limits the prompts in front of one person |
| `end-session` | a sign-out (RP-Initiated Logout). The sign-in before each is kept out of the latency, so read the latency and not `per_second` |
| `jwt-bearer` | an assertion traded for a token (RFC 7523 §2.1), with `-assertion-key`, `-assertion-issuer`, `-assertion-subject` |
| `federated` | a whole sign-in through an upstream provider, `-via` naming it, from a browser with nothing in it, to a redeemed code |
| `passkey` | a passkey sign-in from a software authenticator, begin to finish. Each worker enrols one for a seeded person of its own, past `-people`, as a passkey is a second factor. The instance needs an RP ID, which cannot be an address, so the issuer needs a name |
| `mfa` | the one request that spends a TOTP code at sign-in. The password before it is kept out of the latency, and a code is good once, so `-people` take turns, each holding `-totp-seed` |
| `authzen` | one AuthZEN access evaluation |
| `post-json` | a fixed JSON body, from the file `-post-body`, POSTed to `-post-url` with `-post-token` as a bearer token if given, answered `200`: a batch of authorization questions, for one, to any endpoint that takes a batch. Whether the answers are right is for the caller to check once beforehand; this times the asking |

For discovery comparisons, supply `-discovery-version` with an exact release or commit
and `-repeat 5`. This mode requires verified HTTPS and a warm-up. It checks the
issuer and endpoint addresses before each round. The recording includes the
version, warm-up and requested duration. Use a local test issuer. If it uses a
private certificate authority, pass `-ca lab.pem` to trust that authority
for this command. Verify the five rounds before comparing them.

```sh
go run . run -issuer "$TEST_ISSUER" -discovery-version "$TEST_VERSION" \
  -c 2 -warmup 1s -d 2s -repeat 5 discovery > discovery.jsonl
python3 check_discovery.py discovery.jsonl "$TEST_VERSION"
```

Each scenario runs a warm-up (`-warmup`, default 5 s), then a measured window
(`-d`, default 20 s) with `-c` workers, each with its own cookie jar and
connection. The output has the operation count, throughput, nearest-rank p50,
p95 and p99, and the maximum. It also has **`errors` and `shed` kept apart**:
a 429 is the server refusing load it was configured to refuse, and counting it
as a failure would hide whether anything is actually broken. A worker that cannot
be set up, for example because a sign-in for a refresh chain was refused, fails
the scenario instead of reporting a number from fewer workers than were asked
for.

## Repeating a device measurement

Use a test deployment with a public client called `bench` registered for
device authorization. Set `TEST_ISSUER` to its HTTPS issuer. Both endpoints
must share the issuer's origin. For a private test authority, add
`-ca path/to/ca.crt`. Device tests reject `-insecure`. Keep the software
revisions, hardware, network latency and rate limits with the results.
Leave every code unapproved.

**How long does a normal poll take?** This command starts five independent
rounds. Each round waits for two `authorization_pending` replies.

```sh
./bench device -issuer "$TEST_ISSUER" -client-id bench -repeat 5 -polls 2 > paced.jsonl
```

Read `wait_ms` and `request_ms` separately. The first is time spent waiting
to send a request. The second is the round trip. The device waits the
advertised interval, or five seconds when omitted. A `slow_down` adds
five seconds to every later wait. A request timeout doubles the wait.
Both appear in the record. Neither counts toward the two pending replies.
Expiry, a terminal error, HTTP 429 or the round deadline (default
`-timeout 2m`) stops the run with `complete: false` and a nonzero exit.

**How does the endpoint handle rapid requests?** The next command
intentionally polls at full speed. Each worker gets a fresh code after
warm-up. Allow for both starts when sizing the test.

```sh
./bench run -issuer "$TEST_ISSUER" -client-id bench -repeat 5 -c 8 -warmup 5s -d 20s device-poll > polls.jsonl
```

Each line contains one measured window. For repeated runs, `round` starts
at one. Compare the median and range across all rounds. Inspect `errors`
and `shed` before comparing rates. In `device_answers`, the counts for
`authorization_pending` and `slow_down` add up to `ops`. Compare
`pending_per_second` and `slow_down_per_second` separately. The overall
rate includes requests the provider asked the device to delay. Neither
test measures [time from approval to tokens](../../docs/performance.md#what-a-device-poll-measures).

## A directory of realistic size

```sh
./bench seed -dsn postgres://signari_engine@localhost/signari -org '<uuid>' \
  -template alice@example.com -users 100000
./bench seed -dsn ... -org '<uuid>' -remove
```

This adds `bench-1@bench.invalid` and upwards, each with the template account's
password hash, so `-username bench-N@bench.invalid` works with the template's
password. It writes the database directly as `signari_engine`: it is for a
benchmark database, and none of it is audited. It never writes or removes an
address outside `bench.invalid`, which is reserved and resolves nowhere, so
nothing is ever mailed to one.

## Something on the far side

```sh
./bench upstream -addr 127.0.0.1:18991 -tls-cert cert.pem -tls-key key.pem -people 1000
```

An OpenID provider, a SCIM server and, with `-ldap-addr`, a directory, for what the
engine does outward. The provider has discovery, a key set and signed ID tokens, and
signs in whoever comes next at once, as a person's minutes at somebody else's password
page are no part of what the engine does. The SCIM server keeps the people and groups it
is sent, so a second sync finds them there, and says what it supports at
`/ServiceProviderConfig` (RFC 7644 §4); a change to a group's members is counted, not
applied. The directory answers a bind and a paged search over
`-directory` people. `/stats` counts tokens issued and people created and replaced.

The key must be a PKCS#8 P-256 key, which also signs ID tokens, and is what
`-assertion-key` takes. The engine has to trust the certificate and be allowed to
reach the address, with `SIGNARI_CA_BUNDLE` and `SIGNARI_OUTBOUND_ALLOW_PRIVATE`:

```sh
signari idp add -org '<uuid>' -slug up -name Up -kind oidc -issuer https://127.0.0.1:18991 \
  -client-id-ext ext -client-secret s -trust-email-verification
./bench run -issuer https://id.example.com -insecure -client-id bench -client-secret "$SECRET" \
  -scope openid -via up federated

signari scim add -org '<uuid>' -slug sink -name Sink -base-url https://127.0.0.1:18991/scim/v2 -token t
time signari scim sync -slug sink -apply

signari dir add -org '<uuid>' -kind ldap -slug corp -name Corp -ldap-url ldaps://127.0.0.1:18992 \
  -ldap-ca cert.pem -ldap-bind-dn cn=reader,dc=load,dc=test -ldap-password x \
  -ldap-base-dn dc=load,dc=test -ldap-flavour openldap
signari dir set -org '<uuid>' -slug corp -dry-run=false
time signari dir sync -slug corp -apply
```

Those two have no scenario here, as each is one long run and not many short ones: time
the command. `bench totp <seed>` prints the code a seed gives now, for a script
enrolling the people of the `mfa` scenario, as `user assign-otp` asks for one.

The directory answers what it is asked: a search for particular people (by `uid`,
`entryUUID`, `mail` or `cn`) finds those people, a search for anything that is not a
person finds nobody, a base search of `""` reads its root DSE, and an unpaged search
stops at its size limit with `sizeLimitExceeded`. Only a search for everybody walks it.

## Another provider's pages

`-driver` names whose sign-in pages `signin`, `mfa`, `federated`, `passkey`,
`end-session` and `token-exchange` fill in: `signari`, the default, or a driver of
another provider's pages. Such a driver is a file of its own that adds itself to the
bench at init: which fields its forms take, how it allows consent, how it finds an
upstream provider's link, and, where its pages are a front end to an API or its passkeys
are registered somewhere other than an account page, the hooks that do those (`driver`
in `signin.go`). Each walks the product's own pages as a browser would, and a run that
did not do the thing fails rather than reports a number. `BENCH_TRACE=1` shows
the method, status, redirect and form indicators, and field count at each
sign-in step. It also traces directory searches. Use synthetic test data only.

What differs between products is given as flags rather than assumed:

| flag | for |
|---|---|
| `-person mfa-%d@bench.invalid` | people named apart from `bench-N`, where a product has no realms to keep its MFA or passkey people apart in |
| `-totp-seeds <file>` | a line per person of name and base32 secret, where a product makes each person's secret when they enrol |
| `-person-counter <file>` | where the turns through `-people` stand, carried from run to run, so nobody is taken again until everybody has been: a TOTP code is good once in its 30 s, so `mfa` needs more than 30 people per sign-in a second, and a provider that limits what is asked of one person (CIBA prompts) is measured over people it has not been asked about |
| `-person-offset N` | added to every person's number |
| `-admin-list <path>`, `-admin-list-body <json>` | where a product's administrative API lists people, and the query it takes as a body |
| `-assertion-kid`, `-assertion-audience` | the key id a product named the assertion key by, and the audience it insists on (one takes only its token endpoint's URL, which RFC 7523 §3 allows) |

A passkey cell enrols each worker's person through the product's own registration (an
account page, a required action, a registration link or a setup flow), so a person
enrolled once is not enrolled again: give each run people of its own with `-people`.

## Making a measurement worth comparing

- **Same budget.** Give the server and its database one CPU limit between them.
  A server measured with its database outside the quota is being given free
  CPU that the other side was not.
- **Same key and hash costs.** An ES256 signature costs a small fraction of an
  RS256 one, and a password check costs whatever the hash parameters say. State
  both, or the comparison is between configurations, not implementations.
- **More than one run.** Single runs have shown p99 spreads above 70% here.
  Report the median of several and the spread.
- **Rate limits are configuration.** One source address hits per-address
  limits quickly (JWKS is limited per address, for example). Either raise them
  for the benchmark and say so, or read `shed` as the result.
- **Analyse after loading.** A table filled a moment ago has no statistics until
  autovacuum gets to it, and a planner that takes 100,000 rows for a handful makes
  a good query look like a bad one. `bench seed` does this for you. After any other
  load, `ANALYZE` first, as the table's owner: anybody else is skipped with a warning.
- **Take turns.** To compare two builds, alternate them, and run each more than
  once. One run here read a quarter of the others, for nothing in the code.

## Check the published measurements

Run `python3 check_visits.py` in this directory. The checker reads the dated
JSONL file and regenerates both tables in the [comparison](../../docs/comparison.md).
It checks each pair of visits, the order of the providers, timing, worker
counts, outcome totals and the version of each column. No running services are needed.

The file uses A through E in column order. The service workload ran on
one machine, the password workloads on two more, one per pair. Each
provider went first in one direction and last in the other within each
password pair. Use the two visits to see how much a number moved with order.
`ops` counts successes. `errors` counts failures, `shed` counts HTTP 429
responses and `overdue` counts late starts. The measured time includes the
last requests finishing. Every throughput figure divides successes by that
time. The aggregate records include extra fixed-rate and mixed workloads.
Subtract `error_5xx` from `errors` to count timeouts in this dataset.

For service requests we raised the sign-in and token budgets for the test
organisation to 1,000,000 per minute. For sign-in tests we used 30,000 per
minute. Both settings apply only to Signari. The public key limit stayed
at 5,000 requests per second. A short window can include an initial burst.
The sign-in workload used the provider's own password settings and ended
after token validation and a successful profile request. With two visits, small
differences may come from the test order or other load on the host.
The public tables show the mean of the two rates and the mean of the two
p99 values. The setup below describes a separate five-round check.

## Review the comparison

Use a full Git checkout and sign in to GitHub CLI with read access. From
this directory, run `python3 -B review.py --report review.md`. The review
checks the published numbers, then compares the cited lines with the
current Signari checkout and the other providers' latest release tags.
Read each flagged source in context. A line can move without changing
what a provider supports.

If you have fresh results from an isolated lab, add
`--candidate /path/to/visits.jsonl`. Use the same workloads, columns,
machine groups and orders as the download, with the new version in each
record. The review reports a change in the leader only for comparable
groups. A clear lead requires separate ranges and no refusals or errors
for that provider. The review also flags new or resolved failures.

For either five-round study, save the versions and exact commits
before setting up the lab. Use a new filename for each study. A report
with changes returns 10, even when it saved all five pins.

```sh
python3 -B review.py --save-pins pins.json --report setup.md
```

Use columns A through E in that file to choose the five builds. After
[measuring the six service rows](#repeat-all-six-service-rows) with
[resource counters](#measure-cpu-and-memory-on-linux), run the review
again from the same checkout.

```sh
python3 -B review.py --service-study services.jsonl --pins pins.json --report review.md
```

The review checks the releases again. A different commit, changed
resource limits, missing windows or a failed warm-up invalidate the
study. A change in which provider leads is a reason to investigate.
The review keeps the five new rounds separate from the two published
orders. It draws no conclusion about password sign-in from service data.

Exit code 10 means there are findings to review. Exit code 0 means the
checks found no changes. Other codes indicate a failed check.

## Run the quarterly review

The [quarterly workflow](../../.github/workflows/comparison.yml) runs on
the second day of January, April, July and October at 08:23 UTC.
It checks the published tables and looks for a reviewed copy of both
studies in `tools/bench/results/quarterly.json`. A missing or invalid file
is a finding. The scheduled job can open one issue per quarter. Manual
runs only write a summary. Neither job starts machines or edits the page.

Run the measurements on an isolated Linux host. Keep the GitHub token
and production data off that machine.

1. [Save the current pins](#review-the-comparison) in a full checkout.
   Build those revisions and check the running versions. A later change
   outside `engine` leaves the Signari pin intact.
2. Build the driver with `go build -o ./bench .` in this directory.
   Put the files below together in a private directory outside the
   checkout. Set `LAB` to that path and `RUN` to a new output directory
   outside the checkout. Use the same deployments for both studies.
3. Run the command below on the first day of the quarter in UTC. For
   recurring checks, use a timer on the isolated host with a new set of
   reviewed inputs and a new output directory each quarter.

| File in the lab | What to supply |
| --- | --- |
| `pins.json` | The five versions and commits from the review |
| `services.json` | [Five service clients](#five-local-providers) in column order, mode 0600 |
| `signins.json` | [Four sign-in clients](#compare-four-password-providers-on-one-machine) in the same order, mode 0600 |
| `groups` | [Five application and database mappings](#measure-cpu-and-memory-on-linux), one per line |
| `lab.pem` | Test CA certificate for the loopback TLS listener on port 8443 |

```sh
python3 -B quarterly.py --run --lab "$LAB" --output "$RUN"
```

The driver checks both setups before timing any requests. It uses two
Go processors and runs the 150 service windows followed by 40 sign-in
visits. Allow at least 4 hours, 35 minutes and 50 seconds. The commands
have a combined timeout of six hours. Arrange host shutdown separately.
Keep partial files private when a run stops.

For example, on a lab host set to UTC, this optional user crontab entry
starts the driver at 01:00 on the first day of each quarter. It expects
the checkout in `$HOME/signari` and the approved files in a private
directory such as `$HOME/studies/2027-01`. Create that directory for
each planned run. The command stops if it is missing or `run` exists.

```cron
0 1 1 1,4,7,10 * umask 077 && lab="$HOME/studies/$(date -u +\%Y-\%m)" && python3 -B "$HOME/signari/tools/bench/quarterly.py" --run --lab "$lab" --output "$lab/run" >> "$lab/review.log" 2>&1
```

Inspect `$RUN/quarterly.json` and the host and build records. Only the
aggregate file is needed for review. Take it to a full checkout with
GitHub read access and run the following command from this directory.

```sh
python3 -B review.py --quarterly "$RUN/quarterly.json" --report review.md
```

Both schedules must fit in the current UTC quarter, start less than
90 days ago and match the latest pins. The application and database
limits must stay the same across both studies. The review checks whether
the highest rate or lowest p99 now belongs to a different provider in
each original group. It also flags changes in errors and refusals.
The file alone cannot prove which binaries ran or identify the host.
Review those records before approving any aggregate file for the default
branch. Keep the fixtures, group paths and lab logs private.

## Five local providers

The `compare` command reads an array of five deployments from standard input.
Use a private file with mode 0600 outside your checkout. Give each entry
a release number in `version`, its exact `issuer`, a confidential `client`
and `secret`, and an optional `scope` for the client credentials grant.
For a development build of Signari, use the first 12 lowercase hexadecimal
digits of the tested commit as the version of fixture A.
This is the shape of one entry:

```json
{"version":"v1.2.3","issuer":"https://a.test","client":"example","secret":"replace-me","scope":"profile"}
```

Use `a.test` through `e.test` in order with the issuer paths in the
[comparison guide](../../docs/comparison.md). Run a TLS proxy on loopback
port 443 and trust its test certificate. To use an unprivileged port and
a private lab certificate, add `-port 8443 -ca lab.pem` to both the check
and the measurement. Keep the issuer addresses unchanged. The client
always dials 127.0.0.1,
ignores HTTP proxies and refuses endpoints outside the issuer's origin.
Each server must issue RS256 bearer access tokens with a 2048-bit key
and publish the matching public key.

The runner saves the discovery document and public keys in memory.
During warm-up and measurement it checks each full HTTP 200 response
against the setup. Key order can change. A missing key or changed
endpoint invalidates the result. Each token must have a valid signature,
the expected issuer and a current lifetime. If the token identifies
the client, it must match the fixture. These checks take place on the
test client and count toward elapsed time. A lab check cannot replace
an application's audience and permission checks.

From this directory, build once and check all five setups before measuring:

```sh
go build -o ./bench .
./bench compare -check < "$FIXTURES"
./bench compare < "$FIXTURES" > rounds.jsonl
python3 check_comparison.py rounds.jsonl "$A" "$B" "$C" "$D" "$E"
```

Set `A` through `E` to the five release numbers. Each of five rounds
measures discovery, the published key set and client credentials.
The provider that goes first moves to the back each round. Each
window uses four workers, two seconds of warm-up and five seconds of
measurement. Keep the machine idle apart from the test deployments
and driver. Record the hardware, storage, settings and software revisions.

The checker requires all 75 windows in order and a consistent method.
It reports the minimum, median and maximum rates of successful operations,
the median of the five p99 latencies and the total HTTP 429 count.
A rate with throttling describes the configured limit. Do not rank
unrestricted capacity from that rate. The evidence excludes client
details and response bodies. Keep failed records for diagnosis and
repeat the whole run after changing any setting.

## Repeat all six service rows

Use `-services` to measure discovery, public keys and token issuance at
4, 8, 12 and 32 workers. Preview either schedule without setting up a
server. The preview reads no credentials and sends no requests.

```sh
./bench compare -plan
./bench compare -services -plan
```

Each of the five providers runs once in each position for every workload.
Every window starts with eight seconds of warm-up. The measurement lasts
25 seconds for discovery and public keys, or 30 seconds for tokens.
The 150 windows take at least 90 minutes and 50 seconds in total.
Allow extra time for fixture checks and for requests to finish.

Use the five local fixtures above. After the fixture check passes, record
the measurements and check them with the same version labels.

```sh
./bench compare -services -check < "$FIXTURES"
./bench compare -services < "$FIXTURES" > services.jsonl
python3 check_comparison.py --services services.jsonl "$A" "$B" "$C" "$D" "$E"
```

Each new record carries `checks.method` set to `each-response-v1`.
Warm-up successes, errors and HTTP 429 refusals have their own counts
under `checks`. Only measured successes contribute to the reported rate.
The checker still reads the original short archive. Those records came
from a different method and cannot stand in for the six service rows.

The checker keeps each worker count separate and reports the observed
range and median rate, the median p95 and p99 times, and refusals.
The range describes only these five rounds. This schedule covers service
requests. The published password tests used separate machines and two
orders. Keep those results separate.

## Compare short and sustained password sign-ins

Use `bench signins` for the first two columns of the comparison. It drives
the normal HTML password form with a new cookie jar on every sign-in.
It checks the authorization code flow with PKCE, validates the ID token
and checks that UserInfo identifies the same person. This is an HTTP
test. It does not measure how long a browser takes to draw a page.

Start by printing the schedule. This command needs no server or credentials.

```sh
./bench signins -plan
```

The 12 workers run each setup in both provider orders. Each warm-up
length is paired with **both** measurement lengths. This lets you hold
one length constant while changing the other.

| Connection policy | Warm-up in seconds | Measurement in seconds |
| --- | --- | --- |
| Reuse a connection per worker | 6 or 120 | 28 or 360 |
| Open one connection per sign-in | 5 or 10 | 25 or 65 |
| Open separate browser and application connections per sign-in | 5 or 10 | 25 or 65 |

The last two cases require exactly one and two full TLS handshakes per
successful sign-in respectively. The first requires observable reuse.
The runner uses HTTP/1.1 throughout. It discards the warm-up connections
before timing, while the servers stay running. A short warm-up on an
already running server cannot tell you its cold start time.

### Set up the pair

Use an isolated lab. Serve `a.test` and `b.test` through the same TLS
listener on `127.0.0.1:8443`. The issuer URLs use normal HTTPS without
a port. The runner dials only that loopback socket. It ignores proxy
settings and checks each certificate and each redirect. Use `-ca` with
the lab's public certificate bundle to trust it for this command alone.

1. Give the two providers the same resources and record the versions,
   database settings and native password costs. Keep the test client on
   separate cores. Set up 2,400 synthetic accounts per provider named
   `bench-1@bench.invalid` through `bench-2400@bench.invalid`. Use
   a random, test-only password per provider.
2. Register a confidential application with the exact callback
   `https://app.test/callback`, the authorization code grant, S256 PKCE,
   `client_secret_basic`, scopes `openid profile`, and RS256 ID tokens
   signed with a 2,048-bit lab key. The callback is handled in memory.
   Use equivalent consent settings. Record limits and refusals.
3. Create a private JSON array in a file outside the checkout with mode
   0600. Set `PAIR` to its path. Give the two entries in column order the
   fields `version`, `issuer`, `client`, `secret` and `password`. Use
   the same version rules as for the service tests. Never use real users.

Check both fixtures before allocating time for the study. A successful
check completes four sign-ins per fixture and exits with status zero.

```sh
./bench signins -check -ca lab.pem < "$PAIR"
```

The 48 visits take at least 96 minutes and 32 seconds. The command
stops after 110 minutes. This limit does not terminate rented machines.
Set a separate provider deadline before running on rented hardware.
Use the two pinned versions in `A` and `B` to validate the result.

```sh
./bench signins -run -ca lab.pem < "$PAIR" > signins.jsonl
python3 check_signins.py signins.jsonl "$A" "$B"
```

Each line separates warm-up from measurement. It includes completed
sign-ins per minute, full TLS handshakes, and p50, p95 and p99 for the
whole trip and its three steps. The last bin includes the final partial
minute and requests finishing after the window. The overall rate uses
the full elapsed time. Never add step percentiles. If a refusal, an
error or an unexpected connection count stops the run, retain the
partial output for diagnosis. The checker requires all 48 visits.

## Compare four password providers on one machine

Use `./bench signins -four -plan` to see the 40 visits. This study uses
the first four columns of the comparison. Column E sends users to an
external login service, so it only takes part in the service tests.

1. [Save the release pins](#review-the-comparison). Use versions A through D
   from that file for the four applications and the shell variables below.
2. Follow [the setup for the pair](#set-up-the-pair) for all four columns.
   Add `c.test` and `d.test` to the same TLS listener. Set `FOUR` to the
   private file containing all four entries. Use `-port` if the loopback
   listener uses a different port between 1024 and 65535.
3. Use C's JSON identification and password flow, with consent if required.
   Use D's built-in two-page HTML login for the name and password. Record
   the policies and password costs. If the flow requests another factor
   or enrollment, stop and report the mismatch. Keep protections in place.
4. Set `FOUR_GROUPS` to the [Linux group mapping](#measure-cpu-and-memory-on-linux)
   with four lines in A through D order. The timed run requires these
   counters for both warm-up and measurement.

Check the local setup first. This completes four sign-ins per provider.
It prints no timing results.

```sh
./bench signins -four -check -ca lab.pem -cgroups "$FOUR_GROUPS" < "$FOUR"
```

Each round uses 12 workers. Workers reuse a connection for a 120-second
warm-up and then measure for 360 seconds with a new pool. They also test
one full TLS handshake per sign-in for 65 seconds after a 10-second warm-up.
Each provider takes each position once in the first four rounds. Round five
reverses the first order. Allow at least 185 minutes plus setup and time for
pending requests to finish. The runner stops at 235 minutes. Use a separate
shutdown deadline for rented machines.

```sh
./bench signins -four -run -ca lab.pem -cgroups "$FOUR_GROUPS" < "$FOUR" > four.jsonl
python3 -B check_signins.py --four four.jsonl "$A" "$B" "$C" "$D"
python3 -B review.py --sign-in-study four.jsonl --pins pins.json --report sign-in-review.md
```

The checker reports five rates per provider and connection policy, their
median and observed range, and the median of each latency percentile.
It rejects missing visits, different resource limits, errors and refusals.
Keep partial logs for diagnosis. The review compares changes in the lead
only within the original pairs A and B, and C and D. The published pairs
ran on separate machines.

## Measure CPU and memory on Linux

Use this option to answer two questions about a sign-in or service request.
How much CPU time did one successful operation cost? Did the application
or its database reach a CPU limit? You need a Linux host with
[cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html).
A cgroup is a set of processes that Linux measures together.

1. Give each provider a dedicated application group and a separate
   database group. Include the provider's background workers. Keep the
   proxy and the benchmark client outside those groups. Give all applications
   the same CPU quota, period, effective processors and memory limit. Match
   the databases to each other in the same way. Set finite CPU and memory
   limits. Check parent limits, swap settings, storage and competing work
   on the host separately.
2. On the host, read `/proc/PID/cgroup` for a process in each group.
   If the line reads `0::/lab/a-app`, copy `lab/a-app`. In a private file
   outside the checkout, write one line per provider in column order.
   Put the application before the database. Use paths relative to
   `/sys/fs/cgroup`. No two groups may overlap.

   ```text
   A lab/a-app lab/a-db
   B lab/b-app lab/b-db
   ```

3. Set `PAIR_GROUPS` to that file's path. For the five service fixtures,
   put all five lines, A through E, in a second file and set `SERVICE_GROUPS`
   to its path. Keep the fixture credentials in their original files.

Check the groups before running the study. Use the same test accounts
and certificates as above.

```sh
./bench signins -check -ca lab.pem -cgroups "$PAIR_GROUPS" < "$PAIR"
./bench compare -services -check -cgroups "$SERVICE_GROUPS" < "$FIXTURES"
```

Run each study separately. The commands below run the full schedules.

```sh
./bench signins -run -ca lab.pem -cgroups "$PAIR_GROUPS" < "$PAIR" > signins.jsonl
python3 check_signins.py --resources signins.jsonl "$A" "$B"
./bench compare -services -cgroups "$SERVICE_GROUPS" < "$FIXTURES" > services.jsonl
python3 check_comparison.py --services --resources services.jsonl "$A" "$B" "$C" "$D" "$E"
```

The service results keep all five rounds. The sign-in results separate
warm-up from measurement for each order. Read the application and database
figures separately.

| Field | How to read it |
| --- | --- |
| `cpu_us_per_success` | Microseconds of CPU time divided by successful operations. Work spent on refusals still counts. Read the HTTP 429 count alongside it. |
| `throttled_periods`, `throttled_us` | How often Linux enforced the group's CPU budget and how much throttled time it recorded. These counters do not measure a user's wait. |
| `sampled_max_bytes` | Highest `memory.current` reading at either endpoint or a one-second sample. This includes charged file cache and can miss short spikes. |

The runner reads counters without resetting them. It stops if a group
disappears, a checked limit changes, a counter goes backwards or the kernel
reports an out-of-memory event during a window. The checker rejects mixed
or incomplete records. Keep the original files for diagnosis and repeat
the study after correcting the setup. A successful check alone cannot tell
you whether the operator assigned the right processes to each group.
