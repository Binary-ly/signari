# OIDF conformance testing

## Introduction

The OpenID Foundation (OIDF) provides a suite that sends protocol requests
to Signari and checks the replies against the specifications. A test plan
groups the checks for one profile or feature.

The [weekly runs](https://github.com/Binary-ly/signari/actions/workflows/conformance.yml)
show the results for each commit tested. The OpenID Foundation lists
[six OpenID Connect profiles for Signari v0.5.1](https://openid.net/certification/certified-openid-connect-implementations/)
and [four FAPI 2.0 profiles for Signari v0.3.0](https://openid.net/certification/certified-fapi-2-0-op-security-profile-final-message-signing-final/).
The separate [OpenID4VCI 1.0 with HAIP 1.0 issuer record](https://openid.net/certification/certified-oid4vci-haip-final/)
lists Signari 2026.12.31 (25d07cd7) for wallet-initiated SD-JWT VC issuance.
The [hosted plan](https://www.certification.openid.net/plan-detail.html?plan=y1SMDv2KfggvG&public=true) used that snapshot.
Check the [scope of each profile](https://signari.dev/certifications) against your release.

## Current state, measured 10 December 2026 on a GitHub runner

The [conformance workflow](../../.github/workflows/conformance.yml), run 48603349275:
the engine at `d7311768`, which is v0.3.0's, the suite at the same commit as below,
everything from a fresh clone in one job. **No plan has a failed condition but Hybrid,
whose 56 are the by-design refusals below.** Each plan was run whole. The workflow
runs every week, and each run's summary has the same table.

Three modules of each OIDC plan run now that were skipped before: discovery lists
the `address` and `phone` scopes since v0.3.0, so `oidcc-scope-address`,
`oidcc-scope-phone` and `oidcc-scope-all` ask for them, and `setup.sh` gives the
plans' clients both (`scopes.yaml`). The same file keeps those clients' scope claims
at userinfo, where the code flow reads them.

The module counts are the modules that ran. The runner's own "ran N test modules"
is one more, because the dictionary it counts also holds the plan's name
(`scripts/run-test-plan.py:544` in the suite), and the 3 November table copies
the runner's number.

| Plan | Modules | Results | Conditions passed | Failures | Warnings |
|---|---|---|---|---|---|
| Config OP | 1 | 1 PASSED | 45 | 0 | 0 |
| Basic OP | 35 | 25 PASSED, 3 REVIEW, 2 SKIPPED, 5 WARNING | 1857 | 0 | 5, the five below |
| Form Post OP | 35 | 25 PASSED, 3 REVIEW, 2 SKIPPED, 5 WARNING | 2009 | 0 | 5, the same |
| Hybrid OP | 96 | 24 PASSED, 5 REVIEW, 6 SKIPPED, 5 WARNING, 56 FAILED | 3849 | 56, every one `code token` or `code id_token token` | 5 |
| FAPI 2.0 Security Profile | 56 | 48 PASSED, 5 REVIEW, 2 SKIPPED, 1 WARNING | 4135 | **0** | 3 |
| FAPI 2.0 SP, mutual TLS | 37 | 30 PASSED, 5 REVIEW, 1 SKIPPED, 1 WARNING | 2360 | **0** | 3 |
| FAPI 2.0 SP, CA-issued mutual TLS | 37 | 30 PASSED, 5 REVIEW, 1 SKIPPED, 1 WARNING | 2360 | **0** | 3 |
| FAPI 2.0 Message Signing | 70 | 62 PASSED, 4 REVIEW, 3 SKIPPED, 1 WARNING | 5567 | **0** | 3 |
| OID4VCI issuer | 15 | 12 PASSED, 3 SKIPPED | 1695 | 0 | 0 |
| OID4VCI issuer, an offer redeemed | 15 | 11 PASSED, 3 SKIPPED, the multiple-clients module left waiting, as below | 1259 | 0 | 0 |
| OID4VP verifier, signed | 11 | 11 WARNING | 463 | 0 | 22 |
| OID4VP verifier, unsigned | 11 | 7 PASSED, 4 REVIEW | 302 | 0 | 0 |
| OID4VP verifier, encrypted | 11 | 11 WARNING | 540 | 0 | 22 |
| OID4VP verifier, high assurance | 11 | 11 WARNING | 566 | 0 | 22 |
| RP-Initiated Logout | 11 | 3 PASSED, 8 REVIEW | 556 | 0 | 0 |
| Front-Channel Logout | 2 | 2 PASSED | 91 | 0 | 0 |
| Back-Channel Logout | 2 | 2 PASSED | 95 | 0 | 0 |

FAPI 2.0's three warnings, the same in each of its four plans: discovery advertising
the `refresh_token` grant to clients that were issued none, since the plan's clients
do not ask for `offline_access`
(`FAPIEnsureServerConfigurationDoesNotSupportRefreshToken`); and two in the
claims-parameter module, the requested claims missing because the conformance user
has only an email, as Basic's `oidcc-claims-essential`, and `sid` in the ID token,
which the suite's list of known claims lacks (`CheckForUnexpectedClaimsInIdToken`,
reported to the suite as
[issue 2123](https://gitlab.com/openid/conformance-suite/-/work_items/2123)). The
OID4VP warnings are the two a module described below.
`par-attempt-to-use-expired-request_uri` finishes, REVIEW, in 301 seconds, now that
the runner is allowed 600. Five FAPI modules, and Basic's `oidcc-response-type-missing`,
read REVIEW in run 44883492414 on 21 November and have PASSED since run 44887840115
the same day: they end at the suite's callback, and the driver had uploaded a blank screenshot to
their placeholder on the way, which is all that made them REVIEW.

The runner found four things wrong with the harness, none of which a laptop run
showed. A fresh clone had the CA's certificate and not its key, so `setup.sh`
stopped. `docker compose up` recreated the suite's containers before the first plan,
which lost the certificate nginx serves; the engine then refused, as it should, to
post a logout token to a certificate naming nobody, and `trustsuite.sh` now puts it
back whenever nginx is serving anything else. The driver gave up after three minutes
without a new module while the runner waited longer on one. And it raced the suite's
own browser to the OID4VP evidence placeholder.

## Measured 3 November 2026, on a laptop

Against the suite as of its commit `6b8b809` (7 August 2026), from nothing: a fresh
suite, `setup.sh`, then each plan below in one run. Static clients throughout.

| Plan | Result |
|---|---|
| **Config OP** (`./run.sh config`) | 2 modules, **44 conditions, 0 failures, 0 warnings**, runner exit 0. |
| **Basic OP** (`./run.sh basic`) | 36 modules, **1737 conditions, 0 failures, 5 warnings**, the five below. 81 seconds. An earlier run the same day counted 1712; the count moves by a few dozen between runs, the failures did not. |
| **Form Post OP** (`./run.sh formpost`) | 36 modules, **1877 conditions, 0 failures, 5 warnings**, the same five. |
| **RP-Initiated Logout OP** (`./run.sh rp-logout`) | 12 modules, **555 conditions, 0 failures, 0 warnings**, runner exit 0. Eight are REVIEW: the error pages a human is asked to look at. The driver logs where each visit ended (`ended at 400 /oauth2/logout …`) so that the look is possible. |
| **Front-Channel Logout OP** (`./run.sh fc-logout`) | 3 modules, **90 conditions, 0 failures, 0 warnings**, runner exit 0. |
| **Back-Channel Logout OP** (`./run.sh bc-logout`) | 3 modules, **94 conditions, 0 failures, 0 warnings**, runner exit 0: the logout token arrived from the engine and its signature, `iss`, `aud`, `iat`, `jti`, `events` and `sid` were checked. |
| **FAPI 2.0 Security Profile** (`python3 fapiconfig.py /elsewhere/fapi.json; CONFIG=/elsewhere/fapi.json ./run.sh fapi2`: `private_key_jwt`, DPoP, plain FAPI) | 57 modules, **4098 conditions, 1 failure, 4 warnings**: 41 PASSED, 9 REVIEW, 2 SKIPPED, 2 WARNING. The failure was `ensure-pkce-code-verifier-required`: a missing `code_verifier` was answered `invalid_request`, and the suite wants `invalid_grant`. RFC 7636 §4.6 has the server compare the challenge computed from the verifier received and answer `invalid_grant` when they differ, which an absent verifier does; OAuth 2.1 names only the opposite case, a verifier with no challenge, `invalid_request`. Since November 2026 it is answered `invalid_grant`, and that module, rerun alone (`--rerun 1:50`) against the rebuilt engine, passes: 67 conditions, 0 failures. The plan as a whole has not been run again since. One module more, `par-attempt-to-use-expired-request_uri`, is interrupted rather than failed: it sleeps the pushed request's whole 300 seconds and then needs the browser, and the runner waits 240; run alone with a runner allowed longer, it finishes REVIEW with 0 failures, the REVIEW being the screenshot of the error page the operator uploads. The first run had 48 failures; four defects lay behind them, below. |
| **FAPI 2.0 Security Profile, mutual TLS** (`python3 fapiconfig.py --mtls /elsewhere/fapitls.json; CONFIG=/elsewhere/fapitls.json ./run.sh fapi2-mtls`: `self_signed_tls_client_auth`, certificate-bound tokens) | 38 modules, **2352 conditions, 1 failure, 4 warnings**: 23 PASSED, 9 REVIEW, 1 SKIPPED, 2 WARNING, the failure and the interrupted module being the same two as above. Its first run found that discovery never said `tls_client_certificate_bound_access_tokens`, whose absence RFC 8705 §3.3 reads as false, although such tokens were issued. |
| **FAPI 2.0 Security Profile, mutual TLS with CA-issued certificates** (`python3 fapiconfig.py --mtls-ca /elsewhere/fapica.json; CONFIG=/elsewhere/fapica.json ./run.sh fapi2-mtls-ca`: `tls_client_auth`, each client registered by its subject only and holding a certificate the conformance CA issued, which the engine trusts through `SIGNARI_TLS_CLIENT_CA`) | 38 modules, **2263 conditions, 1 failure, 2 warnings**, 3 Nov: 23 PASSED, 9 REVIEW, 1 SKIPPED, 2 WARNING, the failure and the interrupted module being the same two as above. |
| **FAPI 2.0 Message Signing** (`python3 fapiconfig.py --message-signing /elsewhere/fapims.json; CONFIG=/elsewhere/fapims.json ./run.sh fapi2-ms`: signed requests, JARM, DPoP, `private_key_jwt`) | 71 modules, **5524 conditions, 1 failure, 4 warnings**, the first time it was run: 54 PASSED, 9 REVIEW, 3 SKIPPED, 2 WARNING. The failure and the interrupted module are the Security Profile's two above. The skips are the RS256 tests, which do not apply to the ES256 keys the clients have, and refresh, which the clients do not ask for. |
| **OID4VCI issuer** (`python3 fapiconfig.py --vci /elsewhere/vci.json; CONFIG=/elsewhere/vci.json ./run.sh vci`: wallet-initiated, authorization details, SD-JWT VC, DPoP) | 16 modules, **1694 conditions, 0 failures, 0 warnings**: 12 PASSED, 3 SKIPPED (signed metadata, key attestation, credential encryption, none of them configured). The plan is the suite's alpha. Its first run found three defects: a batch of proofs under one `c_nonce` was refused at its second proof, a stale nonce was `invalid_proof` instead of `invalid_nonce`, and a missing proof was `invalid_credential_request` instead of `invalid_proof`. A credential whose `vct` is an `https` URL fails five modules, the suite fetching Type Metadata from it, which this issuer does not serve; the SD-JWT VC draft held here leaves that retrieval at "the consumer's discretion", and the suite's own comment says its stricter reading is being settled with the working group. |
| **OID4VCI issuer, an offer redeemed** (`CONFIG=/elsewhere/vci.json ./run.sh vci-offer`: issuer-initiated, pre-authorized code with a transaction code) | 16 modules, **1258 conditions, 0 failures, 0 warnings**: 11 PASSED, 3 SKIPPED, and the multiple-clients module interrupted, the driver minting each offer for the first client only. The driver is the front desk: when a module waits at its `credential_offer_endpoint` it runs `signari credential offer` and sends the link there, and the transaction code to `tx_code_endpoint` when that appears, separately, as §3.5 has it. Its first run found two codes misnamed: an unknown configuration asked for with a token offered another was the RFC 6750 403 rather than `unknown_credential_configuration`, and an identifier from a token given none was `invalid_credential_request` rather than `unknown_credential_identifier`. |
| **OID4VP verifier, signed requests** (`python3 fapiconfig.py --vp /elsewhere/vp.json; CONFIG=/elsewhere/vp.json ./run.sh vp`: SD-JWT VC, `x509_san_dns`, the request by reference, `direct_post`) | 11 modules, **463 conditions, 0 failures, 22 warnings**. Here the suite is the wallet. The driver starts each sign-in at `/oid4vp/vp/start`, hands the suite the wallet URL's query, and follows the wallet back to the engine with the cookie it left with. Each positive module ends with the person the suite's credential names signed in. The eight negative modules are refused at the response URI with a 400, each for the reason it tests: a credential or key binding signed by another key, `sd_hash`, nonce, audience, and an `iat` a year either side. The 22 warnings are two a module, both about `client_metadata` in the wallet URL, which OID4VP 1.0 says the verifier SHOULD add with `request_uri_method=post` (`specs/oid4vp.txt:328-329`) and the suite reads as unexpected in the front channel. The plan is the suite's alpha. Now and then one module was interrupted by the suite's own browser, and this said it had looked for its screenshot placeholder before the module made it. It had not: `browserdrive.py` filled the same placeholder with a blank image first, and the suite's browser, finding nothing left to fill, threw. The driver now leaves a placeholder alone for its first eight seconds (21 November). |
| **OID4VP verifier, unsigned** (`CONFIG=/elsewhere/vp.json ./run.sh vp-plain`: `redirect_uri`, every parameter in the URL) | 11 modules, **302 conditions, 0 failures, 0 warnings**: 7 PASSED, 4 REVIEW. |
| **OID4VP verifier, encrypted answers** (`CONFIG=/elsewhere/vp.json ./run.sh vp-jwt`: signed as `vp` is, `direct_post.jwt`) | 11 modules, **540 conditions, 0 failures, 22 warnings**, the same two a module as `vp`: 3 REVIEW, 8 WARNING. The suite encrypts each answer to the P-256 key its request object names, with ECDH-ES, and the four positive modules each finish a sign-in. |
| **OID4VP verifier, high-assurance profile** (`CONFIG=/elsewhere/vp.json ./run.sh vp-haip`: as `vp-jwt`, `vp_profile=haip`) | 11 modules, **566 conditions, 0 failures, 22 warnings**: 2 REVIEW, 9 WARNING, the warnings the same two a module. Its first run failed one condition in every module: the profile wants `encrypted_response_enc_values_supported` naming both A128GCM and A256GCM, and the request named none, as the base specification has it for A128GCM alone. Both are offered now, which the base specification also requires once there are two (`specs/oid4vp.txt:316`). The profile itself is not in `specs/`, so this is the suite's reading of it (`ValidateVpClientMetadataEncryptionForHaip`). |
| **Dynamic OP** (`oidcc-dynamic-certification-test-plan[response_type=code]`, registering with a token from `signari registration token`) | **Cannot pass, by design.** 24 modules, 19 failures. OIDC Core §15.2 has every dynamic OP support the `id_token` and `id_token token` response types, and nothing containing `token` crosses the front channel here. Ten more are `code_challenge is required`, the profile sending no PKCE, which a registered client cannot opt out of; two want `request_uri`, which is not supported; one wants `sector_identifier_uri` checked, which registration ignores because a registered client is never pairwise; one waits for an operator to rotate the signing keys mid-test; and the suite registers faster than the per-address limit, which answers 429. Measured once and not scripted. |
| **Hybrid OP** (`./run.sh hybrid`) | 97 modules. **`code id_token`: 34 modules, none failed** (19 PASSED, 5 REVIEW, 5 SKIPPED, 5 WARNING). `code token` and `code id_token token`: 50 failures, every one the authorization endpoint answering `unsupported_response_type`, which is the design: no access token crosses the front channel ([response modes](../../docs/response-modes.md)). The plan cannot pass whole for that reason. |

**What the FAPI 2.0 plan found, the first time it was run.** No authorization code
had ever been bound to a DPoP key: `dpop_jkt`, and a proof on a pushed request, were
read, stored and checked at the token endpoint, and the code was issued without
them, so any key redeemed it. A pushed request was answered `text/plain`, because
the status went out before the type. Userinfo and the credential endpoint took a
FAPI 2.0 client's token behind an RS256 proof, which the profile rules out for
resource servers as well. And a person could not cancel a sign-in at all, so the
application was never told they had said no. All four are fixed. Two modules need
the driver to act as a person would differently, and it does, by name: it cancels
for `user-rejects-authentication`, and for
`par-ensure-reused-request-uri-prior-to-auth-completion-succeeds` it opens the first
page and leaves it.

**What the Hybrid plan found, the first time it was run.** Every fragment response
was encoded twice, so a script reading `location.hash` found `iss` still
percent-encoded and refused the response as a mix-up (RFC 9207). The engine's own
tests decoded twice and agreed with it. A refusal of `code token` went in the
query, where a client that asked for it was not listening. And a redirect URI with
a fragment, which RFC 6749 §3.1.2 forbids, could be registered everywhere but
dynamic registration. All three are fixed.

The August measurement for comparison: Config OP 39 conditions, Basic OP 1754
conditions with one more module PASSED and one fewer SKIPPED. That module is
`oidcc-ensure-request-object-with-redirect-uri`. In August request objects were
refused outright and it passed on the refusal; now they are accepted signed and
only signed, and the suite skips it because `none` is not among
`request_object_signing_alg_values_supported`.

`setup.sh` and `run.sh` had stopped working in the meantime, quietly: `instance
create` no longer makes an organisation, so `bootstrap` does; the compose file
required `SIGNARI_FIRST_EMAIL` of every command, not only the first run; the
runner's `--show-untested-test-modules` takes a value, so it swallowed the plan's
name; and the runner's grammar reads an absolute configuration path as a plan.
`browserdrive.py` posted the fragment without its `#`, which the suite strips, so
`code` arrived as `ode`. A configuration filled with secrets belongs outside this
directory, `CONFIG=/elsewhere/basic.json ./run.sh basic`, so that it is not one
`git add` from being committed.

**Each logout plan sets the clients up for itself.** A front-channel URI registered
while the RP-Initiated plan runs is a request that plan "wasn't expecting", and it
fails; `run.sh rp-logout`, `fc-logout` and `bc-logout` each register their channel
and clear the others first.

**The back channel needed the engine to reach the suite, and its outbound guard is
right to refuse both halves of that.** The suite's nginx serves a self-signed
certificate for `CN=localhost` with no SAN, on a private address. `setup.sh` gives
it a certificate for `localhost.emobix.co.uk`, the name the suite calls itself by,
puts it on the engine's network under that name, and starts the engine trusting that
one certificate (`SIGNARI_CA_BUNDLE`) and allowed to reach that one network
(`SIGNARI_OUTBOUND_ALLOW_PRIVATE`). Nothing else is loosened, and the compose file
passes both through empty otherwise.

Neither is a vacuous green. The Config OP plan, run against the same engine over
plaintext HTTP, produced **7 failures**; it detects real problems and stopped
finding them once the real problems were fixed.

The Basic OP number moved as each cause was fixed, which is the useful part:

| | conditions passed | failures | incomplete |
|---|---|---|---|
| with the suite's own browser automation | 0 modules completed at all | — | 36 |
| front channel driven externally | 1472 | 10 | many |
| one session per module, consent answered | 1628 | 3 | 5 |
| `prompt=login` fixed | 1581 | 3 | 5 |
| request objects refused | 1607 | 1 | 5 |
| placeholders answered, `client_secret_post` client added | 1605 | **0** | 1 |
| `prompt=consent` fixed | **1754** | **0** | **0** |

Wall-clock fell from 1265s to 84s over the same 36 modules, because nothing
stalls any more.

### Three genuine defects it found in the engine

**`prompt=login` looped forever.** `SessionSufficient` returned `StepUpForced`
for it unconditionally, and the sign-in handler resumed by replaying the
authorization query verbatim, `prompt=login` included. A correct password
brought back the sign-in form every time, so no relying party using
`prompt=login` could complete authentication. Fixed in `resumeAfterSignIn`,
which consumes the prompt values the sign-in has just satisfied (`login`,
`select_account`) and leaves `consent` alone. Locked down by
`TestSignInConsumesTheReauthPromptItSatisfied`.

**A request object was ignored rather than refused.** Discovery advertises
`request_parameter_supported: false`, but nothing read or rejected the parameter,
so an authorization carrying a `request` object went ahead on the query parameters
instead and dropped the integrity protection the client had asked for.
The suite reported it as a missing `state` and a mismatched nonce, several steps
from the cause. `ValidateAuthz` now answers `request_not_supported` /
`request_uri_not_supported` over the redirect, per OIDC Core 6.1/6.2, and the
module reports SKIPPED with zero failures because the request is refused instead
of ignored. `TestARequestObjectIsRefusedRatherThanIgnored` covers it.

**`prompt=consent` looped forever too.** The same defect on the other resume
path, found by `oidcc-refresh-token`. The branch honouring `prompt=consent`
deliberately ignores the stored grant and re-lists every scope, because the
client asked the user to look again. Replaying the query after the decision was
committed therefore rendered the same page, and pressing Allow brought it back
each time. Both resume paths now share `consumePrompt`, which drops only what has
actually been satisfied: sign-in consumes `login` and `select_account`, granting
consent consumes `consent`, and neither touches the other's.

All three were invisible to every test in this repository: they all sign in
first, none of them sends a parameter the server does not implement, and none
re-enters the authorization endpoint after answering a prompt.

## What the plans actually test

- **Basic OP** covers the authorization code flow end to end, plus the negative
  cases: code exchange, ID token signature and claims (`iss`, `aud`, `exp`, `iat`,
  `nonce`, `at_hash`), UserInfo, scope handling, redirect-URI validation,
  `state`/`nonce` echo, and error responses.
- **Config OP** covers the discovery document. This is where implementations
  usually fail, and always for the same reason: **the metadata claims something
  the server does not enforce.** Advertising `S256` without requiring it, or
  listing a signing algorithm with no active key, passes a unit test and fails
  here.
- **Form Post OP** covers `response_mode=form_post`.

## Four things that had to be right, none of which failed loudly

Each of these was found by running the suite, and each produced a symptom that
pointed somewhere else.

**The issuer must be HTTPS.** OIDC requires it for the issuer and every endpoint
derived from it. With `http://` the discovery checks fail one after another and
it reads like seven separate bugs; it is one.

**The redirect URI must be the suite's own base URL.** The suite serves itself at
`https://localhost.emobix.co.uk:8443`, set in its `docker-compose.yml` as
`--fintechlabs.base_url`. The name is in public DNS and resolves to 127.0.0.1.
Registering `https://localhost:8443/...` looks right and matches nothing, so every
Basic OP module dies on `redirect_uri is not registered for this client`.

**Two callbacks, not one twice.** Several modules need the query-parameter variant

    https://localhost.emobix.co.uk:8443/test/a/signari/callback
    https://localhost.emobix.co.uk:8443/test/a/signari/callback?dummy1=lorem&dummy2=ipsum

The second is not a typo. The suite deliberately tests a redirect URI carrying
query parameters, because implementations that "helpfully" normalise or strip
them get it wrong. Our matcher is byte-for-byte equality, so both must be
registered verbatim. An earlier version of `setup.sh` looped twice over the same
URI and never registered the variant at all.

**PKCE has to be optional for these two clients.** Clients default to
`require_pkce`, per RFC 9700 and OAuth 2.1. The OIDC Basic profile predates that
rule and sends no challenge, so a client demanding one refuses every
authorization request with `code_challenge is required`. The browser lands on an
error page, and the suite reports the misleading
`Unable to locate element with ID: 'u'`.

`client create -require-pkce=false` scopes the exception to the client being
certified. It is a property of the profile, not a weakening of the default: every
other client still gets `require_pkce = true`, and
`TestPKCEIsRequiredByDefaultInBothPlaces` fails the build if either the flag
default or the column default moves.

## Networking

The suite runs inside the container runtime. An engine listening on the macOS
host at `localhost:8099` is unreachable from it. Port forwarding does not fix
this, because **relying parties compare the issuer byte-for-byte**. So
`docker-compose.yml` gives the engine the network alias `signari-engine`, and the
issuer is set to match.

The suite is a JVM, so it will not trust a private CA until the certificate is in
the truststore **and the process has restarted**; a JVM reads the truststore once,
at startup. `setup.sh` does both.

## The suite's browser driver, and how to get round it

The suite hardcodes HtmlUnit: `BrowserControl.java:312` constructs a
`ResponseCodeHtmlUnitDriver` with no configuration to substitute a real browser
or a remote WebDriver. HtmlUnit intermittently fails to run the JavaScript on the
suite's **own** callback page, the page whose only job is to POST
`window.location.hash` to an implicit submit URL. A module then reaches the
callback and stays in WAITING indefinitely:

    CreateRandomImplicitSubmitUrl :: Created random implicit submission URL
    WebRunner                     :: Completed processing of webpage
    ... then WAITING, indefinitely

With browser automation configured, this capped the plan at zero completed
modules.

The way through is to configure **no** `browser` block at all. `goToUrl` then
publishes each URL for external interaction ("If there is no matching element,
the url is made available for user interaction"), and something without a
JavaScript engine can do the three things the page needed: submit the sign-in
form, answer consent, and make that one POST by hand. `browserdrive.py` does
exactly that against `GET /api/runner/browser/{id}`.

Four things it has to get right, each of which a real browser does silently:

- **HTML-unescape hidden inputs.** `authz` carries the whole authorization query,
  so inside an attribute every separator is `&amp;`. Posting the raw text back
  makes the engine redirect to a URL whose second parameter is named `amp;nonce`,
  which looks like the server emitting a malformed `Location`.
- **Unescape the implicit submit URL.** Thymeleaf inlines it as a JS string
  literal, so every `/` arrives as `\/`.
- **Send `decision=allow` on consent.** It is carried by the submit *button*, not
  by a hidden input, so posting only the hidden fields sends no decision and the
  engine answers `access_denied`. That reads as "the user declined" rather than
  "the harness forgot to click". The consent form also emits one `scope` input
  per scope, so the fields must be a list, not a map.
- **One session per module, not per URL.** A module that authorizes twice needs
  the cookie from the first round; throwing it away makes `auth_time` change and
  `oidcc-max-age-10000` fail on `CheckIdTokenAuthTimeClaimsSameIfPresent`. That
  looks like an engine defect, but it is the harness discarding the session.

A red herring worth recording: `org.htmlunit.ScriptException: syntax error ...
bootstrap.min.js` is HtmlUnit failing to parse Bootstrap on the **suite's own**
results page, and `setThrowExceptionOnScriptError(false)` means it is logged and
ignored.

## The five warnings, none of which is a failure

Recorded so a green run is read accurately rather than as "nothing left to do".

- **`oidcc-scope-profile`, `oidcc-scope-address`, `oidcc-scope-phone`,
  `oidcc-scope-all`**: the claims the requested scopes release are absent from
  UserInfo (`VerifyScopesReturnedInUserInfoClaims`).
- **`oidcc-claims-essential`**: `name` is absent from UserInfo
  (`EnsureUserInfoContainsName`).

All five have one cause: the conformance user is created with an email and nothing
else, so there is nothing to return. Give it the claims (`PATCH /admin/users/{id}`)
before reading anything into them.

Runs before 10 December had a different five. They skipped the address, phone and
all-scopes modules, and warned instead on `oidcc-codereuse-30seconds`, whose access
token v0.3.0 revokes when its code is replayed, and on `oidcc-scope-email` and
`oidcc-alternate-happy-flow`, whose `email` claim the clients now keep to UserInfo.

**REVIEW** is not a failure either: it is the status of a module whose screenshot
placeholder was filled, and it means a human should confirm the picture shows
what it should. That is the intended certification workflow.

## Running

    ./setup.sh                                  # TLS, engine, clients, user, CA into the suite truststore
    CONFIG=/elsewhere/basic.json ./run.sh basic # or config, formpost, hybrid, or any plan with its variants

Both honour `DOCKER_CONTEXT`, so the stack can live in a virtual machine of its own
rather than beside whatever else the default one runs.

The runner needs `httpx` and `pyparsing` (`scripts/requirements.txt`), and for a
local suite with no authentication, `CONFORMANCE_DEV_MODE=1` and
`DISABLE_SSL_VERIFY=1`. Always pass `--no-parallel`: every module in a plan shares
`alias: signari`, so parallel modules interrupt each other.

The [conformance workflow](../../.github/workflows/conformance.yml) does the same on a
GitHub runner from a fresh clone, every plan above in one job, whenever this
directory or the workflow changes or when it is started by hand. It keeps each plan's
output, writes a table of the modules by result, and fails on any failed condition
outside Hybrid. Two things a fresh clone needed that this machine did not: `setup.sh`
makes the CA again when its key is missing, since the certificate is committed and
the key is not, and `run.sh`'s temporary log name carries the X's GNU `mktemp`
requires.

## Certification itself

Passing the plans is the engineering half and is what these files are for. Being
*listed* as certified is a separate, administrative act: it needs an account on
the OpenID Foundation's site, a publicly reachable deployment, a submitted set of
test logs, a fee, and a signed declaration of conformance by someone able to make
it on behalf of the project. None of that can be done from this repository.
