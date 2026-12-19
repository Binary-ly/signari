# Fuzzing

## Introduction

"Fuzzing" is testing a program with a stream of generated inputs, most of them
malformed, to find one that crashes it or never returns. Go has it built in: a
"fuzz target" is a test function that the fuzzer feeds with inputs.

Every parser that reads what a stranger sends, before anything about the sender is
known, has a native Go fuzz target. A panic in any of them would be an
unauthenticated crash of a listener.

This page lists the targets, shows how to run one, and records what fuzzing has
found. It also explains how to check that every target builds and starts on
Linux before submitting the project for continuous fuzzing.

## The targets

Among the protocols the targets read are the Lightweight Directory Access Protocol
(LDAP), Remote Authentication Dial-In User Service (RADIUS) and System for
Cross-domain Identity Management (SCIM). Others read Proof Key for Code Exchange
(PKCE) verifiers and Demonstrating Proof of Possession (DPoP) proofs.

Each target ends in an answer for any input and, where there is one, holds a
property as well:

| Package | What it reads | Targets |
|---|---|---|
| `internal/ldapd` | an LDAP search filter, from anybody who reaches the port | `FuzzDecodeFilter`, decoding and then evaluating against an entry |
| `internal/radius` | a RADIUS datagram, and the EAP and EAP-TLS framing inside it | `FuzzDecodePacket` (every attribute read is bytes of the packet), `FuzzDecodeEAP` |
| `internal/proxyproto` | a PROXY v2 header, the first bytes on the listener | `FuzzRead`: never reads past the header it reports |
| `internal/clientip` | `X-Forwarded-For` and `Forwarded` | `FuzzClientIP`: answers an address, or nothing for unknown, never text a client wrote |
| `internal/jsonstrict` | every JSON body, first | `FuzzNoDuplicateKeys`: a member named twice is always seen |
| `internal/oauth` | an authorization request, a PKCE verifier | `FuzzValidateAuthz`, `FuzzVerifyPKCE` |
| `internal/tokens` | a bearer token presented to a resource | `FuzzVerifyAccessToken` |
| `internal/dpop` | a DPoP proof | `FuzzVerify` |
| `internal/rar` | `authorization_details` | `FuzzParse`, then validation |
| `internal/saml` | an AuthnRequest's or a response's XML | `FuzzUnmarshal` |
| `internal/scim` | a SCIM list filter and PATCH path | `FuzzParseListFilter`, `FuzzParsePath` |
| `internal/oid4vp` | a wallet's answer | `FuzzVerifyMdoc` (unsigned bytes are never trusted), `FuzzReadDCAPIAnswer`, `FuzzParsePath` |
| `internal/sdjwt` | a wallet's disclosures | `FuzzParse` |
| `internal/oidfed` | an entity statement | `FuzzParseStatement` |
| `internal/uma` | resource registrations, permission requests, scopes, claim tokens | `FuzzParseResourceDescription`, `FuzzParseScope` |
| `internal/authzen` | an access evaluation | `FuzzDecode` |

## Running one

To fuzz one target for a minute, name it and its package:

```sh
cd engine
go test -run='^$' -fuzz='^FuzzDecodeFilter$' -fuzztime=1m ./internal/ldapd/
```

A failing input is written to the package's `testdata/fuzz/<target>/`. From then
on, `go test` runs it as an ordinary case, so a fix stays fixed. Without `-fuzz`,
`go test` runs every target's seeds, which is how the suite and continuous
integration (CI) exercise them.

For a short run, add `-fuzzminimizetime=5s`. Go minimises each new input that
reaches new code before it reports progress again, for up to a minute by default.
So the progress line can sit still for many seconds while the worker is busy.

A run that ends in the middle of that can be reported as failed, with no failing
input. Twice here a 20-second run did so. With minimisation limited, the same
targets ran half a million inputs without stopping.

## What it found

On its first run, the fuzzer found a loop in `internal/jsonstrict`. Every JSON
body that is checked for duplicate members passes through it: `authorization_details`,
an AuthZEN evaluation, a Security Event Token, and a User-Managed Access (UMA)
resource registration.

Malformed JSON inside an array or an object, such as `{"evaluations":[{}R}`, never
returned. Each level answered the token it could not read by returning, and the
loop around it asked again at the same byte. A body of twenty bytes kept a core
busy indefinitely. `authorization_details` reaches it in an unauthenticated
authorization request.

The fuzzer found it three ways: through AuthZEN, through `jsonstrict` itself, and
through `authorization_details`. Those inputs are kept under `testdata/fuzz/`, and
`TestMalformedJSONEndsTheWalk` holds the fix with a time limit.

## Checking the Linux build

The [startup workflow](../.github/workflows/fuzz-startup.yml) builds the
checked-out revision on a Linux x86-64 runner. It prepares dependencies in a
temporary copy, then builds and starts the targets without network access.
Each executable gets one short startup check. The run summary lists every
target, including missing executables and failures. A timeout fails the check.

Once the workflow is on the default branch, you can run it from the Actions
tab. A successful run tells you the executables start. It gives no assurance
about how a long run will end.

## Continuous fuzzing

`engine/fuzz/oss-fuzz-build.sh` builds every target with
`compile_native_go_fuzzer`, the helper OSS-Fuzz's and ClusterFuzzLite's Go build
image provides.

`TestEveryFuzzTargetIsBuiltForOSSFuzz` (`internal/docsync`) fails when a target is
missing from the script, or when the script names one that no longer exists. It
also fails when a package in the table above loses its last target, two
targets write the same executable, or one function name starts with another
in the same package. The helper uses a prefix search for the function.

The [OSS-Fuzz guide for Go](https://google.github.io/oss-fuzz/getting-started/new-project-guide/go-lang/)
describes the compiler and testing package that the builder needs.
Install both before the offline build. Run the script from a checkout of
the [public repository](https://github.com/Binary-ly/signari) under `$SRC/signari`.
Check that each named target exists in `$OUT` and run its seeds.

The [Signari application](https://github.com/google/oss-fuzz/pull/16843) records
the status of integration with OSS-Fuzz. A local build does not establish
continuous coverage. The
[project guide](https://google.github.io/oss-fuzz/getting-started/new-project-guide/)
explains how to submit a project and who can see its crash reports.
