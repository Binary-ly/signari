# Interoperability

## Introduction

Use this page to check which systems have run against Signari and what each
run established. A test with a simulated client covers only the messages that
client sends. Test your own deployment before moving accounts to it.

For the results of the OpenID Foundation’s test plans, see [conformance
testing](../deploy/conformance/README.md).

## Runs with other software

| Protocol | Software | What the run established |
|---|---|---|
| [Security Assertion Markup Language (SAML)](saml.md) | Shibboleth SP 3.4.1 | The application accepted an artifact response signed with RSA and SHA-256. A browser reached the protected page. |
| [SAML sign-out](saml.md) | Shibboleth SP 3.4.1 | Signari read the sign-out address from the application's metadata. Ending the session sent a sign-out request over SOAP. The same browser had to sign in again. |
| [Lightweight Directory Access Protocol (LDAP)](ldap.md) | OpenLDAP command line client, version unrecorded | With 2,000 people, `ldapsearch` found people by name and number, read group membership and paged through results. Signari refused a write. |

The artifact run took place on 3 November 2026 and the sign-out run on
13 November 2026. For artifact resolution, configure the provider to sign
with RSA and SHA-256 and use SHA-256 for the digest. The initial request
used SHA-1 and Signari refused it.

## Checks you can repeat

| Protocol | Evidence in the test suite | What remains to check |
|---|---|---|
| SAML | [Fetching a response by artifact](../engine/internal/httpapi/samlartifact_test.go) and [sign-out by artifact](../engine/internal/httpapi/samlartifactlogout_test.go) | Repeat the exchange with your application's metadata and signing keys. |
| LDAP | [Search through an outpost](../engine/internal/httpapi/outpostsearch_test.go) | Verify group lookup and paging with your directory clients. |
| [Remote Authentication Dial-In User Service (RADIUS)](radius.md) | [An outpost answering a test client over UDP](../engine/internal/outpost/radius_test.go) | Confirm access and refusal on a network device and test a Windows sign-in. |
| [System for Cross-domain Identity Management (SCIM)](scim-source.md) | [Changes to accounts](../engine/internal/scim/patch_test.go) and [protection of privileged accounts](../engine/internal/httpapi/scimprivileged_test.go) | Verify creation, group changes and deactivation against live Microsoft Entra and Google Workspace organisations. |

Record the versions on both sides, the settings that affected the result and
the date. Include a refusal as well as a successful exchange. Remove personal
data, tokens and keys before sharing a transcript.
