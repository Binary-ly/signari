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
| [Forward authentication](forward-auth.md#nginx) | nginx 1.31.11 and 1.24.0 | The application received the signed-in account and its released group. nginx refused a certificate with the wrong name and a certificate it did not trust. |
| [Forward authentication](forward-auth.md#traefik) | Caddy 2.11.9, Traefik 3.8.3 and Envoy 1.40.2 | Browsers received a sign-in redirect and API clients received 401. The next request reflected changes to group disclosure and account status. |
| [Security Assertion Markup Language (SAML)](saml.md) | Shibboleth SP 3.4.1 | Sign-in by artifact reached the protected page. Both sides refused a repeated artifact. |
| [SAML sign-out](saml.md#sign-out-by-artifact) | Shibboleth SP 3.4.1 | The application signed out by artifact. In a separate case, Signari ended the session over SOAP. The same client had to sign in again in both cases. |
| [Sign-in without a browser](saml.md#ecp-signing-in-without-a-browser) | Shibboleth SP 3.4.1 | The client received HTTP 401 without credentials. With credentials, it checked the response address and reached the protected page. |
| [Lightweight Directory Access Protocol (LDAP)](ldap.md#read-more-than-500-entries) | OpenLDAP 2.6.12 | The client read all 2,000 test accounts once each. It found people by username and number and checked group membership. Signari refused a write. |
| [Linux account lookups](ldap.md#look-up-accounts-and-groups-on-linux) | System Security Services Daemon (SSSD) 2.9.4 | Linux found accounts and groups by name and number. Group removal and account suspension took effect after the cache refreshed. |
| [LDAP directory sync](ldap-source.md#import-a-team-from-freeipa) | FreeIPA 4.13.7 with 389 Directory Server 3.2.3 | Signari kept the same account through a rename and restored a suspended account with a changed address. It refused a sync that would disable two of five people. |
| [Active Directory sync](ldap-source.md#check-an-active-directory-source) | Samba AD DC 4.22.11 | Signari excluded computers, followed a move and rename, and removed and restored access through a nested group. |
| [Kerberos directory sync](kerberos.md#directory-sync) | MIT Kerberos 1.22.2 | Signari distinguished an empty list from a refused request. It created two accounts without local passwords and kept both when one person left the directory. |
| [Certificate wifi](eap-tls.md#check-the-result) | hostapd 2.10 and wpa_supplicant 2.10 | The client reached only its assigned network. With no group assignment, access depended on the access point's default network policy. |
| [System for Cross-domain Identity Management (SCIM)](scim.md) | SCIMMY 1.3.5 | Signari read three linked accounts over two pages. It suspended one account, removed that member and kept the other two. It restored membership after the service enabled the original account. |

The [Kerberos check](../release/evidence/g2.4-kerberos-2026-12-29.md) on
29 December 2026 used Signari revision `0cd390dc`. The keytab check
rejected a shortened hostname and the wrong Kerberos realm. Previewing
the import created no accounts. Repeating it created no duplicates.

The [SSSD check](../release/evidence/g2.2-sssd-2026-12-29.md) ran three times
on Ubuntu 24.04 with Signari revision `3979f1db`. An account and an unrelated
group shared a number. Linux found the group. It could find the account
only after the group received a different number.

The [LDAP client check](../release/evidence/g2.2-ldaps-2026-12-29.md)
on 29 December 2026 used Signari revision `fd9d85b4` and PostgreSQL 17.10.
The client verified the Transport Layer Security ([TLS](glossary.md#tls))
certificate. An unpaged search stopped at 500 entries. A limit of seven held
across pages of three. After removal from the search group, the account
could read only its own entry.

The [four-proxy test](../release/evidence/g2.4-forward-auth-2026-12-29.md)
on 29 December 2026 used Signari revision `5a0d4cee` on Ubuntu 24.04.
All four proxies refused a certificate for the wrong host and one from
an untrusted issuer. The tests used local connections and a test account.

The [nginx tests](../release/evidence/g2.4-nginx-2026-12-29.md) on
29 December 2026 used Signari revision `386fd8a8`. A test application
on a separate domain received its own cookie. Deactivating the account
stopped access on the next request.

The [network test](../release/evidence/g2.2-hostapd-2026-12-29.md)
on 29 December 2026 used Signari revision `b48c63a1`. A software access
point and a Linux client used simulated radios. Removing the staff group
moved the client to the visitor network on its next sign-in. Deactivating
the account stopped the same certificate from connecting.

The [Samba run](../release/evidence/g2.2-samba-ad-2026-12-29.md) on
29 December 2026 used Signari revision `fe8fc42b`. Both LDAPS and StartTLS
found six people. Signari imported five enabled accounts and left out
the disabled one. Microsoft Windows Server still needs a separate check.

The [FreeIPA run](../release/evidence/g2.2-freeipa-2026-12-29.md) on
29 December 2026 used Signari revision `55e62dc6`. Both LDAPS and StartTLS
returned the five selected entries. Signari applied the changes over
LDAPS. The check covered direct groups and suspension in a test directory.

The [outbound SCIM test](../engine/cmd/signari/cli_scimmy_test.go) ran locally
on 29 December 2026. The [test service](../interop/scimmy.mjs) used SCIMMY
to process account and group changes over HTTPS. It stored test accounts
in memory. This run did not use a live directory.

The [Shibboleth check](../release/evidence/g2.2-shibboleth-2026-12-29.md) ran twice on
29 December 2026 with Signari revision `1aa2c720`. A test client followed
the redirects and submitted the sign-in form. Shibboleth used Signari's
metadata to choose how to sign the request. For sign-in without a browser,
we had to [set the signature and digest methods](saml.md#signing-requests-from-shibboleth)
in Shibboleth.

## Recorded client checks

On 20 December 2026, we checked two external clients against
[Signari revision 24e2db1d](https://github.com/Binary-ly/signari/commit/24e2db1dcb17d6e7b76bbf67515591aa19d9103b)
on Ubuntu 24.04. The [client test log](https://github.com/Binary-ly/signari/actions/runs/50624467623/job/156209210277)
records the package versions and the results. Both tests finished before a later push cancelled the full job.

| Client | What worked | What was refused |
|---|---|---|
| OpenLDAP 2.6.10 | A correct bind, paged searches, filters and group membership | An incorrect password and an anonymous directory search |
| FreeRADIUS radclient 3.2.5 | The outpost returned `Access-Accept` for the correct password | The outpost returned `Access-Reject` for the wrong password |

Both clients spoke to actual Signari listeners on the test machine.
The [directory](../engine/internal/ldapd/openldap_interop_test.go) used test entries.
The [outpost](../engine/internal/outpost/radius_test.go) used a test service to check passwords.
A physical network appliance, a Windows client and a production directory still need separate runs.

## Account provisioning and console access

The [20 December browser and provisioning run](https://github.com/Binary-ly/signari/actions/runs/50627289059/job/156218061999)
used Signari revision `284a62a4`, PostgreSQL 17 and the Laravel Go v0.4.0 console.
Chrome used a virtual authenticator. A password alone left the owner on the sign-in page.
After signing out and signing in with a passkey, the owner could open the `Users` screen.

The [provisioning check](../interop/scim-examples.py) sent the documented account changes
to the running engine. It read each result back. All five deactivations worked.
Each of the three group removal examples kept the other member.
An invalid change left the account active. This run used a test client.
Live directory checks remain open.

## Checks you can repeat

| Protocol | Evidence in the test suite | What remains to check |
|---|---|---|
| SAML | [Fetching a response by artifact](../engine/internal/httpapi/samlartifact_test.go) and [sign-out by artifact](../engine/internal/httpapi/samlartifactlogout_test.go) | Repeat the exchange with your application's metadata and signing keys. |
| SAML to OpenID Connect | [A browser signs in through another provider](../interop/federation-e2e.mjs). An explicit link returns the right local account. A matching email alone leaves the browser signed out. | Check the [NameID and account link](saml-source.md#link-an-existing-account) with your provider. |
| LDAP | [Search through an outpost](../engine/internal/httpapi/outpostsearch_test.go) | Verify group lookup and paging with your directory clients. |
| LDAP directory sync | [Import from OpenLDAP](../engine/cmd/signari/cli_openldap_test.go) over LDAPS and StartTLS. The check covers paging, a rename and move, an untrusted CA, a server limit and a refused mass deactivation. | Verify the [attribute names and group mappings](ldap-source.md) in your own directory. |
| [Remote Authentication Dial-In User Service (RADIUS)](radius.md) | [An outpost answering a test client over UDP](../engine/internal/outpost/radius_test.go) | Confirm access and refusal on a network device and test a Windows sign-in. |
| [Network sign-in](eap-tls.md#check-the-result) | [The independent EAP client](../engine/cmd/signari/cli_eapol_test.go) checks certificate and password sign-in, session keys, a deactivated account and the network settings before and after group removal. | Check the assigned network and traffic on your access point. |
| [System for Cross-domain Identity Management (SCIM)](scim-source.md) | [Changes to accounts](../engine/internal/scim/patch_test.go) and [protection of privileged accounts](../engine/internal/httpapi/scimprivileged_test.go) | Verify provisioning from a live Microsoft Entra directory. Check [directory sync](directory-sync.md) separately for Microsoft Entra and Google Workspace. |

## Record a deployment

Use a dedicated test organisation. Start with two ordinary test accounts in one group.
Create both accounts, remove one from the group and check that the other remains.
Deactivate an account and confirm it can no longer sign in. Check that the directory
cannot change an administrator account. Use the directory preview before applying changes.

Record the versions on both sides, the settings that affected the result and
the date. Include a refusal as well as a successful exchange. Remove personal
data, tokens and keys before sharing a transcript.
