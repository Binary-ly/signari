# Chrome Enterprise device trust

## Introduction

Acme may want payroll reached only from laptops it manages. A managed Chrome
installation can prove which device it is running on. The browser signs a
challenge with a key attested by Google. Google's Verified Access API then turns
the signed response into facts. They say which device it is, and whether it is
managed by *this* customer. They also say whether disk encryption and screen lock
are on.

Signari reads those facts as one more source of [device posture](device-posture.md),
so an access policy can require a managed, compliant device.

It is configured with the `SIGNARI_CHROME_*` environment variables, listed in
[configuration](configuration.md#chrome-enterprise-device-trust). It is off until
`SIGNARI_CHROME_CREDENTIALS` is set.

## A posture source

Signari's device posture layer has two other sources: a client certificate, and
a header from a trusted proxy. The [access policy](policy.md) speaks
`device_managed` and `device_compliant`. Chrome device trust is a third source of
the same facts.

This rule admits only managed, compliant devices to the payroll application:

```yaml
- name: payroll-from-managed-devices-only
  when: {client: payroll}
  require:
    device_managed: true
    device_compliant: true
  message: Payroll is only available from a managed, encrypted device.
```

The rule does not mention Chrome, and works the same whichever source reported
the device. Because Chrome is one more source, `signari policy test` covers it,
and there is one answer to whether a device was trusted.

Precedence: **certificate → Chrome → header**. A certificate and a Chrome
attestation are signatures. A header is an assertion by whatever was in the
network path.

## What Signari refuses

Signari checks the customer ID. Google verifies a response from a device
enrolled by any Workspace customer. Without the customer check, "managed" would
mean managed by any organisation, not by yours.

A software key does not count as a managed device. Google reports
`CHROME_BROWSER_HW_KEY` or `CHROME_BROWSER_OS_KEY`, and only the first is held in
hardware. A software key proves a browser profile, not a device. Such a device is
reported unmanaged rather than refused, so a policy that requires managed
devices refuses it.

`UNKNOWN` does not count as compliant. Posture signals arrive as strings, such as
`ENCRYPTED`, `UNSUPPORTED` and `UNKNOWN`. A device whose policy has not reached it
reports `UNKNOWN`. Counting that as satisfied would let an unencrypted laptop
pass a disk-encryption requirement.

## What has not been verified

No real Chrome Enterprise account has been used. Everything is tested against a
fake Verified Access API. That covers the verification logic, the customer
check, the key trust level and the tri-state signal handling. Nothing has been
exchanged with Google.

The fake answers with Google's real enum values, such as `CHROME_BROWSER_HW_KEY`,
rather than plausible-looking ones. The key trust level is compared with that
exact value, so a test with an invented value could not show whether a hardware
key is ever recognised.

That needs a Google Workspace account with Chrome Enterprise. It is in the
open-decisions list.
