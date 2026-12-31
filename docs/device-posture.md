# Device posture

## Introduction

Acme wants its finance application reached only from a company laptop, and its
administrators' console only from one that is currently healthy. A device's "posture" is
what is known about it: whether the organisation issued it, and whether it is
reported healthy now.

In Signari, device trust is a condition in the policy file. Signari reads
posture from evidence the request already carries, and an
[access policy](policy.md) rule can require it.

The evidence comes from a device
certificate, a header from a trusted proxy, or
[Chrome Enterprise device trust](chrome-device-trust.md). Each is set with
`SIGNARI_DEVICE_*` or `SIGNARI_CHROME_*` environment variables.

## Require a device

The finance application requires a managed device. The administrators'
console also requires a current report that the device is healthy.
The setting `device_compliant: true` checks both conditions.
Add both rules to your access policy:

```yaml
policies:
  - name: finance-needs-a-managed-device
    when: {client: finance-app}
    require: {device_managed: true}
    message: Finance is only reachable from a company device.

  - name: admin-console-needs-a-compliant-one
    when: {client: admin-console}
    require: {device_compliant: true}
```

## Why it is a policy condition

A change to it shows up in a pull request. It is covered by the file's own tests,
which run before the file is allowed to load. Turning it on for one application is
a one-line change.

It also combines with the other conditions in the language, such as groups,
multi-factor authentication ([MFA](glossary.md#mfa)), networks and
[impossible travel](impossible-travel.md), and is evaluated with them.

The file's tests cover these cases:

```
ok   an ordinary app is unaffected
ok   finance from a managed laptop
ok   finance from a personal machine
ok   the console from a managed but unhealthy device
ok   the console from a compliant device
ok   a compliance claim without management is not enough
```

If you change a rule without updating its tests, the file does not load:

```
signari: this policy does not do what its tests say:
  finance from a personal machine: expected allow, got deny
```

## Two claims, kept apart

There are two claims, and each means one thing:

- `device_managed`: the organisation issued this device.
- `device_compliant`: and it is currently reported healthy.

If they were one claim, a stolen managed laptop would satisfy a rule written to
check its health. Compliance also implies management. Signari does not accept a
compliance report for an unmanaged device, so the stricter condition checks both.

## No agent

Signari does not use an endpoint agent, and the project will not build one. An
agent is privileged software on every
machine, which makes it a separate product. Signari derives posture from evidence
the request already carries.

### Device certificate (strong)

A device certificate is the strongest evidence. Point Signari at the
organisation's device authority:

```sh
SIGNARI_DEVICE_CA=/etc/signari/device-ca.pem
```

The device presents a certificate over mutual Transport Layer Security (TLS),
often written [mTLS](glossary.md#mutual-tls). The certificate is issued by the
organisation's device authority. The private key lives on the
machine, usually in hardware. Somebody who knows a header name cannot copy it
into a request.

A certificate establishes that a device is managed, never that it is compliant.
Some mobile device management (MDM) software revokes certificates for unhealthy
devices and some does not, so Signari reads a certificate as managed only.

A certificate that does not chain to the device authority is treated as *no
evidence*, not as an error. An unmanaged personal device is an ordinary request.

### Trusted proxy header (only as strong as the proxy)

A proxy in front of Signari can report posture in a header. Name the proxies you
trust, and the header they set:

```sh
SIGNARI_DEVICE_TRUSTED_PROXIES=10.0.0.0/8
SIGNARI_DEVICE_MANAGED_HEADER=X-Device-Managed
```

A posture header is a claim by whoever sent it. If Signari accepted one from any
address, anyone could satisfy a device rule by sending the header, and the policy
would still look enforced.

So the address allow-list is required. With no trusted proxies configured,
Signari ignores posture headers, whatever they say.

A header from an untrusted source is not an error either. It reports as *no
evidence*, because answering differently would confirm the header name means
something.

`0.0.0.0/0` is refused at configuration, because trusting every address is the
same as having no allow-list.

The header option exists for deployments that have an MDM-aware proxy and no
device public key infrastructure (PKI).

### Which wins

When both are present, the certificate wins. A certificate is cryptographic, and
a header is an assertion by a machine in the path.

## Which header values count as true

`truthy` accepts `1`, `true`, `yes`, `managed`, `compliant` and nothing else.
Treating any non-empty value as true would make `X-Device-Managed: false` mean
managed.

## Evaluated only when asked

`UsesDevicePosture()` gates the whole thing, like the impossible-travel check
before it. A deployment whose policy never mentions a device never verifies a
chain or reads a header.

With nothing configured, `posture` is nil, and a rule requiring a device is never
satisfied. A missing configuration therefore denies access rather than allowing
it.

## The host firewall signal

Google's Verified Access response reports whether the host firewall is on, in
`osFirewall`. `SIGNARI_CHROME_REQUIRE_FIREWALL=1` adds it to the compliance
verdict. It is off by default. Disk encryption and a screen lock are common on
managed fleets, but many managed macOS and Linux fleets turn the host firewall off
on purpose, behind a network their administrators control. Requiring it for every
deployment would deny those people access, and nothing in the response would say
which signal caused it.

When the signal is required, an absent `osFirewall` counts as not satisfied. The
other signals follow the same rule. A device that the management policy has not
reached reports nothing, and reading that as compliance would exempt the devices
that are out of management.

Three tests guard this, one for each way it could go wrong:

```
CAUGHT   ignore the flag and never check the firewall (the state before this pass)
CAUGHT   always check the firewall (the tempting one-line fix — locks out fleets)
CAUGHT   treat an absent firewall signal as satisfied
```

The second test catches a change that would require the firewall on every
deployment.
