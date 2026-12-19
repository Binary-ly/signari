# Deprecations and what stays stable

## Introduction

A deprecated feature still works, but a future release may remove it.
Before [upgrading](upgrading.md), check whether you need to change
an application or a setting.

Versions are `vMAJOR.MINOR.PATCH`. From 1.0, a release in the same major version
does not break the parts listed below: what worked with 1.0 keeps working with every
1.x. A change that would break one waits for 2.0. Before 1.0, a minor version may
change behaviour, and its [changelog](../CHANGELOG.md) entry says how.

## What stays stable

| Part | Where it is described | What holds it |
|---|---|---|
| The Admin API: its operations, their parameters, the fields they take and return, and the scope each needs | [The Admin API](admin-api.md) and `admin-openapi.json` | CI compares the document with the last release's on every change, and fails on anything that would refuse a request the last release took or drop something it returned |
| The configuration file `signari plan` and `signari apply` read | [Configuration as code](config-as-code.md) and `config.schema.json` | The schema is generated from what `signari plan` reads, and CI compares it with the last release's on every change, failing on anything the last release accepted and this one would refuse. Every configuration, flow and policy file the last release's docs show is read by each change |
| Environment variables | [Configuration](configuration.md) | A test fails when a variable the code reads is missing from the page, or the page lists one nothing reads |
| Commands and their flags | [Every command](cli.md) | A test fails when the page and the commands differ |
| The database's upgrade path | [Upgrading](upgrading.md) | CI installs every earlier release, writes data with it, upgrades to the change and reads the data back |
| The protocols' endpoints and discovery | [How Signari works](how-signari-works.md) | The OpenID Foundation's test plans and the tests that discovery lists only what is served |

These are not covered, and can change in any release:

- The wording of log lines, error descriptions and pages. Match on an error's `error`
  code, not its text.
- The HTML of the built-in pages. An override you made with `signari theme eject` is
  checked when Signari starts, and a page whose override no longer fits is served
  built-in, with the reason in the log.

## How something is retired

When a part listed above has to go, it is deprecated first, in a minor release.
Deprecated means it still works as before, and:

- its row is added to [the list below](#deprecated-today), with what replaces it and
  the earliest release that may remove it;
- the changelog entry of the release that deprecates it says so;
- using it writes a warning to the log, naming the replacement and that release;
- `signari doctor` reports it when the deployment uses it.

From 1.0, the earliest release that may remove it is the next major version.

## Deprecated today

Nothing is deprecated.
