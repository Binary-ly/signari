# Governance

This page says who decides what in Signari, who holds each role, and what happens
if the maintainer can no longer do the work.

## The model

Signari has one maintainer, who makes the final decision on every change, release
and question of direction. Anyone can propose a change, argue for or against one,
and report a problem. The maintainer decides, and says why in the issue or pull
request where the question was raised.

## Roles

| Role | Who holds it | What they do |
|---|---|---|
| Maintainer | Suliman Benhalim ([@sulimanbenhalim](https://github.com/sulimanbenhalim)) | Reviews and merges pull requests, decides the project's direction and keeps the [roadmap](docs/roadmap.md), publishes releases, answers vulnerability reports as the [security policy](SECURITY.md) describes, and enforces the [code of conduct](CODE_OF_CONDUCT.md) |
| Reviewer | Nobody yet | Reviews pull requests against the [review standards](CONTRIBUTING.md#how-a-pull-request-is-reviewed). The maintainer names reviewers on this page, from contributors whose reviews have been accurate over time |
| Contributor | Anyone who opens an issue or a pull request | Proposes changes as the [contributing guide](CONTRIBUTING.md) describes, and signs the [Contributor License Agreement](CLA.md) with their first pull request |

## How decisions are made

- **Day to day.** A change is discussed in its pull request. Anything larger than a
  small fix starts as an issue, so the approach is agreed before the code is
  written.
- **Decisions that are expensive to reverse,** such as the database schema, the key
  layer or the session model, are recorded as architecture decision records, in
  the repository's `adr/` folder. A decision that is later reversed keeps its
  record, which is marked superseded.
- **Disagreement** is argued in the issue or pull request, from what the change does.
  When it does not settle, the maintainer decides and records the reason there. A
  decision can be reopened with new evidence.
- **Conduct** questions follow the [code of conduct](CODE_OF_CONDUCT.md), not this
  page.

## Releases

The maintainer builds a release with the [release
script](scripts/build-release.sh), which tags the commit it was built from. The
maintainer then pushes the tag and publishes a GitHub release with the binary and
its software bill of materials (SBOM) attached. Publishing it starts the release
workflow, which
rebuilds the release from its tag, checks the result is byte-identical to what was
published, and signs it, as the [security policy](SECURITY.md#verifying-a-release)
describes. Signing is keyless, tied to the workflow's GitHub identity, so no signing
key has to be handed on for releases to continue.

## Continuity

If the maintainer cannot continue, [@mosabsomaer](https://github.com/mosabsomaer)
closes issues, merges pull requests and publishes releases, starting within a week
of it being confirmed that the maintainer cannot. They are an owner of the Binary-ly
organisation on GitHub and an administrator of this repository, and they administer
the Hostinger account that holds the signari.dev domain and its mail, so they
already hold the access this needs. A release needs nothing only the maintainer
holds: anyone with the toolchain can run the release script, and the release
workflow signs under its own GitHub identity, as described above.

They also name the next maintainer on this page. Whoever is named holds the rights
contributors grant in the [Contributor License Agreement](CLA.md), which are granted
to the maintainer, not to a particular person.

## Changing this page

This page changes through a pull request, like any other file. A change to a role
names the person and is made by the maintainer. If the maintainer cannot continue,
the person named under [continuity](#continuity) names the new maintainer, as that
section describes.
