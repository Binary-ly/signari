# Rebuild a release

## Introduction

You can check that a published Signari binary matches the source code at its release tag.
The instructions below build v0.5.1 on Linux and compare every byte with the downloaded binary.
You do not need a running Signari installation.

## Prepare a clean machine

Use a disposable Linux machine with an x86-64 processor.
Install Git, Bash, Docker, Go 1.26.12, jq and the GitHub command-line tool (`gh`).
Sign in to GitHub with `gh auth login`. Read access to the public repository is enough.

The build needs an empty PostgreSQL database to calculate the [schema fingerprint](schema-pinning.md).
Use a private test machine. The build script starts a temporary database using Docker.
Never point it at an existing deployment.

Download the helper and install the same three build tools the release uses.

```sh
git clone https://github.com/Binary-ly/signari.git
cd signari
go install golang.org/x/vuln/cmd/govulncheck@v1.7.0
go install github.com/securego/gosec/v2/cmd/gosec@v2.28.0
go install github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.12.0
export PATH="$(go env GOPATH)/bin:$PATH"
```

## Compare the files

Run the helper from the repository root.

```sh
scripts/rebuild-release.sh v0.5.1
```

The helper checks out a separate copy of the tag and uses its build script.
It downloads the published binary after the build. It checks GitHub's attestation against the source commit and prints both file digests.
An attestation identifies where a build came from. The digest identifies the contents of a file.

Look for `Identical binaries for v0.5.1` followed by the commit.
If the command stops earlier, keep the first error.
A failed download or scanner check leaves the comparison unfinished.
If the files differ, keep both files in the evidence directory printed at startup and [report the difference privately](../SECURITY.md).

## Record an independent result

Record the date, system, Go version, release tag, full commit, command and both digests.
Share a link to your own build log after removing account details and credentials.
An independent check comes from someone outside the release process who built the binary in their own environment.
The [project rehearsal](https://github.com/Binary-ly/signari/actions/runs/50625076757/job/156211123356) shows what a matching run looks like.
