#!/usr/bin/env bash
# Compare the published Linux binary with an independent build from the tag.
# Run on an isolated Linux amd64 machine with Docker or an empty test database.
set -euo pipefail
umask 077
tag=${1:?usage: scripts/rebuild-release.sh v0.5.1}
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Expected a release tag" >&2; exit 2; }
[[ $(uname -sm) = "Linux x86_64" ]] || { echo "Use Linux x86-64" >&2; exit 2; }
work=$(mktemp -d)
repo=Binary-ly/signari
file="signari-$tag-linux-amd64"
echo "Evidence directory: $work"
git clone --quiet --branch "$tag" --single-branch "https://github.com/$repo.git" "$work/source"
cd "$work/source"
test "$(git describe --tags --exact-match)" = "$tag"
revision=$(git rev-parse HEAD)
export GOTOOLCHAIN="go$(awk '$1=="go" {print $2}' engine/go.mod)"
go version
printf 'Release %s at %s\n' "$tag" "$revision"
# The build runs before the published file is even downloaded.
mkdir "$work/rebuilt" "$work/published"
scripts/build-release.sh "$work/rebuilt/$file"
gh release download "$tag" --repo "$repo" --dir "$work/published" --pattern "$file"
cd "$work"
gh attestation verify "published/$file" --repo "$repo" --source-digest "$revision"
sha256sum "rebuilt/$file" "published/$file"
cmp "rebuilt/$file" "published/$file"
printf 'Identical binaries for %s at %s\n' "$tag" "$revision"
