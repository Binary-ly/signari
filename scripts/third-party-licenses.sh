#!/usr/bin/env bash
#
# Write out the licences of everything linked into a Go binary.
#
# MIT, BSD and Apache-2.0 each ask for their licence, and Apache-2.0 for a
# project's NOTICE, to go with the software wherever it is distributed, and a
# release binary distributes every module it links. This puts Go's own licence
# first, for its standard library and runtime, then each module the binary's
# build information names, under its path and version, read from the module
# cache the build used. It refuses when a module has no licence file there, since
# a binary shipped without one is what it exists to stop.
#
# Usage:
#   scripts/third-party-licenses.sh <binary> <output>
#
# scripts/build-release.sh writes <binary>.licenses.txt with it for each release,
# and CI runs it on a fresh build of the engine, so a dependency that arrives
# without a licence is found the day it arrives rather than on release day.
set -euo pipefail

bin=${1:?usage: third-party-licenses.sh <binary> <output>}
out=${2:?usage: third-party-licenses.sh <binary> <output>}

modcache="$(go env GOMODCACHE)"
goroot="$(go env GOROOT)"
info="$(go version -m "$bin")"
gover="$(printf '%s\n' "$info" | awk 'NR == 1 { print $2 }')"

# The cache stores a module path with each capital letter written as ! and its
# lower case, so github.com/Masterminds is github.com/!masterminds there.
escape() { printf '%s' "$1" | perl -pe 's/([A-Z])/"!".lc($1)/ge'; }

# A module's licence and notice files, at its root.
licence_files() {
    find "$1" -maxdepth 1 -type f \( -iname 'LICENSE*' -o -iname 'LICENCE*' \
        -o -iname 'COPYING*' -o -iname 'NOTICE*' -o -iname 'PATENTS*' \) | LC_ALL=C sort
}

# Each module the binary links, as "path version": a replacement, on the line
# after the module it replaces, stands in for it.
modules() {
    printf '%s\n' "$info" | awk '
        $1 == "dep" { if (p != "") print p; p = $2 " " $3 }
        $1 == "=>"  { p = $2 " " $3 }
        END         { if (p != "") print p }'
}

if [ ! -f "$goroot/LICENSE" ]; then
    echo "error: $goroot/LICENSE is missing, so Go's own licence cannot be included" >&2
    exit 1
fi

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
missing=()
count=0
{
    printf 'The licences of the software linked into %s.\n' "$(basename "$bin")"
    printf '\n==> Go %s: its standard library and runtime\n' "$gover"
    for f in "$goroot/LICENSE" "$goroot/PATENTS"; do
        [ -f "$f" ] || continue
        printf '\n'
        cat "$f"
    done
    while read -r path version; do
        if [ -z "$version" ] || [[ "$version" == "(devel)" ]] || [[ "$path" == .* ]] || [[ "$path" == /* ]]; then
            missing+=("$path, replaced by a directory rather than a released module")
            continue
        fi
        dir="$modcache/$(escape "$path")@$version"
        files="$(licence_files "$dir" 2>/dev/null || true)"
        if [ -z "$files" ]; then
            missing+=("$path@$version")
            continue
        fi
        count=$((count + 1))
        printf '\n==> %s %s\n' "$path" "$version"
        while read -r f; do
            printf '\n-- %s\n\n' "$(basename "$f")"
            cat "$f"
        done <<< "$files"
    done < <(modules)
} > "$tmp"

if [ "${#missing[@]}" -gt 0 ]; then
    echo "error: no licence file in the module cache for:" >&2
    printf '  %s\n' "${missing[@]}" >&2
    echo "Download the modules (go mod download) or, if one really has none, find out its terms before it ships." >&2
    exit 1
fi
mv "$tmp" "$out"
trap - EXIT
echo "licences $out: Go and $count modules" >&2
