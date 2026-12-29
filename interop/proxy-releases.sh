#!/usr/bin/env bash
# Download only official Linux releases. Check cached files on every run.
# Arguments are a dedicated download directory and a new executable directory.
set -euo pipefail
umask 077
[[ $# == 2 && $(uname -s) == Linux ]] || {
  echo "Usage on Linux: bash proxy-releases.sh CACHE NEW_BIN_DIR" >&2
  exit 2
}
cache=$1
bin=$2
mkdir -p -- "$cache"
mkdir -- "$bin"
tmp=$(mktemp -d "$cache/.download.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT

case $(uname -m) in
  x86_64)
    arch=amd64
    envoy_arch=x86_64
    caddy=5b8cb7faf8726a2028ad96a66e54e6e81e8f361bc6175e5d22bbd997cc5177fb
    traefik=363fd1d499dd6a17b9acab8650a254f9d3581f115c0d46c8f6ad21fc98743cd1
    envoy=1d64506e25c1844f146162ddb2ece7010fa4e784faddb40a079021491f1f03cc
    ;;
  aarch64)
    arch=arm64
    envoy_arch=aarch_64
    caddy=5e377cff994fc9362a6fcf695c53f226cfca3a3ef85bd3a3687cf252d6310165
    traefik=eba6d6d2ba625e757aa1c4eb0556aff69427939defa769199e45792d4b6dea23
    envoy=b9d6d1e06dd5838a3506de9f4deebad3de9a2ce6cadb87cd76222ca286213baf
    ;;
  *) echo "Expected x86-64 or ARM64" >&2; exit 2 ;;
esac

fetch() {
  local project=$1 tag=$2 file=$3 digest=$4
  if [[ ! -f "$cache/$file" ]]; then
    curl -q --proto '=https' --fail --silent --show-error --location \
      --retry 3 --connect-timeout 15 --max-time 300 --retry-max-time 480 \
      "https://github.com/$project/releases/download/$tag/$file" -o "$tmp/$file"
    (cd "$tmp" && printf '%s  %s\n' "$digest" "$file" | sha256sum -c -)
    mv -- "$tmp/$file" "$cache/$file"
  fi
  (cd "$cache" && printf '%s  %s\n' "$digest" "$file" | sha256sum -c -)
}

fetch caddyserver/caddy v2.11.9 "caddy_2.11.9_linux_$arch.tar.gz" "$caddy"
fetch traefik/traefik v3.8.3 "traefik_v3.8.3_linux_$arch.tar.gz" "$traefik"
fetch envoyproxy/envoy v1.40.2 "envoy-1.40.2-linux-$envoy_arch" "$envoy"

# Extract only the named programs into the empty directory.
tar -xOzf "$cache/caddy_2.11.9_linux_$arch.tar.gz" caddy > "$bin/caddy"
tar -xOzf "$cache/traefik_v3.8.3_linux_$arch.tar.gz" traefik > "$bin/traefik"
cp -- "$cache/envoy-1.40.2-linux-$envoy_arch" "$bin/envoy"
chmod 700 "$bin/caddy" "$bin/traefik" "$bin/envoy"
