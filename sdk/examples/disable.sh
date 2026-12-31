set -eu
url="${SIGNARI_ADMIN_URL:?Set the private Admin API address}/admin/clients/wiki"
: "${TOKEN:?Set a test token}"

admin_request() {
  printf 'Authorization: Bearer %s\n' "$TOKEN" |
    curl --silent --show-error --fail-with-body --header @- "$@" "$url"
}

headers=$(admin_request --dump-header - --output /dev/null)
tag=$(printf '%s\n' "$headers" | awk '
  tolower($1) == "etag:" { sub(/\r$/, ""); count++; if (NF == 2) value = $2 }
  END { if (count == 1 && value ~ /^"[1-9][0-9]*"$/) print value }
')
if [ -z "$tag" ]; then
  echo 'No usable version. Stopping before the write.' >&2
  exit 1
fi
admin_request -X PATCH -H "If-Match: $tag" \
  -H 'Content-Type: application/json' -d '{"enabled":false}'
