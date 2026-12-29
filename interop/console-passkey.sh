#!/usr/bin/env bash
# GitHub's isolated PostgreSQL service. No operator database or real users.
set -euo pipefail
umask 077
: "${RUNNER_TEMP:?Run in the console-go job}"
work=$(mktemp -d "$RUNNER_TEMP/signari-console.XXXXXXXX")
cleanup() {
  local pid
  for pid in "${console_pid:-}" "${engine_pid:-}" "${upstream_pid:-}"; do
    if [[ -n "$pid" ]]; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
}
trap cleanup EXIT
wait_for() {
  local attempt
  for ((attempt = 0; attempt < ${2:-50}; attempt++)); do
    if curl --max-time 2 --cacert deploy/tls/ca.crt -fs -o /dev/null "$1"; then return; fi
    sleep .4
  done
  echo "Service did not become ready at $1" >&2
  exit 1
}

node --test interop/device-poll.test.mjs
go -C engine build -o "$work/signari" ./cmd/signari
go -C admin-go build -o "$work/console" .
db=postgres://postgres@127.0.0.1:5432/console_browser
psql -X -v ON_ERROR_STOP=1 postgres://postgres@127.0.0.1:5432/postgres -c 'CREATE DATABASE console_browser'
SIGNARI_DSN="$db" "$work/signari" migrate bootstrap
export SIGNARI_DSN=postgres://signari_engine@127.0.0.1:5432/console_browser
export SIGNARI_ROOT_KEY="$(openssl rand -base64 32)"
export SIGNARI_ISSUER=https://localhost:8443
export SIGNARI_CONSOLE_CLIENT_ID=console
export SIGNARI_CONSOLE_REDIRECT_URI=http://localhost:8000/signari/callback
export SIGNARI_TEST_PASSWORD="$(openssl rand -hex 24)"
echo "::add-mask::$SIGNARI_TEST_PASSWORD"
person=owner@example.test
cli() { "$work/signari" "$@" >/dev/null; }
cli migrate up
cli instance create -issuer "$SIGNARI_ISSUER" -name "Browser test"
cli instance webauthn -issuer "$SIGNARI_ISSUER" -rp-id localhost -name "Browser test"
org=$(PGOPTIONS='-c role=signari_maintenance' psql -X -qAt -v ON_ERROR_STOP=1 "$db" -c \
  "INSERT INTO core.organizations (instance_id, slug, display_name) SELECT id, 'browser', 'Browser' FROM core.instances RETURNING id")
cli user create -org "$org" -email "$person" -password "$SIGNARI_TEST_PASSWORD"
cli role grant -org "$org" -email "$person" -role org-owner
made=$("$work/signari" client create -org "$org" -client-id console -name Console -redirect "$SIGNARI_CONSOLE_REDIRECT_URI")
secret=$(awk '$1=="client_secret" {print $2}' <<<"$made")
test -n "$secret"
echo "::add-mask::$secret"
cli client set-grants -client-id console -grant-types authorization_code,refresh_token
cli client set-admin-api -client-id console
cli client set-first-party -client-id console
# Fixed arguments from the registration guide. Never source a Markdown block.
cli registration enable -org "$org" -max-clients 100
registration_token=$("$work/signari" registration token -org "$org" -name "ci pipeline" -uses 3 |
  awk '$1 ~ /^sgnreg_/ {print $1}')
test -n "$registration_token"
echo "::add-mask::$registration_token"
# The device has no client secret and cannot use the console's privileges.
cli client create -org "$org" -client-id device-guide -public -name 'Example TV' -redirect https://localhost:8443/unused
cli client set-grants -client-id device-guide -grant-types urn:ietf:params:oauth:grant-type:device_code
cli client set-acr -client-id device-guide -minimum-acr 2

# Two synthetic clients registered exactly as in the backchannel guide.
# Only the Node receiver needs their secrets.
for mode in push ping; do
  app="counter-$mode"
  made=$("$work/signari" client create -org "$org" -client-id "$app" -name "Counter $mode" -redirect https://localhost:8443/unused)
  value=$(awk '$1=="client_secret" {print $2}' <<<"$made")
  test -n "$value"
  echo "::add-mask::$value"
  if [[ $mode == push ]]; then push_secret=$value; else ping_secret=$value; fi
  cli client set-grants -client-id "$app" -grant-types urn:openid:params:grant-type:ciba,refresh_token
  cli client set-ciba -client-id "$app" -delivery "$mode" -notification-endpoint "https://127.0.0.1:8445/$mode"
  cli client set-acr -client-id "$app" -minimum-acr 2
done

# An independent database, root key and browser site for the SAML provider.
# A second port on localhost alone would share the issuer's browser cookies.
upstream=https://127.0.0.1:8444
upstream_db=postgres://postgres@127.0.0.1:5432/console_federation
psql -X -v ON_ERROR_STOP=1 postgres://postgres@127.0.0.1:5432/postgres -c 'CREATE DATABASE console_federation'
SIGNARI_DSN="$upstream_db" "$work/signari" migrate bootstrap
export SIGNARI_TEST_UPSTREAM_PASSWORD="$(openssl rand -hex 24)"
echo "::add-mask::$SIGNARI_TEST_UPSTREAM_PASSWORD"
(
  unset SIGNARI_CONSOLE_CLIENT_ID SIGNARI_CONSOLE_REDIRECT_URI SIGNARI_TEST_PASSWORD
  export SIGNARI_ISSUER="$upstream" SIGNARI_ROOT_KEY="$(openssl rand -base64 32)"
  export SIGNARI_DSN=postgres://signari_engine@127.0.0.1:5432/console_federation
  cli migrate up
  cli instance create -issuer "$upstream" -name "Partner"
  partner=$(PGOPTIONS='-c role=signari_maintenance' psql -X -qAt -v ON_ERROR_STOP=1 "$upstream_db" -c \
    "INSERT INTO core.organizations (instance_id, slug, display_name) SELECT id, 'partner', 'Partner' FROM core.instances RETURNING id")
  for email in member@example.test linked@example.test; do
    cli user create -org "$partner" -email "$email" -password "$SIGNARI_TEST_UPSTREAM_PASSWORD"
  done
  cli saml add-sp -org "$partner" -name "Broker" -nameid-format emailAddress \
    -entity-id https://localhost:8443 -acs https://localhost:8443/saml/source/partner/acs
  cli saml signing -entity-id https://localhost:8443 -sign-responses
  unset SIGNARI_TEST_UPSTREAM_PASSWORD
  exec "$work/signari" serve -addr 127.0.0.1:8444 -admin-addr 127.0.0.1:8091 \
    -tls-cert deploy/tls/engine.crt -tls-key deploy/tls/engine.key
) >"$work/upstream.log" 2>&1 &
upstream_pid=$!
# This process runs the partner's migrations before starting its listener.
wait_for "$upstream/readyz" 150
curl --max-time 5 --cacert deploy/tls/ca.crt -fsS "$upstream/saml/metadata" > "$work/partner.xml"
# Only the metadata file relies on its verified local HTTPS origin. The
# provider must sign the assertion. Leave unsolicited sign-ins disabled.
cli idp add -org "$org" -slug partner -kind saml -name Partner -nameid-format emailAddress \
  -metadata "$work/partner.xml" -metadata-unsigned -allow-signup=false -allow-linking=false
cli user create -org "$org" -email member@example.test -password "$(openssl rand -hex 24)"
cli idp link -slug partner -subject linked@example.test -email member@example.test
cli client create -org "$org" -client-id federation-guide -public -name 'Federation test' \
  -redirect http://127.0.0.1:8765/callback
cli client set-first-party -client-id federation-guide
env -u SIGNARI_TEST_UPSTREAM_PASSWORD -u SIGNARI_TEST_PASSWORD \
  SIGNARI_OUTBOUND_ALLOW_PRIVATE=127.0.0.1 SIGNARI_CA_BUNDLE="$PWD/deploy/tls/ca.crt" \
  "$work/signari" serve -addr 127.0.0.1:8443 -admin-addr 127.0.0.1:8090 \
  -tls-cert deploy/tls/engine.crt -tls-key deploy/tls/engine.key >"$work/engine.log" 2>&1 &
engine_pid=$!
wait_for "$SIGNARI_ISSUER/readyz"

# The policy decision endpoint runs on the same synthetic issuer.
bash interop/authzen-examples.sh "$work" "$org"
bash interop/wallet-examples.sh "$work" "$org"

(
  unset SIGNARI_DSN SIGNARI_ROOT_KEY CONSOLE_MAINTENANCE_URL SIGNARI_TEST_PASSWORD SIGNARI_TEST_UPSTREAM_PASSWORD
  export APP_ENV=local APP_URL=http://localhost:8000 SERVER_HOST=127.0.0.1 SERVER_PORT=8000 SESSION_SECURE_COOKIE=false
  export SIGNARI_CONSOLE_CLIENT_SECRET="$secret" SIGNARI_ADMIN_URL=https://127.0.0.1:8090
  export DATABASE_URL=postgres://signari_admin@127.0.0.1:5432/console_browser?sslmode=disable
  export APP_KEY="base64:$(openssl rand -base64 32)" SSL_CERT_FILE="$PWD/deploy/tls/ca.crt"
  cd admin-go
  "$work/console" migrate
  exec "$work/console" serve
) >"$work/console.log" 2>&1 &
console_pid=$!
wait_for http://localhost:8000/up
# Pin the test leaf for Chrome. The separate Node device client uses the
# fixture CA for this process only, with HTTPS verification enabled.
pin=$(openssl x509 -in deploy/tls/engine.crt -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | openssl base64 -A)
failed=0
SIGNARI_TEST_REGISTRATION_TOKEN="$registration_token" \
SIGNARI_TEST_PUSH_SECRET="$push_secret" SIGNARI_TEST_PING_SECRET="$ping_secret" \
NODE_EXTRA_CA_CERTS="$PWD/deploy/tls/ca.crt" SIGNARI_TEST_SPKI="$pin" SIGNARI_TEST_CONSOLE=http://localhost:8000 CHROME="$(command -v google-chrome)" \
  env -u SIGNARI_ROOT_KEY -u SIGNARI_DSN -u CONSOLE_MAINTENANCE_URL -u DATABASE_URL timeout 210 node interop/passkey-e2e.mjs "$SIGNARI_ISSUER" "$person" || failed=1

if [[ $failed == 1 ]]; then
  # No identifiers or tokens. Confirm whether the engine recorded a second
  # factor on an active session before investigating the console callback.
  psql -X -qAt -v ON_ERROR_STOP=1 "$db" -c \
    "SELECT 'Live test sessions with MFA: ' || count(*) FROM core.sessions WHERE 'mfa' = ANY(amr) AND revoked_at IS NULL AND not_after > now()"
fi

# Reuse the disposable engine with its own source and ordinary test users.
"$work/signari" scim-source add -org "$org" -slug docs -name "Guide checks" |
  awk '$1=="bearer" && $2=="token" {print $4}' | python3 interop/scim-examples.py || failed=1
# A short run verifies the measurement procedure, not a performance ranking.
echo "Development revision $GITHUB_SHA on $(uname -sm), $(nproc) logical CPUs"
awk '/^MemTotal:/{print}' /proc/meminfo
go -C tools/bench build -o "$work/bench" .
"$work/bench" run -ca "$PWD/deploy/tls/ca.crt" -issuer "$SIGNARI_ISSUER" \
  -discovery-version "$GITHUB_SHA" -c 2 -warmup 1s -d 2s -repeat 5 discovery > "$work/discovery.jsonl"
python3 tools/bench/check_discovery.py "$work/discovery.jsonl" "$GITHUB_SHA"
cat "$work/discovery.jsonl"
exit "$failed"
