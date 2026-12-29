#!/usr/bin/env bash
# Called from the disposable console workflow. The CLI commands are fixed.
# The only inputs extracted from the guide are YAML models and JSON data.
set -euo pipefail
work=${1:?missing fixture directory}
org=${2:?missing fixture organisation}
[[ "${SIGNARI_ISSUER:-}" == https://localhost:8443 ]]
[[ "${SIGNARI_DSN:-}" == postgres://signari_engine@127.0.0.1:5432/console_browser ||
   "${SIGNARI_DSN:-}" == postgres://signari_engine@/console_browser_*\?host=* ]]
unset SIGNARI_TEST_PASSWORD SIGNARI_TEST_UPSTREAM_PASSWORD

authz_cli() { "$work/signari" authz "$@"; }
grant_relation() { authz_cli grant -org "$org" -principal "$1" -relation "$2" -object "$3" >/dev/null; }
check_permission_api() {
  printf '%s' "$pdp" | env -u SIGNARI_DSN -u SIGNARI_ROOT_KEY -u DATABASE_URL \
    -u CONSOLE_MAINTENANCE_URL python3 interop/authzen-examples.py "$1"
}
pdp=$("$work/signari" outpost create -org "$org" -name guide -kind-outpost pdp |
  awk -F= '/SIGNARI_OUTPOST_TOKEN=/ {print $2}')
test -n "$pdp"
python3 interop/authzen-examples.py models "$work"
for file in model folders invoice posture; do
  authz_cli test -model-file "$work/$file.yaml" >/dev/null
done

alice=user:alice@example.com
authz_cli set-model -org "$org" -model-file "$work/model.yaml" >/dev/null
grant_relation "$alice" owner document:42
grant_relation service:billing viewer document:42
for n in 1 2 3 4 5 6 7; do
  grant_relation service:catalogue viewer "document:doc-$n"
done
check_permission_api owner
authz_cli revoke -org "$org" -principal "$alice" -relation owner -object document:42 >/dev/null
check_permission_api revoked

authz_cli set-model -org "$org" -model-file "$work/folders.yaml" >/dev/null
grant_relation folder:reports parent document:42
grant_relation 'team:eng#member' viewer document:42
grant_relation "$alice" member team:eng
authz_cli check -org "$org" -principal "$alice" -action read -object document:42 | grep '^ALLOWED '
check_permission_api inherited
grant_relation "$alice" banned document:42
authz_cli check -org "$org" -principal "$alice" -action read -object document:42 | grep '^DENIED '
check_permission_api banned

authz_cli set-model -org "$org" -model-file "$work/posture.yaml" >/dev/null
grant_relation "$alice" owner document:42
check_permission_api posture
