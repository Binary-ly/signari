#!/usr/bin/env bash
# Run only in the provider job's disposable PostgreSQL service. None of
# these programs use an operator's database, API token or application.
set -euo pipefail
umask 077
: "${RUNNER_TEMP:?Run in the provider job}"
work=$(mktemp -d "$RUNNER_TEMP/signari-config.XXXXXXXX")
cleanup() {
  if [[ -n "${pid:-}" ]]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -f "$work/key"
}
trap cleanup EXIT
unset SIGNARI_ADMIN_ENDPOINT SIGNARI_ADMIN_CLIENT_KEY SIGNARI_ADMIN_CLIENT_CERT SIGNARI_ADMIN_URL SIGNARI_ADMIN_CA_FILE
unset SIGNARI_ADMIN_TOKEN SIGNARI_E2E_ORG_CREATE SIGNARI_ROOT_KEY SIGNARI_TEST_DSN
unset PGHOSTADDR PGOPTIONS PGPASSWORD PGSERVICE PGSSLMODE DATABASE_URL
go -C engine build -mod=readonly -o "$work/signari" ./cmd/signari
mkdir "$work/override"
go -C terraform-provider-signari build -mod=readonly -o "$work/override/terraform-provider-signari" .
db=postgres://postgres@127.0.0.1:5432/config_clients
psql -X -v ON_ERROR_STOP=1 postgres://postgres@127.0.0.1:5432/postgres -c 'CREATE DATABASE config_clients'
SIGNARI_DSN="$db" "$work/signari" migrate bootstrap
export SIGNARI_DSN=postgres://signari_engine@127.0.0.1:5432/config_clients
export SIGNARI_ROOT_KEY_FILE="$work/key" SIGNARI_ISSUER=https://127.0.0.1:18547
openssl rand -base64 32 > "$SIGNARI_ROOT_KEY_FILE"
cli() { "$work/signari" "$@" >/dev/null; }
cli migrate up
cli instance create -issuer "$SIGNARI_ISSUER" -name "Configuration test"
org=$(PGOPTIONS='-c role=signari_maintenance' psql -X -qAt -v ON_ERROR_STOP=1 "$db" -c \
  "INSERT INTO core.organizations (instance_id,slug,display_name) SELECT id,'config-check','Config check' FROM core.instances RETURNING id")
[[ "$org" =~ ^[0-9a-f-]{36}$ ]]
# Check the reader's inputs against fixed fixtures. Never execute Markdown.
python3 - <<'PY'
from pathlib import Path
import re
guide = Path("docs/config-as-code.md").read_text().split("## Planning and applying\n", 1)[1].split("\n## ", 1)[0]
expected = [
    ("yaml", Path("interop/config-guide.yaml").read_text()),
    ("sh", "signari plan -f signari.yaml\n"),
    ("sh", "signari apply -f signari.yaml\nsignari plan -f signari.yaml\n"),
]
if re.findall(r"^```(yaml|sh)\n(.*?)^```$", guide, re.M | re.S) != expected:
    raise SystemExit("The configuration guide and its CLI test disagree")
PY
cp interop/config-guide.yaml "$work/signari.yaml"
query() { PGOPTIONS='-c role=signari_maintenance' psql -X -qAt -v ON_ERROR_STOP=1 "$db" -c "$1"; }
(
  cd "$work"
  export PATH="$work:$PATH"
  before=$(query 'SELECT version FROM core.config_version')
  rc=0
  signari plan -f signari.yaml > preview.log 2> preview.err || rc=$?
  if [[ "$rc" != 3 ]]; then cat preview.err >&2; exit 1; fi
  grep -qx '  1 to create, 0 to update, 0 to delete' preview.log
  test "$(query "SELECT count(*) FROM core.groups WHERE name = 'release-team'")" = 0
  test "$(query 'SELECT version FROM core.config_version')" = "$before"
  signari apply -f signari.yaml > apply.log
  signari plan -f signari.yaml > final.log
  grep -qx '  0 to create, 0 to update, 0 to delete' final.log
  test "$(query "SELECT display_name FROM core.groups WHERE name = 'release-team'")" = 'Release team'
  test "$(query 'SELECT version FROM core.config_version')" = "$((before + 1))"
  signari apply -f signari.yaml > unchanged.log
  test "$(query 'SELECT version FROM core.config_version')" = "$((before + 1))"
  echo 'Configuration guide passed, including an unchanged apply'
)
export SIGNARI_E2E_ORG_ID="$org" SIGNARI_E2E_CLIENT_ID=config-app
cli client create -org "$org" -client-id "$SIGNARI_E2E_CLIENT_ID" -name "Test application" -redirect https://client.example.test/cb
# The API requires a minimum of an hour for the child token. The parent
# must still have at least that much time remaining when the test runs.
SIGNARI_E2E_TOKEN=$("$work/signari" admin-token create -org "$org" -name config-check -expires-in 65m \
  -scopes groups:write,clients:write,users:write,config:read,organizations:write,tokens:read,tokens:write,relations:write |
  awk '$1 ~ /^sgnadm_/ {print $1}')
[[ "$SIGNARI_E2E_TOKEN" =~ ^sgnadm_[a-zA-Z0-9_-]+$ ]]
echo "::add-mask::$SIGNARI_E2E_TOKEN"
# The guide must also work with only the three scopes it asks readers for.
guide_token=$("$work/signari" admin-token create -org "$org" -name guide -expires-in 10m \
  -scopes clients:write,groups:write,users:write | awk '$1 ~ /^sgnadm_/ {print $1}')
[[ "$guide_token" =~ ^sgnadm_[a-zA-Z0-9_-]+$ ]]
echo "::add-mask::$guide_token"
operator_token=$("$work/signari" admin-token create -org "$org" -name operator -expires-in 10m \
  -scopes groups:write,config:read,organizations:write | awk '$1 ~ /^sgnadm_/ {print $1}')
[[ "$operator_token" =~ ^sgnadm_[a-zA-Z0-9_-]+$ ]]
echo "::add-mask::$operator_token"
"$work/signari" serve -addr 127.0.0.1:18547 -admin-addr 127.0.0.1:18548 \
  -tls-cert deploy/tls/engine.crt -tls-key deploy/tls/engine.key >"$work/engine.log" 2>&1 &
pid=$!
unset SIGNARI_DSN SIGNARI_ROOT_KEY_FILE
for attempt in {1..40}; do
  kill -0 "$pid"
  if curl --noproxy '*' --cacert deploy/tls/ca.crt --max-time 2 -fs -o /dev/null "$SIGNARI_ISSUER/readyz"; then break; fi
  sleep .25
done
kill -0 "$pid"
curl --noproxy '*' --cacert deploy/tls/ca.crt --max-time 2 -fsS -o /dev/null "$SIGNARI_ISSUER/readyz"
export SIGNARI_E2E_ENDPOINT=https://127.0.0.1:18548 SIGNARI_E2E_TOKEN
export SIGNARI_ADMIN_CA_FILE="$PWD/deploy/tls/ca.crt" NO_PROXY=127.0.0.1,localhost
SIGNARI_GUIDE_TOKEN="$guide_token" python3 interop/provider-cli.py "$work" "$RUNNER_TEMP/tofu"
# All the tests use one version counter. Run the packages in sequence.
SSL_CERT_FILE="$SIGNARI_ADMIN_CA_FILE" SIGNARI_E2E_CONFIG_WRITE=1 go -C operator test -mod=readonly -p 1 -count=1 -timeout=90s -v -run '^TestE2E' ./internal/admin | tee "$work/operator.log"
go -C terraform-provider-signari test -mod=readonly -p 1 -count=1 -timeout=90s -v -run '^TestE2E' \
  ./internal/signari ./internal/provider | tee "$work/terraform.log"
grep -q '^--- PASS: TestE2EPlanAndApplyAtTheSameVersion ' "$work/operator.log"
grep -q 'verified a new group, stale plan refusal and fresh preview' "$work/operator.log"
test "$(grep -c '^--- PASS: TestE2E' "$work/terraform.log")" -ge 10
if grep -q '^--- SKIP:' "$work/operator.log" "$work/terraform.log"; then exit 1; fi

# The control plane is local, independent of the runner's kubeconfig.
# The previous tests have released their temporary group names.
export KUBEBUILDER_ASSETS="$RUNNER_TEMP/controller-tools/envtest"
unset KUBECONFIG KUBERNETES_SERVICE_HOST KUBERNETES_SERVICE_PORT TEST_ASSET_ETCD TEST_ASSET_KUBE_APISERVER TEST_ASSET_KUBECTL
SIGNARI_E2E_TOKEN="$operator_token" SIGNARI_OPERATOR_E2E=1 go -C operator test -mod=readonly -p 1 \
  -count=1 -timeout=3m -v -run '^TestE2EOperatorGuide$' . | tee "$work/control-plane.log"
grep -q '^--- PASS: TestE2EOperatorGuide ' "$work/control-plane.log"
