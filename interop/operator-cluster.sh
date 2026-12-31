#!/usr/bin/env bash
# For the disposable cluster in the Helm workflow. The cluster, including
# the test database, must be discarded afterwards even if this check fails.
set -euo pipefail
umask 077
[[ "${SIGNARI_CLUSTER_TEST:-}" == 1 ]] || { echo "Disposable cluster required" >&2; exit 1; }
context=$(kubectl config current-context)
case "$context" in
  kind-signari|signari-operator-lab) ;;
  *) echo "Unexpected Kubernetes context" >&2; exit 1 ;;
esac
k() { kubectl --context "$context" "$@"; }
idp() { k -n idp "$@"; }
operator() { k -n signari-operator "$@"; }
present=$(k get namespace/idp namespace/signari-operator crd/signariconfigs.signari.dev \
  clusterrole/signari-operator clusterrolebinding/signari-operator --ignore-not-found -o name)
[[ -z "$present" ]] || { echo "This cluster already has Signari resources" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -f "$work/key" "$work/cert" "$work/root" "$work/token"; rmdir "$work"' EXIT
sql() {
  k -n default exec deployment/postgres -- psql -X -qAt -v ON_ERROR_STOP=1 -U postgres -d "$1" -c "$2"
}
sql postgres "CREATE DATABASE signari_operator"
k create namespace idp
app=signari-signari
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=$app-admin.idp.svc" \
  -addext "subjectAltName=DNS:$app-admin.idp.svc,DNS:$app.idp.svc" \
  -keyout "$work/key" -out "$work/cert" 2>/dev/null
idp create secret tls signari-tls --cert="$work/cert" --key="$work/key"
openssl rand -base64 32 | tr -d '\n' > "$work/root"
db='postgres.default.svc:5432/signari_operator?sslmode=disable'
idp create secret generic signari-secrets \
  --from-literal=SIGNARI_DSN="postgres://signari_engine@$db" \
  --from-literal=BOOTSTRAP_DSN="postgres://postgres@$db" \
  --from-file=SIGNARI_ROOT_KEY="$work/root" --from-literal=SIGNARI_ROOT_KEY_REF=k8s \
  --from-literal=SIGNARI_SMTP_PASSWORD=unused
helm --kube-context "$context" -n idp install signari deploy/helm/signari \
  -f interop/helm-guide.yaml --set issuer="https://$app.idp.svc:8080" --set replicaCount=1 \
  --set migrations.superuserDsnSecretKey=BOOTSTRAP_DSN \
  --set tls.certSecretName=signari-tls --set adminApi.enabled=true \
  --wait --timeout 4m >/dev/null
idp rollout status "deployment/$app" --timeout=90s
port=$(idp get "service/$app-admin" -o 'jsonpath={.spec.ports[0].port}')
grep -Fxq "  endpoint: https://$app-admin.idp.svc:$port" operator/config/example.yaml
# Check references only. Never print the environment or Secret values.
imports=$(idp get "deployment/$app" -o 'jsonpath={.spec.template.spec.containers[0].envFrom}')
[[ -z "$imports" ]]
keys=$(idp get "deployment/$app" -o 'jsonpath={.spec.template.spec.containers[0].env[*].valueFrom.secretKeyRef.key}')
[[ " $keys " == *" SIGNARI_DSN "* && " $keys " != *" BOOTSTRAP_DSN "* ]]
[[ " $keys " == *" SIGNARI_SMTP_PASSWORD "* ]]
helm --kube-context "$context" -n idp test signari --timeout 90s >/dev/null
echo "The engine uses its own database connection and the schema check passed"
org=$(sql signari_operator "SET ROLE signari_maintenance;
  INSERT INTO core.organizations (instance_id,slug,display_name)
  SELECT id,'operator-demo','Operator test' FROM core.instances RETURNING id")
[[ "$org" =~ ^[0-9a-f-]{36}$ ]]
idp exec "deployment/$app" -- /signari admin-token create -org "$org" -name operator-test \
  -scopes groups:write,config:read,organizations:write -expires-in 10m |
  awk '$1 ~ /^sgnadm_/ {print $1}' > "$work/token"
grep -Eq '^sgnadm_[a-zA-Z0-9_-]+$' "$work/token"
idp create secret generic signari-admin-token --from-file=token="$work/token"
idp create secret generic signari-admin-ca --from-file=ca.crt="$work/cert"

input_versions() {
  idp get secret/signari-admin-token secret/signari-admin-ca -o 'jsonpath={.items[*].metadata.resourceVersion}'
}
inputs=$(input_versions)
[[ -n "$inputs" ]]

k create -f operator/config/crd.yaml
k wait --for=condition=Established crd/signariconfigs.signari.dev --timeout=60s
k create -f operator/config/operator.yaml
operator rollout status deployment/signari-operator --timeout=120s
rc=0
answer=$(idp auth can-i list secrets --as=system:serviceaccount:signari-operator:signari-operator) || rc=$?
[[ "$rc" == 1 && "$answer" == no ]]

# The guide's group and one source with a newly issued credential.
{
  sed "s/^  organization: .*/  organization: $org/" operator/config/example.yaml
  cat <<'YAML'
    scim_sources:
      - slug: guide-hr
        name: Guide HR
YAML
} | idp create -f -
idp wait --for=condition=Ready signariconfig/acme --timeout=90s
resource() { idp get signariconfig/acme -o "jsonpath={$1}"; }
[[ "$(resource '.status.conditions[0].reason')" == Applied ]]
owner=$(resource .metadata.uid)
[[ -n "$owner" ]]
output() { idp get secret/acme-minted -o "$1"; }
[[ "$(output 'jsonpath={.metadata.ownerReferences[0].uid}')" == "$owner" ]]
[[ "$(output 'jsonpath={.metadata.ownerReferences[0].blockOwnerDeletion}')" == false ]]
[[ "$(output 'go-template={{if index .data "scim_source.guide-hr"}}saved{{end}}')" == saved ]]
version=$(output 'jsonpath={.metadata.resourceVersion}')
[[ -n "$version" ]]
echo "The operator saved a credential under the expected owner"

# A new leader must reconcile without issuing or rewriting the credential.
leader() { operator get lease/signari-operator.signari.dev -o 'jsonpath={.spec.holderIdentity}'; }
first=$(leader)
[[ -n "$first" ]]
operator rollout restart deployment/signari-operator
operator rollout status deployment/signari-operator --timeout=120s
idp wait --for='jsonpath={.status.conditions[0].reason}=InSync' signariconfig/acme --timeout=90s
second=$(leader)
[[ -n "$second" && "$first" != "$second" ]]
[[ "$(output 'jsonpath={.metadata.resourceVersion}')" == "$version" ]]
echo "The replacement reconciled without rewriting the Secret"

# Remove the controller first. Only the cluster can collect the dependent.
operator scale deployment/signari-operator --replicas=0
operator wait --for=delete pod -l app=signari-operator --timeout=90s
[[ "$(output 'jsonpath={.metadata.resourceVersion}')" == "$version" ]]
idp delete signariconfig/acme --cascade=background --wait=true --timeout=60s
for attempt in {1..60}; do
  remaining=$(idp get secret/acme-minted --ignore-not-found -o name)
  [[ -n "$remaining" ]] || break
  sleep 1
done
[[ -z "$remaining" ]]
[[ "$(input_versions)" == "$inputs" ]]
saved=$(sql signari_operator "SET ROLE signari_maintenance;
  SELECT count(*) FROM core.groups WHERE org_id='$org' AND name='engineering';
  SELECT count(*) FROM core.scim_sources WHERE org_id='$org' AND slug='guide-hr'")
[[ "$saved" == $'1\n1' ]]
echo "Kubernetes removed the output Secret. Both input Secrets, the group and the source remain."
