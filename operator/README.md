# Kubernetes operator for Signari

## Introduction

The Kubernetes operator keeps a Signari organisation in step with a file.
A `SignariConfig` resource holds the [configuration](../docs/config-as-code.md)
you want. The operator checks it through the [Admin API](../docs/admin-api.md)
and applies any differences.

It checks again every `resyncSeconds`. If you change a managed setting in
the console, the next check can undo your edit. Change the file instead.

## Describe an organisation

The following example declares a configuration in the `idp` namespace:

```yaml
apiVersion: signari.dev/v1alpha1
kind: SignariConfig
metadata:
  name: acme
  namespace: idp
spec:
  endpoint: https://signari-admin.idp.svc:8081
  organization: 0b6c6d3e-5f0e-4c39-9d7e-2f1f2f0c8a11
  tokenSecretRef: {name: signari-admin-token}      # key "token"
  caSecretRef: {name: signari-admin-ca}            # key "ca.crt"; omit for a public CA
  resyncSeconds: 300
  document: |
    version: 1
    groups:
      - name: engineering
```

```sh
kubectl apply -f config/crd.yaml -f config/operator.yaml
kubectl -n idp create secret generic signari-admin-token --from-literal=token=sgnadm_...
kubectl get signariconfigs -A        # Ready, Reason, Version
```

It is its own Go module, like the Terraform provider, so the engine takes no
Kubernetes dependency, and it never touches the database. Everything it knows about
configuration is the engine's: the file is planned and applied by
`POST /admin/organizations/{orgID}/config` ([Admin API](../docs/admin-api.md)), and
every refusal comes back from there, named, in the resource's `Ready` condition.

## What it does each time

1. Reads the token, and the CA if one is named, from Secrets in the resource's
   namespace. They are read from the API server each time and never cached, so the
   operator needs no right to list Secrets, and holds no copy of them.
2. Plans the file. The preview must include the changes, a positive version
   and one matching `ETag`. If the preview fails, check the Admin API and
   whether a proxy drops or rewrites the header. The operator sets `Ready`
   to `False` with reason `PlanFailed`. With a valid preview and nothing to
   change, `Ready` is `True`, reason `InSync`.
3. Applies it, sending the planned configuration version as `If-Match`. If the
   deployment changed between the plan and the apply, the engine refuses with 412
   and the operator plans again at once. It never applies a plan nobody saw.
4. Writes what the apply minted (a provider's signing secret, an outpost's token)
   to a Secret the resource owns, `<name>-minted`, one key per thing, `kind.name`.
   The engine answers each once and never again, and a status is no place for a
   secret.
5. Records the version, the counts and `Ready` `True`, reason `Applied`.

A failure leaves `Ready` `False` with the reason (`TokenUnavailable`,
`CAUnavailable`, `EndpointInvalid`, `PlanFailed`, `ApplyFailed`, `MintedNotKept`)
and the engine's own message. It is tried again a minute later.

## What it does not do

- **Undo on delete.** Deleting a resource leaves what its file made, as it is left
  after `signari apply`. To remove things, take them out of the file with `prune`
  on, then delete the resource.
- **Name secrets by reference.** A file naming one as `{env: …}` or `{file: …}` is
  refused by the Admin API (`secret_reference`), because a reference is read where
  `signari apply` runs, and here that would be the engine. Leave the secret out and
  it is minted, then written to the `-minted` Secret.
- **Run the engine.** The Helm chart, `deploy/helm/signari`, does that, migrations
  included ([deployment artefacts](../docs/deployment-artefacts.md)). The key
  rotation and the janitor stay CronJobs of `signari` CLI verbs.

## Developing

CI checks the controller against a simulated cluster. It also runs the
[Admin API client](internal/admin/client_test.go) against a temporary Signari
server over HTTPS to check previews, successful writes and stale plans.

```sh
go test ./...                               # the reconciler against a fake cluster and a fake Admin API
CGO_ENABLED=0 go build -o signari-operator .
docker build -t signari-operator:dev .
```
