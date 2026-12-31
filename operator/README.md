# Kubernetes operator for Signari

## Introduction

The Kubernetes operator keeps a Signari organisation in step with a file.
A `SignariConfig` resource holds the [configuration](../docs/config-as-code.md)
you want. The operator checks it through the [Admin API](../docs/admin-api.md)
and applies any differences.

It checks again every `resyncSeconds`. If you change a managed setting in
the console, the next check can undo your edit. Change the file instead.

## Install in a test cluster

Start in the `operator` directory. You need a running Signari instance,
an organisation and a cluster that can reach the Admin API over HTTPS.
The following commands use a local kind cluster. Check the current context
before you install. The manifest watches all namespaces.

```sh
kubectl config current-context
docker build -t signari-operator:dev .
kind load docker-image signari-operator:dev
kubectl apply -f config/crd.yaml
kubectl wait --for=condition=Established crd/signariconfigs.signari.dev --timeout=60s
kubectl apply -f config/operator.yaml
kubectl -n signari-operator rollout status deployment/signari-operator
```

Restrict who can create or edit a `SignariConfig`. An editor can choose the
administrator token Secret, the endpoint that receives it and the organisation
to change. Give the token only the permissions that file needs.

## Describe an organisation

Create a [dedicated token](../docs/admin-tokens.md) for your test
organisation with `config:read`, `organizations:write` and `groups:write`.
Save it to a private file outside the repository. Set `TOKEN_FILE` to the
path. For a private certificate authority, set `CA_FILE` to the path of
its PEM file.

Use the `idp` namespace for the resource and both Secrets. If the namespace
already exists, skip the first command. For a public certificate authority,
skip the last command and remove `caSecretRef` from the file.

```sh
kubectl create namespace idp
kubectl -n idp create secret generic signari-admin-token --from-file=token="$TOKEN_FILE"
kubectl -n idp create secret generic signari-admin-ca --from-file=ca.crt="$CA_FILE"
```

Edit [config/example.yaml](config/example.yaml). Set `organization` to
the ID of your test organisation. Set `endpoint` to the final HTTPS
address of the **Admin API**.

The example uses [Helm](../deploy/helm/signari/README.md#the-admin-api)
release `signari` in namespace `idp` with the Admin API enabled and TLS
configured. Helm combines the release name and chart name, so `signari`
appears twice. Check the Service name and port in your namespace:

```sh
kubectl -n idp get services
```

Use the Service ending in `-admin`. Its default port is `8090`. Check
that the server certificate covers the DNS name you use. To create an
engineering group, use this resource with your organisation ID:

```yaml
apiVersion: signari.dev/v1alpha1
kind: SignariConfig
metadata:
  name: acme
  namespace: idp
spec:
  endpoint: https://signari-signari-admin.idp.svc:8090
  organization: 0b6c6d3e-5f0e-4c39-9d7e-2f1f2f0c8a11
  tokenSecretRef: {name: signari-admin-token}
  caSecretRef: {name: signari-admin-ca}
  resyncSeconds: 300
  document: |
    version: 1
    groups:
      - name: engineering
        display_name: Engineering
```

Apply the file and wait for the `Ready` condition:

```sh
kubectl apply -f config/example.yaml
kubectl -n idp wait --for=condition=Ready signariconfig/acme --timeout=120s
kubectl -n idp get signariconfig acme
```

You should see `Ready` set to `True`. The reason is `Applied` after a
change and `InSync` when the file already matches. After another edit, check
that `status.observedGeneration` matches `metadata.generation` before you
rely on an earlier `Ready` value.

## What it does each time

1. Reads the token, and the CA if one is named, from Secrets in the resource's
   namespace. They are read from the API server each time and never cached, so the
   operator needs no right to list Secrets, and holds no copy of them.
2. Plans the file. The preview must include the changes, a positive version
   and one matching `ETag`. If the preview fails, check the Admin API and
   whether a proxy drops or rewrites the header. The operator sets `Ready`
   to `False` with reason `PlanFailed`. With a valid preview and nothing to
   change, `Ready` is `True`, reason `InSync`.
3. Checks whether Kubernetes would accept the output Secret before asking
   Signari to issue a credential. A dry run uses placeholders for the new keys.
4. Applies the file through the [Admin API](../docs/admin-api.md) with
   `If-Match` set to the planned version. If the configuration changed,
   Signari returns `412` and the operator plans again after one second.
5. Saves one-time credentials in an Opaque Secret owned by the resource.
   For `acme`, the name is `acme-minted`. A SCIM source with slug `hr`
   gets key `scim_source.hr`. Key names follow `kind.name` with each run of
   unsupported characters replaced by a dash.
6. Records the version and counts in status. Only key names can appear in
   `pendingSecretKeys`. Treat the values in the Secret as credentials.

## If the operator cannot finish

Inspect the reason and message without printing Secret data:

```sh
kubectl -n idp get signariconfig acme -o jsonpath='{.status.conditions}'
```

| Reason | What to check |
|---|---|
| `TokenUnavailable` or `CAUnavailable` | Check the Secret name, namespace and key. The defaults are `token` and `ca.crt`. |
| `EndpointInvalid`, `PlanFailed` or `ApplyFailed` | Check the HTTPS address, certificate, token permissions and file. The operator refuses redirects. |
| `OutputUnavailable` | Signari has not applied the file. Check that the output name is free or belongs to this resource, that the Secret is writable and that each new key is unique. Preserve unrelated Secrets. |
| `MintedNotKept` | Signari may already have issued credentials. Check `status.pendingSecretKeys` and the owned Secret. Restore the matching values from a secure backup or replace the affected credentials at the source. Repeating the file cannot retrieve a lost value. |

The operator retries failures after one minute. A pending key that Signari
has already issued must be present in the owned Secret before the operator
reports success. The operator checks for a nonempty value. Verify a restored
credential with the service that uses it. If a credential cannot be recovered,
disable it and set up a replacement before removing the affected resource.

## What it does not do

- **Undo on delete.** Deleting a resource leaves what its file made, as it is left
  after `signari apply`. To remove things, take them out of the file with `prune`
  on, then delete the resource.
- **Revoke credentials on delete.** With normal cascading deletion, Kubernetes
  removes the owned `acme-minted` Secret. The group and SCIM source remain in
  Signari. Revoke any credentials you no longer need before deleting the
  resource. Keep a secure copy of any credentials still in use. The operator
  leaves the token and CA Secrets you supplied alone.
- **Name secrets by reference.** A file naming one as `{env: …}` or `{file: …}` is
  refused by the Admin API (`secret_reference`), because a reference is read where
  `signari apply` runs, and here that would be the engine. Leave the secret out and
  it is minted, then written to the `-minted` Secret.
- **Run the engine.** The Helm chart, `deploy/helm/signari`, does that, migrations
  included ([deployment artefacts](../docs/deployment-artefacts.md)). The key
  rotation and the janitor stay CronJobs of `signari` CLI verbs.

## Developing

The [integration test](envtest_test.go) uses a disposable Kubernetes API
server and etcd. It loads the manifest, runs the controller with its service
account, and checks the group and issued credentials against Signari over
HTTPS. It runs in the [configuration job](../interop/config-clients.sh).
The [cluster test](../interop/operator-cluster.sh) in the
[Helm workflow](../.github/workflows/helm.yml) runs the operator in a pod.
It checks that a new leader keeps the same credential, then stops the
operator and checks which objects Kubernetes removes. Use a disposable
cluster for this test. It creates a database and cluster-wide resources.

Run the unit tests and build the operator locally:

```sh
go test ./...                               # the reconciler against a fake cluster and a fake Admin API
CGO_ENABLED=0 go build -o signari-operator .
docker build -t signari-operator:dev .
```
