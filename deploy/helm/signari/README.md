# Signari Helm chart

## Introduction

Use this chart to run Signari in a Kubernetes cluster. For a single Linux
server, see [Installation](../../../docs/installation.md).

Helm creates the engine Deployment and Service and runs a migration Job
before an upgrade. You can also enable Ingress, automatic scaling and a
PodDisruptionBudget to limit planned disruptions.

## What you must provide

Prepare PostgreSQL and [a backup plan](../../../docs/runbook-backup-restore.md)
before you install the chart. You manage the database separately.

Three things are required, and the chart refuses to render without any of them,
since each would otherwise fail later and less clearly:

- `issuer`: the public HTTPS address that applications use to reach Signari.
  Applications compare this [issuer](../../../docs/glossary.md#issuer) with the
  `iss` field in ID tokens. Keep it stable.
- `secret.dsn`: the engine's PostgreSQL DSN, as `signari_engine`. The engine
  refuses to start as a superuser, a `BYPASSRLS` role or one that may `SET ROLE`
  to either, which would hand a compromised engine powers over the database
  server it never needs (`SIGNARI_ALLOW_RLS_BYPASS=1` under `extraEnv` starts it
  anyway, with a warning).
- `secret.rootKey`: 32 random bytes, base64 (`head -c 32 /dev/urandom | base64`).
  A generated-on-boot key would invalidate every stored signing key on restart,
  so it must be supplied and stable.

## Install

`signari_engine`, the role the engine signs in as, has no password until you give
it one: migration 0001 creates it without one, on purpose, and leaves one that is
already there as it is. So first, as a superuser, create it with a password on
the database the chart will use:

```sh
psql 'postgres://postgres@db:5432/signari' -c 'CREATE ROLE signari_engine LOGIN' -c '\password signari_engine'
```

`\password` asks twice and sends only the password's hash.

Next, migration 0001, which makes the schemas and the roles the others need, has
to run once as a superuser. The chart's migration Job signs in with the DSN you
give it, and the engine's DSN cannot apply 0001. So either run it yourself now,
with the `signari` binary of the release you are installing:

```sh
SIGNARI_DSN='postgres://postgres@db:5432/signari?sslmode=require' signari migrate bootstrap
```

or skip this and give the Job a superuser DSN in a Secret of your own, as in the
production example below. Then install, with the password from the first step in
the engine's DSN:

```sh
( umask 077; head -c 32 /dev/urandom | base64 > root.key )
helm install signari ./deploy/helm/signari \
  --set issuer=https://auth.example.com \
  --set secret.dsn='postgres://signari_engine:<that password>@db:5432/signari?sslmode=require' \
  --set secret.rootKey="$(cat root.key)"
```

Copy `root.key` somewhere safe, off this machine. Every upgrade needs the same
key, and without it the signing keys cannot be opened.

For production, manage the Secret yourself and reference it, so the root key and
DSN never sit in a values file or Helm release history. Create `signari_engine`
with its password first, as above, then:

```sh
kubectl create secret generic signari-secrets \
  --from-literal=SIGNARI_DSN='postgres://signari_engine:<that password>@db:5432/signari' \
  --from-literal=BOOTSTRAP_DSN=postgres://postgres:...@db:5432/signari \
  --from-literal=SIGNARI_ROOT_KEY=... \
  --from-literal=SIGNARI_ROOT_KEY_REF=k8s
helm install signari ./deploy/helm/signari \
  --set issuer=https://auth.example.com \
  --set secret.existingSecret=signari-secrets \
  --set migrations.superuserDsnSecretKey=BOOTSTRAP_DSN
```

## Check the Secret before upgrading

When upgrading from v0.5.1 to v0.5.2, finish pending wallet requests,
take a backup and stop the old engine pods before starting the Helm upgrade.
Keep autoscaling from restarting them. The pre-upgrade hook applies
migration 313, which requires every node to use v0.5.2. A Helm rollback
alone cannot restore the database. See [Upgrading](../../../docs/upgrading.md).

Check `extraEnv` in your saved values before upgrading. Helm now stops
if those settings can give the engine a different database, root key or
issuer from its setup Jobs. Move `SIGNARI_DSN` and `SIGNARI_ROOT_KEY` to
the Secret and set the public address with `issuer`. For listeners the
chart manages, use `tls.certSecretName`, `adminApi` and `metrics` for
certificates, addresses and ports. Remove the corresponding overrides
from `extraEnv`, including any carried over by `--reuse-values`.

Earlier charts passed every key in the engine Secret to the serving pod.
If that Secret included a migration or backup password, rotate that
password after the old pods have stopped. Give each privileged connection
its own key, separate from `SIGNARI_DSN`.

| Workload | Keys it reads by default |
|---|---|
| Migration | The key named by `migrations.superuserDsnSecretKey`, or `SIGNARI_DSN` if you bootstrapped the database yourself |
| Engine, instance creation and scheduled commands | `SIGNARI_DSN`, `SIGNARI_ROOT_KEY` and the optional key labels and rotation key below |
| Engine with the Admin API enabled | Also `SIGNARI_ADMIN_TOKEN` if present |
| Schema check | `SIGNARI_DSN` |
| Backup | The key named by `backup.dsnSecretKey`, `SIGNARI_ROOT_KEY` and its optional label |

Keep `SIGNARI_ROOT_KEY_REF` if your installation uses a label. During
[key rotation](../../../docs/configuration.md), the engine also reads
`SIGNARI_ACCEPTED_ROOT_KEY` and `SIGNARI_ACCEPTED_ROOT_KEY_REF` when present.

**Check any other settings you stored in the Secret.** List the names each
workload needs before upgrading. For example, if the engine sends email using
`SIGNARI_SMTP_PASSWORD`, add `extraKeys` under `secret` in your values file.

```yaml
secret:
  existingSecret: signari-secrets
  extraKeys: [SIGNARI_SMTP_PASSWORD]
```

Use `secret.instanceKeys` for instance creation and `extraKeys` on an
individual `cronJobs` entry for a
scheduled command. Each listed name must start with `SIGNARI_` and exist in
`secret.existingSecret`. Keep the values in the Secret. If a listed key is
missing, Kubernetes cannot start that container.

After changing the contents of a Secret you manage yourself, restart
the workloads that use it. Running containers read these settings when
they start. A Helm upgrade that leaves their pod template unchanged
does not restart them.

## The image

The chart deploys `ghcr.io/binary-ly/signari` at its `appVersion`, the image the
release of that number publishes. That image is the release binary itself, the one
signed beside the release, checked byte for byte before it is pushed, in a
distroless image that runs as 65532:65532. It is signed by digest, with the
binary's SBOM and its build provenance attested to the same digest. Check it before
you deploy it:

```sh
cosign verify ghcr.io/binary-ly/signari:0.5.2 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/Binary-ly/signari/\.github/workflows/release\.yml@refs/(heads/main|tags/v[0-9.]+)$'
gh attestation verify oci://ghcr.io/binary-ly/signari:0.5.2 -R Binary-ly/signari
```

A tag can be pointed at another image after you checked it, so in production
deploy the digest that `cosign verify` printed: `--set image.tag=0.5.2@sha256:<digest>`.
Releases before v0.2.0 published no image.

## Migrations

Migrations run as a `pre-install,pre-upgrade` Helm hook Job (`migrate all`),
never on engine boot. N replicas migrating on startup would race, and after a
rollback it would be unclear which version the schema is at. The Job runs before
the engine pods and is deleted before the next run.
`migrations.superuserDsnSecretKey` names a Secret key holding the superuser DSN
migration 0001 needs, since the engine's own signs in as `signari_engine`.

## TLS

Two options. Terminate TLS at the ingress (the common case): set
`ingress.enabled` and `ingress.tls`. The issuer is still https and `__Host-`
cookies still work because the browser only sees the https ingress. Or have the
engine serve HTTPS itself: set `tls.certSecretName` to a Secret with `tls.crt`
and `tls.key`.

## The admin API

Off by default. When `adminApi.enabled`, it listens on its own port and gets its
own ClusterIP Service. It is never routed through the public ingress, because
it is the write surface for the whole identity provider. It serves TLS from
`tls.certSecretName`, and the chart refuses to render it without one unless
`adminApi.insecure=true` asks for plaintext by name, as the engine does.

For the [Kubernetes operator](../../../operator/README.md), use HTTPS.
The example assumes release `signari` in namespace `idp`, with
`adminApi.enabled=true`, a TLS Secret and the default port `8090`.
The certificate must cover `signari-signari-admin.idp.svc`. The first
`signari` is the release name and the second is the chart name.

## The console

Off by default. `console.enabled` adds the administration console beside the
engine: one pod holding php-fpm and nginx, a ClusterIP Service on 8080, and a
migration Job for its own tables that runs after the engine's. Its two images are
built from `admin/Dockerfile`, the default target and `--target web`. No release
publishes them yet, so build both, push them to a registry your cluster can pull
from, and name it with `console.image.repository` and `console.image.webRepository`;
the defaults name repositories that do not exist. It connects to the
database as `signari_admin` and nothing wider, and writes through the Admin API,
so it needs `adminApi.enabled` or `console.adminUrl`. Give it `console.url`,
`console.database.host`, and `console.secret.appKey` and `.dbPassword` (or
`console.secret.existingSecret` holding `APP_KEY`, `DB_PASSWORD` and
`SIGNARI_ADMIN_TOKEN`); the chart refuses to render without them. The
`signari_admin` role's password is yours to set on the database, as every role's
is. Its pods carry their own name, so the engine's Service, budget and policy do
not select them.

## Metrics, network policy and scheduled commands

- `metrics.enabled` serves Prometheus metrics on their own port and ClusterIP
  Service; `metrics.serviceMonitor.enabled` adds a prometheus-operator
  ServiceMonitor for it.
- `networkPolicy.enabled` admits each port only from the peers you name:
  `httpFrom` (anyone when empty), `metricsFrom` and `adminFrom` (nobody when
  empty).
- `cronJobs` runs engine commands on a schedule with the same Secret, for
  example `signari audit verify` every night.
- `backup.enabled` dumps the database on `backup.schedule` and writes the root
  key beside each dump, keeping `backup.retentionDays` of both. It needs
  `backup.dsnSecretKey`, a superuser or `BYPASSRLS` DSN in the Secret, and
  `backup.persistence.existingClaim`, a PersistentVolumeClaim of yours. See
  [the runbook](../../../docs/runbook-backup-restore.md#on-kubernetes-with-the-chart),
  whose restore CI drills on kind.

## How it installs

The migration Job runs `migrate all` against the image's `/signari` entrypoint.
The chart's Secret is itself a hook, created before that Job, so `helm uninstall`
leaves it behind: delete it by hand, or manage it yourself with
`secret.existingSecret`. A second hook Job, after the migration, runs `signari
instance create -issuer <issuer>`, since `serve` refuses to start until an
instance names the issuer it serves. It is idempotent, so every upgrade runs it
too. The image runs as `65532:65532`, a number `runAsNonRoot` can check.

Readiness asks `/readyz`, which checks the database and the signing keys.
Liveness waits five seconds a probe and six probes in a row: on Kubernetes'
defaults, one second and three, a node short of CPU restarted every replica at
once. The pod's `terminationGracePeriodSeconds` is derived from
`shutdown.drainSeconds` and `shutdown.timeoutSeconds`, so the kubelet never kills a
request the engine is still finishing, and the chart refuses those two settings in
`extraEnv`, where the grace period could not follow them. `helm test` runs
`signari verify`.

With `networkPolicy.enabled`, name the pods that may reach the metrics port in
`metricsFrom` and those that may reach the Admin API in `adminFrom`. Left empty,
each port is closed to everybody, Prometheus and the console included. A policy
turned on does not cut connections already open, so a scraper with a keep-alive
connection goes on reading until it reconnects.

## How it is tested

CI installs the chart on kind whenever the chart or anything that goes into the
image changes (`.github/workflows/helm.yml`), with PostgreSQL 17 beside it and the
Secret made by hand, a superuser's DSN under its own key for the migration. It
waits for two ready replicas, then checks that both hook Jobs ran, that `helm
test` passed, and that `/readyz`, discovery naming the issuer, the key set and the
`signari_` metrics are served through their Services. It upgrades to three
replicas and checks both hooks ran again. A client inside the cluster asks for
discovery every 50 ms while one pod is deleted, and the job fails if any request
does. A Prometheus run by the Prometheus operator must find every replica up
through the chart's ServiceMonitor. The job also restores a backup and
installs a second release for the [Kubernetes operator](../../../operator/README.md).
It checks that the engine can use a selected setting while the migration
connection stays out of the serving pod.

The console is not in that job, because building its images would double the
job's time. It was installed on kind by hand in November 2026: its pod came up
2/2, and `signari:verify-boundary` and `signari:read-model-smoke` passed inside it.

See [Configuration](../../../docs/configuration.md) for every environment variable; put optional ones
(SMTP, SMS, GeoIP, audit streaming) under `extraEnv`.
