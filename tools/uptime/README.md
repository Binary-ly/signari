# Monitoring the public sign-in

The [record](https://github.com/Binary-ly/signari/tree/uptime) contains individual
requests grouped into probes. A failed probe remains in the record even if the
next request succeeds. Success is a fraction of samples. A 90-day span between
the first and last samples is insufficient for the release check. Only intervals
of at most 30 minutes accrue observed time. Longer gaps interrupt incidents.
An interrupted incident has no known recovery time.

## When GitHub notifies you

The workflow saves every probe on the `uptime` branch before deciding whether
to fail the job. Read `last_ok` in `summary.json` for the latest result. A
successful workflow can still have recorded a failed probe.

| Latest observation | Workflow action |
|---|---|
| First or second consecutive TCP connection timeout | Record the failure quietly |
| Third consecutive TCP connection timeout | Fail the job once to trigger a GitHub Actions failure notification |
| Fourth or later timeout in the same streak | Keep recording failures quietly |
| Any other probe failure | Fail the job immediately |
| Successful probe | Clear the timeout count |

`consecutive_connect_timeouts` counts consecutive probes, even across monthly
CSV files. A different failure or a gap of more than 30 minutes also resets
the count. The diagnostic curl request never counts as a probe. The `alert`
field describes the decision for this sample. Errors saving the record still
fail the workflow. Delivery depends on your GitHub Actions notification settings.

## Runner addresses for support

After a failed probe, the workflow asks `api.ipify.org` for the runner's
public IPv4 address, with `checkip.amazonaws.com` as a fallback. Each lookup
has four seconds. The address is what that service saw. Different destinations
can use different outbound addresses.

The workflow encrypts the address, lookup service, UTC timestamps and runner
and run identifiers before uploading a 14-day artifact. No address goes into
the CSV, job summary or logs. A missing key, failed lookup or upload leaves
the recorded result and alert policy unchanged.

To set up another installation, generate a dedicated key once on the
operator's machine and set the repository **variable** to the public half.
Keep the private file outside the checkout and back it up securely. Retain
old keys until their reports expire.

```sh
umask 077
key="$HOME/.config/signari/uptime/runner.pem"
mkdir -p "$(dirname "$key")"
test ! -e "$key" && openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$key"
openssl pkey -in "$key" -pubout | gh variable set UPTIME_REPORT_PUBLIC_KEY
```

To read a report privately, set `run` to the number in the run URL and
`attempt` to the attempt number (usually 1). Run this from the repository.

```sh
dir=$(mktemp -d)
gh run download "$run" -n "runner-ip-$run-$attempt" -D "$dir"
openssl pkeyutl -decrypt -inkey "$HOME/.config/signari/uptime/runner.pem" \
  -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 \
  -pkeyopt rsa_mgf1_md:sha256 -in "$dir/runner-ip.enc" | jq .
```

## Scheduling

GitHub can [delay or drop scheduled runs](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule).
The scheduled workflow avoids the top of the hour. For a dependable cadence,
install the timer below on an independent Linux host with a working clock,
the GitHub CLI and a repository-scoped credential with Actions write access.
Only the workflow writes the record. Keep the built-in schedule as a fallback.
The extra timer can increase Actions usage. Check the account budget first.

Install these two files in /etc/systemd/system. Supply the credential through
a root-only /etc/signari-probe.env containing GH_TOKEN. Use a dedicated service
account or short-lived GitHub App installation token and renew before expiry.

```ini
# signari-probe.service
[Service]
Type=oneshot
DynamicUser=yes
EnvironmentFile=/etc/signari-probe.env
Environment=GH_PROMPT_DISABLED=1
ExecStart=/usr/bin/gh workflow run uptime.yml --repo Binary-ly/signari --ref main
TimeoutStartSec=60
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
```

```ini
# signari-probe.timer
[Timer]
OnCalendar=*-*-* *:00/5:00 UTC
AccuracySec=5s

[Install]
WantedBy=timers.target
```

After a daemon reload, enable and start signari-probe.timer. Verify workflow
dispatch and two consecutive entries in the CSV. Alert independently on a
summary.json last timestamp older than 30 minutes. A silent scheduler cannot
alert on its own failure. Stop and disable the timer to return to GitHub alone.

## Diagnose a failure

Run the following from a second network and compare the timestamps with the
proxy access log. A discovery timeout before TLS calls for a network check.
A request that reached the proxy warrants a look at its upstream timing and the
engine's readiness. Keep the diagnostic directory separate from the public record.

```sh
go -C tools/uptime run . -issuer https://conformance.signari.dev -record "$(mktemp -d)"
```
