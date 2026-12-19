# Monitoring the public sign-in

The [record](https://github.com/Binary-ly/signari/tree/uptime) contains individual
requests grouped into probes. A failed probe remains in the record even if the
next request succeeds. Success is a fraction of samples. A 90-day span between
the first and last samples is insufficient for the release check. Only intervals
of at most 30 minutes accrue observed time. Longer gaps interrupt incidents.
An interrupted incident has no known recovery time.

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
