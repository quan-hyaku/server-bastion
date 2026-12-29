# Bastion 0.3.0 operations

## Provision a collector

Use a dedicated ordinary Linux account with no administrative grants. Use a
separate administrator for package installation. Review effective groups and
`sudo -l -U bastion-monitor` before switching accounts. Remove obsolete grants
separately. The timer needs no sudoers entry. Never copy the administrator's
database credentials or Cloudflare token to the monitoring profile.

For a manual installation see the [monitoring guide](../README.md#monitoring-without-administrator-access).
For the optional system service, provision a locked system user and group
named `bastion-monitor` with no interactive login. Install the reviewed wheel
and locked dependencies in a root-owned virtual environment at
`/opt/bastion`. Install the selected [web](../config/web.yaml) or
[database](../config/database.yaml) profile as `/etc/bastion/monitor.yaml`,
owned by root and readable by the monitoring group. Choose the actual
required units, mounts and readiness route before enabling the timer.
Run these commands as an administrator from the reviewed release tree.

```sh
install -m 0644 packaging/bastion-health.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl start bastion-health.service
journalctl -u bastion-health.service -n 30
systemctl enable --now bastion-health.timer
```

The oneshot runs every five minutes with up to 15 seconds of jitter.
Systemd serializes starts and the collector locks its directory. The service
uses a private 0700 directory in /var/lib/bastion-health. JSON files are
atomically replaced with mode 0600. latest.json contains the latest health
report. success.json records a successfully published snapshot even when a
required check is unknown or critical. Inspect complete and overall separately.
history.json retains at most 14 days and 16 MiB of measurements. state.json
holds open incidents, streaks and pending journal notifications. Restrict
access to resource names and trends. The collector stores no raw probe logs.

Baseline tools include hostname, uptime, nproc, cat, GNU df, free and
systemctl. Optional tools include curl for HTTP readiness, pg_isready for
PostgreSQL, grep and openssl for nginx certificates, head for completion
records, journalctl, fail2ban-client, ufw and apt-check or python3-apt.
The [optional aggregate collectors](../README.md#monitoring-without-administrator-access)
can supply protected counts without granting access to logs or command sockets.

## Profiles and measurements

Each health check has an ID, resource, UTC observation time, duration in ms,
status, required flag, reason, next action and a numeric value and unit where
available. Optional units appear in the report without changing the required
verdict. Uninstalled optional units are skipped. Threshold pairs use warning
then critical, inclusive. Percentages ascend, certificate days descend.
The deadline is 1–30 seconds. Mounts and exclusions use exact absolute mount
points. Capacity fields are bytes for disk and counts for inodes. Available
RAM includes reclaimable cache. The three load averages describe 1, 5 and
15 minutes. They are not CPU percentages.

Use an HTTP or HTTPS URL on 127.0.0.1 or [::1] without credentials, query or
fragment. The probe ignores curl configuration and proxies, follows no
redirects, discards the body and expects 200 unless readiness_code differs.
Use an IP-valid certificate for HTTPS. Connection failure, timeout reported
by curl and unexpected status are critical. A missing tool is unknown.

For each monitored database use an independent profile and a separate
completion record. For example, run
`bastion postgres backup app --record /var/lib/bastion-backups/app.json`
as the backup operator. The parent must already exist and be trusted.
Only an automatic local dump can update this record, after atomic publication.
A record failure leaves the dump in place. The file is private. If collection
uses another identity, replicate only the completion metadata into a directory
readable by that identity using a trusted post-success job. Configure
backup_record to point there. After restoring into a disposable database and
verifying the restored data, publish a separate restore_record containing
`{"kind":"restore","completed_at":1798502400}` with the actual Unix completion
time. Missing or future records are unknown. Defaults are 24 hours for backups
and 90 days for restore drills. Confirm both with the database owner.

## Response and observation

Two consecutive required critical samples open an incident for the host, check
and resource. Two healthy samples recover it. Unknown or missing observations
break the streak and never close an open incident. To suppress notifications
during maintenance, place `{"until":1798502400}` in maintenance.json with a
future Unix expiry. Collection continues. Check the local journal with
`journalctl -t bastion-health`. Failed logger deliveries appear in the unit log
and retry on the next collection up to three attempts total. Delivery is
at least once across a crash between logging and saving state. Deduplicate
forwarded events by identity, event and timestamp.

Use an independent observer to fetch success.json every five minutes. Where
SSH is approved, install packaging/monitor-gateway root-owned at
/usr/local/libexec/bastion-monitor-gateway. Use a dedicated SSH identity
restricted to the forced command with a root-managed authorized key,
no forwarding, no PTY and pinned host keys. The gateway accepts only
`status` and `freshness`. It requires a shell capable of executing that
forced command. Keep a no-login service account separate if necessary.

```sh
ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes monitor-web freshness > report.tmp &&
  mv report.tmp web.json
bastion --json health freshness web.json --host web-01
```

Use the exact kernel hostname. Missing, mismatched, future or 15-minute-old
records fail. Alert independently on observer errors. Without a remote observer
there is no host-down detection. No external destination is enabled by default.

| Finding | First response |
|---|---|
| Missing or unknown report | Check observer transport, host clock, timer, tool availability and permissions. |
| Unit, HTTP or PostgreSQL failure | Compare service logs with a direct readiness check. Escalate to the application or database on-call. |
| Disk, inode, RAM, swap or load | Compare df, free and load averages with historical activity. Escalate capacity issues to the host operator. |
| Certificate expiry or failed discovery | Check configured paths, access and renewal history. Verify the served certificate after renewal. |
| SSH, firewall, jail or update issue | Review protected counters and service state with the security operator. |
| Stale backup or restore | Escalate to the database owner and verify a fresh disposable restore before closing. |

Assign named contacts and test destinations before a pilot. Stage failures only
on disposable web and database hosts. Compare snapshots with native tools.
Run `python scripts/pilot-report.py /var/lib/bastion-health/history.json`
after seven days. Require at least 99% of five-minute slots reported in the
first minute, p95 at most 15 seconds, no unexplained parse failures, no
duplicate openings and detection of all staged failures. Compare journal
events with the incident log and classify false alerts per check. Recheck
with `--hours 48` after enabling a small group. Confirm recovery with two
healthy readings. No automatic remediation is enabled.

## Release and rollback

Run `uv sync --locked`, `uv run --no-sync pytest -q` and
`uv run --no-sync python scripts/release-check.py` from a full checkout.
The release script builds the pinned 0.1.0 baseline, builds a fresh candidate,
checks a clean install and exercises upgrade and rollback in a temporary
environment. Use only the matching artifacts and SHA256SUMS in dist/candidate.
Retain the prior wheel, locked environment and original profile before rollout.

For rollback, disable the new timer and notification route, wait for the
oneshot to finish and retain the state directory. Restore the previous
environment and matching profile together. Disable optional metrics timers
only if no other collector uses them. Verify the CLI version and run
`bastion --json health status` manually. Older versions lack the new verdict
and monitoring options. Keep the restricted account and review outstanding
incidents independently.
