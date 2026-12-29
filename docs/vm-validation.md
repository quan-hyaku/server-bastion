# Standalone Linux validation · 22 December 2026

Bastion 0.1.0, working tree with local fixes. Two ARM64 Lima guests booted with systemd, no host directory mounts or application port forwarding. Both ran the project installer from a local copy, then installed nginx, PostgreSQL, Fail2ban and UFW with apt. Bastion ran standalone.

| Guest | Distribution | Kernel | vCPU | RAM | Virtual disk | PostgreSQL |
|---|---|---|---:|---:|---:|---|
| bastion-vps | Ubuntu 24.04.5 LTS | 6.8.0-147-generic | 1 | 1 GiB | 9 GiB | 16 |
| bastion-large | Debian 12 | 6.1.0-54-cloud-arm64 | 4 | 6 GiB | 14 GiB | 15 |

## Results on both guests

| Scenario | Observation |
|---|---|
| Installation | Normal install, dedicated non-sudo monitoring install and separate clean wheel smoke test passed. The final build was reinstalled after source fixes. |
| Test suite | 145 passed per VM. The original nginx tests assumed no local sites directory. They now use isolated missing paths. |
| CPU and disk | The reported core count matched nproc. Root usage matched df within one percentage point. The initial false critical on the full read-only cloud-init ISO was corrected. |
| nginx | Enabled a new site, verified its exact HTTP response on guest loopback, disabled it and confirmed it stopped responding. Stopping nginx caused monitor exit 2. Restart restored HTTP and exit 0. |
| PostgreSQL | Created a database with 1,000 rows. Restored dumps from a custom path and the prepared default path into independent databases. The sum of IDs was 500500. Stopping the actual cluster left the wrapper active. The fixed check detected no response and exited 2. Restart restored readiness. |
| Disk alarms | A temporary 96 MiB ext4 image reported warning at 84% and critical at 95%. Unmounting restored healthy status. The root partition was never filled. |
| TLS | A generated three-day certificate referenced by a temporary nginx configuration reported two full days remaining and exit 2. This tested local expiry, not a public TLS handshake. |
| Permissions | A separate account without sudo returned a complete scoped report. Both firewall queries failed with exit 1 and JSON ok=false on denial after the fix. |
| UFW | A dry run left rules unchanged. A test deny rule persisted over reboot and was removed afterward. UFW filtering stayed inactive throughout. An active systemd unit alone no longer establishes filtering. The unprivileged probe returned unknown. Packet enforcement was not tested. |
| Limits | Appending preserved a pre-existing line without a trailing newline. The test file was moved outside active configuration afterward. A user-owned file under /tmp rejected privileged tee on Ubuntu. |
| Audit | Initial Ubuntu audit recorded 8 passed, 5 failed, 2 skipped. Debian recorded 6 passed, 7 failed, 2 skipped. These describe the fresh guests, not the software test suite. |
| Reboot | Both booted with nginx, PostgreSQL and Fail2ban active. HTTP, stored rows, configured monitoring and the installed CLI were verified again. |

## Profile and limitations

The tested web/database profile was saved as ~/vm.yaml in each guest. The final monitoring run took about 0.10–0.11 seconds on these lightly loaded hosts. This is a sample, not a performance guarantee.

```yaml
health:
  services: [nginx, postgresql]
  skip_checks: [fail2ban, updates, ssh]
```

The unmodified default profile reported critical and incomplete on both guests. It requires two absent ClamAV units. The unprivileged collector lacked access to the SSH journal and Fail2ban socket. Debian lacked apt-check. Select required units explicitly, and do not suppress observations that are operationally required. Keep profiles in persistent storage. Both guests cleared /tmp at reboot.

On Debian, the stock Fail2ban sshd jail could not find a log file. A guest-only jail override selecting the systemd backend restored it. On both machines the default backup directory was absent. Preparing it with owner postgres and mode 0700 enabled backup and restore. The CLI does not provision that directory automatically.

## Repeat the read-only checks

These commands assume a provisioned guest with the CLI, source and profile in place. Replace bastion-vps with bastion-large for Debian. See the [stress test results](vm-stress-validation.md) for follow-up testing.

```bash
limactl start bastion-vps
limactl shell --workdir /tmp bastion-vps bash -c '$HOME/.local/bin/bastion --json --profile "$HOME/vm.yaml" health status --monitor'
limactl shell --workdir /tmp bastion-vps bash -c 'cd ~/source && ~/.local/bin/uv run pytest -q'
limactl stop bastion-vps
```

These tests cover virtualized ARM64 Linux. Physical dedicated hardware, x86-64, public provider networking, RAID, NVMe failure handling and sustained production load remain unverified. On a physical host, compare the read-only report with nproc, df, free, systemctl and pg_isready under the intended account and profile before enabling alerting. Reserve outage tests for an isolated staging host.
