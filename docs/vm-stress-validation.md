# Bastion Linux load and recovery validation

22 December 2026 · Local working tree · [Initial VM validation](vm-validation.md)

## Scope

The two ARM64 Lima guests run systemd and the installed Bastion CLI. They have no shared host directories or forwarded application ports. All traffic and PostgreSQL test data stayed inside the guests. The operator runs the load generator. A separate monitoring account without sudo runs the installed CLI with its default configuration and no skipped checks configured by the operator.

| Workload | Ubuntu 24.04 VPS | Debian 12 larger guest |
|---|---:|---:|
| vCPUs / memory | 1 / 1 GiB | 4 / 6 GiB |
| PostgreSQL | 16 | 15 |
| HTTP workers, up to 20 requests/s each | 4 | 12 |
| pgbench clients | 4 | 12 |
| Target transactions/s | 50 | 200 |
| stress-ng CPU workers at 85% requested load | 1 | 3 |
| stress-ng memory worker | 192 MiB | 2,048 MiB |

Each run lasted 180 seconds. Concurrent activities included nginx serving static content over loopback, PostgreSQL's built-in pgbench update workload at scale 2, CPU and memory contention, 256 KiB writes with fsync about ten times per second on a 32 MiB rotating scratch file and a full health invocation every five seconds. The client waits for a response before issuing another request. Timeouts count as failures and slow calls reduce the sample count. No traffic was sent to a real application.

## What changed after the first run

The small VM's Ubuntu apt-check ran at nice 19. It consumed the entire health budget under contention. Only six reports finished in three minutes and five were incomplete. The Debian guest finished 36 complete reports using python3-apt. HTTP and database operations continued on both guests.

The optional systemd installation now runs the package inventory independently under a non-login account. The monitoring account reads the latest counts without write access. Security aggregates refresh separately. Samples older than 900 seconds for packages or 150 seconds for security cause a direct probe under the caller's permissions. The Ubuntu direct query now has a four-second timeout before switching to python3-apt. A failure to obtain data remains visible.

The repeat run used the same generator settings. It also included a package inventory refresh and a backup and restore of the database while clients were updating it. The runs were consecutive, so initial load averages and caches differed. These are observed timings under a specific workload, not capacity limits or a controlled statistical benchmark.

## Operational checks

- Ubuntu selected /var/log/auth.log and Debian selected the systemd journal after removing the earlier guest override. Both returned an active sshd jail.
- A dedicated client network namespace connected over a virtual Ethernet pair. With UFW enabled, HTTP timed out on a deny rule and returned successfully after switching to an allow rule. SSH remained allowed during the experiment.
- The monitoring account could read the aggregate snapshots but could not write them. Absent ClamAV units were marked skipped. An explicitly required missing unit still fails the regression test.
- With the previous backup directory moved aside, dry run made no directory. A real backup created a postgres-owned 0700 directory. Repeated dumps had distinct paths. A deliberately nonexistent database left no partial published dump or staging file.
- The first permission check exposed different sudo umask behavior. Automatic local dumps now use a private staging file. Final live dumps were 0600 in both guests. Each restored into a separate database with 200,000 account rows. The sums across accounts, branches and tellers matched, with 1,244 history entries on Ubuntu and 4,768 on Debian at snapshot time.

## Reproduction and limits

[The load generator](../scripts/vm-stress.py) is intended only for these disposable guests. It requires stress-ng, a running local nginx site, a scratch database called vm_bench initialized with pgbench at scale 2, and the dedicated vmmonitor installation. Run it from /tmp as the guest operator. It writes to the scratch database and consumes significant CPU and memory. Never point it at customer data.

These runs cannot establish behavior on physical hardware, x86-64, a public VPS provider, hardware RAID or failing NVMe drives. They do not test multi-day stability, upstream application latency or internet traffic.

## Measurements

| Measurement | Ubuntu first | Ubuntu repeat | Debian first | Debian repeat |
|---|---:|---:|---:|---:|
| Complete reports / 36 scheduled slots | 1 | 36 | 36 | 36 |
| CLI p95, ms | 30,919 | 692 | 860 | 397 |
| HTTP 200 responses | 14,240 | 14,243 | 43,056 | 43,044 |
| HTTP p95, ms | 1.01 | 1.48 | 0.73 | 0.67 |
| PostgreSQL transactions | 8,953 | 8,916 | 35,922 | 35,850 |
| PostgreSQL mean latency, ms | 1.720 | 3.124 | 1.020 | 7.047 |
| Synced scratch writes, MiB | 440.25 | 436.5 | 444.25 | 440.75 |

All four workloads reported zero failed transactions and zero HTTP errors. No out-of-memory kills were found in the kernel journals. Mean database latency was higher during the repeat, which included live backups and restores. The test does not isolate a single cause for the increase.

All 36 Ubuntu reports and 18 Debian reports in the repeat were critical due to load. The other 18 Debian reports were warnings. These represent detected resource pressure. Neither monitoring process failed to return valid, complete JSON. The uncached update fallback also completed during load in 6.85 seconds on Ubuntu and 0.79 seconds on Debian. Ubuntu's python-apt fallback reported 106 security candidates versus 112 in the native cached upgrade plan. Consumers should inspect the source.

## Recovery tests

Both guests detected nginx downtime and a stopped PostgreSQL cluster despite an active umbrella unit. HTTP and database readiness returned after restarting their services. Rolling load averages remained elevated after workload shutdown, so service recovery was verified per check. A temporary ext4 volume produced warning at 84% and critical at 95%. A three-day certificate generated a critical finding. RAM warnings fired near 82% on both guests and usage fell to 28.2% and 5.4% respectively after releasing the allocations.

After reboot, both timers populated new snapshots without intervention. Both guests served HTTP, accepted database connections and retained all 200,000 restored rows. Once boot load settled, the web/database profile reported healthy. With UFW still enabled the full default profile reported a complete warning for pending security updates (112 Ubuntu, 43 Debian). No OS upgrades were applied. After testing, UFW was returned to its original inactive state, the test rules and network namespace were removed, and the collector reported inactive filtering. A subsequent full report should therefore flag UFW until deliberately enabled.

The clean wheel smoke test and all 162 tests passed on both guests. The same 162 tests passed locally. No physical server or production service was modified.
