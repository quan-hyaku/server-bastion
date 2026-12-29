# bastion

A CLI tool for Linux server administration. Wraps common sysadmin tasks — nginx, PostgreSQL, firewall (ufw), fail2ban, and system tuning — into a single unified interface with dry-run support, YAML config profiles, and colored output.

## Install

**From a built wheel on Linux with uv and Python 3.11 or later**

```bash
uv tool install --force https://github.com/quan-hyaku/server-bastion/releases/download/v0.3.0/bastion-0.3.0-py3-none-any.whl
bastion --version
```

To build and verify the wheel from a checkout, run `uv build` followed by
`uv run python scripts/smoke-install.py dist/bastion-0.3.0-py3-none-any.whl`.
The wheel and source archive include the optional systemd collector installer.

**On an Ubuntu/Debian server:**

```bash
bash install.sh
```

This installs prerequisites (curl, git, python3), uv, and bastion as a user-local command (`~/.local/bin`). No root needed for the tool itself — sudo is used only for system prerequisites and the commands bastion runs (nginx, ufw, etc.).

**From a git repo:**

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/quan-hyaku/server-bastion/main/install.sh) --repo https://github.com/quan-hyaku/server-bastion.git
```

**For reporting accounts**, see [Monitoring without administrator access](#monitoring-without-administrator-access).

**Optional passwordless sudo for trusted administrators only**

```bash
bash install.sh --sudoers
```

This grants broad administrative privileges. Never use it for applications or collectors. It creates `/etc/sudoers.d/bastion` allowing your user to run nginx, ufw, fail2ban, postgres, and sysctl commands without a password prompt.

**Development (local):**

```bash
uv sync
uv run bastion --help
```

## Usage

```
bastion [--dry-run] [--profile PATH] [--verbose] COMMAND
```

| Flag | Description |
|---|---|
| `--dry-run` | Print commands without executing them |
| `--profile PATH` | Load a YAML config profile |
| `-v, --verbose` | Show each shell command as it runs |
| `--json` | One JSON document on stdout, human output on stderr (see below) |

Always test with `--dry-run` first on a production server.

## Commands

### nginx

Manage nginx sites and Cloudflare integration.

```bash
bastion nginx list-sites                     # list sites with enabled/disabled status
bastion nginx enable example.com             # enable site + test + reload
bastion nginx disable example.com            # disable site + test + reload
bastion nginx test                           # run nginx -t
bastion nginx reload                         # test then reload

bastion nginx cloudflare                     # interactive Cloudflare setup
```

Enabling a site preserves matching links and refuses conflicting entries. If
validation fails, Bastion attempts to remove only the new link and skips reload.
If rollback fails, inspect the reported path and run `bastion nginx test`
before reloading. Existing optional sudoers rules for `ln -sf` need review
because site creation now uses GNU `ln -sT` to prevent overwrites.

Disabling a site removes only a symlink and tests the configuration before
reload. If the test fails, Bastion tries to restore the original link without
overwriting a replacement. The optional passwordless rule covers absolute
destinations under `/etc/nginx/sites-available/`. Restoring a relative link
may require an administrator. If restoration fails, inspect the reported
destination and restore it manually before testing and reloading.

**Cloudflare setup** walks you through:
1. Deploying Cloudflare IP snippet files to `/etc/nginx/snippets/`
2. Toggling real IP restoration per site (CF-Connecting-IP header)
3. Toggling Cloudflare-only access per site (deny non-CF traffic)
4. Installing a daily cronjob to refresh Cloudflare IP ranges

Use `bastion --dry-run nginx cloudflare` to preview site selections without
running privileged commands. The preview leaves root’s cron status unknown.
Declining deployment when either snippet is missing cancels setup.

Live setup checks root’s crontab before writing files. If nginx validation
fails, Bastion skips the reload and cron changes. Bastion attempts to restore
original files and remove newly created snippets. Serialize edits and review
any rollback failures. A failed reload leaves validated edits in place. Run `sudo nginx -t` before
reloading. Avoid concurrent edits to root’s crontab during setup.

### postgres

Automatic backups now use UTC timestamped filenames. Read `data.backup.path` from
`--json` for the actual path. The local default creates a missing
`/var/backups/postgresql` directory with mode 0700 for the postgres OS user.
Existing directories are left unchanged. Prepare other destinations yourself.
Automatic local dumps use a private staging file and are renamed into place
after pg_dump succeeds. The operator needs permission to create the directory
and run mktemp, pg_dump, mv and cleanup as the database OS user. The optional
legacy sudoers policy alone does not cover all these operations.

An explicit `-o` writes directly to the specified path and can overwrite it.
Use a protected destination. Schedule retention separately and verify restores.

```bash
bastion postgres status                      # check if postgres is running
bastion postgres list-dbs                     # list databases with sizes
bastion postgres create-db myapp             # create a database
bastion postgres create-db myapp --owner app # create with specific owner
bastion postgres drop-db myapp --force       # drop without confirmation
bastion postgres backup myapp                # pg_dump to /var/backups/postgresql/
bastion postgres backup myapp -o /var/backups/postgresql/custom.sql # pg_dump to custom path
```

### firewall

Manage UFW firewall rules.

```bash
bastion firewall status                      # ufw status verbose
bastion firewall allow 443                   # allow 443/tcp
bastion firewall allow 53 --proto udp        # allow 53/udp
bastion firewall deny 3306                   # deny 3306/tcp
bastion firewall list-rules                  # numbered rule list
```

### fail2ban

The bundled sshd jail uses /var/log/auth.log when present and the systemd
journal otherwise. Preview with `show-config sshd`. Setup validates the installed
configuration and can start a failed Fail2ban service after deploying the sshd
jail. Review existing local overrides on upgrades.

```bash
bastion fail2ban status                      # overall status
bastion fail2ban status --jail sshd          # status for a specific jail
bastion fail2ban list-jails                  # list active jails
bastion fail2ban ban 1.2.3.4 --jail sshd     # ban an IP
bastion fail2ban unban 1.2.3.4 --jail sshd   # unban an IP
```

**Bundled jails** — deploy pre-configured jail + filter configs:

```bash
bastion fail2ban show-config sshd            # preview config before deploying
bastion fail2ban setup sshd                  # deploy SSH brute-force jail
bastion fail2ban setup nginx-script-scan     # block .php/.env/.git scanners
bastion fail2ban setup --all                 # deploy all 4 jails
bastion fail2ban remove-jail sshd --force    # remove a deployed jail
```

| Jail | What it catches | Ban trigger | Ban duration |
|---|---|---|---|
| `sshd` | SSH brute-force attempts | 5 failures / 10min | 1h (doubles on repeat) |
| `nginx-script-scan` | Requests for .php, .env, .git, wp-admin, etc. | 3 hits / 10min | 24h |
| `nginx-http-auth` | Nginx basic auth brute-force | 5 failures / 10min | 1h |
| `nginx-botsearch` | 404s on scanner paths (phpmyadmin, cgi-bin, etc.) | 2 hits / 10min | 24h |

### tune

System kernel and limits tuning.

```bash
bastion tune show                            # show common sysctl values
bastion tune show --section limits           # show limits.conf
bastion tune sysctl vm.swappiness 10         # set a sysctl value
bastion tune limits '*' nofile 65535         # set a limits.conf entry
bastion tune apply webserver                 # apply bundled preset
bastion tune apply database --force          # apply without confirmation
```

`tune limits` appends soft and hard entries to the configured file. Repeating the
command adds another pair. Check existing entries with `tune show --section limits`
before retrying after an interruption. If append permission is denied, have an
administrator review the exact `sudo tee -a --` command shown by `--dry-run`.
Older sudoers installations may only allow the overwrite form used by `tune apply`.
Presets replace the managed files, so back up local changes before applying one.

**Bundled presets:**
- `webserver` — optimized for nginx + high-concurrency HTTP
- `database` — optimized for PostgreSQL workloads

### health, audit, ssl, malware

```bash
bastion health status                        # uptime, disk, memory, services, certs, updates
bastion audit run                            # SSH/firewall/fail2ban/ports/permissions checks + score
bastion ssl status                           # all certs with expiry
bastion ssl cloudflare-token --set           # prompts for the token without echo
bastion ssl cloudflare-origin example.com    # 15-year Cloudflare Origin cert, installed into nginx
bastion ssl certbot-dns example.com --email you@example.com   # Let's Encrypt via DNS-01
bastion malware install                      # ClamAV + Linux Malware Detect
bastion malware scan /home --background      # throttled scan, log in /var/log/bastion/
bastion malware schedule --scan daily --update daily
bastion self-update                          # git pull + reinstall (--repo installs only)
```

## JSON output (integrating from another app)

Add `--json` before the command. stdout then carries exactly one JSON object and all
human output moves to stderr; the exit code is unchanged (0 ok, 1 failure, 2 usage).

```bash
bastion --json health status
bastion --json audit run
bastion --json fail2ban list-jails
bastion --json nginx enable example.com        # write commands report ok + messages
bastion --json malware uninstall --lmd --force # pass --force; prompts are not JSON-friendly
```

Shape:

```json
{
  "ok": true,
  "messages": [{"level": "success", "text": "Site 'example.com' enabled and nginx reloaded."}],
  "tables":   [{"name": "fail2ban_jails", "title": "Fail2ban Jails",
                "columns": ["Jail"], "rows": [{"Jail": "sshd"}]}],
  "data":     {}
}
```

Every table a command prints appears in `tables` with Rich markup stripped. `audit run`
adds `data.checks` (category, name, status pass/fail/skip, detail, fix) and `data.score`;
`health status` adds `data.system` (host, uptime, cpus, load, failed SSH logins, banned
IPs, pending/security updates).

### Monitoring without administrator access

Use a dedicated ordinary account without sudo rights. From a trusted checkout with
uv already installed, run the following as that account.

```bash
bash install.sh --monitoring
"$HOME/.local/share/bastion-monitor/bin/bastion" --json health status --monitor
```

This installs the CLI in a separate user directory. It skips system packages, sudoers,
shell setup and the normal admin installation. The CLI still contains administrative
commands. The OS account controls access. Health checks never invoke sudo. A protected
certificate, journal or Fail2ban socket can therefore produce an unknown check.

**Migrating an existing app account** — This installer leaves existing grants intact.
Review effective permissions with an administrator, including groups and any prior
`/etc/sudoers.d/bastion` entries. Use a fresh, unprivileged account or have the
administrator revoke the app's old grants and verify them before switching. Preserve
separate administrator access. Never grant broad sudo access to improve report coverage.

### Optional protected metrics on systemd

On Ubuntu or Debian with systemd, run these from a trusted installation as the
administrator who will read the dashboard. Setup requests sudo after confirmation.
It creates or reuses the bastion-monitor group, adds the invoking non-root account,
installs or replaces both jobs, enables their timers and takes the first samples.
Review any existing access granted to that group first. Setup leaves package
versions, firewall rules and sudoers unchanged.

```bash
bastion --dry-run health setup
bastion health setup
# Reconnect if your group membership changed.
bastion health doctor
bastion health status
```

For automation use `bastion --json health setup --yes`. Running directly as root
without sudo leaves reader membership to the administrator. Run the read-only
`bastion --json health doctor` as the actual reader. It returns 0 when the
collectors are ready or 1 when a check needs attention. See `data.doctor.checks`.
An idle oneshot service with a successful result is expected between runs.
A working collector can still report SSH warnings or pending security updates.

For an unprivileged application, create a dedicated reader group and add only
authorized monitoring accounts to it. As an administrator, review the scripts
in a trusted checkout and substitute that group name for `vmmonitor`.

```bash
sudo bash packaging/install-metrics.sh vmmonitor
systemctl list-timers 'bastion-*'
```

The root-owned security job publishes only the SSH match count, current ban
count, jail count, UFW state and sample timestamp every minute. A dedicated non-login system account (bastion-updates)
reads local package metadata every five minutes. It uses Ubuntu apt-check or
the system Python's python3-apt package. The jobs do not refresh package lists.
The two files are group-readable under /run/bastion-metrics and
/run/bastion-updates. No passwords, raw journal entries or IP lists are shared.
Neither job accepts commands from clients. An active timer can take a few
seconds to produce the first sample.

Health checks report the source and sample age. After 150 seconds for
security or 900 seconds for updates, Bastion falls back to direct queries under
the caller's identity. Restricted or failed checks remain unknown. The direct
python-apt fallback counts upgradable packages with security candidate origins,
which may differ from Ubuntu's simulated upgrade plan. To stop collection use
`sudo systemctl disable --now bastion-metrics.timer bastion-updates.timer`.
Existing snapshots age out automatically.

### Scheduled monitoring and recovery

See the [operations guide](docs/operations.md) for role profiles, readiness,
backup records, the five-minute systemd timer, local incident history, SSH
freshness checks, pilot measurements and release rollback.

### Security updates on Ubuntu

The dashboard shows the security subset of pending packages. The sample age
measures time since counting, not when APT last refreshed its package lists.
The configured unattended-upgrades policy can select a different number.
Refresh the index and preview the configured selection first.

```bash
sudo apt update
sudo unattended-upgrade -v --dry-run
```

Review the allowed origins and packages. For a security-only run, proceed only
if the policy selects the intended security sources and dependencies. Additional
origins such as backports or PPAs can include other upgrades. See the
[Ubuntu guide](https://ubuntu.com/server/docs/how-to/software/automatic-updates/).

```bash
sudo unattended-upgrade -v
sudo systemctl start bastion-updates.service  # if the collector is installed
bastion health status
```

SSH counts journal lines matching failed or invalid over 24 hours. Several
lines can describe one connection. Fail2ban counts current bans across jails,
so an address in multiple jails contributes more than once. Earlier collectors
omit the jail count until setup is rerun.

### Reading host health

`ok` indicates whether the command produced a report. Read `data.health.overall`
for the host verdict. Default exit behavior stays compatible with existing scripts.
Add `health status --monitor` to use the following exit codes on completed reports.

| Overall | Exit | Meaning |
|---|---|---|
| healthy | 0 | All applicable required checks are healthy |
| warning | 1 | A threshold was reached or security updates are pending |
| critical | 2 | A critical threshold was reached or a required service is down |
| unknown | 3 | Evidence is missing or invalid and no critical failure was confirmed |

Critical takes precedence over unknown, then warning, then healthy. Check
`data.health.complete` independently. A failed service and a timed-out disk probe
produce `critical` with `complete=false`. The versioned report includes `observed_at`
in UTC and `checks` with IDs, statuses and measurements or reason codes. The collection
budget is 30 seconds. An unavailable observation is never a measured zero.

By default Bastion checks nginx, postgresql, ufw, fail2ban, clamav-daemon and
clamav-freshclam. Absent ClamAV units are skipped by default. Installed but
stopped units and explicitly required missing units still count as failures.
List the required systemd units in your trusted YAML profile.
The postgresql unit also triggers pg_isready against the configured database.
The ufw unit triggers an unprivileged filtering check, which may return unknown
when access is restricted. An empty list disables unit checks. Explicitly skipped checks are recorded as
`skipped` and excluded from the verdict. Skip only observations outside the scope
of this collector. The SSH counter measures matching journal lines over 24 hours.
The ban count sums current jail memberships.

```yaml
health:
  services: [nginx, postgresql]
  skip_checks: [fail2ban]  # allowed names are ssh, fail2ban, ssl and updates
```

### Calling from an application

Keep Bastion off the network. Use a fixed command under the monitoring account.
Pass a trusted profile with the global `--profile` option if needed. Handle execution
errors before interpreting a monitoring exit code. Forced termination can leave no output.

```python
import json
import subprocess
from pathlib import Path

binary = Path.home() / ".local/share/bastion-monitor/bin/bastion"
try:
    proc = subprocess.run(
        [binary, "--json", "health", "status", "--monitor"],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=45,
    )
    report = json.loads(proc.stdout)
except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
    raise RuntimeError("No valid health report") from exc
if not report["ok"]:
    raise RuntimeError("Bastion execution failed")
health = report["data"]["health"]
print(health["overall"], health["complete"])
```

### Calling from a Docker container

Run the fixed collector on the host. Write its JSON report to a restricted directory
using an atomic rename, then mount only that directory read-only into the authorized
container. Check the report timestamp and flag stale data. Keep the Docker socket,
host credentials and privileged commands out of the container. For administrative
operations, use a separate authenticated helper with explicitly authorized, typed
actions and fixed arguments. Never forward user-supplied CLI commands.

## Config Profiles

Create a YAML file to override defaults for your server. All fields are optional.

```yaml
name: "production"
description: "Production web server"

nginx:
  sites_available: "/etc/nginx/sites-available"
  sites_enabled: "/etc/nginx/sites-enabled"
  snippets_dir: "/etc/nginx/snippets"

postgres:
  host: "localhost"
  port: 5432
  user: "postgres"
  backup_dir: "/var/backups/postgresql"

firewall:
  backend: "ufw"

fail2ban:
  client_cmd: "fail2ban-client"
  jail_dir: "/etc/fail2ban/jail.d"
  filter_dir: "/etc/fail2ban/filter.d"

tune:
  sysctl_conf: "/etc/sysctl.d/99-bastion.conf"
  limits_conf: "/etc/security/limits.d/99-bastion.conf"
```

Use it with:
```bash
bastion --profile ~/.config/bastion/profile.yaml nginx list-sites
```

A default profile is created at `~/.config/bastion/profile.yaml` by the installer.

## Project Structure

```
src/bastion/
├── cli.py              # root CLI group + global options
├── config.py           # YAML config loader + typed dataclasses
├── runner.py           # subprocess wrapper (sudo, dry-run, logging)
├── output.py           # Rich terminal output helpers
├── commands/
│   ├── audit.py        # security audit checks + score
│   ├── health.py       # health dashboard
│   ├── malware.py      # ClamAV + LMD install/scan/schedule
│   ├── nginx.py        # nginx + cloudflare commands
│   ├── postgres.py     # postgres commands
│   ├── ssl.py          # Cloudflare Origin + Let's Encrypt certs
│   ├── firewall.py     # ufw commands
│   ├── fail2ban.py     # fail2ban commands + jail deployment
│   └── tune.py         # sysctl + limits tuning
├── templates/
│   ├── fail2ban/       # bundled jail + filter configs
│   └── nginx/          # cloudflare snippet templates + refresh script
└── profiles/           # bundled tuning presets (webserver, database)
```

## Development

```bash
uv sync                  # install deps
uv run pytest            # run tests
uv run pytest -v         # verbose test output
uv run bastion --help  # run locally
uv run python scripts/smoke-install.py  # test a wheel in a temporary environment
```

## Requirements

- Python >= 3.11
- Ubuntu/Debian (tested on Ubuntu 22.04+)
- Install system tools such as nginx, PostgreSQL, UFW and Fail2ban separately for the commands you use.
- Most commands require sudo access
