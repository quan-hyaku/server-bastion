"""Read-only host checks with independent failure handling and a shared verdict."""

from __future__ import annotations

import json
import math
import os
import socket
import re
import subprocess
from contextlib import contextmanager
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from time import monotonic, time, perf_counter

import click
from rich.markup import escape

from bastion import monitor as monitoring
from bastion.jails import jail_names, field
from bastion.collectors import (
    METRICS_PATH, METRICS_TTL, UPDATES_PATH, UPDATES_TTL, doctor,
    inspect_sample, parse_counts, setup, valid_metrics,
)
from bastion.config import get_config
from bastion.output import console, plain, print_data, print_table, print_warning
from bastion.runner import RunResult, run

SERVICES = {
    "nginx": "Web Server",
    "postgresql": "Database",
    "ufw": "Firewall",
    "fail2ban": "Intrusion Prevention",
    "clamav-daemon": "Antivirus",
    "clamav-freshclam": "Virus DB Updates",
}
EXIT_CODES = {"healthy": 0, "warning": 1, "critical": 2, "unknown": 3}
STYLES = {"healthy": "green", "warning": "yellow", "critical": "bold red", "unknown": "dim"}


class MonitorExit(SystemExit):
    """A completed report whose process code represents host health."""


def _style(text: str, status: str) -> str:
    return f"[{STYLES[status]}]{text}[/]"


def _level(value: float, warn: float = 80, crit: float = 90) -> str:
    return "critical" if value >= crit else "warning" if value >= warn else "healthy"


def _bytes_to_human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


class ProbeError(Exception):
    """A safe reason code for a missing observation."""


APT_SCRIPT = Path(__file__).resolve().parents[1] / "apt_counts.py"


def read_sample(path: Path, ttl: int) -> dict:
    return inspect_sample(path, ttl, time())[0]


def read_metrics() -> dict:
    return valid_metrics(read_sample(METRICS_PATH, METRICS_TTL))


@dataclass(frozen=True)
class Check:
    id: str
    resource: str
    status: str
    observed_at: str
    duration_ms: int
    required: bool
    value: int | float | None
    unit: str | None
    reason: str
    next_action: str


ACTIONS = {
    "disk": "Inspect filesystem usage and mount availability.",
    "inodes": "Check inode usage and small-file growth.",
    "service": "Inspect systemctl status and the unit journal.",
    "postgres": "Check the cluster, listener and configured port.",
    "web": "Check the local readiness route and upstream logs.",
    "ssl": "Check certificate paths, permissions and renewal.",
    "ram": "Review available memory and process usage.",
    "swap": "Review swap pressure and memory demand.",
    "load": "Compare runnable and blocked tasks with the core count.",
    "backup": "Verify the latest dump and its completion record.",
    "restore": "Review the last successful disposable restore drill.",
    "updates": "Preview the configured policy with sudo unattended-upgrade -v --dry-run.",
    "ssh": "Review SSH logs and the sshd jail. Warning at 21 lines, critical at 101.",
    "fail2ban": "Inspect jail status and collector permissions.",
    "ufw": "Review UFW rules and confirm SSH access before enabling filtering.",
}


class Snapshot:
    def __init__(self, ctx: click.Context):
        self.config = get_config(ctx)
        self.policy = self.config.health
        self.deadline = monotonic() + self.policy.deadline_seconds
        self.started = self.probe_started = perf_counter()
        self.optional = {f"service.{unit}" for unit in self.policy.optional_services}
        self.checks: list[dict] = []
        self.system: dict = {}
        self.dry_run = ctx.obj.get("dry_run")
        self.metrics = {} if self.dry_run else read_metrics()

    def record(self, name: str, status: str, **details) -> None:
        value = unit = None
        for field, label in (("percent", "percent"), ("days_left", "days"), ("count", "count"),
                             ("code", "http_status"), ("elapsed_seconds", "seconds"),
                             ("security", "packages"), ("load_1m", "load")):
            if field in details:
                value, unit = details[field], label
                break
        action = "" if status in ("healthy", "skipped") else ACTIONS.get(
            name.partition(".")[0], "Check tool availability and access."
        )
        if status == "unknown" and name in ("ssh", "fail2ban", "ufw.status", "updates"):
            action = "Run bastion health doctor to check collector access and freshness."
        check = Check(name, details.pop("resource", name), status,
                      datetime.now(timezone.utc).isoformat(),
                      round((perf_counter() - self.probe_started) * 1000),
                      name not in self.optional and status != "skipped", value, unit,
                      details.pop("reason", status), action)
        self.checks.append({**asdict(check), **details})

    def enabled(self, name: str) -> bool:
        if name not in self.policy.skip_checks:
            return True
        self.record(name, "skipped", reason="profile")
        console.print(f"Skipped {name} by profile.")
        return False

    @contextmanager
    def probe(self, name: str, **details):
        previous = self.probe_started
        self.probe_started = perf_counter()
        try:
            with self._capture(name, **details):
                yield
        finally:
            self.probe_started = previous

    @contextmanager
    def _capture(self, name, **details):
        try:
            yield
            return
        except ProbeError as exc:
            reason = str(exc)
        except subprocess.TimeoutExpired:
            reason = "timeout"
        except FileNotFoundError:
            reason = "missing_tool"
        except PermissionError:
            reason = "permission_denied"
        except OSError:
            reason = "unavailable"
        except (ValueError, IndexError, OverflowError):
            reason = "invalid_output"
        self.record(name, "unknown", reason=reason, **details)
        print_warning(f"{name} unavailable ({reason})")

    def read(self, *args: str, timeout=10, allowed=(0,)) -> RunResult:
        remaining = self.deadline - monotonic()
        if remaining <= 0:
            raise ProbeError("deadline")
        result = run(list(args), check=False, timeout=min(remaining, timeout),
                     env={**os.environ, "LC_ALL": "C"})
        if result.returncode not in allowed:
            if "permission denied" in result.stderr.lower():
                raise ProbeError("permission_denied")
            raise ProbeError("command_failed")
        return result

    def summary(self) -> dict:
        states = {c["status"] for c in self.checks if c["required"]}
        overall = next((s for s in ("critical", "unknown", "warning", "healthy")
                        if s in states), "unknown")
        return {"schema_version": 1, "observed_at": datetime.now(timezone.utc).isoformat(),
                "overall": overall, "complete": "unknown" not in states and overall != "unknown",
                "duration_ms": round((perf_counter() - self.started) * 1000), "checks": self.checks}

    def host(self):
        self.system.update(host="unknown", uptime="unknown", cpus=None, load="unknown")
        for key, args in (("host", ("hostname",)), ("uptime", ("uptime", "-p"))):
            with self.probe(key):
                value = self.read(*args, timeout=5).stdout
                if not value:
                    raise ProbeError("empty_output")
                self.system[key] = value.removeprefix("up ") if key == "uptime" else value
                self.record(key, "healthy")
        display = "unknown"
        with self.probe("load"):
            cpus = int(self.read("nproc", timeout=5).stdout)
            if cpus <= 0:
                raise ValueError
            self.system["cpus"] = cpus
            loads = list(map(float, self.read("cat", "/proc/loadavg", timeout=5).stdout.split()[:3]))
            if len(loads) != 3 or any(not math.isfinite(v) or v < 0 for v in loads):
                raise ValueError
            display = "  ".join(_style(f"{v:.2f}", _level(v / cpus * 100, 70, 90))
                                for v in loads) + f"  ({cpus} cores)"
            self.system["load"] = plain(display)
            self.record("load", _level(max(loads) / cpus * 100, 70, 90), averages=loads, cores=cpus, load_1m=loads[0])
        console.print("Host:", self.system["host"], markup=False)
        console.print("Uptime:", self.system["uptime"], markup=False)
        console.print(f"Load: {display}")

    def disk(self):
        rows = []
        inode_rows = []
        seen = set()
        with self.probe("disk"):
            result = self.read(
                "df", "-B1", "--output=size,used,avail,pcent,itotal,iused,iavail,ipcent,target",
                "-x", "tmpfs", "-x", "devtmpfs", "-x", "squashfs", "-x", "iso9660", "-x", "efivarfs",
                allowed=(0, 1),
            )
            lines = result.stdout.splitlines()[1:]
            if result.returncode:
                self.record("disk", "unknown", reason="partial_query")
            if not lines:
                raise ProbeError("empty_output")
            for line in lines:
                with self.probe("disk"):
                    *values, mount = line.split(None, 8)
                    if len(values) != 8 or not mount.startswith("/"):
                        raise ValueError
                    if mount in self.policy.excluded_mounts or (
                        self.policy.mounts and mount not in self.policy.mounts
                    ):
                        continue
                    seen.add(mount)
                    for name, fields, limits, table in (
                        ("disk", values[:4], self.policy.disk_percent, rows),
                        ("inodes", values[4:], self.policy.inode_percent, inode_rows),
                    ):
                        with self.probe(name, resource=mount):
                            if name == "inodes" and fields[0] in ("0", "-") and fields[3] == "-":
                                self.record(name, "skipped", resource=mount, reason="unsupported")
                                continue
                            total, used, avail = map(int, fields[:3])
                            if total <= 0 or used < 0 or not re.fullmatch(r"[0-9]+%", fields[3]):
                                raise ValueError
                            pct = int(fields[3][:-1])
                            level = _level(pct, *limits)
                            self.record(name, level, resource=mount, percent=pct, total=total,
                                        used=used, available=avail, capacity_unit="bytes" if name == "disk" else "inodes")
                            fmt = _bytes_to_human if name == "disk" else str
                            table.append((escape(mount), fmt(total), fmt(used), fmt(avail),
                                          _style(f"{pct:.1f}%", level)))
            for mount in sorted(set(self.policy.mounts) - seen):
                self.record("disk", "critical" if result.ok else "unknown",
                            resource=mount, reason="mount_missing" if result.ok else "partial_query")
        for title, table in (("Disk Usage", rows), ("Inode Usage", inode_rows)):
            if table:
                print_table(title, ["Mount", "Size", "Used", "Available", "Usage"], table)

    def memory(self):
        rows = []
        with self.probe("memory"):
            lines = self.read("free", "-b").stdout.splitlines()
            if not any(line.startswith("Mem:") for line in lines):
                raise ProbeError("missing_memory")
            for line in lines:
                if not line.startswith(("Mem:", "Swap:")):
                    continue
                label = "RAM" if line.startswith("Mem:") else "Swap"
                with self.probe(label.lower()):
                    total, used = map(int, line.split()[1:3])
                    if label == "RAM" and len(line.split()) >= 7:
                        used = total - int(line.split()[6])
                    if label == "Swap" and total == used == 0:
                        self.system["swap_bytes"] = 0
                        rows.append(("Swap", "-", "-", "-", "not configured"))
                        continue
                    if total <= 0 or not 0 <= used <= total:
                        raise ValueError
                    pct = used / total * 100
                    level = _level(pct, *self.policy.memory_percent)
                    self.system[label.lower() + "_bytes"] = total
                    self.record(label.lower(), level, percent=pct, total_bytes=total,
                                available_bytes=total - used)
                    rows.append((label, _bytes_to_human(total), _bytes_to_human(used),
                                 _bytes_to_human(total - used), _style(f"{pct:.1f}%", level)))
        if rows:
            print_table("Memory", ["Type", "Total", "Used", "Free", "Usage"], rows)

    def services(self):
        rows = []
        units = self.config.health.services
        required = list(SERVICES) if units is None else units
        for unit in dict.fromkeys([*required, *self.policy.optional_services]):
            key = f"service.{unit}"
            state = level = "unknown"
            with self.probe(key):
                result = self.read("systemctl", "is-active", unit, timeout=5, allowed=(0, 3, 4))
                state = result.stdout.strip()
                if (key in self.optional or (units is None and unit.startswith("clamav-"))) and state in ("inactive", "unknown"):
                    load = self.read("systemctl", "show", "-p", "LoadState", "--value", unit,
                                     timeout=5).stdout
                    if load == "not-found":
                        self.record(key, "skipped", reason="not_installed")
                        rows.append(("[dim]○[/] " + SERVICES.get(unit, unit), unit, "not installed"))
                        continue
                if state == "active" and result.ok:
                    level = "healthy"
                elif state in ("failed", "inactive"):
                    level = "critical"
                elif state in ("activating", "deactivating", "reloading"):
                    level = "warning"
                else:
                    state = "unknown"
                    raise ProbeError("unknown_unit_state")
                self.record(key, level, state=state)
            rows.append((_style("●", level) + " " + SERVICES.get(unit, unit), unit, state))
            if unit in ("postgresql", "postgresql.service") and level == "healthy":
                if key in self.optional:
                    self.optional.add("postgres.readiness")
                self.postgres_readiness()
            if unit in ("ufw", "ufw.service") and level == "healthy":
                if key in self.optional:
                    self.optional.add("ufw.status")
                self.firewall_status()
        if rows:
            print_table("Services", ["Service", "Unit", "Status"], rows)

    def firewall_status(self):
        # The oneshot unit can be active even when filtering is disabled.
        with self.probe("ufw.status"):
            if "ufw" in self.metrics:
                state = self.metrics["ufw"]
                level = "healthy" if state == "active" else "critical"
                self.record("ufw.status", level, state=state, **self.metric_source())
                return
            result = self.read("ufw", "status", timeout=5)
            match = re.search(r"^Status: (active|inactive)$", result.stdout, re.MULTILINE)
            if not match:
                raise ProbeError("unknown_firewall_state")
            state = match[1]
            level = "healthy" if state == "active" else "critical"
            self.record("ufw.status", level, state=state)

    def postgres_readiness(self):
        # Debian's umbrella unit stays active even when its cluster stops.
        cfg = self.config.postgres
        target = f"{cfg.host or 'socket'}:{cfg.port}"
        with self.probe("postgres.readiness", resource=target):
            args = ["pg_isready", "-t", "2", "-p", str(cfg.port)]
            if cfg.host:
                args.extend(["-h", cfg.host])
            result = self.read(*args, timeout=4, allowed=(0, 1, 2))
            state = ("accepting", "rejecting", "no response")[result.returncode]
            level = "healthy" if result.ok else "critical"
            self.record("postgres.readiness", level, resource=target, state=state, port=cfg.port)
            console.print("PostgreSQL readiness:", _style(state, level))

    def certificates(self):
        rows = []
        with self.probe("ssl"):
            path = self.config.nginx.sites_enabled
            if not isinstance(path, str) or not Path(path).is_absolute():
                raise ProbeError("invalid_sites_directory")
            result = self.read("grep", "-rhE", r"^[[:space:]]*ssl_certificate[[:space:]]+",
                               "--", path, allowed=(0, 1, 2))
            if result.returncode == 2:
                self.record("ssl", "unknown", reason="incomplete_discovery")
                if not result.stdout:
                    return
            if result.returncode == 1:
                self.record("ssl", "skipped", reason="no_certificates")
                console.print("No SSL certificates found.")
                return
            if not result.stdout:
                raise ProbeError("empty_output")
            now = datetime.now(timezone.utc)
            for line in sorted(set(result.stdout.splitlines())):
                cert = line.strip().removeprefix("ssl_certificate").split(";")[0].strip().strip("\"'")
                with self.probe("ssl.certificate", resource=cert):
                    if not Path(cert).is_absolute():
                        raise ProbeError("unresolved_path")
                    raw = self.read("openssl", "x509", "-enddate", "-noout", "-in", cert).stdout
                    expiry = datetime.strptime(raw, "notAfter=%b %d %H:%M:%S %Y %Z").replace(
                        tzinfo=timezone.utc)
                    days = (expiry - now).days
                    warn, crit = self.policy.certificate_days
                    level = "critical" if days <= crit else "warning" if days <= warn else "healthy"
                    domain = Path(cert).parent.name
                    if domain in ("live", "ssl", "certs"):
                        domain = cert
                    self.record("ssl.certificate", level, resource=cert, days_left=days)
                    text = f"EXPIRED {-days}d ago" if days < 0 else f"{days} days"
                    rows.append((escape(domain), _style(text, level), expiry.date().isoformat()))
        if rows:
            print_table("SSL Certificates", ["Domain", "Expires In", "Expiry Date"], rows)

    def readiness(self):
        url = self.policy.readiness_url
        if not url:
            return
        with self.probe("web.readiness", resource=url):
            # Ignore curlrc, proxies and redirects. Never collect the response body.
            result = self.read("curl", "-q", "--noproxy", "*", "--silent", "--max-time", "2",
                               "--output", "/dev/null", "--write-out", "%{http_code}", "--", url,
                               timeout=3, allowed=(0, 7, 28))
            if not result.ok:
                self.record("web.readiness", "critical", resource=url, reason="unreachable")
                console.print("Readiness: unreachable")
                return
            if not re.fullmatch("[1-5][0-9]{2}", result.stdout):
                raise ValueError
            code = int(result.stdout)
            status = "healthy" if code == self.policy.readiness_code else "critical"
            self.record("web.readiness", status, resource=url, code=code,
                        expected=self.policy.readiness_code)
            console.print("Readiness:", _style(f"HTTP {code}", status))

    def completion_records(self):
        for name, path, limit in (
            ("backup", self.policy.backup_record, self.policy.backup_max_hours * 3600),
            ("restore", self.policy.restore_record, self.policy.restore_max_days * 86400),
        ):
            if not path:
                continue
            with self.probe(name, resource=path):
                raw = self.read("head", "-c", "4097", "--", path, timeout=2).stdout
                if len(raw) > 4096:
                    raise ValueError
                data = json.loads(raw)
                if (not isinstance(data, dict) or data.get("kind") != name
                        or type(data.get("completed_at")) is not int):
                    raise ValueError
                age = int(time()) - data["completed_at"]
                if age < 0:
                    raise ProbeError("future_record")
                level = "critical" if age >= limit else "healthy"
                self.record(name, level, resource=path, elapsed_seconds=age, limit_seconds=limit)
                console.print(name.title(), _style(f"{age // 3600} hours ago", level))

    def metric_source(self) -> dict:
        return {"source": "collector", "age_seconds": self.metrics["age_seconds"]}

    def ssh(self):
        if "ssh" in self.metrics:
            count = self.metrics["ssh"]
            self.system["failed_ssh_logins_24h"] = count
            self.record("ssh", _level(count, 21, 101), count=count, **self.metric_source())
            return
        with self.probe("ssh"):
            journal = self.read("journalctl", "-u", "ssh", "-u", "sshd", "--since",
                                "24 hours ago", "--no-pager", timeout=15)
            if journal.stderr or journal.stdout.strip() in ("No journal files were found.", "Failed to open journal"):
                raise ProbeError("incomplete_journal")
            count = sum(bool(re.search("failed|invalid", line, re.I))
                        for line in journal.stdout.splitlines())
            self.system["failed_ssh_logins_24h"] = count
            self.record("ssh", _level(count, 21, 101), count=count)

    def fail2ban(self):
        if "fail2ban" in self.metrics:
            total = self.metrics["fail2ban"]
            self.system["banned_ips"] = total
            details = self.metric_source()
            if "jail_count" in self.metrics:
                details["jail_count"] = self.metrics["jail_count"]
            self.record("fail2ban", "healthy", count=total, **details)
            return
        with self.probe("fail2ban"):
            raw = self.read("fail2ban-client", "status").stdout
            jails = jail_names(raw)
            total = 0
            observed = 0
            expected = 0
            for jail in jails:
                expected += 1
                with self.probe("fail2ban.jail", resource=jail):
                    raw = self.read("fail2ban-client", "status", jail).stdout
                    banned = field(raw, "Currently banned")
                    if not banned.isdecimal():
                        raise ValueError
                    total += int(banned)
                    observed += 1
                    self.record("fail2ban.jail", "healthy", resource=jail, count=int(banned))
            if observed == expected:
                self.system["banned_ips"] = total
                self.record("fail2ban", "healthy", count=total, jail_count=observed)

    def security(self):
        self.system.update(failed_ssh_logins_24h="?", banned_ips="?")
        if self.enabled("ssh"):
            self.ssh()
        if self.enabled("fail2ban"):
            self.fail2ban()

    def updates(self):
        self.system.update(pending_updates="?", security_updates="?")
        with self.probe("updates"):
            if monotonic() >= self.deadline:
                raise ProbeError("deadline")
            cached = {} if self.dry_run else read_sample(UPDATES_PATH, UPDATES_TTL)
            details = {}
            if cached and isinstance(cached.get("counts"), str):
                raw = cached["counts"]
                details = {"source": "collector", "age_seconds": cached["age_seconds"]}
            else:
                try:
                    result = self.read("/usr/lib/update-notifier/apt-check", timeout=4)
                    raw = result.stderr or result.stdout
                except (FileNotFoundError, subprocess.TimeoutExpired):
                    raw = self.read("/usr/bin/python3", "-I", str(APT_SCRIPT), timeout=10).stdout
                    details["source"] = "python-apt"
            total, security = parse_counts(raw)
            self.system.update(pending_updates=total, security_updates=security)
            self.record("updates", "warning" if security else "healthy",
                        pending=total, security=security, **details)


def dashboard(checks):
    labels = {"ufw.status": "Firewall", "ssh": "SSH", "fail2ban": "Fail2ban", "updates": "Updates"}
    rows = []
    findings = []
    for check in checks:
        name, status, reason = check["id"], check["status"], check["reason"]
        label = labels.get(name, name)
        if check["resource"] != name:
            label += " " + check["resource"]
        label = escape(label)
        if status == "skipped":
            continue
        level = _style(status.upper(), status)
        if name in labels:
            source = f"{check['age_seconds']}s ago" if "age_seconds" in check else "Direct"
            if status == "unknown":
                detail = reason.replace("_", " ")
                source = "—"
            elif name == "ssh":
                detail = f"{check['count']} failed or invalid journal lines in 24h"
            elif name == "fail2ban":
                detail = f"{check['count']} current bans"
                if "jail_count" in check:
                    jails = check["jail_count"]
                    detail += f" across {jails} jail" + ("" if jails == 1 else "s")
            elif name == "ufw.status":
                detail = "UFW filtering " + check["state"]
            else:
                detail = f"{check['pending']} pending, including {check['security']} security updates"
            rows.append((label, level, detail, source))
        if check["next_action"]:
            if name not in labels and reason != status:
                label += " (" + escape(reason.replace("_", " ")) + ")"
            findings.append((label, level, check["next_action"]))
    if rows:
        print_table("Security and updates", ["Check", "Status", "Observation", "Sample"], rows)
    if findings:
        print_table("Next steps", ["Check", "Status", "Action"], findings)


@click.group("health")
def health() -> None:
    """Server health dashboard."""


health.add_command(setup)
health.add_command(doctor)


@health.command("status")
@click.option("--monitor", is_flag=True, help="Exit 0 healthy, 1 warning, 2 critical, 3 unknown.")
@click.pass_context
def health_status(ctx: click.Context, monitor: bool) -> None:
    """Show host, resource, service, certificate, security and update checks."""
    report = collect(ctx)
    if monitor:
        raise MonitorExit(EXIT_CODES[report["overall"]])


def collect(ctx: click.Context) -> dict:
    console.rule("[bold blue]Server Health Dashboard[/bold blue]")
    snapshot = Snapshot(ctx)
    snapshot.host()
    snapshot.disk()
    snapshot.memory()
    snapshot.services()
    snapshot.readiness()
    snapshot.completion_records()
    if snapshot.enabled("ssl"):
        snapshot.certificates()
    snapshot.security()
    if snapshot.enabled("updates"):
        snapshot.updates()
    else:
        snapshot.system.update(pending_updates="?", security_updates="?")
    report = snapshot.summary()
    dashboard(report["checks"])
    overall = report["overall"]
    console.print("Overall:", _style(overall.upper(), overall))
    print_data("system", snapshot.system)
    print_data("health", report)
    return report


@health.command("collect")
@click.option("--directory", type=click.Path(path_type=Path), required=True)
@click.pass_context
def health_collect(ctx: click.Context, directory: Path):
    """Collect a snapshot and update private local history and alerts."""
    if ctx.obj["dry_run"]:
        from bastion.output import print_command
        print_command(f"Collect health into {directory}", dry_run=True)
        return
    with monitoring.exclusive(directory):
        report = collect(ctx)
        monitoring.store(directory, socket.gethostname(), report, int(time()))


@health.command("freshness")
@click.argument("record", type=click.Path(path_type=Path))
@click.option("--host", required=True)
def freshness(record: Path, host: str):
    """Check a replicated success.json on an independent observer."""
    if not monitoring.fresh(monitoring.load(record), int(time()), host):
        raise click.ClickException("Missing, stale, future or mismatched host report.")
    print_data("fresh", True)
    click.echo("Report is fresh.")


@health.command("disk")
@click.pass_context
def health_disk(ctx: click.Context) -> None:
    """Show disk usage."""
    Snapshot(ctx).disk()


@health.command("memory")
@click.pass_context
def health_memory(ctx: click.Context) -> None:
    """Show memory and swap usage."""
    Snapshot(ctx).memory()


@health.command("services")
@click.pass_context
def health_services(ctx: click.Context) -> None:
    """Show status of configured services."""
    Snapshot(ctx).services()


@health.command("ssl")
@click.pass_context
def health_ssl(ctx: click.Context) -> None:
    """Check SSL certificate expiry dates."""
    Snapshot(ctx).certificates()
