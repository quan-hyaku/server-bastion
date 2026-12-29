"""Install the optional systemd collectors and diagnose them without sudo."""

import grp
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
from time import time

import click

from bastion.config import get_config
from bastion.output import console, print_data, print_table
from bastion.runner import run

GROUP = "bastion-monitor"
METRICS_PATH = Path("/run/bastion-metrics/status.json")
UPDATES_PATH = Path("/run/bastion-updates/status.json")
METRICS_TTL = 150
UPDATES_TTL = 900


def inspect_sample(path, ttl, now):
    """Return only trusted, fresh data, with a diagnostic for rejected samples."""
    try:
        parent = path.parent.lstat()
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_mode & 0o022
                or (path == METRICS_PATH and parent.st_uid != 0)):
            return {}, "unsafe_directory"
        if not stat.S_ISREG(path.lstat().st_mode):
            return {}, "unsafe_file"
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)) as stream:
            info = os.fstat(stream.fileno())
            if (info.st_uid != parent.st_uid or info.st_mode & 0o022
                    or not stat.S_ISREG(info.st_mode) or info.st_size > 4096):
                return {}, "unsafe_file"
            data = json.loads(stream.read(4096))
        if not isinstance(data, dict) or type(data.get("sampled_at")) is not int:
            return {}, "invalid_sample"
        age = int(now) - data["sampled_at"]
        if age < 0:
            return {}, "future_timestamp"
        if age > ttl:
            return {}, "stale"
        return {**data, "age_seconds": age}, "ok"
    except PermissionError:
        return {}, "permission_denied"
    except FileNotFoundError:
        return {}, "missing"
    except OSError:
        return {}, "unreadable"
    except (ValueError, RecursionError):
        return {}, "invalid_sample"


def parse_counts(raw):
    match = re.fullmatch(r"([0-9]+);([0-9]+)", raw) if isinstance(raw, str) else None
    if not match:
        raise ValueError
    total, security = map(int, match.groups())
    if security > total:
        raise ValueError
    return total, security


def valid_metrics(data):
    result = {key: data[key] for key in ("ssh", "fail2ban", "jail_count")
              if type(data.get(key)) is int and data[key] >= 0}
    if data.get("ufw") in ("active", "inactive"):
        result["ufw"] = data["ufw"]
    if result:
        result["age_seconds"] = data["age_seconds"]
    return result


def installer():
    package = Path(__file__).resolve().parent
    folder = package / "packaging"
    if not folder.is_dir():
        folder = package.parents[1] / "packaging"
    script = folder / "install-metrics.sh"
    if not all(p.is_file() for p in (script, folder / "collect-metrics.py", package / "apt_counts.py")):
        raise click.ClickException("Incomplete collector files. Reinstall the Bastion wheel.")
    return script


@click.command("setup")
@click.option("--yes", is_flag=True, help="Apply changes without a confirmation prompt.")
@click.pass_context
def setup(ctx, yes):
    """Install both systemd collectors and grant the invoking account read access."""
    user = pwd.getpwuid(os.getuid()).pw_name
    if os.getuid() == 0 and os.environ.get("SUDO_USER"):
        user = os.environ["SUDO_USER"]
    if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_.-]*", user):
        raise click.ClickException("Unsupported account name.")
    script = installer()
    dry = ctx.obj["dry_run"]
    console.print(f"Install or replace both Bastion collectors and enable their timers.\n"
                  f"Grant {user} read access via {GROUP}. No packages will be upgraded.")
    if not dry and not yes:
        if ctx.obj["json"]:
            raise click.UsageError("Use --yes to apply setup or --dry-run to preview.")
        click.confirm("Apply these system changes?", default=False, abort=True)
    run(["/bin/bash", str(script), GROUP, user], use_sudo=os.geteuid() != 0, timeout=260)
    print_data("setup", {"user": user, "group": GROUP, "applied": not dry})
    if not dry:
        console.print("Collectors installed. If membership changed, reconnect or run "
                      f"newgrp {GROUP}. Then run bastion health doctor.")


def unit_properties(unit):
    try:
        result = run(["systemctl", "show", unit, "--property=LoadState,UnitFileState,"
                      "ActiveState,Result,Group"], check=False, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return {}
    return dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)


def membership(group):
    try:
        gid = grp.getgrnam(group).gr_gid
        account = pwd.getpwuid(os.getuid())
        if gid in {os.getegid(), *os.getgroups()}:
            return "ok", "Reader group active in this session"
        if gid in os.getgrouplist(account.pw_name, account.pw_gid):
            return "reconnect", "Reconnect to activate your reader group."
        return "not_member", "Ask an administrator for reader group access."
    except (KeyError, OSError):
        return "missing_group", "Check the collector group and account."


@click.command("doctor")
@click.pass_context
def doctor(ctx):
    """Check timers, last job results, session access and samples without sudo."""
    if ctx.obj["dry_run"]:
        console.print("Would inspect both timers, service results, group access and samples.")
        print_data("doctor", {"checks": [], "ready": None})
        return
    checks = []

    def add(name, reason, detail):
        checks.append({"name": name, "reason": reason, "detail": detail})

    policy = get_config(ctx).health
    expected = {"ssh", "fail2ban"} - set(policy.skip_checks)
    if policy.services is None or {"ufw", "ufw.service"}.intersection(
            policy.services + policy.optional_services):
        expected.add("ufw")
    groups = set()
    for path, ttl in ((METRICS_PATH, METRICS_TTL), (UPDATES_PATH, UPDATES_TTL)):
        name = path.parent.name
        for suffix in ("timer", "service"):
            unit = f"{name}.{suffix}"
            props = unit_properties(unit)
            if not props:
                add(unit, "unavailable", "Check systemd and systemctl access.")
            elif props.get("LoadState") != "loaded":
                add(unit, "not_loaded", "Check the unit or run bastion health setup.")
            elif suffix == "timer":
                if props.get("ActiveState") == "active" and props.get("UnitFileState") == "enabled":
                    add(unit, "ok", "Active and enabled")
                else:
                    add(unit, "timer_disabled" if props.get("ActiveState") == "active" else "timer_inactive",
                        f"Review systemctl status {unit} or run bastion health setup.")
            elif props.get("Result") != "success" or props.get("ActiveState") == "failed":
                add(unit, "job_failed", f"Inspect journalctl -u {unit}.")
            else:
                add(unit, "ok", "Successful result. Idle between runs is normal.")
            if suffix == "service" and props.get("Group"):
                groups.add(props["Group"])

        data, reason = inspect_sample(path, ttl, time())
        detail = f"Check journalctl -u {name}.service and file ownership."
        if reason == "permission_denied":
            detail = "Check session groups and file access."
        elif reason == "future_timestamp":
            detail = "Check the server clock."
        elif reason == "ok":
            detail = f"Readable, {data['age_seconds']}s old (limit {ttl}s)"
            if path == METRICS_PATH:
                missing = sorted(expected - valid_metrics(data).keys())
                if missing:
                    reason = "incomplete"
                    detail = "Check collector journal for " + ", ".join(missing)
            else:
                try:
                    parse_counts(data.get("counts"))
                except ValueError:
                    reason = "invalid_counts"
                    detail = "Check apt-check or python3-apt and local package lists."
        add(name + " sample", reason, detail)

    if os.geteuid() == 0:
        console.print("Root can bypass permissions. Run doctor as the monitoring account too.")
    else:
        for group in sorted(groups or {GROUP}):
            add(group, *membership(group))
    ready = all(c["reason"] == "ok" for c in checks)
    print_table("Collector diagnostics", ["Check", "Result", "Details"],
                [(c["name"], c["reason"].replace("_", " "), c["detail"]) for c in checks])
    print_data("doctor", {"checks": checks, "ready": ready})
    if not ready:
        ctx.exit(1)
