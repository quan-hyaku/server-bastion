"""Local monitoring state. The directory belongs exclusively to the collector."""

import fcntl
import json
import os
import stat
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

import click

HISTORY_BYTES = 16 * 1024 * 1024
RETENTION_SECONDS = 14 * 86400


def publish(path: Path, data: dict) -> None:
    """Replace a private JSON file without exposing partial contents."""
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(data, stream, separators=(",", ":"), allow_nan=False)
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


@contextmanager
def exclusive(directory: Path):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise click.ClickException("Use a private state directory owned by the collector (0700).")
    with (directory / "lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise click.ClickException("Another collection is running.") from None
        yield


def load(path: Path) -> dict:
    try:
        data = json.loads(path.read_text())
    except FileNotFoundError:
        return {}
    except ValueError:
        raise click.ClickException(f"Invalid {path.name}. Restore the last good copy.") from None
    if not isinstance(data, dict):
        raise click.ClickException(f"Invalid {path.name}.")
    return data


def advance(state: dict, host: str, report: dict, now: int, muted: bool) -> None:
    """Count consecutive observations once per identity, including across restarts."""
    incidents = state.setdefault("incidents", {})
    pending = state.setdefault("pending", [])
    samples = {}
    for check in report["checks"]:
        if not check["required"]:
            continue
        key = json.dumps([host, check["id"], check["resource"]], separators=(",", ":"))
        samples[key] = check["status"]
    for key in set(incidents) | samples.keys():
        status = samples.get(key, "unknown")
        item = incidents.setdefault(key, {"open": False, "count": 0})
        target = "healthy" if item["open"] else "critical"
        item["count"] = min(2, item["count"] + 1) if status == target else 0
        if item["count"] == 2 and not muted:
            item["open"] = not item["open"]
            item["count"] = 0
            pending.append({"identity": json.loads(key), "at": now, "attempts": 0,
                            "event": "opening" if item["open"] else "recovery"})
        if not item["open"] and not item["count"]:
            del incidents[key]


def deliver(directory: Path, state: dict) -> None:
    """Retry undelivered events on subsequent runs, at most three attempts."""
    for event in state["pending"][:]:
        try:
            subprocess.run(["logger", "-t", "bastion-health", "--", json.dumps(event)],
                           stdin=subprocess.DEVNULL, check=True, timeout=2)
        except (OSError, subprocess.SubprocessError):
            event["attempts"] += 1
            click.echo(f"Notification failed on attempt {event['attempts']}: {event['identity']}", err=True)
            if event["attempts"] < 3:
                continue
        state["pending"].remove(event)
        publish(directory / "state.json", state)
    publish(directory / "state.json", state)


def store(directory: Path, host: str, report: dict, now: int) -> None:
    state = load(directory / "state.json")
    maintenance = load(directory / "maintenance.json")
    until = maintenance.get("until", 0)
    if type(until) is not int:
        raise click.ClickException("Maintenance expiry must be a Unix timestamp.")
    muted = now < until
    advance(state, host, report, now, muted)
    sample = {"host": host, "sampled_at": now, "health": report}
    publish(directory / "latest.json", sample)
    publish(directory / "success.json", {"host": host, "sampled_at": now})
    publish(directory / "state.json", state)
    history = directory / "history.json"
    rows = load(history).get("samples", [])
    rows = [row for row in rows if now - RETENTION_SECONDS < row["at"] <= now]
    rows.append({"at": now, "duration_ms": report["duration_ms"], "overall": report["overall"],
                 "metrics": [[c["id"], c["resource"], c["status"], c["value"], c["unit"]]
                             for c in report["checks"] if c["required"]]})
    size = 16
    count = 0
    for row in reversed(rows):
        size += len(json.dumps(row, separators=(",", ":"))) + 1
        if size > HISTORY_BYTES:
            break
        count += 1
    publish(history, {"samples": rows[-count:] if count else []})
    if not muted:
        deliver(directory, state)


def fresh(record: dict, now: int, host: str) -> bool:
    stamp = record.get("sampled_at")
    return record.get("host") == host and type(stamp) is int and 0 <= now - stamp < 900
