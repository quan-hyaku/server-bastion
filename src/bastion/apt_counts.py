"""Run with distribution Python in isolated mode to access the system APT cache."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time


def counts():
    import apt

    cache = apt.Cache()
    if not any(p.is_installed and p.candidate and any(
        o.archive and o.archive != "now" for o in p.candidate.origins
    ) for p in cache):
        raise SystemExit("APT package index unavailable")
    updates = [p for p in cache if p.is_upgradable]
    security = sum(any("security" in o.archive.lower() or "security" in o.label.lower()
                       for o in p.candidate.origins) for p in updates)
    return f"{len(updates)};{security}"


def publish():
    directory = Path("/run/bastion-updates")
    try:
        proc = subprocess.run(["/usr/lib/update-notifier/apt-check"], check=True,
                              capture_output=True, text=True, timeout=180)
        result = (proc.stderr or proc.stdout).strip()
    except FileNotFoundError:
        result = counts()
    if not re.fullmatch(r"[0-9]+;[0-9]+", result):
        raise SystemExit("Invalid APT counts")
    with tempfile.NamedTemporaryFile(dir=directory, mode="w", delete=False) as out:
        json.dump({"sampled_at": int(time.time()), "counts": result}, out)
        os.fchmod(out.fileno(), 0o640)
    os.replace(out.name, directory / "status.json")


if __name__ == "__main__":
    if sys.argv[1:] == ["--publish"]:
        publish()
    else:
        print(counts())
