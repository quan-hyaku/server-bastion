"""Root-owned systemd job. No arguments, user config, or raw logs in its output."""

import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

DIRECTORY = Path("/run/bastion-metrics")


def read(*args):
    return subprocess.run(args, check=True, stdin=subprocess.DEVNULL, capture_output=True,
                          text=True, timeout=5, env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"}).stdout


def ssh():
    # Stream output instead of retaining a day of logs. systemd bounds the unit.
    with subprocess.Popen(
        ["/usr/bin/journalctl", "-u", "ssh", "-u", "sshd", "--since", "24 hours ago", "--no-pager"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    ) as journal:
        count = sum(bool(re.search(rb"failed|invalid", line, re.I)) for line in journal.stdout)
        if journal.wait():
            raise ValueError
        return count


def bans():
    client = "/usr/bin/fail2ban-client"
    match = re.search(r"Jail list:[ \t]*(.*)", read(client, "status"))
    if not match:
        raise ValueError
    count = 0
    jails = [j.strip() for j in match[1].split(",") if j.strip()]
    for jail in jails:
        if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", jail):
            raise ValueError
        banned = re.search(r"Currently banned:\s*(\d+)", read(client, "status", jail))
        if not banned:
            raise ValueError
        count += int(banned[1])
    return count, len(jails)


def firewall():
    match = re.search(r"^Status: (active|inactive)$", read("/usr/sbin/ufw", "status"), re.M)
    if not match:
        raise ValueError
    return match[1]


def main():
    data = {"sampled_at": int(time.time())}
    for name, collect in (("ufw", firewall), ("fail2ban", bans), ("ssh", ssh)):
        try:
            if name == "fail2ban":
                data[name], data["jail_count"] = collect()
            else:
                data[name] = collect()
        except (OSError, subprocess.SubprocessError, ValueError):
            print(f"{name} unavailable", flush=True)
    with tempfile.NamedTemporaryFile(dir=DIRECTORY, mode="w", delete=False) as out:
        json.dump(data, out)
        os.fchmod(out.fileno(), 0o640)
    os.replace(out.name, DIRECTORY / "status.json")


if __name__ == "__main__":
    main()
