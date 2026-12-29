"""Three-minute local workload for the two disposable Bastion validation VMs."""

import collections
import http.client
import json
import math
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import threading
import time

DURATION = 180
CLI = "/home/vmmonitor/.local/share/bastion-monitor/bin/bastion"


def p95(values):
    return round(sorted(values)[math.ceil(len(values) * 0.95) - 1], 2) if values else None


def main():
    host = socket.gethostname()
    if host not in ("lima-bastion-vps", "lima-bastion-large") or os.geteuid() == 0:
        raise SystemExit("Run only as the test operator on an isolated Bastion Lima guest.")
    if shutil.disk_usage("/tmp").free < 2 * 1024**3:
        raise SystemExit("Insufficient scratch space")
    small = host.endswith("-vps")
    workers, cpu, memory, rate, clients = (4, 1, 192, 50, 4) if small else (12, 3, 2048, 200, 12)
    end = time.monotonic() + DURATION
    http_ms, errors, reports, disk = [], [], [], []
    verdicts, reasons = collections.Counter(), collections.Counter()

    def http_worker():
        conn = http.client.HTTPConnection("127.0.0.1", 80, timeout=3)
        while time.monotonic() < end:
            start = time.monotonic()
            try:
                conn.request("GET", "/")
                response = conn.getresponse()
                if not response.read() or response.status != 200:
                    errors.append("http_status")
                else:
                    http_ms.append(1000 * (time.monotonic() - start))
            except (OSError, http.client.HTTPException):
                errors.append("http_io")
                conn.close()
            time.sleep(max(0, start + 0.05 - time.monotonic()))
        conn.close()

    def writer():
        block = os.urandom(256 * 1024)
        try:
            with tempfile.TemporaryFile(dir="/tmp") as f:
                while time.monotonic() < end:
                    if f.tell() >= 32 * 1024**2:
                        f.seek(0)
                    f.write(block)
                    f.flush()
                    os.fsync(f.fileno())
                    disk.append(1)
                    time.sleep(0.1)
        except OSError:
            errors.append("disk_io")

    stress = subprocess.Popen(["stress-ng", "--cpu", str(cpu), "--cpu-load", "85",
                               "--vm", "1", "--vm-bytes", f"{memory}M", "--vm-keep",
                               "--timeout", f"{DURATION}s", "--metrics-brief"])
    pg = subprocess.Popen(["sudo", "-n", "-u", "postgres", "pgbench", "-T", str(DURATION),
                           "-c", str(clients), "-R", str(rate), "vm_bench"])
    threads = [threading.Thread(target=http_worker) for _ in range(workers)]
    threads.append(threading.Thread(target=writer))
    for thread in threads:
        thread.start()
    while time.monotonic() < end:
        started = time.monotonic()
        try:
            proc = subprocess.run(["sudo", "-n", "-u", "vmmonitor", "-H", CLI, "--json",
                                   "health", "status", "--monitor"], capture_output=True,
                                  text=True, stdin=subprocess.DEVNULL, timeout=35)
            doc = json.loads(proc.stdout)
            report = doc["data"]["health"]
            overall = report["overall"]
            verdicts[overall] += 1
            reasons.update(c["id"] for c in report["checks"] if c["status"] in ("unknown", "critical"))
            if (not doc["ok"] or not report["complete"]
                    or proc.returncode != {"healthy": 0, "warning": 1, "critical": 2, "unknown": 3}[overall]):
                errors.append("monitor")
            reports.append(1000 * (time.monotonic() - started))
            print("sample", len(reports), overall, round(reports[-1]), doc["data"]["system"]["load"], flush=True)
        except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError):
            errors.append("invalid_report")
        time.sleep(max(0, min(end, started + 5) - time.monotonic()))
    for thread in threads:
        thread.join()
    stress_rc, pg_rc = stress.wait(), pg.wait()
    if stress_rc or pg_rc:
        errors.append("workload")
    print(json.dumps(dict(host=host, http_ok=len(http_ms), http_p95_ms=p95(http_ms),
                          written_MiB=len(disk)/4, reports=len(reports), cli_p95_ms=p95(reports),
                          verdicts=verdicts, critical_or_unknown=reasons,
                          errors=collections.Counter(errors))), flush=True)
    if errors or not disk or not reports or not http_ms:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
