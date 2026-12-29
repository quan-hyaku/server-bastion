"""Summarize a completed window of local five-minute samples."""

import argparse
from collections import Counter
import json
from math import ceil
from pathlib import Path
from time import time

parser = argparse.ArgumentParser()
parser.add_argument("history", type=Path)
parser.add_argument("--end", type=int, default=int(time()), help="Unix end time, rounded down to five minutes")
parser.add_argument("--hours", type=int, choices=(48, 168), default=168)
args = parser.parse_args()
end = args.end // 300 * 300
start = end - args.hours * 3600
samples = json.loads(args.history.read_text())["samples"]
slots = {}
unknown = Counter()
for row in sorted(samples, key=lambda r: r["at"]):
    if start <= row["at"] < end:
        slot = row["at"] // 300
        slots.setdefault(slot, row)
for row in slots.values():
    for check, resource, status, *_ in row["metrics"]:
        if status == "unknown":
            unknown[f"{check} {resource}"] += 1
durations = sorted(row["duration_ms"] for row in slots.values())
expected = args.hours * 12
timely = sum(row["at"] % 300 <= 60 for row in slots.values())
print(json.dumps({
    "start": start, "end": end, "expected": expected, "missing": expected - len(slots),
    "late": len(slots) - timely, "on_time_percent": round(timely * 100 / expected, 3),
    "duration_p95_ms": durations[ceil(len(durations) * .95) - 1] if durations else None,
    "unknown_by_check": unknown,
}, indent=2))
