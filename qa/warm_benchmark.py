"""Summarize successful matched Lima benchmark logs, using nearest-rank percentiles."""

import json
from math import ceil, isfinite
from pathlib import Path
import re
import sys


MODES = ("vm", "container", "worktree", "process")
MEASURES = ("startup_ms", "run_ms", "cleanup_ms", "elapsed_ms", "guest_cpu_ticks")
INPUTS = ("guest_mem_avail_kib_before", "guest_mem_avail_kib_after",
          "workspace_disk_bytes_before", "workspace_disk_bytes_after", "download_bytes")


def distribution(values):
    ordered = sorted(values)
    return {"p50": ordered[ceil(len(ordered) * .50) - 1],
            "p95": ordered[ceil(len(ordered) * .95) - 1], "max": ordered[-1]}


def summarize(rows):
    groups = {mode: {} for mode in MODES}
    effects = {}
    for row in rows:
        mode, index = row["mode"], row["index"]
        if (mode not in groups or type(index) is not int or not 1 <= index <= 20
                or index in groups[mode]):
            raise ValueError(f"unexpected or repeated sample {mode} {index}")
        digest = row["output_sha256"]
        if (not re.fullmatch("[0-9a-f]{64}", digest)
                or effects.setdefault(index, digest) != digest):
            raise ValueError(f"output mismatch for {mode} {index}")
        for key in MEASURES + INPUTS:
            value = row[key]
            if type(value) not in (int, float) or not isfinite(value) or value < 0:
                raise ValueError(f"invalid {key} for {mode} {index}")
        if type(row["cache_hit"]) is not bool:
            raise ValueError("invalid cache observation")
        groups[mode][index] = row
    result = {}
    for mode, items in groups.items():
        if len(items) != 20:
            raise ValueError(f"expected 20 samples for {mode}, got {len(items)}")
        group = items.values()
        result[mode] = {
            **{key: distribution(r[key] for r in group) for key in MEASURES},
            "cache_hits": sum(r["cache_hit"] for r in group),
            "download_bytes": sum(r["download_bytes"] for r in group),
            "available_kib_change": distribution(
                r["guest_mem_avail_kib_after"] - r["guest_mem_avail_kib_before"] for r in group),
            "disk_change_bytes": distribution(
                r["workspace_disk_bytes_after"] - r["workspace_disk_bytes_before"] for r in group),
        }
    return result


def read_logs(paths):
    for path in paths:
        for line in Path(path).read_text().splitlines():
            if line.startswith("{"):
                row = json.loads(line)
                if row.get("schema") == "tix-placement-benchmark.v1" and row["kind"] == "sample":
                    yield row


if __name__ == "__main__":
    print(json.dumps(summarize(read_logs(sys.argv[1:])), indent=2))
