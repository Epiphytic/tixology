"""Summarize successful matched Lima benchmark logs, using nearest-rank percentiles."""

import json
from math import ceil, isfinite
from pathlib import Path
import re
import sys


MODES = ("vm", "container", "worktree", "process")
MEASURES = ("startup_ms", "run_ms", "cleanup_ms", "elapsed_ms", "guest_cpu_ticks",
            "guest_workspace_fs_used_bytes", "guest_rx_bytes")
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


def verify_run(rows):
    rows = list(rows)
    prepared = [r for r in rows if r["kind"] == "setup"]
    if (len({(r["image_sha256"], r["lima_version"]) for r in prepared}) != 1
            or sorted(r["index"] for r in prepared if r["mode"] == "vm") != list(range(1, 21))):
        raise ValueError("incomplete or inconsistent VM setup records")
    for kind in ("setup", "teardown"):
        if sorted(r["mode"] for r in rows if r["kind"] == kind
                  and r["mode"] != "vm") != sorted(set(MODES) - {"vm"}):
            raise ValueError(f"missing or repeated {kind}")
    if len({(r["podman_version"], r["git_version"]) for r in prepared if r["mode"] != "vm"}) != 1:
        raise ValueError("mixed tool versions")
    report = summarize(r for r in rows if r["kind"] == "sample")
    for mode, summary in report.items():
        def records(kind):
            return [r for r in rows if r["mode"] == mode and r["kind"] == kind]

        shared = 0
        summary["setup_download_bytes"] = 0
        if mode != "vm":
            setup, = records("setup")
            end, = records("teardown")
            shared = setup["guest_boot_ms"] + setup["prepare_ms"] + end["cleanup_ms"]
            summary["setup_download_bytes"] = setup["downloads_bytes"]
        elapsed = sum(r["elapsed_ms"] for r in records("sample"))
        if mode in {"process", "worktree"}:
            start, = records("warmup")
            batch, = records("batch")
            if batch["count"] != 20 or start["slots"] != batch["slots"]:
                raise ValueError("inconsistent batch")
            shared += start["startup_ms"]
            summary["slots"] = start["slots"]
            elapsed = batch["elapsed_ms"]
            if elapsed <= 0 or not isfinite(elapsed):
                raise ValueError("invalid batch duration")
            summary["batch_ms"] = elapsed
            summary["tickets_per_second"] = 20_000 / elapsed
        summary["shared_ms"] = shared
        summary["amortized_ms"] = (shared + elapsed) / 20
    return report


def read_logs(paths):
    for path in paths:
        lines = Path(path).read_text().splitlines()
        if sum(line.startswith("test result: ok. 1 passed;") for line in lines) != 1 or any(
                line.startswith("test result: FAILED") for line in lines):
            raise ValueError(f"expected one successful qualification in {path}")
        for line in lines:
            if line.startswith("{"):
                row = json.loads(line)
                if row.get("schema") == "tix-placement-benchmark.v1":
                    yield row


if __name__ == "__main__":
    print(json.dumps(verify_run(read_logs(sys.argv[1:])), indent=2))
