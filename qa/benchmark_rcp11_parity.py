#!/usr/bin/env python3
"""Reproducible RCP-11 parity, binary-size, and Python-retirement benchmark harness."""

import argparse
from datetime import datetime, timezone
import gzip
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PUBLISHED_JSON = ROOT / "docs/benchmarks/rcp11-parity.json"
PUBLISHED_MD = ROOT / "docs/benchmarks/rcp11-parity.md"
INVENTORY_JSON = ROOT / "docs/architecture/python-migration-inventory.json"
WASM_BENCH_JSON = ROOT / "docs/benchmarks/dashboard-web-wasm.json"

QA_DIR = str(ROOT / "qa")
if QA_DIR not in sys.path:
    sys.path.insert(0, QA_DIR)

import benchmark_rcp08_ops as rcp08_bench  # noqa: E402
import benchmark_turn_hooks as turn_bench  # noqa: E402


def measure_binary(path):
    data = path.read_bytes()
    gz = gzip.compress(data, compresslevel=9, mtime=0)
    return {
        "path": str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path),
        "raw_bytes": len(data),
        "gzip_bytes": len(gz),
    }


def run_rcp08_scenarios(tix_bin, warm_rounds):
    py = sys.executable
    with tempfile.TemporaryDirectory(prefix="rcp11-ops-bench-") as tmp_s:
        tmp = Path(tmp_s).resolve()
        os.chmod(tmp, 0o700)

        py_bump = [
            py, "-B", "-c",
            f"import sys,json; sys.path.insert(0,{str(ROOT / '.github/scripts')!r}); import release; print(json.dumps({{'next':'v'+'.'.join(map(str,release.bump((1,2,3),['feat(cli): add ops'])))}}))",
        ]
        rs_bump = [tix_bin, "ci", "release", "bump", "--version", "1.2.3", "--message", "feat(cli): add ops"]

        py_beads = [
            py, "-B", "-c",
            f"import sys,json; sys.path.insert(0,{str(ROOT / 'integrations/beads-sync')!r}); import sync; print(json.dumps({{'digest':sync.digest(b'tixology:mirror:beads:v1\\0','https://tix.dev.epiphytic.org','tixology','plan-1')}}))",
        ]
        rs_beads = [
            tix_bin, "ci", "bridge", "beads-digest", "--domain", "tixology:mirror:beads:v1",
            "--part", "https://tix.dev.epiphytic.org", "--part", "tixology", "--part", "plan-1",
        ]

        qw_rows = tmp / "qw_rows.json"
        qw_rows.write_text(json.dumps([{
            "id": "task-1", "eligible": True, "next_action": "claim", "blockers": [],
            "lease": None, "resumable": False, "observed_at": 1000,
            "work_revision": 1, "node_version": 1, "downstream_count": 2, "role": "builder",
        }]))
        qw_state_py = tmp / "qw_py.json"
        qw_state_rs = tmp / "qw_rs.json"
        py_qw = [
            py, "-B", "-c",
            f"import sys,json; sys.path.insert(0,{str(ROOT / 'integrations/queue-watcher')!r}); import watcher; s={{}}; r=json.load(open({str(qw_rows)!r})); a=watcher.poll(s,r,{{}},lambda e:'n/a'); open({str(qw_state_py)!r},'w').write(json.dumps(s)); print(json.dumps({{'observations':len(r),'alerts':a}}))",
        ]
        rs_qw = [
            tix_bin, "ci", "bridge", "queue-watcher-poll", "--state", str(qw_state_rs),
            "--scope", "https://tix.example", "--scope", "proj", "--scope", "npub1",
            "--rows", str(qw_rows),
        ]

        pool_dir = tmp / "pool"
        pool_dir.mkdir(mode=0o700)
        py_roster = [
            py, "-B", "-c",
            f"import sys,json; from pathlib import Path; sys.path.insert(0,{str(ROOT / 'integrations/native-pool')!r}); import builder_roster; p=Path({str(pool_dir)!r}); print(json.dumps({{'builder_capacity':len(list(builder_roster.builder_numbers(p)))}}))",
        ]
        rs_roster = [tix_bin, "pool", "roster", "slots", str(pool_dir)]

        slot = pool_dir / "slot-1"
        slot.mkdir(mode=0o700)
        anchors = pool_dir / "scheduler-anchors"
        anchors.mkdir(mode=0o700)
        af = anchors / "slot-1.json"
        af.write_text(json.dumps({"epoch": 0, "owner": "guardian", "digest": "0" * 64}))
        os.chmod(af, 0o600)
        py_guard = [
            py, "-B", "-c",
            f"import sys,json; from pathlib import Path; sys.path.insert(0,{str(ROOT / 'integrations/native-pool')!r}); import scheduler_guard; print(json.dumps({{'guardian_owns':scheduler_guard.guardian_owns(Path({str(slot)!r}))}}))",
        ]
        rs_guard = [tix_bin, "pool", "scheduler-guard", "owns", str(slot)]

        coord_py = tmp / "coord_py"
        coord_rs = tmp / "coord_rs"
        coord_py.mkdir(mode=0o700)
        coord_rs.mkdir(mode=0o700)
        tip = "1" * 40
        py_batch = [
            py, "-B", "-c",
            f"import sys,json; from pathlib import Path; sys.path.insert(0,{str(ROOT / 'deploy/cloudflare')!r}); import ontology_batch; r=ontology_batch.coordinate(Path({str(coord_py)!r}),'status',1000,3600,lambda:{tip!r},lambda a,b:([],False),lambda t:[]); print(json.dumps({{'reason':r['reason']}}))",
        ]
        rs_batch = [tix_bin, "ontology", "batch", "status", "--state-dir", str(coord_rs), "--tip", tip, "--now", "1000"]

        return [
            rcp08_bench.bench_pair("ci release bump", py_bump, rs_bump, lambda a, b: json.loads(a)["next"] == json.loads(b)["next"], warm_rounds),
            rcp08_bench.bench_pair("ci bridge beads-digest", py_beads, rs_beads, lambda a, b: json.loads(a)["digest"] == json.loads(b)["digest"], warm_rounds),
            rcp08_bench.bench_pair("ci bridge queue-watcher-poll", py_qw, rs_qw, lambda a, b: json.loads(a)["observations"] == json.loads(b)["observations"] and json.loads(a)["alerts"] == json.loads(b)["alerts"], warm_rounds),
            rcp08_bench.bench_pair("pool roster slots", py_roster, rs_roster, lambda a, b: json.loads(a)["builder_capacity"] == json.loads(b)["builder_capacity"], warm_rounds),
            rcp08_bench.bench_pair("pool scheduler-guard owns", py_guard, rs_guard, lambda a, b: json.loads(a)["guardian_owns"] == json.loads(b)["guardian_owns"], warm_rounds),
            rcp08_bench.bench_pair("ontology batch status", py_batch, rs_batch, lambda a, b: json.loads(a)["reason"] == json.loads(b)["reason"], warm_rounds),
        ]


def fmt_range(values):
    lo, hi = min(values), max(values)
    return f"{lo:.2f}x" if abs(hi - lo) < 1e-9 else f"{lo:.2f}x to {hi:.2f}x"


def fmt_ms_range(values):
    lo, hi = min(values), max(values)
    return f"{lo:.2f} ms" if abs(hi - lo) < 1e-9 else f"{lo:.2f} to {hi:.2f} ms"


def render_markdown(payload):
    pf = payload["python_footprint"]
    bs = payload["cli_binary"]
    wasm = payload["dashboard_web_wasm"]
    baseline_size = payload.get("baseline_cli_binary")
    baseline_size_cell = (
        f"{baseline_size['raw_bytes']:,} ({baseline_size['commit'][:8]})"
        if baseline_size and baseline_size.get("raw_bytes") is not None
        else "not measured"
    )
    baseline_gzip_cell = (
        f"{baseline_size['gzip_bytes']:,}"
        if baseline_size and baseline_size.get("gzip_bytes") is not None
        else "not measured"
    )
    ops_rows = payload["latency"]["ops"]
    turn_rows = payload["latency"]["turn_hooks"]
    ops_sp50 = [r["speedup_p50"] for r in ops_rows]
    ops_rust_p50 = [r["rust"]["p50_ms"] for r in ops_rows]
    ops_py_p50 = [r["python"]["p50_ms"] for r in ops_rows]
    turn_sp50 = [r["speedup_p50"] for r in turn_rows]
    turn_p50_wins = sum(1 for r in turn_rows if r["speedup_p50"] >= 1.0)
    turn_p95_wins = sum(1 for r in turn_rows if r["speedup_p95"] >= 1.0)
    bs_mib = bs["raw_bytes"] / (1024 * 1024)
    lines = [
        "# RCP-11 Parity, Binary-Size, and Python Retirement Benchmark",
        "",
        f"Commit: `{payload['commit']}`  ",
        f"Host: `{payload['host']}`  ",
        f"Load average (1m / 5m / 15m): `{payload.get('load_average', 'unknown')}`  ",
        f"Build mode: `{payload['build_mode']}`  ",
        f"Generated: `{payload['generated_at']}`  ",
        f"Warm rounds per scenario: `{payload['warm_rounds']}`",
        "",
        "## Python footprint (before vs. after RCP-11)",
        "",
        f"| Metric | Baseline (`{pf['baseline_commit'][:8]}`) | After RCP-11 | Delta | Reduction |",
        "| --- | ---: | ---: | ---: | ---: |",
        f"| Tracked non-QA `.py` files | {pf['baseline_files']} | {pf['remaining_files']} | -{pf['retired_files']} | {pf['file_reduction_pct']:.1f}% |",
        f"| Tracked non-QA `.py` lines | {pf['baseline_lines']:,} | {pf['remaining_lines']:,} | -{pf['retired_lines']:,} | {pf['line_reduction_pct']:.1f}% |",
        "",
        "## Clean release binary and WASM bundle sizes",
        "",
        "| Artifact | Raw (bytes) | Gzip -9 (bytes) | Brotli -q 11 (bytes) |",
        "| --- | ---: | ---: | ---: |",
        f"| Baseline `tix` (pre-RCP-11) | {baseline_size_cell} | {baseline_gzip_cell} | n/a |",
        f"| `{bs['path']}` | {bs['raw_bytes']:,} | {bs['gzip_bytes']:,} | n/a |",
        f"| `auth_bg.wasm` (from `dashboard-web-wasm.json`) | {wasm['auth_raw_bytes']:,} | {wasm['auth_gzip_bytes']:,} | {wasm['auth_brotli_bytes']:,} |",
        f"| `platform_bg.wasm` (from `dashboard-web-wasm.json`) | {wasm['platform_raw_bytes']:,} | {wasm['platform_gzip_bytes']:,} | {wasm['platform_brotli_bytes']:,} |",
        "",
        "## Before/after latency parity (Python vs. Rust `tix`, 12 scenarios)",
        "",
        "| Group | Scenario | Parity | Python p50 (ms) | Python p95 (ms) | Rust p50 (ms) | Rust p95 (ms) | Speedup (p50) | Speedup (p95) |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for group_name, key in (("turn-hooks", "turn_hooks"), ("rcp08-ops", "ops")):
        for r in payload["latency"][key]:
            lines.append(
                f"| `{group_name}` | {r['scenario']} | `{r['parity']}` | "
                f"{r['python']['p50_ms']:.2f} | {r['python']['p95_ms']:.2f} | "
                f"{r['rust']['p50_ms']:.2f} | {r['rust']['p95_ms']:.2f} | "
                f"{r['speedup_p50']:.2f}x | {r['speedup_p95']:.2f}x |"
            )
    baseline_note = (
        f"Baseline pre-RCP-11 release binary size: {baseline_size['raw_bytes']:,} B."
        if baseline_size and baseline_size.get("raw_bytes") is not None
        else "Baseline pre-RCP-11 release binary size: not measured (no pre-RCP-11 release binary artifact recorded in-repo)."
    )
    lines.extend([
        "",
        "## Observations",
        "",
        f"The {len(ops_rows)} `rcp08-ops` scenarios measure {fmt_range(ops_sp50)} p50 speedup on the clean release `tix` binary ({fmt_ms_range(ops_rust_p50)} Rust versus {fmt_ms_range(ops_py_p50)} Python).",
        f"The {len(turn_rows)} `turn-hooks` scenarios measure {fmt_range(turn_sp50)} p50 on the {bs_mib:.1f} MiB release CLI binary (Rust matches or beats Python in {turn_p50_wins}/{len(turn_rows)} scenarios at p50 and {turn_p95_wins}/{len(turn_rows)} at p95; compare earlier [turn-hooks.md](turn-hooks.md) at `0865ca94` prior to linking RCP-06 through RCP-13 crates).",
        baseline_note,
        "",
        "## Reproduce",
        "",
        "```sh",
        "cargo build --release --locked --manifest-path crates/cli/Cargo.toml --bin tix",
        "python3 -B qa/benchmark_rcp11_parity.py --tix-bin crates/cli/target/release/tix --update-published",
        "```",
        "",
    ])
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tix-bin", default=str(ROOT / "crates/cli/target/release/tix"))
    parser.add_argument("--baseline-bin", default=None, help="Optional pre-RCP-11 release tix binary for raw/gzip comparison")
    parser.add_argument("--baseline-commit", default=None, help="Commit SHA associated with --baseline-bin")
    parser.add_argument("--rounds", type=int, default=30)
    parser.add_argument("--update-published", action="store_true")
    parser.add_argument("--allow-dirty", action="store_true")
    args = parser.parse_args()

    dirty = subprocess.check_output(
        ["git", "-C", str(ROOT), "status", "--porcelain"], text=True
    ).strip()
    if dirty and args.update_published and not args.allow_dirty:
        raise SystemExit("refusing to update published benchmarks from a dirty worktree (commit or pass --allow-dirty)")

    tix_path = Path(args.tix_bin).resolve()
    if not tix_path.is_file():
        raise SystemExit(f"missing tix binary: {tix_path}")

    commit = subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip()
    inv = json.loads(INVENTORY_JSON.read_text())
    ret = inv["retired"]
    baseline_commit = ret["pr_base_commit"]
    baseline_files = ret["pr_base_total_files"]
    baseline_lines = ret["pr_base_total_lines"]
    remaining_files = inv["summary"]["total_files"]
    remaining_lines = inv["summary"]["total_lines"]
    retired_files = ret["retired_files"]
    retired_lines = ret["retired_lines"]

    wasm_raw = json.loads(WASM_BENCH_JSON.read_text())
    assets = wasm_raw["assets"]
    wasm_summary = {
        "source_commit": wasm_raw["commit"],
        "auth_raw_bytes": assets["auth_bg.wasm"]["raw"],
        "auth_gzip_bytes": assets["auth_bg.wasm"]["gzip"],
        "auth_brotli_bytes": assets["auth_bg.wasm"]["brotli"],
        "platform_raw_bytes": assets["platform_bg.wasm"]["raw"],
        "platform_gzip_bytes": assets["platform_bg.wasm"]["gzip"],
        "platform_brotli_bytes": assets["platform_bg.wasm"]["brotli"],
        "cold_load_p50_ms": wasm_raw["latency"]["cold_platform_load"]["p50_ms"],
        "cold_load_p95_ms": wasm_raw["latency"]["cold_platform_load"]["p95_ms"],
    }

    turn_report = turn_bench.run_benchmark(str(tix_path), warm_rounds=args.rounds)
    ops_results = run_rcp08_scenarios(str(tix_path), args.rounds)

    generated = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    load_avg = " / ".join(f"{v:.2f}" for v in os.getloadavg()) if hasattr(os, "getloadavg") else "unknown"
    baseline_binary = None
    if args.baseline_bin:
        bp = Path(args.baseline_bin).resolve()
        if not bp.is_file():
            raise SystemExit(f"missing baseline binary: {bp}")
        baseline_binary = measure_binary(bp)
        baseline_binary["commit"] = args.baseline_commit or "unknown"
    payload = {
        "schema_version": 1,
        "commit": commit,
        "dirty": bool(dirty),
        "host": f"{platform.platform()} ({platform.machine()})",
        "load_average": load_avg,
        "build_mode": "release" if "release" in tix_path.parts else "debug",
        "generated_at": generated,
        "warm_rounds": args.rounds,
        "python_footprint": {
            "baseline_commit": baseline_commit,
            "baseline_files": baseline_files,
            "baseline_lines": baseline_lines,
            "retired_files": retired_files,
            "retired_lines": retired_lines,
            "remaining_files": remaining_files,
            "remaining_lines": remaining_lines,
            "file_reduction_pct": round(retired_files * 100.0 / baseline_files, 1),
            "line_reduction_pct": round(retired_lines * 100.0 / baseline_lines, 1),
        },
        "baseline_cli_binary": baseline_binary,
        "cli_binary": measure_binary(tix_path),
        "dashboard_web_wasm": wasm_summary,
        "latency": {
            "turn_hooks": turn_report["results"],
            "ops": ops_results,
        },
    }
    md = render_markdown(payload)
    if args.update_published:
        PUBLISHED_JSON.write_text(json.dumps(payload, indent=2) + "\n")
        PUBLISHED_MD.write_text(md)
    print(md)


if __name__ == "__main__":
    main()
