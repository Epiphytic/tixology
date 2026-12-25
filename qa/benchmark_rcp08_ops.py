#!/usr/bin/env python3
"""Reproducible latency benchmarks comparing Python automation vs. Rust `tix` (RCP-08)."""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
PUBLISHED_JSON = ROOT / "docs/benchmarks/rcp08-ops.json"
PUBLISHED_MD = ROOT / "docs/benchmarks/rcp08-ops.md"


def percentile(values, pct):
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return ordered[idx]


def run_once(cmd):
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if proc.returncode != 0:
        raise RuntimeError(f"benchmark command failed ({proc.returncode}): {cmd}\n{proc.stderr.decode(errors='replace')}")
    return elapsed_ms, proc.stdout.decode("utf-8", errors="replace").strip()


def bench_pair(name, py_cmd, rs_cmd, check_parity, rounds):
    py_cold, py_out = run_once(py_cmd)
    rs_cold, rs_out = run_once(rs_cmd)
    parity = check_parity(py_out, rs_out)
    if not parity:
        raise AssertionError(f"parity mismatch in {name}:\n  py={py_out[:200]}\n  rs={rs_out[:200]}")
    py_warm = [run_once(py_cmd)[0] for _ in range(rounds)]
    rs_warm = [run_once(rs_cmd)[0] for _ in range(rounds)]
    py_p50 = statistics.median(py_warm)
    py_p95 = percentile(py_warm, 95)
    rs_p50 = statistics.median(rs_warm)
    rs_p95 = percentile(rs_warm, 95)
    return {
        "scenario": name,
        "parity": "ok",
        "python": {"cold_ms": round(py_cold, 2), "p50_ms": round(py_p50, 2), "p95_ms": round(py_p95, 2)},
        "rust": {"cold_ms": round(rs_cold, 2), "p50_ms": round(rs_p50, 2), "p95_ms": round(rs_p95, 2)},
        "speedup_p50": round(py_p50 / rs_p50, 2) if rs_p50 > 0 else 0.0,
        "speedup_p95": round(py_p95 / rs_p95, 2) if rs_p95 > 0 else 0.0,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tix-bin", default=str(ROOT / "crates/cli/target/release/tix"))
    parser.add_argument("--rounds", type=int, default=30)
    parser.add_argument("--update-published", action="store_true")
    parser.add_argument("--allow-dirty", action="store_true")
    args = parser.parse_args()

    dirty = subprocess.check_output(
        ["git", "-C", str(ROOT), "status", "--porcelain"], text=True
    ).strip()
    if dirty and not args.allow_dirty:
        raise SystemExit("refusing to benchmark a dirty worktree (commit changes or pass --allow-dirty)")

    tix = str(Path(args.tix_bin).resolve())
    py = sys.executable
    commit = subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip()

    with tempfile.TemporaryDirectory(prefix="rcp08-bench-") as tmp_s:
        tmp = Path(tmp_s).resolve()
        os.chmod(tmp, 0o700)

        # Fixture 1: release bump
        py_bump = [
            py, "-B", "-c",
            f"import sys,json; sys.path.insert(0,{str(ROOT / '.github/scripts')!r}); import release; print(json.dumps({{'next':'v'+'.'.join(map(str,release.bump((1,2,3),['feat(cli): add ops'])))}}))",
        ]
        rs_bump = [tix, "ci", "release", "bump", "--version", "1.2.3", "--message", "feat(cli): add ops"]

        # Fixture 2: beads digest
        py_beads = [
            py, "-B", "-c",
            f"import sys,json; sys.path.insert(0,{str(ROOT / 'integrations/beads-sync')!r}); import sync; print(json.dumps({{'digest':sync.digest(b'tixology:mirror:beads:v1\\0','https://tix.dev.epiphytic.org','tixology','plan-1')}}))",
        ]
        rs_beads = [
            tix, "ci", "bridge", "beads-digest", "--domain", "tixology:mirror:beads:v1",
            "--part", "https://tix.dev.epiphytic.org", "--part", "tixology", "--part", "plan-1",
        ]

        # Fixture 3: queue-watcher single poll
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
            tix, "ci", "bridge", "queue-watcher-poll", "--state", str(qw_state_rs),
            "--scope", "https://tix.example", "--scope", "proj", "--scope", "npub1",
            "--rows", str(qw_rows),
        ]

        # Fixture 4: pool roster slots
        pool_dir = tmp / "pool"
        pool_dir.mkdir(mode=0o700)
        py_roster = [
            py, "-B", "-c",
            f"import sys,json; from pathlib import Path; sys.path.insert(0,{str(ROOT / 'integrations/native-pool')!r}); import builder_roster; p=Path({str(pool_dir)!r}); print(json.dumps({{'builder_capacity':len(list(builder_roster.builder_numbers(p)))}}))",
        ]
        rs_roster = [tix, "pool", "roster", "slots", str(pool_dir)]

        # Fixture 5: pool scheduler-guard owns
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
        rs_guard = [tix, "pool", "scheduler-guard", "owns", str(slot)]

        # Fixture 6: ontology batch status (separate dirs so Python umask lock doesn't affect Rust 0600 check)
        coord_py = tmp / "coord_py"
        coord_rs = tmp / "coord_rs"
        coord_py.mkdir(mode=0o700)
        coord_rs.mkdir(mode=0o700)
        tip = "1" * 40
        py_batch = [
            py, "-B", "-c",
            f"import sys,json; from pathlib import Path; sys.path.insert(0,{str(ROOT / 'deploy/cloudflare')!r}); import ontology_batch; r=ontology_batch.coordinate(Path({str(coord_py)!r}),'status',1000,3600,lambda:{tip!r},lambda a,b:([],False),lambda t:[]); print(json.dumps({{'reason':r['reason']}}))",
        ]
        rs_batch = [tix, "ontology", "batch", "status", "--state-dir", str(coord_rs), "--tip", tip, "--now", "1000"]

        results = [
            bench_pair("ci release bump", py_bump, rs_bump, lambda a, b: json.loads(a)["next"] == json.loads(b)["next"], args.rounds),
            bench_pair("ci bridge beads-digest", py_beads, rs_beads, lambda a, b: json.loads(a)["digest"] == json.loads(b)["digest"], args.rounds),
            bench_pair("ci bridge queue-watcher-poll", py_qw, rs_qw, lambda a, b: json.loads(a)["observations"] == json.loads(b)["observations"] and json.loads(a)["alerts"] == json.loads(b)["alerts"], args.rounds),
            bench_pair("pool roster slots", py_roster, rs_roster, lambda a, b: json.loads(a)["builder_capacity"] == json.loads(b)["builder_capacity"], args.rounds),
            bench_pair("pool scheduler-guard owns", py_guard, rs_guard, lambda a, b: json.loads(a)["guardian_owns"] == json.loads(b)["guardian_owns"], args.rounds),
            bench_pair("ontology batch status", py_batch, rs_batch, lambda a, b: json.loads(a)["reason"] == json.loads(b)["reason"], args.rounds),
        ]

    generated = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload = {
        "schema_version": 1,
        "commit": commit,
        "build_mode": "release",
        "generated_at": generated,
        "warm_rounds": args.rounds,
        "results": results,
    }
    md_lines = [
        "# RCP-08 operations latency benchmark (Python vs. Rust `tix`)",
        "",
        f"Commit: `{commit}`  ",
        "Build mode: `release`  ",
        f"Generated: `{generated}`  ",
        f"Warm rounds per scenario: `{args.rounds}`",
        "",
        "| Scenario | Parity | Python p50 (ms) | Python p95 (ms) | Rust p50 (ms) | Rust p95 (ms) | Speedup (p50) | Speedup (p95) |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in results:
        md_lines.append(
            f"| {r['scenario']} | `{r['parity']}` | {r['python']['p50_ms']:.2f} | {r['python']['p95_ms']:.2f} | "
            f"{r['rust']['p50_ms']:.2f} | {r['rust']['p95_ms']:.2f} | {r['speedup_p50']:.2f}x | {r['speedup_p95']:.2f}x |"
        )
    md_lines.extend([
        "",
        "Reproduce with:",
        "",
        "```sh",
        "cargo build --release --locked --manifest-path crates/cli/Cargo.toml --bin tix",
        "python3 -B qa/benchmark_rcp08_ops.py --update-published",
        "```",
        "",
    ])
    md = "\n".join(md_lines)
    if args.update_published:
        PUBLISHED_JSON.write_text(json.dumps(payload, indent=2) + "\n")
        PUBLISHED_MD.write_text(md)
    print(md)


if __name__ == "__main__":
    main()
