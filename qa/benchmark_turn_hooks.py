#!/usr/bin/env python3
"""Reproducible latency benchmarks comparing Python agent-turn hooks vs. Rust `tix turn` CLI."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "integrations/agent-turn/scripts"
PUBLISHED_JSON = ROOT / "docs/benchmarks/turn-hooks.json"
PUBLISHED_MD = ROOT / "docs/benchmarks/turn-hooks.md"


def canonical_json(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def percentile(values, pct):
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return ordered[idx]


def make_brief_snapshot(ticket, generation):
    payload = {
        "format": "execution-brief-v1",
        "project": "tixology",
        "generation": generation,
        "revision": 1,
        "task": {"id": ticket, "document": {"title": "Benchmark fixture"}},
        "progress": {},
        "policy": {
            "ready": True,
            "path_check": "path-policy-v1",
            "requirements": [],
            "conflicts": [],
            "missing_permissions": [],
        },
        "input_revisions": {"pinned": 1},
        "rules": [],
        "references": [],
        "dependencies": [],
        "pending_changes": [],
        "workflow": {},
        "state": None,
        "review": "pending",
        "blockers": None,
        "verification": None,
    }
    sha = hashlib.sha256(canonical_json(payload)).hexdigest()
    return {"task": {"id": ticket}, "revision": 1, "execution_brief": {"payload": payload, "sha256": sha}}


def write_mock_tix(directory, policy_file, status_file, linked_file):
    script = directory / "mock-tix"
    signer = "3" * 64
    script.write_text(
        f"""#!/bin/sh
while [ "$#" -gt 0 ]; do
    case "$1" in
        --origin|--project) shift 2 ;;
        *) break ;;
    esac
done
case "$1:$2" in
    credentials:workspace)
        printf '%s\\n' '{{"origin":"http://127.0.0.1:9","project":"tixology","profile":"dev","public_key":"{signer}"}}'
        ;;
    status:*)
        cat {str(status_file)!r}
        ;;
    request:GET)
        cat {str(linked_file)!r}
        ;;
    request:POST)
        cat >/dev/null
        cat {str(policy_file)!r}
        ;;
    turn-update:*)
        cat >/dev/null
        printf '%s\\n' '{{"ok":true}}'
        ;;
    *)
        printf '%s\\n' '{{"ok":true}}'
        ;;
esac
"""
    )
    script.chmod(0o700)
    return str(script)


def run_once(cmd, stdin_bytes, cwd, env):
    t0 = time.perf_counter()
    proc = subprocess.run(
        cmd,
        input=stdin_bytes,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return elapsed_ms, proc.returncode, proc.stdout.decode("utf-8", errors="replace").strip(), proc.stderr.decode("utf-8", errors="replace").strip()


def summarize(cold_ms, warm_ms):
    return {
        "cold_ms": round(cold_ms, 2),
        "min_ms": round(min(warm_ms), 2),
        "p50_ms": round(statistics.median(warm_ms), 2),
        "mean_ms": round(statistics.mean(warm_ms), 2),
        "p95_ms": round(percentile(warm_ms, 95), 2),
        "max_ms": round(max(warm_ms), 2),
        "samples": len(warm_ms),
    }


def setup_fixture(root, host, allow_policy=True):
    ws = root / f"ws-{host}"
    ws.mkdir(parents=True, mode=0o700)
    (ws / "ok.rs").write_text("pub fn ok() {}\n")
    state = root / f"state-{host}"
    state.mkdir(mode=0o700)

    generation = "1" * 64
    claim = "2" * 64
    signer = "3" * 64
    session = "11111111-2222-3333-4444-555555555555"
    binding_path = state / "binding.json"
    binding = {
        "project": "tixology",
        "ticket": "task-1",
        "claim": claim,
        "origin": "http://127.0.0.1:9",
        "signer": signer,
        "generation": generation,
    }
    binding_path.write_text(json.dumps(binding))
    binding_path.chmod(0o600)

    snapshot = make_brief_snapshot("task-1", generation)
    ctx_path = state / "context.json"
    ctx_bytes = json.dumps(snapshot).encode("utf-8")
    ctx_path.write_bytes(ctx_bytes)
    ctx_path.chmod(0o600)
    ctx_sha = hashlib.sha256(ctx_bytes).hexdigest()

    status_file = state / "status.json"
    status_file.write_text(json.dumps({
        "id": "task-1", "status": "claimed", "claimant": signer, "generation": generation,
    }))
    linked_file = state / "linked.json"
    linked_file.write_text(json.dumps({
        "project": "tixology", "revision": 1, "pending_revision": None,
    }))
    policy_file = state / "policy.json"
    rules = [] if allow_policy else [{
        "id": "r1",
        "revision": 1,
        "requirements": [{"kind": "test", "effect": "require", "test": "unit-check"}],
    }]
    reqs = [] if allow_policy else [{"kind": "test", "effect": "require", "test": "unit-check"}]
    policy_file.write_text(json.dumps({
        "format": "path-policy-v1",
        "project": "tixology",
        "ticket": "task-1",
        "revision": 1,
        "ready": True,
        "unresolved_paths": False,
        "paths": ["ok.rs"],
        "requirements": reqs,
        "rules": rules,
    }))
    mock_tix = write_mock_tix(state, policy_file, status_file, linked_file)

    # Create a real parent-alive receipt matching current process PID and lstart.
    ps_bin = "/bin/ps" if Path("/bin/ps").exists() else "/usr/bin/ps"
    ps_env = {"LC_ALL": "C", "TZ": "UTC", "PATH": "/usr/bin:/bin"}
    ps_out = subprocess.check_output(
        [ps_bin, "-o", "stat=", "-o", "uid=", "-o", "lstart=", "-p", str(os.getpid())],
        env=ps_env, text=True,
    ).split()
    birth = " ".join(ps_out[1:])
    act_path = state / "activation.json"
    act_path.write_text(json.dumps({
        "attempt": "a" * 32,
        "binding": binding,
        "binding_path": str(binding_path),
        "context": str(ctx_path),
        "context_sha256": ctx_sha,
        "revision": 1,
        "workflow": None,
        "host": host,
        "intake_snapshot": ctx_sha,
        "resume": "",
        "workspace": str(ws.resolve()),
        "binary": mock_tix,
        "signer_selectors": {
            "TIXOLOGY_PROFILE": None,
            "TIXOLOGY_IDENTITY_FILE": None,
            "TIXOLOGY_TURN_WORKSPACE": None,
            "TIXOLOGY_TURN_WORKSPACE_PIN": None,
        },
        "selection": ["workspace", "http://127.0.0.1:9", "tixology", "dev", signer],
        "path_policy": True,
        "pid": os.getpid(),
        "process_start": birth,
    }))
    act_path.chmod(0o600)
    pin_path = act_path.with_suffix(".session.json")
    pin_path.write_text(json.dumps({"session": session}))
    pin_path.chmod(0o600)

    # Seed ledger and startup marker so PreToolUse / Stop run deterministically.
    ledger_path = binding_path.with_suffix(".path-policy.json")
    ledger_path.write_text(json.dumps({
        "session": session,
        "base": "b" * 40,
        "tracked": [],
        "announced": [],
        "pending": [],
        "reset": None,
    }))
    ledger_path.chmod(0o600)
    ctx_path.with_suffix(".started").write_text("")
    ctx_path.with_suffix(".started").chmod(0o600)

    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(root),
        "TIXOLOGY_TURN_BINDING": str(binding_path),
        "TIXOLOGY_CLAIM_CONTEXT": str(ctx_path),
        "TIXOLOGY_INTAKE_HOST": host,
        "TIXOLOGY_INTAKE_SNAPSHOT": ctx_sha,
        "TIXOLOGY_TURN_BINARY": mock_tix,
        "TIXOLOGY_HOOK_ACTIVATION": str(act_path),
        "PYTHONPATH": str(SCRIPTS),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    return ws, state, session, env, binding_path, ledger_path


def run_benchmark(tix_bin, warm_rounds=30):
    scenarios = []
    with tempfile.TemporaryDirectory(prefix="tix-turn-bench-") as tmp_str:
        tmp = Path(tmp_str).resolve()

        # 1. SessionStart (claude)
        ws, state, session, env, bp, lp = setup_fixture(tmp / "s1", "claude")
        payload_start = json.dumps({"hook_event_name": "SessionStart", "source": "startup", "session_id": session}).encode()
        py_start = [sys.executable, str(SCRIPTS / "intake-hook.py"), "--assigned-hook"]
        rs_start = [tix_bin, "turn", "hook", "intake", "--assigned-hook", "--harness", "claude"]
        scenarios.append(("SessionStart (claude)", ws, env, payload_start, py_start, rs_start, None))

        # 2. PreToolUse allow (claude)
        ws2, _, session2, env2, _, _ = setup_fixture(tmp / "s2", "claude", allow_policy=True)
        payload_allow = json.dumps({
            "hook_event_name": "PreToolUse", "session_id": session2,
            "tool_name": "Read", "tool_input": {"file_path": "ok.rs"}, "tool_use_id": "tu-1",
        }).encode()
        py_pp = [sys.executable, str(SCRIPTS / "path_policy_hook.py")]
        rs_pp_claude = [tix_bin, "turn", "hook", "path-policy", "--harness", "claude"]
        scenarios.append(("PreToolUse allow (claude)", ws2, env2, payload_allow, py_pp, rs_pp_claude, None))

        # 3. PreToolUse deny obligation (claude)
        ws3, _, session3, env3, _, lp3 = setup_fixture(tmp / "s3", "claude", allow_policy=False)
        payload_deny = json.dumps({
            "hook_event_name": "PreToolUse", "session_id": session3,
            "tool_name": "Edit", "tool_input": {"file_path": "ok.rs"}, "tool_use_id": "tu-2",
        }).encode()

        def reset_ledger_3(path=lp3, s=session3):
            path.write_text(json.dumps({"session": s, "base": "b" * 40, "tracked": [], "announced": [], "pending": [], "reset": None}))

        scenarios.append(("PreToolUse deny obligation (claude)", ws3, env3, payload_deny, py_pp, rs_pp_claude, reset_ledger_3))

        # 4. PreToolUse allow (codex)
        ws4, _, session4, env4, _, _ = setup_fixture(tmp / "s4", "codex", allow_policy=True)
        payload_codex = json.dumps({
            "hook_event_name": "PreToolUse", "session_id": session4,
            "tool_name": "Read", "tool_input": {"file_path": "ok.rs"}, "tool_use_id": "tu-3",
        }).encode()
        rs_pp_codex = [tix_bin, "turn", "hook", "path-policy", "--harness", "codex"]
        scenarios.append(("PreToolUse allow (codex)", ws4, env4, payload_codex, py_pp, rs_pp_codex, None))

        # 5. PreToolUse allow (agy)
        ws5, _, session5, env5, _, _ = setup_fixture(tmp / "s5", "agy", allow_policy=True)
        payload_agy = json.dumps({
            "hookEventName": "PreToolUse", "conversationId": session5,
            "toolCall": {"name": "read_file", "args": {"Path": "ok.rs"}, "id": "tu-4"},
        }).encode()
        rs_pp_agy = [tix_bin, "turn", "hook", "path-policy", "--harness", "agy"]
        scenarios.append(("PreToolUse allow (agy)", ws5, env5, payload_agy, py_pp, rs_pp_agy, None))

        # 6. Stop (claude)
        ws6, _, session6, env6, bp6, _ = setup_fixture(tmp / "s6", "claude", allow_policy=True)
        payload_stop = json.dumps({
            "hook_event_name": "Stop", "session_id": session6, "prompt_id": "p-1",
        }).encode()
        py_stop = [sys.executable, str(SCRIPTS / "turn-update.py"), "stop", "--assigned-hook"]
        rs_stop = [tix_bin, "turn", "update", "stop", "--assigned-hook", "--harness", "claude"]

        def reset_outbox_6(path=bp6):
            db = Path(str(path) + ".sqlite3")
            if db.exists():
                db.unlink()

        scenarios.append(("Stop (claude)", ws6, env6, payload_stop, py_stop, rs_stop, reset_outbox_6))

        results = []
        for name, ws, env, payload, py_cmd, rs_cmd, reset_fn in scenarios:
            if reset_fn:
                reset_fn()
            py_cold, py_rc, py_out, py_err = run_once(py_cmd, payload, ws, env)
            if reset_fn:
                reset_fn()
            rs_cold, rs_rc, rs_out, rs_err = run_once(rs_cmd, payload, ws, env)
            if py_rc != rs_rc:
                raise RuntimeError(f"Exit code mismatch on {name}: py={py_rc} ({py_err}) vs rs={rs_rc} ({rs_err})")
            if name.startswith("PreToolUse deny"):
                py_j, rs_j = json.loads(py_out), json.loads(rs_out)
                assert py_j["hookSpecificOutput"]["permissionDecision"] == rs_j["hookSpecificOutput"]["permissionDecision"] == "deny"
            else:
                assert json.loads(py_out) == json.loads(rs_out), f"Output mismatch on {name}: py={py_out} rs={rs_out}"

            py_warm = []
            rs_warm = []
            for _ in range(warm_rounds):
                if reset_fn:
                    reset_fn()
                ms, rc, _, _ = run_once(py_cmd, payload, ws, env)
                assert rc == py_rc
                py_warm.append(ms)
                if reset_fn:
                    reset_fn()
                ms, rc, _, _ = run_once(rs_cmd, payload, ws, env)
                assert rc == rs_rc
                rs_warm.append(ms)

            py_stats = summarize(py_cold, py_warm)
            rs_stats = summarize(rs_cold, rs_warm)
            speedup_p50 = round(py_stats["p50_ms"] / rs_stats["p50_ms"], 2) if rs_stats["p50_ms"] > 0 else 0.0
            speedup_p95 = round(py_stats["p95_ms"] / rs_stats["p95_ms"], 2) if rs_stats["p95_ms"] > 0 else 0.0
            results.append({
                "scenario": name,
                "parity": "ok",
                "exit_code": rs_rc,
                "python": py_stats,
                "rust": rs_stats,
                "speedup_p50": speedup_p50,
                "speedup_p95": speedup_p95,
            })
            print(
                f"{name:36s} | py p50={py_stats['p50_ms']:6.2f}ms p95={py_stats['p95_ms']:6.2f}ms "
                f"| rs p50={rs_stats['p50_ms']:6.2f}ms p95={rs_stats['p95_ms']:6.2f}ms "
                f"| speedup p50={speedup_p50:.2f}x"
            )

    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    dirty = bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True).strip())
    build_mode = "release" if "release" in Path(tix_bin).parts else "debug"
    return {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "commit": commit,
        "dirty": dirty,
        "build_mode": build_mode,
        "tix_binary": tix_bin,
        "python_executable": sys.executable,
        "warm_rounds": warm_rounds,
        "results": results,
    }


def render_markdown(report):
    dirty_note = " (dirty working tree)" if report.get("dirty") else ""
    lines = [
        "# Agent-turn hook latency benchmark (Python vs. Rust `tix turn`)",
        "",
        f"Commit: `{report['commit']}`{dirty_note}  ",
        f"Build mode: `{report.get('build_mode', 'unknown')}`  ",
        f"Generated: `{report['generated_at']}`  ",
        f"Warm rounds per scenario: `{report['warm_rounds']}`",
        "",
        "| Scenario | Parity | Python p50 (ms) | Python p95 (ms) | Rust p50 (ms) | Rust p95 (ms) | Speedup (p50) | Speedup (p95) |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in report["results"]:
        lines.append(
            f"| {r['scenario']} | `{r['parity']}` | {r['python']['p50_ms']:.2f} | {r['python']['p95_ms']:.2f} "
            f"| {r['rust']['p50_ms']:.2f} | {r['rust']['p95_ms']:.2f} | {r['speedup_p50']:.2f}x | {r['speedup_p95']:.2f}x |"
        )
    lines.extend([
        "",
        "Reproduce with:",
        "",
        "```sh",
        "cargo build --release --locked --manifest-path crates/cli/Cargo.toml --bin tix",
        "python3 -B qa/benchmark_turn_hooks.py --update-published",
        "```",
        "",
    ])
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tix-bin", type=Path)
    parser.add_argument("--warm-rounds", type=int, default=30)
    parser.add_argument("--update-published", action="store_true")
    args = parser.parse_args()

    tix_bin = args.tix_bin
    if tix_bin is None:
        target_root = Path(os.environ.get("CARGO_TARGET_DIR") or (ROOT / "crates/cli/target"))
        release_bin = target_root / "release/tix"
        if not release_bin.is_file():
            subprocess.run(
                ["cargo", "build", "--release", "--locked", "--manifest-path", "crates/cli/Cargo.toml", "--bin", "tix"],
                cwd=ROOT, check=True,
            )
        tix_bin = release_bin

    report = run_benchmark(str(tix_bin.resolve()), warm_rounds=args.warm_rounds)
    if args.update_published:
        PUBLISHED_JSON.parent.mkdir(parents=True, exist_ok=True)
        PUBLISHED_JSON.write_text(json.dumps(report, indent=2) + "\n")
        PUBLISHED_MD.write_text(render_markdown(report))
        print(f"Wrote {PUBLISHED_JSON} and {PUBLISHED_MD}")


if __name__ == "__main__":
    main()
