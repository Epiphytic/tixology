"""Measure CLI trace overhead in a disposable enrolled Git clone and native project.

Run on macOS with a built CLI and native server:
    python3 qa/trace_cost.py /path/to/tix /path/to/tixology-native
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import os
import secrets
import sys
from pathlib import Path
import statistics
import tempfile
import math
import time

from live_agent_turn import SECURITY, command
from run import native


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def measure(tix, server, samples):
    with tempfile.TemporaryDirectory(prefix="tix-trace-cost-") as directory:
        base = Path(directory).resolve()
        repo = base / "repo"
        repo.mkdir()
        with ExitStack() as stack:
            env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "TIXOLOGY_"))}
            env.update(XDG_CONFIG_HOME=str(base / "config"), XDG_STATE_HOME=str(base / "state"),
                       XDG_CACHE_HOME=str(base / "cache"), XDG_DATA_HOME=str(base / "data"),
                       GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, TMPDIR=str(base))
            if sys.platform == "darwin":
                keychain = str(base / "fixture.keychain-db")
                password = secrets.token_hex(24)
                command([SECURITY, "create-keychain", "-p", password, keychain], env=env)
                stack.callback(command, [SECURITY, "delete-keychain", keychain], env=env)
                command([SECURITY, "unlock-keychain", "-p", password, keychain], env=env)
                env["TIXOLOGY_KEYCHAIN"] = keychain
            elif not (sys.platform.startswith("linux") and env.get("TIX_QA_PRIVATE_SESSION") == "1"):
                raise RuntimeError("use qa/secret-service.sh for a private Linux keyring")

            def cli(*args, data=None):
                return command([tix, *args], cwd=repo, env=env, data=data)

            for args in (["init", "-q"], ["-c", "user.name=fixture", "-c",
                         "user.email=fixture@localhost", "commit", "--allow-empty", "-qm", "fixture"]):
                command(["git", *args], cwd=repo, env=env)
            cold = cli("--profile", "trace-cold", "key", "generate")
            epoch = cli("--profile", "trace-epoch", "key", "generate")
            origin = stack.enter_context(native(str(base / "db"), cold_root=cold, executable=server, environment=env))
            cli("--origin", origin, "--profile", "trace-cold", "authority", "epoch", "initial", epoch)
            cli("--origin", origin, "--profile", "trace-epoch", "init", "--global")
            cli("--project", "agent-turn-fixture", "init", "--repo")

            cli("request", "POST", "/nodes", "--json", "-", data=json.dumps({
                "id": "sample", "path": "/task/sample/", "title": "fixture"
            }))

            def call(index):
                start = time.monotonic_ns()
                if index % 2:
                    response = json.loads(cli("status", "sample"))
                    require(response["id"] == "sample", "wrong task")
                else:
                    response = json.loads(cli("credentials", "workspace"))
                    require(response["project"] == "agent-turn-fixture", "wrong project")
                return (time.monotonic_ns() - start) / 1_000_000

            def allocated():
                return sum(p.stat().st_size for p in Path(env["XDG_STATE_HOME"]).rglob("*")
                           if p.is_file() and not p.is_symlink())

            # Measure the disabled path consistently: an existing collection
            # root has a different discovery cost from a never-enabled system.
            cli("trace", "enable")
            cli("trace", "disable")
            measurements = {"off": [], "on": []}
            growth = {"off": 0, "on": 0}
            expected = {}
            # Bracket both traced windows to limit the impact of startup and clock drift.
            for index, mode in enumerate(("off", "on", "on", "off")):
                if index == 1:
                    cli("trace", "enable")
                elif index == 3:
                    cli("trace", "disable")
                call(0)
                call(1)
                run_id = secrets.token_hex(16)
                env["TIXOLOGY_TRACE_RUN_ID"] = run_id
                initial = allocated()
                times = [call(i) for i in range(samples)]
                with ThreadPoolExecutor(max_workers=4) as executor:
                    concurrent = list(executor.map(call, range(4)))
                env.pop("TIXOLOGY_TRACE_RUN_ID")
                growth[mode] += allocated() - initial
                measurements[mode].extend(times)
                expected[run_id] = (mode, sum(times + concurrent))

            # Re-enable only to inspect retained evidence. Invocations in both off
            # windows carry a correlation ID so accidental collection is detectable.
            cli("trace", "enable")
            events = json.loads(cli("trace", "export", "--include-private"))["events"]
            for run_id, (mode, outer_ms) in expected.items():
                calls = [e for e in events if e.get("run_id") == run_id and e["kind"] == "invocation"]
                if mode == "off":
                    require(not calls, "off window generated invocation traces")
                    continue
                require(len(calls) == samples + 4, "missing or duplicate invocation")
                require(len({e["invocation_id"] for e in calls}) == len(calls), "duplicate ID")
                require(all(e["exit_status"] == 0 and e["elapsed_us"] > 0 for e in calls),
                        "invalid invocation outcome or duration")
                local_calls = sum(e["command"] == ["credentials", "workspace"] for e in calls)
                require(local_calls == (samples + 1) // 2 + 2, "local invocation count mismatch")
                require(sum(e["command"] == ["status"] for e in calls) == len(calls) - local_calls,
                        "signed request invocation count mismatch")
                inner_ms = sum(e["elapsed_us"] for e in calls) / 1000
                require(0 < inner_ms <= outer_ms, "inner timing exceeds measured process lifetime")
            require(growth["on"] > 0, "traces produced no growth in the private state directory")
            rows = {}
            for mode, times in measurements.items():
                rows[mode] = dict(sequential=len(times), concurrent=8,
                                  median_ms=round(statistics.median(times), 3),
                                  p95_ms=round(sorted(times)[math.ceil(.95 * len(times)) - 1], 3),
                                  state_growth_bytes=growth[mode])
            rows["median_overhead_ms"] = round(rows["on"]["median_ms"] - rows["off"]["median_ms"], 3)
            return rows

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tix", type=Path)
    parser.add_argument("server", type=Path)
    parser.add_argument("--samples", type=int, default=30)
    args = parser.parse_args()
    if args.samples < 1:
        parser.error("--samples must be positive")
    print(json.dumps(measure(args.tix.resolve(strict=True), args.server.resolve(strict=True),
                             args.samples), indent=2))
