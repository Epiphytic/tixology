"""Measure in one disposable checkout. Add --baseline FILE to compare.

Exit 1 aborts. Complete reports use bit 2 for target misses and bit 4
for regressions. Redirect stdout to save evidence outside the checkout.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import resource
import shutil
import signal
import subprocess
import sys
import threading
import time

if __package__:
    from . import code_reproducibility as repro, disposable_checkout
else:
    import code_reproducibility as repro
    import disposable_checkout

TARGETS = {"warm_ms": 250, "hook_ms": 100}
MISSING = "zxqvnomatch985746"
QUERIES = ["check_settings", "Project ontology", "stat_source", "main", MISSING]
COUNT = 40
EDIT = "qa/test_code_performance_budgets.py"
ADDED = "fixture_changed_for_measurement"
WORKLOAD = dict(queries=QUERIES, count=COUNT, limit=5, edit=EDIT, added=ADDED,
                hook="installed PostToolUse, offline stubbed tix comments",
                percentile="nearest rank", timings="inclusive child startup",
                storage="sampled lower bound, disposable tree and TMPDIR, file bytes")


def require(test, message):
    if not test:
        raise ValueError(message)


def valid(x):
    return type(x) in (int, float) and math.isfinite(x) and x >= 0


def p95(values):
    items = list(values)
    require(items and all(map(valid, items)), "invalid sample")
    return sorted(items)[math.ceil(.95 * len(items)) - 1]


def ceiling(key, value):
    if key in TARGETS:
        return max(value * 1.5, value + 10)
    return max(value * 1.1, value + (1048576 if key.endswith("_bytes") else 1000))


def baseline(report):
    return {**{key: report[key] for key in ("commit", "environment", "workload")},
            "ceilings": {k: ceiling(k, v) for k, v in report["metrics"].items()}}


def evaluate(report, fixture):
    metrics = report["metrics"]
    require(all(map(valid, metrics.values())), "invalid metrics")
    missed = [k for k in TARGETS if metrics[k] > TARGETS[k]]
    failed = []
    if fixture is not None:
        for key in ("environment", "workload"):
            require(report[key] == fixture[key], f"incompatible {key}")
        limits = fixture["ceilings"]
        require(metrics.keys() == limits.keys() and all(map(valid, limits.values())),
                "invalid ceilings")
        failed = [k for k, value in metrics.items() if value > limits[k]]
    report.update(targets_missed=missed, regressions=failed, targets=TARGETS,
                  proposed_baseline=baseline(report), compared_to=fixture)
    return 2 * bool(missed) + 4 * bool(failed)


def guard(root, tmp, commit):
    require(root.name == "source" and root.parent.name.startswith("tix-disposable-checkout-")
            and tmp == root.parent / "tmp" and tmp.is_dir()
            and (root / ".git").is_dir(), "requires disposable checkout")
    for args, value in [(["rev-parse", "HEAD"], commit), (["remote"], ""),
                        (["status", "--porcelain"], "")]:
        require(repro.execute(["git", *args], root) == value, "checkout mismatch")


def storage(root):
    logical = allocated = 0
    pending = [root]
    while pending:
        try:
            with os.scandir(pending.pop()) as entries:
                for entry in entries:
                    if entry.is_dir(follow_symlinks=False):
                        pending.append(entry.path)
                    elif entry.is_file(follow_symlinks=False):
                        try:
                            info = entry.stat(follow_symlinks=False)
                        except FileNotFoundError:
                            continue
                        logical += info.st_size
                        allocated += info.st_blocks * 512
        except FileNotFoundError:
            continue  # Temporary shards can disappear while the sampler walks.
    return logical, allocated


def peak(root, stop):
    logical = allocated = count = 0
    while True:
        a, b = storage(root)
        logical, allocated = max(logical, a), max(allocated, b)
        count += 1
        if stop.wait(.15):
            return logical, allocated, count


def cpu():
    used = resource.getrusage(resource.RUSAGE_CHILDREN)
    return used.ru_utime + used.ru_stime


def timed(argv, env, data="", timeout=20):
    before = cpu()
    start = time.perf_counter_ns()
    # Keep descendants in the disposable worker group. A timeout aborts
    # the worker and Commands.run kills the group before checkout cleanup.
    proc = subprocess.run(argv, env=env, input=data, capture_output=True, text=True,
                          check=True, timeout=timeout)
    return proc.stdout.strip(), {"wall_ms": (time.perf_counter_ns()-start)/1e6,
                                 "cpu_ms": (cpu()-before)*1000}


def search(command, query, env, warm=False):
    out, sample = timed([*command, query, "--limit", "5", "--json", "--strict-manifest"], env)
    reply = json.loads(out)
    require(reply["status"] == "current", "search is not current")
    hits = reply["results"]
    require(isinstance(hits, list) and bool(hits) == (query != MISSING), f"bad hits for {query}")
    if query == ADDED:
        require(hits[0]["name"] == ADDED and hits[0]["path"] == EDIT, "missing edited symbol")
    cov = reply["coverage"]
    parsed = cov["reparsed_modules"]
    require(cov["cache_persisted"] is True and type(parsed) is int and
            (parsed == 0 if warm else parsed > 0), "unexpected cache state")
    return dict(sample, query=query, reparsed=parsed, hits=len(hits),
                ambiguous=any(h["ambiguous"] for h in hits))


def install(tmp):
    home = tmp / "plugin-home"
    config = home / "codex"
    config.mkdir(mode=0o700, parents=True)
    env = dict(PATH=os.environ["PATH"], HOME=str(home), CODEX_HOME=str(config),
               TMPDIR=str(tmp), GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    codex = shutil.which("codex")
    require(codex, "Codex CLI required")
    timed([codex, "plugin", "marketplace", "add", str(Path.cwd())], env, timeout=60)
    out, _ = timed([codex, "plugin", "add", "agent-turn@tixology", "--json"], env, timeout=60)
    path = Path(json.loads(out)["installedPath"]).resolve(strict=True)
    require(path.is_relative_to(config), "installation outside disposable home")
    source = Path("integrations/agent-turn")
    timed(["diff", "-qr", "-x", "__pycache__", source, path], env)
    digest = hashlib.sha256()
    for item in sorted(source.rglob("*")):
        if item.is_file():
            digest.update(str(item).encode() + b"\0" + hashlib.sha256(item.read_bytes()).digest())
    return path, digest.hexdigest(), json.loads((path / "plugin.json").read_text())["version"]


def hooks(root, tmp, plugin):
    home = tmp / "binding"
    home.mkdir(mode=0o700)
    binding, identity, stub = (home / name for name in ("turn", "identity", "stub"))
    binding.write_text(json.dumps(dict(project="fixture", ticket="perf", claim="offline")))
    identity.write_text(json.dumps(dict(profile="offline", public_key="a"*64)))
    stub.write_text("""#!/bin/sh
test "$1" = comments || exit 1
echo invoked >> "$HOME/calls"
echo '{"cursor":0,"updates":[]}'
""")
    stub.chmod(0o700)
    env = dict(PATH=os.environ["PATH"], HOME=str(home), TMPDIR=str(tmp),
               TIXOLOGY_TURN_BINARY=str(stub), TIXOLOGY_TURN_BINDING=str(binding),
               TIXOLOGY_IDENTITY_FILE=str(identity), TIX_CODE_INDEX_DIRTY="1",
               GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", PYTHONDONTWRITEBYTECODE="1")
    scripts = plugin / "scripts"
    payload = dict(hook_event_name="PostToolUse", cwd=str(root), tool_name="Edit",
                   tool_input={"file_path": EDIT}, tool_response={"filePath": EDIT})
    marker = root / ".git/tix-code-index/dirty"
    calls = home / "calls"
    samples = []
    source = root / EDIT
    require(source.is_file() and not source.is_symlink(), "unsafe source")
    for i in range(COUNT):
        with source.open("a") as f:
            f.write(f"\ndef {ADDED}(): pass\n" if not i else "\n")
        out, timing = timed([sys.executable, scripts / "turn-update.py", "comments"],
                            env, json.dumps(payload), timeout=8)
        require(json.loads(out) == {} and marker.read_text().splitlines() ==
                [json.dumps(EDIT)]*(i+1), "missing edit receipt")
        samples.append(timing)
    polls = len(calls.read_text().splitlines())
    require(0 < polls <= COUNT, "comments stub was not invoked")
    # Isolate the advisory recorder from process startup and SQLite.
    sys.path.insert(0, str(scripts))
    import code_index_dirty
    from unittest.mock import patch
    direct = []
    with patch.dict(os.environ, env, clear=True):
        for _ in range(COUNT):
            start = time.perf_counter_ns()
            code_index_dirty.record(payload)
            direct.append((time.perf_counter_ns()-start)/1e6)
    require(len(marker.read_text().splitlines()) == COUNT*2, "recorder dropped a sample")
    return dict(samples=samples, comments_polls=polls, throttled=COUNT-polls,
                recorder_in_process_p95_ms=p95(direct))


def queries(report, command, env):
    report["cold"] = search(command, QUERIES[0], env)
    samples = report["warm"] = []
    for i in range(COUNT):
        samples.append(search(command, QUERIES[i % len(QUERIES)], env, warm=True))
    require(any(s["ambiguous"] for s in samples), "missing ambiguous search")


def check_fixture(fixture, environment):
    require(isinstance(fixture, dict) and fixture.get("workload") == WORKLOAD
            and fixture.get("environment") == environment and fixture.get("ceilings")
            and len(fixture.get("commit", "")) in (40, 64), "incompatible baseline")


def reuse(cold, incremental):
    count = cold["reparsed"] - incremental["reparsed"]
    require(count > 0, "no reuse after edit")
    return count


def generate(argv, env):
    print("Refreshing the code graph", file=sys.stderr, flush=True)
    digest, sample = timed(argv, env, timeout=600)
    data = repro.snapshot(repro.OUTPUT, digest)
    return dict(sample, root=digest, bytes=data["bytes"], files=len(data["files"]))


def measure(args, report):
    root, tmp = Path.cwd().resolve(), Path(os.environ["TMPDIR"]).resolve()
    guard(root, tmp, args.commit)
    cli = repro.pin_cli(args.cli, args.cli_sha256)
    _, analyzer, env = repro.pin_toolchain(args.rustc, args.rust_analyzer, root)
    plugin, digest, version = install(tmp)
    host = dict(cpu=repro.execute(["sysctl", "-n", "machdep.cpu.brand_string"], root),
                arch=platform.machine(), os=platform.platform(), python=platform.python_version(),
                rustc=repro.RUSTC_SHA256, analyzer=repro.ANALYZER_SHA256, plugin=digest)
    fixture = None
    if args.baseline:
        fixture = json.loads(args.baseline.read_text())
        check_fixture(fixture, host)
    tracked = [root / os.fsdecode(p) for p in repro.git_bytes(root, "ls-files", "-z").split(b"\0") if p]
    tracked_graph = sum(v[1] for v in repro.corpus_members(root, args.commit).values())
    report.update(commit=args.commit, cli_sha256=args.cli_sha256, environment=host,
                  versions=dict(cli=repro.execute([cli, "--version"], root), plugin=version,
                                git=repro.execute(["git", "--version"], root),
                                rustc=repro.RUSTC, analyzer=repro.ANALYZER),
                  workload=WORKLOAD, tracked_files=len(tracked), tracked_graph_bytes=tracked_graph,
                  tracked_bytes=sum(p.lstat().st_size for p in tracked))
    refresh = [cli, "code", "index", "refresh", "--rust-analyzer", analyzer]
    command = [cli, "code", "search"]
    require(not (root / ".git/tix-code-search-v2.cache").exists(), "existing search cache")
    before = storage(root.parent)
    stop = threading.Event()
    with ThreadPoolExecutor(1) as pool:
        future = pool.submit(peak, root.parent, stop)
        try:
            report["initial"] = generate(refresh, env)
        finally:
            stop.set()
        first = future.result()
        print("Measuring search and installed hook", file=sys.stderr, flush=True)
        queries(report, command, env)
        report["hooks"] = hooks(root, tmp, plugin)
        stop.clear()
        future = pool.submit(peak, root.parent, stop)
        try:
            report["edited"] = generate(refresh, env)
        finally:
            stop.set()
        second = future.result()
    require(report["initial"]["root"] != report["edited"]["root"], "edit had no effect")
    report["after_edit"] = search(command, ADDED, env)
    report["unchanged_modules"] = reuse(report["cold"], report["after_edit"])
    repro.pin_cli(cli, args.cli_sha256)
    report["storage_samples"] = first[2] + second[2]
    report["starting_bytes"] = dict(logical=before[0], allocated=before[1])
    report["metrics"] = dict(warm_ms=p95(s["wall_ms"] for s in report["warm"]),
                             hook_ms=p95(s["wall_ms"] for s in report["hooks"]["samples"]),
                             cold_ms=report["cold"]["wall_ms"], edited_ms=report["after_edit"]["wall_ms"],
                             generation_ms=report["initial"]["wall_ms"],
                             refresh_ms=report["edited"]["wall_ms"],
                             graph_bytes=report["initial"]["bytes"],
                             peak_bytes=max(first[0], second[0]),
                             allocated_peak_bytes=max(first[1], second[1]))
    return evaluate(report, fixture)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--cli", required=True, type=Path)
    parser.add_argument("--cli-sha256", required=True)
    parser.add_argument("--rustc", required=True, type=Path)
    parser.add_argument("--rust-analyzer", required=True, type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    report = {}
    try:
        if not args.worker:
            commands = disposable_checkout.Commands()
            for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
                signal.signal(sig, commands.on_signal)
            return disposable_checkout.verify(commands, args.commit, [
                sys.executable, "-B", "qa/code_performance_budgets.py", "--worker", *sys.argv[1:]])
        started = time.perf_counter()
        code = measure(args, report)
        report.update(elapsed_seconds=time.perf_counter()-started, completed=True)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError,
            repro.VerificationError, disposable_checkout.Interrupted) as error:
        message = str(error)
        if isinstance(error, subprocess.CalledProcessError):
            message += str(error.stderr or "")[:1000]
        report.update(completed=False, error=message)
        code = 1
    print(json.dumps(report, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
