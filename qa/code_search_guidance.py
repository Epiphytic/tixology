"""Check local qualification for an explicitly requested agent-turn search."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess

if __package__:
    from . import code_performance_budgets as perf, code_search_benchmark as bench
else:
    import code_performance_budgets as perf
    import code_search_benchmark as bench


def qualified(b, p, head, binary, host, kind, query):
    if kind == "identifier":
        if not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", query):
            return False
    elif kind != "heading" or not query.strip() or not query.isprintable():
        return False
    if any(r["completed"] is not True or r["commit"] != head or
           r["cli_sha256"] != binary for r in (b, p)):
        return False
    if p["environment"] != host or p["targets_missed"] != [] or p["regressions"] != []:
        return False
    for key, rows in (("warm_ms", p["warm"]), ("hook_ms", p["hooks"]["samples"])):
        if len(rows) != perf.COUNT:
            return False
        value = perf.p95(row["wall_ms"] for row in rows)
        if p["metrics"][key] != value or value > perf.TARGETS[key]:
            return False
    # A published summary has no raw samples. Only use local reports.
    cases = [c for c in b["cases"] if c[0] == kind]
    queries = {q for k, q, *_ in bench.CASES if k == kind}
    if len(queries) < 2 or len(cases) != len(queries) or {c[1] for c in cases} != queries:
        return False
    rows = [x for x in b["samples"] if x["query"] in queries]
    counts = Counter((x["query"], x["tool"]) for x in rows)
    if counts != Counter({(q, t): bench.ROUNDS for q in queries for t in bench.TOOLS}):
        return False
    if any(x["coverage"]["dangling_links"] or x["coverage"]["skipped_malformed"]
           or x["coverage"]["typo_budget_exhausted"] for x in rows if x["tool"] == "tix"):
        return False
    summary = bench.summarize(cases, rows)[kind]
    return summary == b["categories"][kind] and summary["eligible"] is True


def edited(gitdir, binding, path):
    marker = gitdir / "tix-code-index/dirty"
    if not binding.is_file() or marker.is_symlink() or not marker.is_file():
        return False
    info = marker.stat()
    if info.st_size > 65536 or info.st_mtime_ns < binding.stat().st_mtime_ns:
        return False
    lines = marker.read_text().splitlines()
    return bool(lines) and json.loads(lines[-1]) == path


def reserve(gitdir, session):
    # One marker per binding in this worktree, even across process restarts.
    path = gitdir / ("tix-search-refresh-" + hashlib.sha256(session.encode()).hexdigest())
    try:
        path.touch(mode=0o600, exist_ok=False)
    except FileExistsError:
        return False
    return True


def environment(plugin):
    digest = hashlib.sha256()
    for item in sorted(plugin.rglob("*")):
        if item.is_symlink():
            raise ValueError("linked plugin file")
        path = item.relative_to(plugin)
        if item.is_file() and "__pycache__" not in path.parts:
            name = f"integrations/agent-turn/{path}"
            digest.update(name.encode() + b"\0" + hashlib.sha256(item.read_bytes()).digest())
    return dict(cpu=subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"],
                                            text=True).strip(),
                arch=platform.machine(), os=platform.platform(), python=platform.python_version(),
                rustc=perf.repro.RUSTC_SHA256, analyzer=perf.repro.ANALYZER_SHA256,
                plugin=digest.hexdigest())


def check(args):
    if os.getenv("TIX_CODE_INDEX_DIRTY") != "1" or not os.getenv("TIXOLOGY_TURN_BINDING"):
        return False
    binding = Path(os.environ["TIXOLOGY_TURN_BINDING"]).resolve(strict=True)
    gitdir = Path(subprocess.check_output(["git", "rev-parse", "--absolute-git-dir"],
                                          text=True).strip())
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    if not edited(gitdir, binding, args.edit):
        return False
    data = [json.loads(f.read_text()) for f in (args.quality, args.performance)]
    binary = hashlib.sha256(args.cli.read_bytes()).hexdigest()
    if not qualified(*data, head, binary, environment(args.plugin), args.kind, args.query):
        return False
    return not args.reserve_refresh or reserve(gitdir, str(binding))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("quality", "performance", "plugin", "cli"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--edit", required=True)
    parser.add_argument("--reserve-refresh", action="store_true")
    parser.add_argument("kind", choices=["identifier", "heading"])
    parser.add_argument("query")
    try:
        if check(parser.parse_args()):
            print("qualified")
            return 0
    except (OSError, ValueError, LookupError, TypeError, ArithmeticError,
            subprocess.SubprocessError):
        pass
    print("use Semble")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
