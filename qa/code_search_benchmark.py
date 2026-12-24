"""Compare cold setup and warm top-five results on a pinned, disposable checkout.

Use the performance harness toolchain arguments plus --semble /absolute/path/to/semble.
Set HF_HOME to a populated local model cache. Redirect stdout to an external JSON
report. Successful measurement does not imply all categories qualify.
"""
import argparse
import importlib.metadata
import json
import os
from pathlib import Path
import re
import signal
import statistics
import subprocess
import sys

if __package__:
    from .code_performance_budgets import disposable_checkout, generate, guard, p95, repro, require, timed
else:
    from code_performance_budgets import disposable_checkout, generate, guard, p95, repro, require, timed


GUIDE = "docs/ontology/README.md"
RUST = "crates/cli/src/code_graph/search.rs"
QA = "qa/code_reproducibility.py"
CASES = [
    ("identifier", "stat_source", RUST, "fn stat_source("),
    ("identifier", "check_settings", QA, "def check_settings("),
    ("typo", "check setings", QA, "def check_settings("),
    ("typo", "stat soruce", RUST, "fn stat_source("),
    ("concept", "delegated authority", GUIDE, "## Query decisions"),
    ("heading", "Project ontology", GUIDE, "# Project ontology"),
    ("heading", "Context exports", GUIDE, "## Context exports"),
]
CAP = "urn:tixology:repo:repositoryOntologyModules"
CAP_QUERY = "repository ontology modules"
MAPPED = [
    ("qa/support/repository_ontology.rs", "implementation"),
    ("qa/test_ontology_merge_preview.py", "test"),
    ("integrations/agent-turn/README.md", "documentation"),
]
TOOLS = ("tix", "semble")
ROUNDS = 4
WARM_TARGET = 250


def marker(path, text):
    matches = [i for i, line in enumerate(path.read_text().splitlines(), 1)
               if line.startswith(text)]
    require(len(matches) == 1, f"expected one marker {text!r} in {path}")
    return matches[0]


def position(path, start):
    raw = path.read_bytes()
    require(0 <= start < len(raw), "symbol outside source")
    return 1 + raw[:start].decode("utf8").count("\n")


def offset(rows, symbol):
    # Pinned generator emits compact Turtle or full-IRI triples for split modules.
    prefix = f"<{repro.CODE}/symbol/{symbol}> "
    predicate = rf'(?:code:startByte|<{re.escape(repro.CODE)}/startByte>) "?([0-9]+)'
    starts = [int(match[1]) for line in rows if line.startswith(prefix)
              if (match := re.search(predicate, line))]
    require(len(starts) == 1, f"expected one start for {symbol}")
    return starts[0]


def cases():
    fixed = [(kind, q, [(path, marker(Path(path), text))])
             for kind, q, path, text in CASES]
    mappings = json.loads(Path("docs/ontology/code-links.json").read_bytes())["mappings"]
    expected = []
    for path, role in MAPPED:
        targets = [m["target"] for m in mappings if m["path"] == path and
                   m["capability"] == CAP and m["relationship"] == role and
                   m["scheme"] == "tix-symbol-v1"]
        require(len(targets) == 1 and repro.DIGEST.fullmatch(targets[0]), f"bad mapping {path}")
        rows = (line for name, file, limit in repro.artifact_files(repro.OUTPUT)
                if name.endswith(".ttl") for line in
                repro.read_limited(file, limit).decode().splitlines() if targets[0] in line)
        expected.append((path, position(Path(path), offset(rows, targets[0]))))
    return fixed + [("capability", CAP_QUERY, expected)]


def score(expected, hits):
    recall = exact = 0
    for path, line in expected:
        recall += any(p == path and a is not None and a <= line <= z
                      for p, a, z in hits[:5])
        exact += any(p == path and a == line for p, a, _ in hits[:5])
    return recall, exact


def decode(tool, query, reply, cold=False):
    rows = reply["results"]
    require(isinstance(rows, list) and len(rows) <= 5, "invalid result count")
    if tool == "semble":
        require(reply["query"] == query, "wrong Semble query")
        hits = [(r["file_path"], r["start_line"], r["end_line"]) for r in rows]
    else:
        cov = reply["coverage"]
        require(reply["status"] == "current" and reply["version"] == 2 and
                cov["cache_persisted"] is True and cov["dangling_links"] == 0 and
                (cov["reparsed_modules"] > 0 if cold else cov["reparsed_modules"] == 0),
                "invalid Tix coverage or cache state")
        hits = [(r["path"], r["line"], r["line"]) for r in rows]
    for path, start, end in hits:
        require(isinstance(path, str) and path and not Path(path).is_absolute()
                and ".." not in Path(path).parts, "invalid result path")
        if tool == "tix" and start is None:
            continue  # An unpositioned candidate occupies a slot but earns no credit.
        require(type(start) is int and type(end) is int and 0 < start <= end,
                "invalid result position")
    return hits


def sample(tool, query, command, env, cold=False):
    if tool == "semble":
        args = ["search", query, ".", "-k", "5", "--max-snippet-lines", "0", "--content", "code", "docs"]
    else:
        args = [query, "--limit", "5", "--json", "--strict-manifest"]
    out, duration = timed([*command, *args], env, timeout=300 if cold else 60)
    reply = json.loads(out)
    hits = decode(tool, query, reply, cold)
    row = dict(tool=tool, query=query, hits=hits, **duration)
    if tool == "tix":
        row["coverage"] = reply["coverage"]
        if query == CAP_QUERY:
            row["linked"] = [any(c["iri"] == CAP for c in h["capabilities"])
                             for h in reply["results"]]
    return row


def rounds(spec, run, count):
    result = []
    for i in range(count):
        print(f"Warm round {i+1}/{count}", file=sys.stderr, flush=True)
        for j, (_, q, _) in enumerate(spec):
            for tool in (TOOLS if (i+j) % 2 == 0 else TOOLS[::-1]):
                result.append(run(tool, q))
    return result


def summarize(spec, samples):
    report = {}
    for kind in sorted({case[0] for case in spec}):
        queries = {q: gold for category, q, gold in spec if category == kind}
        data = report[kind] = {}
        for tool in TOOLS:
            runs = [r for r in samples if r["tool"] == tool and r["query"] in queries]
            require({r["query"] for r in runs} == queries.keys(), "missing samples")
            times = [r["wall_ms"] for r in runs]
            total = sum(len(queries[r["query"]]) for r in runs)
            recall, exact = map(sum, zip(*(score(queries[r["query"]], r["hits"]) for r in runs)))
            data[tool] = dict(n=len(runs), expected=total, recall_at_5=recall/total,
                              exact_line_at_5=exact/total, p50_ms=statistics.median(times),
                              p95_ms=p95(times))
            if tool == "tix":
                degraded = any(r.get("coverage", {}).get(k) for r in runs
                               for k in ("skipped_malformed", "typo_budget_exhausted"))
                data["eligible"] = exact == total and p95(times) <= WARM_TARGET and not degraded
                if kind == "capability":
                    data["eligible"] &= all(
                        score(queries[r["query"]], [hit for hit, linked in zip(r["hits"], r["linked"])
                                                   if linked])[1] == len(queries[r["query"]])
                        for r in runs)
    return report


def package_version(launcher):
    # Read package metadata from the CLI's own isolated virtual environment.
    paths = [str(p) for p in (launcher.parent.parent / "lib").glob("python*/site-packages")]
    versions = [dist.version for dist in importlib.metadata.distributions(path=paths, name="semble")]
    require(len(versions) == 1 and versions[0], "expected one installed Semble distribution")
    return versions[0]


def measure(args, report):
    root = Path.cwd().resolve()
    tmp = Path(os.environ["TMPDIR"]).resolve()
    guard(root, tmp, args.commit)
    cli = repro.pin_cli(args.cli, args.cli_sha256)
    _, analyzer, env = repro.pin_toolchain(args.rustc, args.rust_analyzer, root)
    semble = repro.executable(args.semble, "Semble")
    digest = repro.sha256(semble.read_bytes())
    home = tmp / "semble-home"
    home.mkdir(mode=0o700)
    hf = Path(os.environ["HF_HOME"])
    require(hf.is_absolute() and hf.is_dir(), "missing local HF_HOME")
    isolated = dict(PATH=os.environ["PATH"], TMPDIR=str(tmp), HOME=str(home),
                    HF_HOME=str(hf), HF_HUB_OFFLINE="1", XDG_CACHE_HOME=str(home / "cache"),
                    PYTHONDONTWRITEBYTECODE="1", GIT_CONFIG_GLOBAL=os.devnull,
                    GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0")
    report.update(commit=args.commit, cli_sha256=args.cli_sha256, analyzer=repro.ANALYZER,
                  rustc=repro.RUSTC, semble_version=package_version(semble),
                  semble_launcher_sha256=digest, rounds=ROUNDS,
                  threshold_ms=WARM_TARGET,
                  scope="Unfiltered Tix vs Semble code and docs. Eligibility only for tested "
                        "cases within reported partial coverage. No default activation.",
                  scoring="Pooled expected locations across warm runs. Recall counts inclusive "
                          "range overlap, exact requires start line. Tix ranges are single lines. "
                          "Timings include process startup.")
    # Reject broken launchers before paying for graph generation. Help never indexes.
    timed([semble, "search", "--help"], isolated)
    print("Generating code ontology", file=sys.stderr, flush=True)
    report["generation"] = generate([cli, "code", "index", "refresh", "--rust-analyzer", analyzer], env)
    spec = report["cases"] = cases()
    commands = dict(tix=[cli, "code", "search"], semble=[semble])

    def run(tool, q, cold=False):
        return sample(tool, q, commands[tool], isolated if tool == "semble" else env, cold)

    print("Measuring cold queries", file=sys.stderr, flush=True)
    report["cold"] = [run(tool, spec[0][1], True) for tool in TOOLS]
    report["samples"] = rounds(spec, run, ROUNDS)
    report["categories"] = summarize(spec, report["samples"])
    repro.pin_cli(cli, args.cli_sha256)
    repro.pin_cli(semble, digest, "Semble")
    require(not repro.git_bytes(root, "status", "--porcelain", "--untracked-files=no"),
            "tracked checkout changed during benchmark")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--cli-sha256", required=True)
    for key in ("cli", "rustc", "rust-analyzer", "semble"):
        parser.add_argument("--"+key, type=Path, required=True)
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    report = {}
    try:
        if not args.worker:
            commands = disposable_checkout.Commands()
            for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
                signal.signal(sig, commands.on_signal)
            return disposable_checkout.verify(commands, args.commit, [
                sys.executable, "-B", "qa/code_search_benchmark.py", "--worker", *sys.argv[1:]])
        measure(args, report)
        report["completed"] = True
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError,
            repro.VerificationError, disposable_checkout.Interrupted) as error:
        detail = str(error)
        if isinstance(error, subprocess.CalledProcessError):
            detail += str(error.stderr or "")[-1000:]
        report.update(completed=False, error=detail)
    print(json.dumps(report, sort_keys=True))
    return 0 if report["completed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
