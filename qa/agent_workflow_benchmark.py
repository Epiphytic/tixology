"""Measure matched fresh-agent workflows without writing live project state."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import selectors
import shlex
import shutil
import signal
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic

import agent_cli_baseline as baseline
from agent_knowledge_trials import interrupted, tokens
from agent_workflow_fixture import matched_command
from agent_workflow_replay import attempt

HERE = Path(__file__).resolve().parent
FIXTURE = HERE / "fixtures/agent-workflow-matched-v1.json"
BASELINE_HASHES = {
    "agent_cli_baseline.py": "0504231a75e33d6477c5c4c0fa74b44bf7d87926562865a73cb0b8e6cc2474c2",
    "agent_cli_fixture.py": "bfc89aa78e06400c9ce6a3de55d978f472b35c5cd9dfbc1cf575e7cb97bdc0df",
    "fixtures/agent-cli-baseline-v1.json": "bfa02d7eab8f093ee63e4de63a771e2a8900f2d195189d00922d6cb035d874a6",
}
TOOLS = baseline.MAX_TOOLS
TIMEOUT = 45
OPERATION = "replacement-fixture"
RETRIES = {key: ["learn", "replace", "replay-observation", "replay-observation-v2",
                 "--operation-key", key, "--json"] for key in (OPERATION, "different-operation")}
COMMAND_FAILURES = {"fixture_rejected", "permission_denied", "not_found", "uncompleted", "other_exit"}
ERRORS = ("unauthorized_tool", "unexpected_command", "command_failed", "wrong_answer",
          "wrong_workflow", "missing_receipt", "timeout", "tool_limit", "output_limit",
          "incomplete", "failed")
MEASURES = ("success", "tools", "input", "output", "cached", "total",
            "duplicate_effects", "recovery_ms", "workflow_errors", "elapsed_ms")


@dataclass(frozen=True)
class Job:
    case: str
    arm: str
    repeat: int
    order: int
    spec: dict


def encode(data):
    return json.dumps(data, separators=(",", ":"), sort_keys=True).encode()


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def schedule(cases, repeats):
    schedule = []
    for repeat in range(1, repeats + 1):
        for index, name in enumerate(sorted(cases)):
            spec = cases[name]
            arms = sorted(key for key in spec if key != "prompt")
            if (repeat + index) % 2 == 0:
                arms.reverse()
            schedule.append([Job(name, arm, repeat, order, {**spec[arm], "prompt": spec.get("prompt", "")})
                             for order, arm in enumerate(arms, 1)])
    return schedule


def token_counts(usage):
    total, cached = baseline.usage_metrics(usage)
    return dict(input=usage["input_tokens"] if total is not None else None,
                output=usage["output_tokens"] if total is not None else None,
                cached=cached, total=total)


class MeasuredEvents(baseline.TrialEvents):
    def __init__(self, clock=monotonic, start=None):
        super().__init__()
        self.clock = clock
        self.start = clock() if start is None else start
        self.completed_at = {}

    def consume(self, line):
        super().consume(line)
        try:
            event = json.loads(line)
        except (UnicodeError, ValueError):
            return
        if isinstance(event, dict) and event.get("type") == "item.completed":
            item = event.get("item")
            if (isinstance(item, dict) and isinstance(item.get("id"), str)
                    and item["id"] in self.tools and item["id"] not in self.completed_at):
                self.completed_at[item["id"]] = self.clock()


def read_events(child, trial, timeout):
    pending = b""
    deadline = monotonic() + timeout
    with selectors.DefaultSelector() as selector:
        selector.register(child.stdout, selectors.EVENT_READ)
        while time_remaining(deadline) > 0:
            if not selector.select(time_remaining(deadline)):
                return "timeout"
            chunk = os.read(child.stdout.fileno(), 65536)
            if not chunk:
                try:
                    code = child.wait(timeout=time_remaining(deadline))
                except subprocess.TimeoutExpired:
                    return "timeout"
                return "failed" if code else "completed" if trial.turn_completed else "incomplete"
            *lines, pending = (pending + chunk).split(b"\n")
            if len(pending) > baseline.MAX_LINE_BYTES:
                return "output_limit"
            for line in lines:
                if len(line) > baseline.MAX_LINE_BYTES:
                    return "output_limit"
                trial.consume(line)
                if len(trial.tools) >= TOOLS:
                    return "tool_limit"
    return "timeout"


def time_remaining(deadline):
    return max(0, deadline - monotonic())


def recorded_words(item):
    command = item.get("command")
    return tokens(command) if isinstance(command, str) else []


def command_steps(trial, spec):
    expected = spec["steps"]
    match = baseline.same_command if spec.get("fixture_engine") == "baseline-v1" else matched_command
    executable = spec.get("executable", "./tix")
    steps = []
    for item_id, item in trial.tools.items():
        words = recorded_words(item)
        step = None
        if item.get("type") == "command_execution" and item.get("exit_code") == 0 and words[:1] == [executable]:
            step = next((want for want in expected if match(words[1:], want)), None)
        steps.append((item_id, step))
    return steps


def recovery_time(trial, spec, steps):
    evidence = spec.get("recovery")
    if evidence is None or [step for _, step in steps] != spec["steps"]:
        return None
    if [step for _, step in steps[-len(evidence):]] != evidence:
        return None
    completed = trial.completed_at.get(steps[-1][0])
    return round((completed - trial.start) * 1000) if completed is not None else None


def matched_result(trial, spec, started, status, *, duplicate_effects=None):
    commands = command_steps(trial, spec)
    steps = [step for _, step in commands]
    expected_steps = steps == spec["steps"]
    try:
        answer = json.loads(trial.final) == spec["answer"]
    except (ValueError, TypeError):
        answer = False
    recovery_ms = recovery_time(trial, spec, commands)
    errors = dict.fromkeys(ERRORS, 0)
    command_failures = dict.fromkeys(sorted(COMMAND_FAILURES), 0)
    for item_id, step in commands:
        item = trial.tools[item_id]
        if item.get("type") != "command_execution":
            errors["unauthorized_tool"] += 1
        elif item.get("exit_code") != 0:
            errors["command_failed"] += 1
            command_failures[baseline.command_failure(item)] += 1
        elif step is None:
            errors["unexpected_command"] += 1
    if status != "completed":
        errors[status] += 1
    if not expected_steps:
        errors["wrong_workflow"] += 1
    if status == "completed" and not answer:
        errors["wrong_answer"] += 1
    if "recovery" in spec and recovery_ms is None:
        errors["missing_receipt"] += 1
    return dict(status=status, success=not any(errors.values()), tools=len(commands),
                **token_counts(trial.completed_usage(status)), duplicate_effects=duplicate_effects,
                recovery_ms=recovery_ms, workflow_errors=sum(errors.values()), errors=errors,
                command_failures=command_failures, elapsed_ms=round((monotonic() - started) * 1000))


def seed_loss(root, spec):
    result = subprocess.run([sys.executable, "-B", HERE / "agent_workflow_replay.py", root, OPERATION],
                            capture_output=True, timeout=5, check=False, env=baseline.environment(root))
    lost_at = monotonic()
    ledger = json.loads((root / "effects.json").read_text())
    assert result.returncode == 75 and not result.stdout and not result.stderr
    receipt = spec["responses"][-2]
    assert ledger == {OPERATION: {key: receipt[key] for key in ledger[OPERATION]}}
    return lost_at


def replay_metric(root, spec, trial):
    """Count additional effects from observed retries in a separate fixture ledger."""
    if "recovery" not in spec:
        return None
    for item in trial.tools.values():
        words = recorded_words(item)
        if item.get("type") == "command_execution" and item.get("exit_code") == 0 and words[:1] == ["./tix"]:
            for key, command in RETRIES.items():
                if words[1:] == command:
                    attempt(root, key)
                    break
    effects = json.loads((root / "effects.json").read_text())
    return len(effects) - 1


def prepare_matched(spec, root, *, record_state):
    baseline.prepare(spec, root, record_state=record_state)
    if spec.get("fixture_engine") != "baseline-v1":
        original = root / "tix"
        original.rename(root / "agent_cli_fixture.py")
        shim = (HERE / "agent_workflow_fixture.py").read_text().replace(
            "import sys", "import sys\nsys.dont_write_bytecode = True", 1)
        original.write_text(f"#!{sys.executable}\n" + shim)
        original.chmod(0o700)
    executable = spec.get("executable", "./tix")
    if executable == "./bd":
        (root / "tix").rename(root / "bd")
    return executable


def run_agent(spec, codex, model, timeout):
    with TemporaryDirectory(prefix="tix-workflow-agent-") as folder:
        root = Path(folder).resolve()
        fixture = spec
        if "recovery" in spec:
            fixture = {**spec, "steps": [*spec["steps"], *RETRIES.values()],
                       "responses": [*spec["responses"], *({"sequence": 3} for _ in RETRIES)]}
        executable = prepare_matched(fixture, root, record_state=False)
        lost = seed_loss(root, spec) if "recovery" in spec else None
        started = monotonic()
        trial = MeasuredEvents(start=lost)
        argv = [codex, "exec", "--json", "--ephemeral", "--ignore-user-config", "--ignore-rules",
                "--skip-git-repo-check", "--sandbox", "read-only", "--model", model, "-c", 'approval_policy="never"',
                "-c", 'model_reasoning_effort="low"', "-c", 'shell_environment_policy.inherit="none"',
                "-c", f"shell_environment_policy.set.HOME={json.dumps(str(root))}",
                "-c", 'shell_environment_policy.set.PATH="/usr/bin:/bin"', "-"]
        instruction = spec["instruction"]
        if spec.get("fixture_engine") != "baseline-v1":
            commands = "\n".join(shlex.join([executable, *step]) for step in spec["steps"])
            instruction += f"\nRun these supported commands in the given order:\n{commands}"
        prompt = (f"Use only the local synthetic {executable} executable, one command per tool call. "
                  f"Do not run other shell commands. {instruction}\n\n{spec['prompt']}\n")
        with subprocess.Popen(argv, cwd=root, env=baseline.environment(root), stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True) as child:
            try:
                try:
                    child.stdin.write(prompt.encode())
                except BrokenPipeError:
                    pass
                finally:
                    child.stdin.close()
                status = read_events(child, trial, timeout)
            finally:
                if child.poll() is None:
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
        return matched_result(trial, spec, started, status, duplicate_effects=replay_metric(root, spec, trial))


def paired_summary(rows, metrics=MEASURES, arms=("control", "default")):
    groups = {}
    for row in rows:
        key = row["case"], row["repeat"]
        cell = groups.setdefault(key, {})
        if row["arm"] not in arms or row["arm"] in cell:
            raise ValueError("invalid matched trial grouping")
        cell[row["arm"]] = row
    summaries = []
    for case in sorted({key[0] for key in groups}):
        pairs = [group for key, group in sorted(groups.items()) if key[0] == case]
        for metric in metrics:
            values = []
            for pair in pairs:
                left, right = (pair.get(arm, {}).get(metric) for arm in arms)
                if left is not None and right is not None:
                    values.append(int(right) - int(left))
            summaries.append(dict(case=case, metric=metric, arms=arms, deltas=values,
                                  available_pairs=len(values), all_pairs=len(pairs),
                                  median=median(values) if values else None,
                                  min=min(values) if values else None, max=max(values) if values else None))
    return summaries


def offline_command():
    if sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").is_file():
        return ["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)(deny network*)"]
    if sys.platform.startswith("linux") and (unshare := shutil.which("unshare")):
        return [unshare, "--user", "--map-root-user", "--net", "--"]
    raise ValueError("a network denial mechanism is required for the Beads fixture")


def local_beads(executable, version, queue):
    with TemporaryDirectory(prefix="tix-beads-comparison-") as folder:
        root = Path(folder).resolve()
        repo = root / "fixture"
        repo.mkdir()
        proxy = "http://127.0.0.1:1"
        env = {
            "HOME": str(root), "XDG_CONFIG_HOME": str(root / "config"),
            "XDG_DATA_HOME": str(root / "data"), "XDG_CACHE_HOME": str(root / "cache"),
            "XDG_STATE_HOME": str(root / "state"), "PATH": os.defpath,
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_ALLOW_PROTOCOL": "file", "TMPDIR": str(root), "GOTELEMETRY": "off",
            "HTTP_PROXY": proxy, "HTTPS_PROXY": proxy, "ALL_PROXY": proxy,
            "http_proxy": proxy, "https_proxy": proxy, "all_proxy": proxy,
        }

        offline = offline_command()

        def run(argv):
            result = subprocess.run([*offline, *argv], cwd=repo, env=env, capture_output=True, check=False, timeout=20)
            if result.returncode:
                raise ValueError("isolated Beads fixture command failed")
            return result.stdout

        require_version(executable, version, run=run)
        run(["git", "init", "-q"])
        cmd = [executable, "--sandbox"]
        run([*cmd, "init", "--prefix", "demo", "--skip-hooks", "--skip-agents", "--non-interactive"])
        tickets = queue["control"]["responses"][0]["items"]
        for ticket in tickets:
            run([*cmd, "create", "--id", ticket["id"], "--title", "Synthetic ticket"])
        run([*cmd, "update", "demo-11", "--status", "in_progress"])
        run([*cmd, "dep", "add", "demo-12", "demo-11"])
        run([*cmd, "close", "demo-13"])
        steps = ["--sandbox", "--readonly", "--json", "list", "--all"]
        projects = json.loads(run([executable, *steps]))
        rows = [{"id": row["id"], "status": row["status"]} for row in projects]
        rows.sort(key=lambda item: item["id"])
        assert [row["id"] for row in rows] == [ticket["id"] for ticket in tickets]
        assert sorted(row["id"] for row in rows if row["status"] != "closed") == queue["default"]["answer"]["ids"]
        return {"queue": {
            "prompt": queue["prompt"], "tix": queue["default"],
            "beads": dict(executable="./bd", steps=[steps], responses=[rows], answer=queue["default"]["answer"],
                          instruction="Use `./bd --sandbox --readonly --json list --all`. Closed tickets are completed."),
        }}


def require_version(executable, expected, run=None):
    if run is None:
        def run(argv):
            return subprocess.check_output(argv, timeout=5)
    if run([executable, "--version"]).decode().strip() != expected:
        raise ValueError(f"expected {expected}")


def scripted(job):
    spec = job.spec
    with TemporaryDirectory(prefix="tix-workflow-reference-") as name:
        root = Path(name).resolve()
        executable = prepare_matched(spec, root, record_state=True)
        lost = None
        if "recovery" in spec:
            lost = seed_loss(root, spec)
            original = attempt(root, OPERATION)
            assert attempt(root, OPERATION) == original
            assert len(json.loads((root / "effects.json").read_text())) == 1
        for step, expected in zip(spec["steps"], spec["responses"], strict=True):
            actual = subprocess.run([executable, *step], cwd=root, env=baseline.environment(root),
                                    capture_output=True, check=True, timeout=5)
            assert json.loads(actual.stdout) == expected and not actual.stderr
        measured = round((monotonic() - lost) * 1000) if lost is not None else None
    return {"success": True, "tools": len(spec["steps"]), "recovery_ms": measured}


def validate_sample(row):
    """Accept only published fields and fixed condition labels, with no transcript text."""
    labels = {
        "baseline": ({"capture", "diagnosis", "discovery", "recovery"}, {"baseline"}),
        "matched": ({"compact", "queue", "recovery"}, {"control", "default"}),
        "beads": ({"queue"}, {"beads", "tix"}),
    }
    required = {"type", "cohort", "case", "arm", "order", "repeat", "success", "tools"}
    numbers = set(MEASURES) - {"success"} | {"repeat", "order", "duplicate_capture_attempts"}
    if not required <= row.keys() <= required | numbers | {"status", "errors", "command_failures"}:
        raise ValueError("unexpected published sample fields")
    cases, arms = labels.get(row["cohort"], (set(), set()))
    if (row["type"] != "sample" or row["case"] not in cases or row["arm"] not in arms
            or type(row["success"]) is not bool
            or row.get("status") not in (None, "completed", *ERRORS[-5:])
            or any(value is not None and (type(value) is not int or value < 0)
                   for key, value in row.items() if key in numbers)):
        raise ValueError("invalid published sample values")
    for field, keys in (("errors", set(ERRORS)), ("command_failures", COMMAND_FAILURES)):
        if field not in row:
            continue
        counts = row[field]
        if (not isinstance(counts, dict) or counts.keys() != keys
                or any(type(value) is not int or value < 0 for value in counts.values())):
            raise ValueError("invalid published workflow errors")
    return row


def with_job(job, result, cohort):
    return dict(cohort=cohort, case=job.case, arm=job.arm, repeat=job.repeat, order=job.order, **result)


def baseline_trials(executable, spec, repetitions, pool, publish):
    source = json.loads(baseline.FIXTURE.read_text())
    require_version(executable, source["codex_version"])
    jobs = [Job(case, "baseline", repetition, 1, value) for repetition in range(1, repetitions + 1)
            for case, value in source["cases"].items()]

    def one(job):
        result = baseline.agent(job.spec, executable, spec["model"], TIMEOUT)
        return with_job(job, dict(status=result["status"], success=result["success"], tools=result["tools"],
                                  input=None, output=None, cached=result["cached_input_tokens"],
                                  total=result["total_tokens"], duplicate_effects=None,
                                  duplicate_capture_attempts=result["duplicates"] if "write" in job.spec else None,
                                  recovery_ms=None, workflow_errors=None, elapsed_ms=result["elapsed_ms"]), "baseline")

    for row in pool.map(one, jobs):
        publish({"type": "sample", **row})


def experiment(cases, cohort, repetitions, handler, pool, publish, measure):
    def pair(group):
        return [with_job(job, handler(job), cohort) for job in group]
    rows = []
    for group in pool.map(pair, schedule(cases, repetitions)):
        for row in group:
            publish({"type": "sample", **row})
            rows.append(row)
    if measure:
        arms = ("beads", "tix") if cohort == "beads" else ("control", "default")
        for summary in paired_summary(rows, arms=arms):
            publish({"type": "paired", "cohort": cohort, **summary})


def main():
    spec = json.loads(FIXTURE.read_text())
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("reference", "baseline", "matched", "beads", "all"),
                        default="reference")
    parser.add_argument("--codex", type=Path)
    parser.add_argument("--baseline-codex", type=Path)
    parser.add_argument("--bd", type=Path)
    parser.add_argument("--workers", type=int, choices=(1, 2), default=2)
    parser.add_argument("--case", choices=sorted(spec["cases"]))
    parser.add_argument("--fixture-engine", choices=("baseline-v1", "matched-v2"), default="matched-v2")
    args = parser.parse_args()
    if args.case and args.mode != "matched":
        parser.error("--case selects one case in matched mode")
    if any(digest(HERE / name) != sha for name, sha in BASELINE_HASHES.items()):
        parser.error("the historical baseline input or harness has changed")
    if args.mode in ("baseline", "all") and not args.baseline_codex:
        parser.error("supply the binary for the historical baseline")
    if args.mode in ("matched", "beads", "all"):
        if not args.codex:
            parser.error("supply the pinned Codex binary for model trials")
        require_version(args.codex, spec["codex"])
    if args.mode in ("beads", "all") and not args.bd:
        parser.error("supply the pinned Beads binary for the read-only comparison projection")
    beads = (local_beads(args.bd, spec["beads"], spec["cases"]["queue"])
             if args.bd and args.mode in ("beads", "all", "reference") else None)

    def publish(row):
        if row["type"] == "sample":
            validate_sample(row)
        print(encode(row).decode(), flush=True)

    publish(dict(type="metadata", format=spec["format"], mode=args.mode, python=sys.version.split()[0],
                 reference_revision=spec["reference_revision"], fixture_sha256=digest(FIXTURE),
                 fixture_engine=args.fixture_engine, case=args.case,
                 baseline_fixture_sha256=BASELINE_HASHES["fixtures/agent-cli-baseline-v1.json"],
                 baseline_runner_sha256=BASELINE_HASHES["agent_cli_baseline.py"],
                 baseline_shim_sha256=BASELINE_HASHES["agent_cli_fixture.py"],
                 codex=spec["codex"] if args.codex else None,
                 baseline_codex="codex-cli 0.177.1" if args.baseline_codex else None,
                 beads=spec["beads"] if beads else None, beads_fixture_sha256=digest_projection(beads),
                 beads_excluded_cases=len(spec["cases"]) - len(beads) if beads else len(spec["cases"]),
                 tix_model=spec["model"], max_workers=args.workers,
                 repetitions=spec["repetitions"] if args.mode != "reference" else 1,
                 timeout_seconds=TIMEOUT, max_tools=TOOLS))

    def agent(job):
        return run_agent({**job.spec, "fixture_engine": args.fixture_engine}, args.codex, spec["model"], TIMEOUT)

    pool = ThreadPoolExecutor(max_workers=args.workers)
    try:
        repeat = spec["repetitions"]
        if args.mode in ("baseline", "all"):
            baseline_trials(args.baseline_codex, spec, repeat, pool, publish)
        if args.mode in ("matched", "all"):
            cases = {args.case: spec["cases"][args.case]} if args.case else spec["cases"]
            experiment(cases, "matched", repeat, agent, pool, publish, measure=True)
        if args.mode in ("beads", "all"):
            experiment(beads, "beads", repeat, agent, pool, publish, measure=True)
        if args.mode == "reference":
            experiment(spec["cases"], "matched", 1, scripted, pool, publish, measure=False)
            if beads:
                experiment(beads, "beads", 1, scripted, pool, publish, measure=False)
    finally:
        pool.shutdown(cancel_futures=True)


def digest_projection(beads):
    return hashlib.sha256(encode(beads)).hexdigest() if beads is not None else None


if __name__ == "__main__":
    signal.signal(signal.SIGHUP, interrupted)
    signal.signal(signal.SIGTERM, interrupted)
    main()
