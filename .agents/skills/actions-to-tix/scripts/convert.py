"""Prepare a review-only conversion from a frozen GitHub Actions checkout."""
import argparse
import itertools
import json
import re
import runpy
import subprocess
import sys
import tempfile
import unicodedata
from hashlib import sha256
from pathlib import Path

import yaml

SCRIPT = Path(__file__).resolve()
LOCK = SCRIPT.parents[4] / "integrations/agent-turn/skills/ci-setup/ci_lock.py"
ci = runpy.run_path(str(LOCK))
require, encode, digest, matches = (ci[k] for k in ("require", "encode", "digest", "matches"))
COMMANDS = {"cargo test --frozen": "cargo-test-frozen",
            "cargo check --frozen": "cargo-check-frozen",
            "cargo fmt --check": "cargo-fmt-check"}
FIELDS = set("""name on run-name permissions concurrency group cancel-in-progress defaults env jobs
needs uses with if runs-on labels outputs strategy timeout-minutes continue-on-error steps services
container environment secrets id run shell working-directory inputs runs using description matrix
include exclude fail-fast max-parallel push pull_request workflow_call workflow_dispatch branches
paths tags types branches-ignore paths-ignore tags-ignore schedule""".split())
BANNED_TOOLS = {"bash", "sh", "zsh", "fish", "dash", "ash", "ksh", "env",
                "busybox", "pwsh", "powershell", "cmd", "sudo", "xargs"}
SECRET_PREFIXES = (".env", ".ssh", ".aws", ".gnupg", ".netrc", ".npmrc")
SECRET_NAMES = {"credentials", "credentials.json", "auth.json", "id_rsa", "id_ed25519"}
SECRET_SUFFIXES = (".key", ".pem", ".p12")
CREDENTIAL_RE = re.compile(
    r"(?i)(?<![a-z0-9])(?:gh[pousr]_|github_pat_|\bsk-|AKIA)[a-z0-9_-]{16,}"
    r"|://[^/\s]*@|(?:^|[-?&])(?:access|refresh|auth|id)token=|^--?(?:access|refresh|auth|id)token$"
    r"|Bearer\s+|(?:^|[-_])(?:password|passwd|token|secret|api[_-]?key)="
    r"|^--?(?:[\w-]*[-_])?(?:password|passwd|token|secret|api[_-]?key)$"
)
SHADOW_PREFIXES = ("127.0.0.1:", "[::1]:", "localhost:", "shadow.invalid/")
PRODUCTION_PREFIXES = (
    "ghcr.io/epiphytic/tixology-ci",
    "ghcr.io/",
    "docker.io/",
    "gcr.io/",
    "registry-1.docker.io/",
)
ALLOWED_CANCEL_IN_PROGRESS_RULES = ("pull_request_attempt_1", "pull_request")


class Loader(yaml.BaseLoader):
    """Keep 'on' literal. Reject ambiguous documents before construction."""
    nodes = depth = 0

    def compose_node(self, parent, index):
        event = self.peek_event()
        self.nodes += 1
        self.depth += 1
        require(self.nodes <= 20000 and self.depth <= 40)
        require(not event.anchor and not event.tag)
        result = super().compose_node(parent, index)
        self.depth -= 1
        return result

    def construct_mapping(self, node, deep=False):
        result = super().construct_mapping(node, deep)
        require("<<" not in result and len(result) == len(node.value))
        return result


def shape(value):
    # Source coordinates are zero-based. No arbitrary scalar or key leaves the parser.
    if isinstance(value, dict):
        return [[k if k in FIELDS else "opaque", shape(v)] for k, v in value.items()]
    if isinstance(value, list):
        return [shape(v) for v in value]
    return None


def matrix(strategy):
    if not strategy:
        return [{}]
    require(isinstance(strategy["matrix"], dict))
    values = dict(strategy["matrix"])
    include = values.pop("include", [])
    exclude = values.pop("exclude", [])
    require(isinstance(include, list) and isinstance(exclude, list))
    require(all(isinstance(r, dict) for r in include + exclude))
    require(all(isinstance(v, list) and v for v in values.values()))
    require(all("${{" not in str(v) for v in (values, include, exclude)))
    rows = []
    if values:
        for combination in itertools.product(*values.values()):
            row = dict(zip(values, combination))
            rows.append(row)
            require(len(rows) <= 256)
    rows = [r for r in rows if not any(x.items() <= r.items() for x in exclude)]
    original = len(rows)
    for extra in include:
        matched = False
        for row in rows[:original]:
            if all(k not in values or row[k] == v for k, v in extra.items()):
                row.update(extra)
                matched = True
        if not matched:
            rows.append(extra.copy())
        require(len(rows) <= 256)
    require(rows)
    return rows


def _validate_tools(tools):
    require(isinstance(tools, dict) and tools)
    for tool, version in tools.items():
        require(isinstance(tool, str) and tool.lower() not in BANNED_TOOLS)
        require(matches(r"[a-zA-Z0-9_.-]+", tool) and matches(r"[0-9]+(?:\.[0-9]+){1,3}", version))


def _validate_runner(runner_group, runner_labels):
    require(matches(r"[a-zA-Z0-9._-]{1,64}", runner_group))
    require(isinstance(runner_labels, list) and runner_labels and len(runner_labels) == len(set(runner_labels)))
    require(all(matches(r"[a-zA-Z0-9._-]{1,64}", label) for label in runner_labels))


def _hash_declared_files(root, names):
    hashed = {}
    for name in names:
        path = ci["relative"](root, name)
        require(path.is_file() and not any(
            part.lower().startswith(SECRET_PREFIXES)
            or part.lower() in SECRET_NAMES
            or part.lower().endswith(SECRET_SUFFIXES)
            for part in name.split("/")
        ))
        with path.open("rb") as stream:
            h = sha256()
            for block in iter(lambda: stream.read(65536), b""):
                h.update(block)
            hashed[name] = dict(sha256=h.hexdigest(), executable=bool(path.stat().st_mode & 0o111))
    return hashed


def _validate_checks(root, checks, tools):
    require(isinstance(checks, list) and 1 <= len(checks) <= 32)
    ids = set()
    for check in checks:
        require(type(check) is dict and set(check) == {"check_id", "version", "argv", "cwd", "timeout"})
        for key in ("check_id", "version"):
            require(matches(r"[A-Za-z0-9._/-]{1,128}", check[key]))
        require(check["check_id"] not in ids)
        ids.add(check["check_id"])
        args = check["argv"]
        require(isinstance(args, list) and 1 <= len(args) <= 32
                and all(matches(r"[^\x00-\x1f]{1,256}", x) for x in args) and args[0] in tools)
        for arg in args:
            require(all(not unicodedata.category(c).startswith("C") for c in arg))
            require(not CREDENTIAL_RE.search(arg))
        require(type(check["timeout"]) is int and 1 <= check["timeout"] <= 900)
        require(check["cwd"] == "." or ci["relative"](root, check["cwd"]).is_dir())


def _validate_lists(spec):
    for key in ("inputs", "fixtures", "fetch_refs"):
        values = spec[key]
        require(isinstance(values, list) and all(isinstance(x, str) for x in values)
                and len(values) == len(set(values)))
    require(all(matches(r"[a-z][a-z0-9.-]{0,63}", ref) for ref in spec["fetch_refs"]))
    require(spec["inputs"])


def render_host(root, spec):
    require(type(spec) is dict and set(spec) == {
        "kind", "version", "platform", "runner_group", "runner_labels", "volume",
        "tools", "inputs", "fixtures", "fetch_refs", "checks"})
    require(spec["kind"] == "host" and type(spec["version"]) is int and spec["version"] == 1)
    require(spec["platform"] in ("darwin/arm64", "linux/amd64", "linux/arm64"))
    require(spec["volume"] in ("checkout", "ephemeral"))
    _validate_runner(spec["runner_group"], spec["runner_labels"])
    _validate_tools(spec["tools"])
    _validate_lists(spec)
    _validate_checks(root, spec["checks"], spec["tools"])
    plan = {k: v for k, v in spec.items() if k != "fetch_refs"}
    plan["inputs"] = _hash_declared_files(root, spec["inputs"])
    plan["fixtures"] = _hash_declared_files(root, spec["fixtures"])
    policy = dict(kind="host", volume=spec["volume"], runner_group=spec["runner_group"],
                  runner_labels=spec["runner_labels"], fetch_refs=spec["fetch_refs"])
    lock = dict(plan=plan, policy=policy, plan_sha256=digest(encode(plan)),
                policy_sha256=digest(encode(policy)))
    files = {"host.lock.json": encode(lock), "source.json": encode(spec)}
    return files, digest(encode({name: digest(data) for name, data in files.items()}))


def render_image_builder(root, spec):
    require(type(spec) is dict and set(spec) == {
        "kind", "version", "platform", "runner_group", "runner_labels", "recipe", "context",
        "offline_verify", "cleanup_always", "registry", "tools", "inputs", "fixtures",
        "fetch_refs", "checks"})
    require(spec["kind"] == "image-builder" and type(spec["version"]) is int and spec["version"] == 1)
    require(spec["platform"] in ("linux/amd64", "linux/arm64"))
    require(spec["context"] == "none" and spec["offline_verify"] is True and spec["cleanup_always"] is True)
    _validate_runner(spec["runner_group"], spec["runner_labels"])
    _validate_tools(spec["tools"])
    _validate_lists(spec)
    require(spec["recipe"] in spec["inputs"])
    registry = spec["registry"]
    require(type(registry) is dict and set(registry) == {
        "mode", "target", "forbidden_targets", "credential_broker"})
    require(registry["mode"] == "shadow")
    target = registry["target"]
    require(isinstance(target, str) and matches(r"[a-z0-9._:/\[\]-]{1,200}", target))
    require(":latest" not in target and "@" not in target)
    require(any(target.startswith(prefix) for prefix in SHADOW_PREFIXES))
    forbidden = registry["forbidden_targets"]
    require(isinstance(forbidden, list) and forbidden and len(forbidden) == len(set(forbidden)))
    require(all(isinstance(item, str) and item for item in forbidden))
    require(set(PRODUCTION_PREFIXES) <= set(forbidden))
    require(not any(target.startswith(prefix) for prefix in forbidden))
    require(matches(r"[a-z][a-z0-9.-]{0,63}", registry["credential_broker"]))
    _validate_checks(root, spec["checks"], spec["tools"])
    inputs = _hash_declared_files(root, spec["inputs"])
    fixtures = _hash_declared_files(root, spec["fixtures"])
    plan = {k: v for k, v in spec.items() if k != "fetch_refs"}
    plan["inputs"] = inputs
    plan["fixtures"] = fixtures
    plan["recipe_sha256"] = inputs[spec["recipe"]]["sha256"]
    policy = dict(kind="image-builder", context="none", offline_verify=True, cleanup_always=True,
                  registry_mode="shadow", runner_group=spec["runner_group"],
                  runner_labels=spec["runner_labels"], fetch_refs=spec["fetch_refs"])
    lock = dict(plan=plan, policy=policy, plan_sha256=digest(encode(plan)),
                policy_sha256=digest(encode(policy)))
    files = {"builder.lock.json": encode(lock), "source.json": encode(spec)}
    return files, digest(encode({name: digest(data) for name, data in files.items()}))


def render_profile(root, spec):
    require(type(spec) is dict)
    kind = spec.get("kind", "container")
    if kind == "container":
        return ci["render"](root, spec)
    if kind == "host":
        return render_host(root, spec)
    if kind == "image-builder":
        return render_image_builder(root, spec)
    raise ValueError("unsupported profile kind")


def render_admission(files, jobs, raw_profiles, admission):
    require(type(admission) is dict and admission)
    normalized = {}
    for key, entry in admission.items():
        require(isinstance(key, str) and key.isdecimal() and str(int(key)) == key)
        idx = int(key)
        require(0 <= idx < len(files) and "events" in files[idx])
        require(type(entry) is dict)
        base_keys = {"events", "workflow_dispatch", "ref_guard", "concurrency",
                     "fail_fast", "permissions", "shadow_isolation"}
        require(base_keys <= set(entry) <= base_keys | {"push", "pull_request"})
        events = entry["events"]
        require(isinstance(events, list) and events and len(events) == len(set(events)))
        require(all(isinstance(ev, str) for ev in events) and set(events) <= set(files[idx]["events"]))
        require(type(entry["workflow_dispatch"]) is bool)
        require(entry["workflow_dispatch"] == ("workflow_dispatch" in events))
        if "push" in entry:
            require("push" in events)
            push = entry["push"]
            require(type(push) is dict and bool(push) and set(push) <= {"branches", "paths"})
            for field in ("branches", "paths"):
                if field in push:
                    values = push[field]
                    require(isinstance(values, list) and values and len(values) == len(set(values)))
                    require(all(isinstance(v, str) and v for v in values))
        if "pull_request" in entry:
            require("pull_request" in events)
            pr = entry["pull_request"]
            require(
                type(pr) is dict
                and bool(pr)
                and set(pr) <= {"branches", "paths", "types", "same_repo_only"}
            )
            for field in ("branches", "paths", "types"):
                if field in pr:
                    values = pr[field]
                    require(isinstance(values, list) and values and len(values) == len(set(values)))
                    require(all(isinstance(v, str) and v for v in values))
            if "same_repo_only" in pr:
                require(type(pr["same_repo_only"]) is bool)
        require(entry["ref_guard"] is None or (isinstance(entry["ref_guard"], str) and bool(entry["ref_guard"])))
        conc = entry["concurrency"]
        if conc is not None:
            require(type(conc) is dict and set(conc) == {"group", "cancel_in_progress"})
            require(isinstance(conc["group"], str) and conc["group"])
            require(
                type(conc["cancel_in_progress"]) is bool
                or conc["cancel_in_progress"] in ALLOWED_CANCEL_IN_PROGRESS_RULES
            )
        require(type(entry["fail_fast"]) is bool)
        perms = entry["permissions"]
        require(type(perms) is dict)
        require(all(matches(r"[a-zA-Z0-9_-]{1,64}", k) and v in ("read", "write", "none")
                    for k, v in perms.items()))
        require(type(entry["shadow_isolation"]) is bool)
        uses_builder = any(
            raw_profiles.get(row, {}).get("kind") == "image-builder"
            for job in jobs if job["file"] == idx for row in job["rows"]
        )
        if perms.get("packages") == "write" or uses_builder:
            require(entry["shadow_isolation"] is True)
        normalized[key] = entry
    return encode(normalized)


def _review_concurrency(mapping, review):
    conc = mapping.get("concurrency")
    if isinstance(conc, dict):
        cancel = conc.get("cancel-in-progress")
        if cancel == "false":
            review.add("serialize-concurrency")
        elif cancel == "true":
            review.add("cancel-in-progress")
        elif cancel is not None:
            review.add("dynamic-concurrency")


def load(root, workflows=None):
    directory = ci["relative"](root, ".github/workflows")
    sources = {}
    edges = {}
    budget = 4 << 20

    def visit(path, stack):
        nonlocal budget
        require(path not in stack and len(stack) < 20)
        if path in sources:
            return
        file = ci["relative"](root, path)
        require(file.is_file() and file.stat().st_size <= 512 * 1024)
        data = file.read_bytes()
        budget -= len(data)
        require(budget >= 0 and len(sources) < 128)
        doc = yaml.load(data.decode("utf-8"), Loader=Loader)
        require(isinstance(doc, dict))
        sources[path] = (doc, digest(data))
        if path.startswith(".github/workflows/"):
            require("on" in doc and isinstance(doc["jobs"], dict) and doc["jobs"])
            jobs = doc["jobs"].values()
        else:
            require(doc["runs"]["using"] == "composite" and doc["runs"].get("steps"))
            jobs = [doc["runs"]]
        for job in jobs:
            for step in [job, *job.get("steps", [])]:
                ref = step.get("uses", "")
                if not ref.startswith("./"):
                    continue
                target = ref[2:]
                if step is job:
                    require(target.startswith(".github/workflows/") and target.endswith((".yml", ".yaml")))
                else:
                    choices = [target + "/action." + ext for ext in ("yml", "yaml")]
                    target, = [p for p in choices if ci["relative"](root, p).is_file()]
                visit(target, stack + [path])
                edges[id(step)] = target

    if workflows is None:
        for file in sorted(directory.iterdir()):
            if file.suffix in (".yaml", ".yml"):
                visit(file.relative_to(root).as_posix(), [])
    else:
        require(isinstance(workflows, list) and workflows and len(workflows) == len(set(workflows)))
        for wf in workflows:
            require(isinstance(wf, str) and wf.startswith(".github/workflows/")
                    and wf.endswith((".yml", ".yaml")))
            file = ci["relative"](root, wf)
            require(file.is_file())
            visit(wf, [])
    require(sources)
    return sources, edges


def sequence(jobs):
    remaining = set(range(len(jobs)))
    while remaining:
        ready = sorted(i for i in remaining if remaining.isdisjoint(jobs[i]["needs"] + jobs[i]["callee_jobs"]))
        require(ready)
        yield ready
        remaining.difference_update(ready)


def turtle(plan):
    # Independent review of each dependency wave. Runtime fan-out stays in the map.
    iri = "https://tixology.dev/workflows/actions-" + digest(encode(plan))[:24]
    waves = plan["waves"]
    lines = ['@prefix w: <https://tixology.dev/workflow/v1#> .',
             f'@prefix c: <{iri}#> .',
             f'<{iri}> a w:Workflow ; w:version "1.0.0" ; w:initial c:s0 ; w:terminal c:s{len(waves)} .',
             'c:reviewer a w:Role .', 'c:s0 a w:State .']
    for i, wave in enumerate(waves):
        lines.extend([f'# Review jobs {wave}', f'c:s{i+1} a w:State .',
                      f'c:e{i} a w:SignedEvent .',
                      f'c:t{i} a w:Transition ; w:from c:s{i} ; w:to c:s{i+1} ;',
                      f'    w:role c:reviewer ; w:event c:e{i} ;',
                      '    w:requireEvidence w:phaseReview ; w:operation w:reviewPhaseDependencies ;',
                      '    w:requireTrue w:currentRevision, w:independentReviewer .'])
    return ("\n".join(lines) + "\n").encode()


def inspect_steps(steps, paths, edges, review):
    calls, commands, conditions = {}, [], []
    for n, step in enumerate(steps, 1):
        require(("uses" in step) != ("run" in step))
        if id(step) in edges:
            calls[str(n)] = paths.index(edges[id(step)])
        elif "uses" in step:
            action = step["uses"].split("@")[0]
            review.add(action if action in ("actions/cache", "actions/upload-artifact",
                                            "actions/download-artifact") else "external-action")
        command = COMMANDS.get(step.get("run"))
        if "run" in step and not command:
            review.add("unsupported-command")
        commands.append(command)
        condition = step.get("if")
        if isinstance(condition, str) and "always()" in condition and condition != "always()":
            review.add("always-cleanup")
        conditions.append(condition if condition in (None, "always()", "failure()", "success()",
                                                     "cancelled()") else "opaque")
        review.update(k if k in FIELDS else "unknown" for k in step)
    return dict(calls=calls, commands=commands, conditions=conditions)


def convert(root, policy, workflows=None):
    global stage_name
    stage_name = "workflow YAML or local references"
    sources, edges = load(root, workflows=workflows)
    paths = sorted(sources)
    files = []
    jobs = []
    rows = {}
    for index, path in enumerate(paths):
        doc, sha = sources[path]
        file_review = {k if k in FIELDS else "unknown" for k in doc if k not in ("jobs", "name")}
        _review_concurrency(doc, file_review)
        entry = dict(sha256=sha, fields=shape(doc), review=sorted(file_review))
        files.append(entry)
        if not path.startswith(".github/workflows/"):
            review = set(entry["review"])
            entry.update(inspect_steps(doc["runs"]["steps"], paths, edges, review))
            entry["review"] = sorted(review)
            continue
        triggers = doc["on"]
        if isinstance(triggers, str):
            triggers = [triggers]
        require(isinstance(triggers, (dict, list)) and triggers)
        entry["events"] = [k if k in ("push", "pull_request", "workflow_call",
                                      "workflow_dispatch", "schedule") else "opaque"
                           for k in triggers]
        names = list(doc["jobs"])
        base = len(jobs)
        for position, job in enumerate(doc["jobs"].values()):
            needs = job.get("needs", [])
            if isinstance(needs, str):
                needs = [needs]
            require(isinstance(needs, list))
            review = {k if k in FIELDS else "unknown" for k in job if k != "needs"}
            _review_concurrency(job, review)
            strategy = job.get("strategy")
            if isinstance(strategy, dict) and strategy.get("fail-fast") == "false":
                review.add("fail-fast-false")
            steps = job.get("steps", [])
            require(isinstance(steps, list) and bool(steps) != ("uses" in job))
            if "runs-on" in job:
                runner = job["runs-on"]
                runner_text = str(runner).lower()
                if "macos" in runner_text or "windows" in runner_text:
                    review.add("unsupported-platform")
                    if "macos" in runner_text and "arm64" in runner_text:
                        review.add("native-macos")
                elif runner not in ("ubuntu-latest", "ubuntu-22.04", "ubuntu-24.04"):
                    review.add("resolve-platform")
                if isinstance(runner, dict) or "self-hosted" in runner_text or "${{ matrix." in runner_text:
                    review.add("self-hosted-runner")
            if "timeout-minutes" in job:
                minutes = job["timeout-minutes"]
                if not minutes.isdecimal() or not 1 <= int(minutes) <= 15:
                    review.add("lease-limit")
            if "uses" in job and id(job) not in edges:
                review.add("unsupported-remote-workflow")
            details = inspect_steps(steps, paths, edges, review)
            if id(job) in edges:
                details["calls"]["0"] = paths.index(edges[id(job)])
            try:
                variants = matrix(strategy)
            except (KeyError, TypeError, ValueError):
                variants = []
                review.add("unsupported-matrix")
            if any("self-hosted" in str(v).lower() for v in variants):
                review.add("self-hosted-runner")
            ids = []
            for n, variant in enumerate(variants):
                key = f"j{len(jobs)}r{n}"
                ids.append(key)
                rows[key] = digest(encode(variant))
            require(len(rows) <= 2048 and len(jobs) < 512)
            jobs.append(dict(file=index, position=position, needs=[base + names.index(k) for k in needs],
                             rows=ids, reusable="uses" in job, review=sorted(review), **details))
    source = digest(encode([[p, sources[p][1]] for p in paths]))
    executable = set()
    for job in jobs:
        job["callee_jobs"] = []
        if "0" in job["calls"]:
            target = job["calls"]["0"]
            job["callee_jobs"] = [i for i, other in enumerate(jobs) if other["file"] == target]
            require(job["callee_jobs"])
        elif not job["reusable"]:
            executable.update(job["rows"])
    output = {}
    profiles = {}
    stage_name = "profile policy, pins or missing input files"
    if policy is not None:
        require(set(policy) in ({"source", "profiles"}, {"source", "profiles", "admission"})
                and policy["source"] == source)
        raw_profiles = policy["profiles"]
        require(type(raw_profiles) is dict)
        for key, spec in raw_profiles.items():
            require(key in executable and all(check["timeout"] <= 900 for check in spec["checks"]))
            job = jobs[int(key[1:key.index("r")])]
            direct = job["commands"]
            if direct and all(direct):
                require(direct == [COMMANDS.get(" ".join(c["argv"])) for c in spec["checks"]])
                require(all(arg and not any(ch.isspace() for ch in arg)
                            for c in spec["checks"] for arg in c["argv"]))
            payload, profiles[key] = render_profile(root, spec)
            output.update({key + "/" + name: data for name, data in payload.items()})
        if "admission" in policy:
            output["admission.json"] = render_admission(files, jobs, raw_profiles, policy["admission"])
    plan = dict(active=False, source=source, files=files, jobs=jobs, rows=rows, profiles=profiles,
                missing=sorted(executable - profiles.keys()), waves=list(sequence(jobs)),
                parser=yaml.__version__,
                converter=digest(SCRIPT.read_bytes()), renderer=digest(LOCK.read_bytes()))
    if workflows is not None:
        plan["selected"] = sorted(workflows)
    stage_name = "workflow ordering or Tix validation"
    output["workflow.ttl"] = turtle(plan)
    subprocess.run(["tix", "workflow", "validate", "-"], input=output["workflow.ttl"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    output["map.json"] = encode(plan)
    plan["digest"] = digest(encode({k: digest(v) for k, v in output.items()}))
    return plan, output


def verify(folder, output):
    require(folder.is_dir() and not folder.is_symlink())
    expected = set(output) | {str(Path(p).parent) for p in output if "/" in p}
    for file in folder.rglob("*"):
        key = file.relative_to(folder).as_posix()
        require(not file.is_symlink() and key in expected)
        expected.remove(key)
        if key in output:
            require(file.is_file() and file.stat().st_size == len(output[key])
                    and file.read_bytes() == output[key])
        else:
            require(file.is_dir())
    require(not expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--workflow", action="append", dest="workflows")
    parser.add_argument("--policy", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--verify")
    args = parser.parse_args()
    global stage_name
    stage_name = "source or policy path"
    root = args.root.resolve(strict=True)
    policy = None
    if args.policy:
        require(not args.policy.resolve().is_relative_to(root))
        policy = ci["parse"](args.policy.read_text())
    plan, output = convert(root, policy, workflows=args.workflows)
    stage_name = "approval digest or output integrity"
    if args.verify is not None:
        require(args.out and plan["digest"] == args.verify)
    if args.out:
        folder = args.out
        require(not folder.resolve().is_relative_to(root))
        if not folder.exists() and args.verify is None:
            require(not folder.is_symlink())
            with tempfile.TemporaryDirectory(dir=folder.parent) as temp:
                stage = Path(temp) / "candidate"
                stage.mkdir()
                for name, data in output.items():
                    (stage / name).parent.mkdir(exist_ok=True)
                    (stage / name).write_bytes(data)
                stage.rename(folder)
        verify(folder, output)
    print(json.dumps(plan, sort_keys=True))


if __name__ == "__main__":
    stage_name = "arguments"
    try:
        main()
    except Exception:
        print(f"Conversion refused. Check {stage_name}.", file=sys.stderr)
        sys.exit(2)
