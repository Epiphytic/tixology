"""Prepare a review-only conversion from a frozen GitHub Actions checkout."""
import argparse
import itertools
import json
import runpy
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

SCRIPT = Path(__file__).resolve()
LOCK = SCRIPT.parents[4] / "integrations/agent-turn/skills/ci-setup/ci_lock.py"
ci = runpy.run_path(str(LOCK))
require, encode, digest = (ci[k] for k in ("require", "encode", "digest"))
COMMANDS = {"cargo test --frozen": "cargo-test-frozen",
            "cargo check --frozen": "cargo-check-frozen",
            "cargo fmt --check": "cargo-fmt-check"}
FIELDS = set("""name on run-name permissions concurrency defaults env jobs needs uses with
if runs-on outputs strategy timeout-minutes continue-on-error steps services container
environment secrets id run shell working-directory inputs runs using description
matrix include exclude fail-fast max-parallel push pull_request workflow_call workflow_dispatch
branches paths tags types branches-ignore paths-ignore tags-ignore schedule""".split())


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


def load(root):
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

    for file in sorted(directory.iterdir()):
        if file.suffix in (".yaml", ".yml"):
            visit(file.relative_to(root).as_posix(), [])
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
        conditions.append(condition if condition in (None, "always()", "failure()", "success()",
                                                     "cancelled()") else "opaque")
        review.update(k if k in FIELDS else "unknown" for k in step)
    return dict(calls=calls, commands=commands, conditions=conditions)


def convert(root, policy):
    global stage_name
    stage_name = "workflow YAML or local references"
    sources, edges = load(root)
    paths = sorted(sources)
    files = []
    jobs = []
    rows = {}
    for index, path in enumerate(paths):
        doc, sha = sources[path]
        entry = dict(sha256=sha, fields=shape(doc), review=sorted(
            {k if k in FIELDS else "unknown" for k in doc if k not in ("jobs", "name")}))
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
            steps = job.get("steps", [])
            require(isinstance(steps, list) and bool(steps) != ("uses" in job))
            if "runs-on" in job:
                runner = job["runs-on"]
                if "macos" in str(runner).lower() or "windows" in str(runner).lower():
                    review.add("unsupported-platform")
                elif runner not in ("ubuntu-latest", "ubuntu-22.04", "ubuntu-24.04"):
                    review.add("resolve-platform")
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
                variants = matrix(job.get("strategy"))
            except (KeyError, TypeError, ValueError):
                variants = []
                review.add("unsupported-matrix")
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
        require(set(policy) == {"source", "profiles"} and policy["source"] == source)
        for key, spec in policy["profiles"].items():
            require(key in executable and all(check["timeout"] <= 900 for check in spec["checks"]))
            job = jobs[int(key[1:key.index("r")])]
            direct = job["commands"]
            if direct and all(direct):
                require(direct == [COMMANDS.get(" ".join(c["argv"])) for c in spec["checks"]])
                require(all(arg and not any(ch.isspace() for ch in arg)
                            for c in spec["checks"] for arg in c["argv"]))
            payload, profiles[key] = ci["render"](root, spec)
            output.update({key + "/" + name: data for name, data in payload.items()})
    plan = dict(active=False, source=source, files=files, jobs=jobs, rows=rows, profiles=profiles,
                missing=sorted(executable - profiles.keys()), waves=list(sequence(jobs)),
                parser=yaml.__version__,
                converter=digest(SCRIPT.read_bytes()), renderer=digest(LOCK.read_bytes()))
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
    plan, output = convert(root, policy)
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
