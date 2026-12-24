"""Export the reviewed source contract without executing any workflow code."""
import argparse
import itertools
import json
import subprocess
from pathlib import Path

import yaml

BASE = "6e62997b184c2eb0d6d3aae79fa469e73e2b0d8a"
TARGET = {
    "tix-shadow/qualify": "05 manual listener and scheduling qualification",
    "ci-images/build": "06 privileged offline image test, registry push, digest and cleanup",
    "macos-file-events/qualify": "06 macOS native event qualification",
    "phase-checks/release-checks": "07 expand installer, RDF and terminal checks",
    "phase-checks/workflow-handoffs": "07 expand observer checks",
    "phase-checks/smoke": "07 exact diff selector, script fixtures and changed crates",
    "phase-checks/quality": "07 isolated suite checks with logs, measurements and artifact export",
    "prepare-release/prepare": "08 privileged release notes branch push and operator summary",
    "release-checks/install": "07 disposable Linux installer, signed APT and keyring",
    "release-checks/rdf-preflight": "07 native Linux and macOS RDF vectors",
    "release-checks/codex-native": "07 isolated terminal qualification with staged CLI versions",
    "release-preview/preview": "08 read-only notes validation at trusted PR head",
    "release/select": "09 trusted version selection, tag and PR outputs",
    "release/checks": "09 aggregate reusable phase verdicts",
    "release/build": "09 native target compile, smoke, attest and stage assets",
    "release/publish": "09 bundle, attest and publish immutable release",
    "workflow-handoffs/handoffs": "07 SQLite and local workerd restart tests",
}


def git(*args):
    return subprocess.check_output(["git", *args], cwd=Path(__file__).resolve().parent)


def expand(matrix):
    if not matrix:
        return [{}]
    if set(matrix) == {"include"}:
        return matrix["include"]
    if {"include", "exclude"} & matrix.keys() or not all(
        isinstance(v, list) for v in matrix.values()
    ):
        raise ValueError("review changed matrix semantics")
    return [dict(zip(matrix, row)) for row in itertools.product(*matrix.values())]


def inventory(ref):
    sha = git("rev-parse", "--verify", "--end-of-options", ref + "^{commit}").decode().strip()
    inputs, actions, workflows, jobs = {}, {}, {}, {}
    for record in git("ls-tree", "-rz", "--full-tree", sha).decode().split("\0"):
        if not record:
            continue
        meta, path = record.split("\t", 1)
        inputs[path] = meta
        if path.startswith(".github/workflows/") and path.endswith((".yml", ".yaml")):
            workflows[Path(path).stem] = yaml.load(git("cat-file", "blob", sha + ":" + path),
                                                   Loader=yaml.BaseLoader)
        if path.startswith(".github/actions/") and path.endswith(("/action.yml", "/action.yaml")):
            actions[path.split("/")[2]] = yaml.load(git("cat-file", "blob", sha + ":" + path),
                                                    Loader=yaml.BaseLoader)
    for workflow, spec in workflows.items():
        for key, job in spec["jobs"].items():
            name = workflow + "/" + key
            jobs[name] = dict(
                target=TARGET[name],
                rows=expand(job.get("strategy", {}).get("matrix", {})),
                permissions=job.get("permissions", spec.get("permissions", "repository default")),
                calls=Path(job["uses"]).stem if "uses" in job else None,
            )
    expected = set(TARGET)
    if "tix-shadow" not in workflows:
        expected.remove("tix-shadow/qualify")
    if jobs.keys() != expected:
        raise ValueError("review removed jobs")
    return dict(revision=sha, workflows=workflows, actions=actions, jobs=jobs, inputs=inputs)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ref", default=BASE)
    print(json.dumps(inventory(parser.parse_args().ref), indent=2, sort_keys=True))
