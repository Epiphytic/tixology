"""Measure Git-pinned repository ontology inputs without publishing them."""
import argparse
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

from rdflib import BNode

from rdf_revision_index import manifest, pack
from run import ROOT

sys.path.insert(0, str(ROOT / "integrations/agent-turn/scripts"))
try:
    from repository_ontology import (
        FAMILIES, history_graph, local_git_environment, read_ontology, read_tree_file, statement,
    )
finally:
    sys.path.pop(0)


LIMITS = dict(parts=64, wire_bytes=2 * 1024**2, statements=8192,
              part_bytes=48 * 1024, part_statements=256, blank_nodes=256)


STAGE_LIMITS = dict(LIMITS, parts=128, wire_bytes=5 * 1024**2, statements=20480)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def workload(key, graph, limits=LIMITS):
    # Keep the draft's lexical sort, then number blank nodes in encounter
    # order (subject before object) across the entire packed document.
    labels = {}

    def scoped(term):
        if not isinstance(term, BNode):
            return term
        return labels.setdefault(term, BNode(f"b{len(labels)}"))

    lines = [statement(tuple(map(scoped, triple))) for triple in sorted(graph, key=statement)]
    wire = b"".join(lines)
    too_long = any(len(line) > limits["part_bytes"] for line in lines)
    # The shared packer assumes every line fits. Never advertise an empty
    # leading part or produce a descriptor for an unrepresentable statement.
    parts = None if too_long else pack(lines)
    sizes = None if too_long else list(map(len, parts))
    counts = None if too_long else [part.count(b"\n") for part in parts]
    metrics = dict(statements=len(lines), wire_bytes=len(wire), blank_nodes=len(labels),
                   parts=None if too_long else len(parts))
    exceeded = [name for name, value in metrics.items()
                if value is not None and value > limits[name]]
    if too_long:
        exceeded.append("part_bytes")
    elif max(counts, default=0) > limits["part_statements"]:
        raise ValueError("packer violated part statement budget")
    # The transport format can describe up to 1280 parts even though the
    # publication limit is lower. Keep valid over-budget manifests for review.
    encoded = manifest(parts) if parts is not None and len(parts) <= 1280 else None
    return dict(id=key, **metrics, wire_sha256=sha256(wire).hexdigest(),
                manifest=encoded,
                manifest_sha256=sha256(bytes.fromhex(encoded)).hexdigest() if encoded else None,
                part_bytes=sizes, part_statements=counts, exceeded=sorted(exceeded))


def family(read, name):
    ontology = read_ontology(read, name)
    limits = LIMITS if name == "history" else STAGE_LIMITS
    closure = workload("repo-" + name, ontology.graph, limits)
    files = {}
    for path in sorted(ontology.paths):
        raw = read(path)
        # Exact repo paths are injective even when a path contains dots,
        # hyphens or names resembling a flattened family/file pair.
        files[path] = dict(raw_bytes=len(raw), raw_sha256=sha256(raw).hexdigest(),
                           **workload("file:" + path, history_graph(raw), limits))
    duplicates = sum(item["statements"] for item in files.values()) - closure["statements"]
    fallback = bool(closure["exceeded"])
    return dict(limits=limits, closure=closure, files=files, duplicates=duplicates,
                selected=[item["id"] for item in files.values()] if fallback else [closure["id"]],
                oversized_files=[path for path, item in files.items() if item["exceeded"]])


def repository_workloads(revision):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=ROOT, env=local_git_environment())

    commit = git("rev-parse", "--verify", "--end-of-options", revision + "^{commit}").decode().strip()

    @lru_cache(maxsize=None)
    def read(path):
        return read_tree_file(git, commit, path)

    return dict(revision=commit, limits=LIMITS,
                families={name: family(read, name) for name in sorted(FAMILIES)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", default="HEAD", help="Git commit or ref (default HEAD)")
    print(canonical(repository_workloads(parser.parse_args().revision)))
