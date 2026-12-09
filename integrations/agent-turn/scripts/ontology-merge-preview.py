#!/usr/bin/env python3
"""Prepare an exact Git tree for fresh review after the base advances."""
# /// script
# dependencies = ["rdflib==7.6.0"]
# ///

import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from rdflib import BNode, OWL, URIRef

from repository_ontology import OntologyError, local_git_environment, read_ontology, read_tree_file

HISTORY = "docs/ontology/history.ttl"
SPECIFICATION = "docs/ontology/specification.ttl"
NAMESPACE = "urn:tixology:repo:"
INCLUDES = URIRef(NAMESPACE + "includes")
NUMBER = URIRef(NAMESPACE + "number")
OID = re.compile(r"[0-9a-f]{40}")


class Rework(Exception):
    def __init__(self, reason, **details):
        self.report = {"reason": reason, **details}


def git(*args, data=None, index=None, allowed=(0,)):
    env = local_git_environment()
    if index is not None:
        env["GIT_INDEX_FILE"] = str(index)
    result = subprocess.run(["git", *args], input=data, capture_output=True,
                            env=env, timeout=30)
    if result.returncode not in allowed:
        raise Rework("git_operation_failed", operation=args[0])
    return result.stdout, result.returncode


def output(*args, **options):
    return git(*args, **options)[0]


def read_graph(commit, path):
    family = Path(path).stem
    ontology = read_ontology(lambda module: read_tree_file(output, commit, module), family)
    triples = set(ontology.graph)
    if any(isinstance(term, BNode) for triple in triples for term in triple):
        raise Rework("blank_nodes_need_review", path=path)
    return triples


def values(triples):
    grouped = defaultdict(set)
    for subject, predicate, obj in triples:
        grouped[subject, predicate].add(obj)
    return grouped


def expected_graph(ancestor, base, head, path):
    old, left, right = (values(read_graph(commit, path)) for commit in (ancestor, base, head))
    expected = set()
    numbers = {}
    for subject, predicate in sorted(old.keys() | left.keys() | right.keys()):
        prior, a, b = (version.get((subject, predicate), set()) for version in (old, left, right))
        if a == prior or a == b:
            selected = b
        elif b == prior:
            selected = a
        elif predicate in (INCLUDES, OWL.imports) and prior <= a and prior <= b:
            selected = a | b
        else:
            raise Rework("divergent_values", path=path, subject=str(subject), predicate=str(predicate))
        if predicate == NUMBER and path == HISTORY:
            if len(selected) > 1:
                raise Rework("multiple_pull_request_numbers", path=path, subject=str(subject))
            for number in selected:
                if numbers.setdefault(number, subject) != subject:
                    raise Rework("duplicate_pull_request_number", path=path, number=str(number))
        expected.update((subject, predicate, obj) for obj in selected)
    return expected


def repair_history(tree, entries, directory):
    blobs = []
    for entry, stage in zip(entries, (b"1", b"2", b"3"), strict=True):
        metadata, separator, path = entry.partition(b"\t")
        mode, oid, actual_stage = metadata.split()
        if (separator != b"\t" or path != HISTORY.encode()
                or mode != b"100644" or actual_stage != stage):
            raise Rework("git_conflict_needs_manual_resolution")
        file = directory / stage.decode()
        file.write_bytes(output("cat-file", "blob", oid.decode()))
        blobs.append(file)

    merged = output("merge-file", "--union", "-p", *map(str, (blobs[1], blobs[0], blobs[2])))
    index = directory / "index"
    blob = output("hash-object", "-w", "--stdin", data=merged).decode().strip()
    output("read-tree", tree, index=index)
    output("update-index", "--cacheinfo", f"100644,{blob},{HISTORY}", index=index)
    return output("write-tree", index=index).decode().strip()


def preview(base, head):
    for commit in (base, head):
        if not OID.fullmatch(commit) or output("cat-file", "-t", commit) != b"commit\n":
            raise Rework("exact_commit_required")

    ancestors = output("merge-base", "--all", base, head).decode().splitlines()
    if len(ancestors) != 1:
        raise Rework("single_merge_base_required")
    expected = {path: expected_graph(ancestors[0], base, head, path)
                for path in (HISTORY, SPECIFICATION)}

    result, code = git("merge-tree", "--write-tree", "-z", base, head, allowed=(0, 1))
    tree_bytes, _, remainder = result.partition(b"\0")
    tree = tree_bytes.rstrip(b"\n").decode()
    if not OID.fullmatch(tree):
        raise Rework("invalid_git_tree")
    if code == 1:
        entries = remainder.split(b"\0\0", 1)[0].split(b"\0")
        if len(entries) != 3:
            raise Rework("git_conflict_needs_manual_resolution")
        with TemporaryDirectory(prefix="tix-ontology-preview-") as directory:
            tree = repair_history(tree, entries, Path(directory))

    for path, triples in expected.items():
        if read_graph(tree, path) != triples:
            raise Rework("tree_graph_differs", path=path)
    return {"status": "review_required", "tree": tree, "merge_base": ancestors[0],
            "history_conflict_resolved": code == 1}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", help="Full commit ID for the current target branch")
    parser.add_argument("head", help="Full commit ID for the previously reviewed candidate")
    args = parser.parse_args()
    try:
        result = preview(args.base, args.head)
    except (Rework, OntologyError) as exc:
        result = {"status": "rework_required", **exc.report}
    except (OSError, ValueError, subprocess.TimeoutExpired):
        result = {"status": "rework_required", "reason": "cannot_verify_exact_tree"}
    print(json.dumps({"base": args.base, "head": args.head, **result}, sort_keys=True))
    return int(result["status"] != "review_required")


if __name__ == "__main__":
    raise SystemExit(main())
