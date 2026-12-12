"""Profile signed staged RDF uploads and paged reads on disposable hosts."""

from collections import defaultdict
from contextlib import closing
from functools import partial
import json
import math
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

from rdf_revision_index import (
    DESTINATION, OPERATOR, ROUTE, build_signer, manifest, native, pack, project_db,
    signed_post, validate, worker,
)


def shards(count):
    # A single directed chain keeps degree and query size independent of scale.
    batches = []
    for start in range(0, count, 8192):
        parts = pack(f"<urn:s:{i}> <urn:p> <urn:s:{i+1}> .\n".encode()
                     for i in range(start, min(start + 8192, count)))
        if len(parts) > 64 or sum(map(len, parts)) > 2 * 1024**2:
            raise ValueError("stage exceeds publication budget")
        batches.append(parts)
    return batches


def summarize(values):
    if not values:
        raise ValueError("missing profile samples")
    ordered = sorted(values)
    n = len(ordered)
    return {"n": n, "min": round(ordered[0], 3), "max": round(ordered[-1], 3),
            "p50": round(ordered[math.ceil(n * .50) - 1], 3),
            "p95": round(ordered[math.ceil(n * .95) - 1], 3)}


def check_resume(stage, previous, sent, total):
    if stage["id"] != previous or stage["missing"] != list(range(sent, total)):
        raise ValueError("restart lost the original upload or its accepted parts")


def check_page(page, last):
    expected = [2] if last else [0, 1]
    actual = [(row["iri"], row["depth"]) for row in page["entities"]]
    if page.get("complete", True) is not True or actual != [(f"urn:s:{i}", i) for i in expected]:
        raise ValueError("unexpected or incomplete neighborhood")
    marker, absent = ("sha256", "cursor") if last else ("cursor", "sha256")
    if page[absent] is not None or not isinstance(page[marker], str) or len(page[marker]) != 64:
        raise ValueError("missing or unexpected cursor or digest")


def check_index(db, counts):
    actual = dict(db.execute("""
        SELECT source, count(a.revision)
        FROM rdf_index_revisions r LEFT JOIN rdf_assertions a ON a.revision=r.id
        WHERE r.version=1 AND r.ready=1 AND r.retired=0
        GROUP BY r.id HAVING count(a.revision)=r.assertions
    """))
    if (actual != {f"profile-{i}": n for i, n in enumerate(counts)}
            or db.execute("SELECT count(*) FROM rdf_index_revisions").fetchone() != (len(counts),)
            or db.execute("SELECT 1 FROM rdf_publication_parts LIMIT 1").fetchone()):
        raise ValueError("unexpected revision, missing index rows or archive fallback")
    return sum(actual.values())


def measure(host, state, signer, count, samples, resource_host=None):
    batches = shards(count)
    wire_bytes = sum(len(part) for parts in batches for part in parts)
    if 8 * wire_bytes + 512 * count > 128 * 1024**2:
        raise ValueError("workload exceeds index reservation")
    ms = defaultdict(list)
    sizes = defaultdict(list)
    advances = []
    resources = {}

    def fixture(phase, **kwargs):
        instance = host(state, **kwargs)
        if resource_host is None:
            return instance
        from host_resources import observed
        return observed(instance, resource_host, resources, phase)

    def send(route, body, metric, **kwargs):
        return signed_post(origin, signer, route, body, samples=ms[metric],
                           response_sizes=sizes[metric], **kwargs)

    def begin(index):
        return signed_post(origin, signer, ROUTE, {
            "destination": DESTINATION, "source": f"profile-{index}", "expected_version": 0,
            "manifest": manifest(batches[index]), "policy": "trust_import",
        })

    def part(stage, i, data):
        send(f"{ROUTE}/{stage['id']}/parts/{i}", data, "part")

    # Kill the first process halfway through the first stage, then send only missing parts.
    sent = len(batches[0]) // 2
    with fixture("interrupt", crash_on_exit=True) as origin:
        signed_post(origin, signer, "/bootstrap", {"recipient": OPERATOR}, 201)
        original = begin(0)
        for i in range(sent):
            part(original, i, batches[0][i])

    with fixture("publish") as origin:
        for index, parts in enumerate(batches):
            stage = begin(index)
            if index == 0:
                check_resume(stage, original["id"], sent, len(parts))
            elif stage["missing"] != list(range(len(parts))):
                raise ValueError("new stage already has parts")
            for i in stage["missing"]:
                part(stage, i, parts[i])
            commit = f"{ROUTE}/{stage['id']}/commit"
            start = len(ms["advance"])
            validate(partial(send, metric="advance"), commit)
            advances.append(len(ms["advance"]) - start)
            ms["validation_total"].append(sum(ms["advance"][start:]))
            if send(commit, {}, "commit")["version"] != 1:
                raise ValueError("unexpected revision after commit")

    with fixture("read") as origin:
        query = {"root": "urn:s:0", "direction": "outgoing", "depth": 2,
                 "predicates": ["urn:p"], "page_size": 2}
        route = "/imports/rdf-neighborhood"
        # Each first page retains one of eight sessions per actor. Continuations can replay.
        digest = None
        for i in range(samples + 1):
            if i < 8:
                first = send(route, query, "warm_first" if i else "cold_first")
                check_page(first, False)
            last = send(route, {**query, "cursor": first["cursor"]}, "continuation")
            check_page(last, True)
            if digest is not None and last["sha256"] != digest:
                raise ValueError("neighborhood changed during profiling")
            digest = last["sha256"]

    counts = [sum(part.count(b"\n") for part in parts) for parts in batches]
    with closing(sqlite3.connect(project_db(state))) as db:
        indexed = check_index(db, counts)
    return {**({"host_resources": resources} if resource_host else {}),
            "wire_statements": count, "wire_bytes": wire_bytes, "indexed_rows": indexed,
            "sources": len(batches), "resumed_parts": sent, "advances_per_source": advances,
            "ms": {name: summarize(values) for name, values in ms.items()},
            "response_bytes": {name: summarize(values) for name, values in sizes.items()}}


def run(args):
    hosts = {"native": partial(native, release=True, executable=args.native),
             "workerd": partial(worker, config=args.worker_config)}
    signer = build_signer()
    for label in [args.host] if args.host else hosts:
        for count in args.sizes or [1000, 10000, 100000]:
            with TemporaryDirectory(prefix="tix-rdf-profile-") as directory:
                report = measure(hosts[label], Path(directory) / "state", signer, count, args.samples,
                                 label if args.host_resources else None)
            if args.host_resources and label == "workerd":
                from host_resources import bundle_sizes
                report.update(bundle_sizes(args.worker_config, args.baseline_worker))
            print(json.dumps({"host": label, **report}, sort_keys=True), flush=True)
