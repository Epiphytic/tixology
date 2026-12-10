"""Compare signed HTTP reads and writes on fresh local native and Worker hosts."""
import argparse
from collections import defaultdict
from contextlib import closing
from dataclasses import dataclass
from functools import partial
import gzip
import http.client
import json
import math
import os
import platform
import statistics
import sqlite3
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit
from pathlib import Path

from rdf_linked_intake import RELATION, REPOSITORY
from rdf_neighborhood import ROUTE as NEIGHBORHOOD
from rdf_revision_index import (
    OPERATOR, ROUTE as STAGE, SECRET as RDF_SECRET, authorize, build_signer, manifest, pack, project_db, signed_post,
)
from run import ROOT, native, worker

SECRET = f"{1:064x}"  # Disposable fixture operator, used only on loopback.


def profile_tasks(call, count):
    ranks = []
    for i in range(count + 1):
        node_id = f"task{i}"
        priority = i % 256
        call("POST", "/nodes", {
            "id": node_id, "path": f"/task/{i:08d}/", "title": node_id, "priority": priority,
        }, 201)
        ranks.append((-priority, i))
    ordered = [f"task{i}" for _, i in sorted(ranks)]

    _, first_page = call("GET", "/tasks/ready", None, 200)
    assert [task["id"] for task in first_page] == ordered[:100]
    if len(ordered) > 100:
        _, second_page = call("GET", "/tasks/ready?after=" + first_page[-1]["path"], None, 200)
        assert [task["id"] for task in second_page] == ordered[100:200]

    print(f"task queue workload: {len(ordered)} tasks, {min(len(ordered), 256)} priority levels", flush=True)
    measurements = {"ready page": [], "claim-next": [], "heartbeat": [], "complete": []}
    for i, expected in enumerate(ordered):
        ready_time, page = call("GET", "/tasks/ready", None, 200)
        assert [task["id"] for task in page] == ordered[i:i + 100]
        claimed, lease = call("POST", "/tasks/claim-next", {"lease_seconds": 30}, 200)
        node_id = lease["task"]["id"]
        if node_id != expected:
            raise RuntimeError(f"unexpected claim order: {node_id}")
        task = f"/tasks/{node_id}"
        renewed, _ = call("POST", task + "/heartbeat", {"lease_seconds": 30, "token": lease["token"]}, 200)
        completed, _ = call("POST", task + "/complete", {"token": lease["token"]}, 200)
        if i:
            measurements["ready page"].append(ready_time)
            measurements["claim-next"].append(claimed)
            measurements["heartbeat"].append(renewed)
            measurements["complete"].append(completed)
    return measurements


def profile_phase_acceptance(call, count):
    call("POST", "/phases", {"id": "producer", "path": "/task/producer/"}, 201)
    measurements = {"phase claim-next": [], "phase ready page": [], "phase accept (100 tasks)": []}
    queue_sizes = {
        "blocked": max(3 * count, 101),
        "released": max(count + 1, 101),
    }
    for phase, size in queue_sizes.items():
        branch = f"/task/{phase}/"
        call("POST", "/phases", {"id": phase, "path": branch}, 201)
        call("POST", f"/phases/{phase}/prerequisites", {"phase": "producer"}, 201)
        ids = []
        for i in range(size):
            task = f"{phase}-{i:08d}"
            ids.append(task)
            call("POST", "/nodes", {"id": task, "path": f"{branch}{i:08d}/", "title": task}, 201)
        call("POST", f"/phases/{phase}/accept", {"tasks": ids[:101]}, 400)
        for offset in range(0, size, 100):
            batch = ids[offset:offset + 100]
            took, response = call("POST", f"/phases/{phase}/accept", {"tasks": batch}, 200)
            assert len(response["tasks"]) == len(batch)
            if len(batch) == 100:
                measurements["phase accept (100 tasks)"].append(took)
    revision = "a" * 40
    call("POST", "/phases/producer/progress", {
        "expected_revision": None, "revision": revision,
        "stage": "review_approved", "evidence": "profile fixture",
    }, 200)
    call("POST", "/phases/released/prerequisites/producer/override", {
        "revision": revision, "reason": "profile fixture",
    }, 200)
    print(f"phase queue workload: {queue_sizes}", flush=True)
    for i in range(count + 1):
        ready_time, page = call("GET", "/tasks/ready", None, 200)
        task = f"released-{i:08d}"
        assert page[0]["id"] == task
        assert len(page) == min(100, queue_sizes["released"] - i)
        claim_time, lease = call("POST", "/tasks/claim-next", {"lease_seconds": 30}, 200)
        assert lease["task"]["id"] == task
        call("POST", f"/tasks/{task}/complete", {"token": lease["token"]}, 200)
        if i:
            measurements["phase ready page"].append(ready_time)
            measurements["phase claim-next"].append(claim_time)
    return measurements


def server_processes(host):
    """Return RSS and CPU time for this profiler's server descendants."""
    rows = subprocess.check_output(["ps", "-axo", "pid=,ppid=,rss=,time=,comm="], text=True)
    processes = {}
    for row in rows.splitlines():
        pid, parent, rss, cpu, command = row.split(None, 4)
        processes[int(pid)] = (int(parent), int(rss), cpu, os.path.basename(command))

    def owned(pid):
        while pid in processes:
            if pid == os.getpid():
                return True
            pid = processes[pid][0]
        return False

    def seconds(cpu):
        total = 0
        for field in cpu.split(":"):
            days, separator, value = field.partition("-")
            total = 60 * total + (86400 * int(days) + float(value) if separator else float(days))
        return total

    executable = "tixology-native" if host is native else "workerd"
    return {pid: (rss, seconds(cpu)) for pid, (_, rss, cpu, name) in processes.items()
            if name == executable and owned(pid)}


def server_rss_kib(host):
    return sum(rss for rss, _ in server_processes(host).values())


def rdf_resources(before, after):
    return {
        "rss_before_kib": sum(rss for rss, _ in before.values()) if before else None,
        "rss_after_kib": sum(rss for rss, _ in after.values()) if after else None,
        "process_cpu_s": round(sum(after[pid][1] - cpu for pid, (_, cpu) in before.items()), 2)
        if before and before.keys() == after.keys() else None,
    }


@dataclass
class RdfWorkload:
    parts: list[bytes]
    rejection: str | None = None
    files: tuple[str, ...] = ()

    @property
    def assertions(self):
        return sum(part.count(b"\n") for part in self.parts)


FANOUT = "urn:profile:fanout"
PUBLICATION_LIMIT = "RDF publication exceeds staged limits"
TRANSPORT_LIMIT = "noncanonical staged RDF transport document"


def rdf_workloads():
    workloads = {}
    for count in (1000, 8192, 8193, 10000, 100000):
        parts = pack(f'<urn:profile:s:{index:06}> <urn:profile:p> "value" .\n'.encode()
                     for index in range(count))
        workloads[f"named-{count}"] = RdfWorkload(
            parts, "publication-limit" if count > 8192 else None,
        )
    for count in (256, 257):
        # The first edge introduces each new label in order. Seven more
        # predicates connect each node to the same successor in one component.
        lines = (f"_:b{node} <urn:profile:p:{edge}> _:b{(node + 1) % count} .\n".encode()
                 for node in range(count) for edge in range(8))
        workloads[f"dense-{count}"] = RdfWorkload(
            pack(lines), "blank-limit" if count > 256 else None,
        )
    for label, count in (("visible", 33), ("hidden", 4096), ("hidden-over", 4097)):
        predicate = RELATION if label == "visible" else "urn:tixology:node:rdf-profile:private"
        lines = (f"<{FANOUT}> <{predicate}> <urn:profile:{label}:{index:04}> .\n".encode()
                 for index in range(count))
        workloads[label] = RdfWorkload(pack(lines), "degree-limit" if label == "hidden-over" else None)
    return workloads


def repository_workloads(revision):
    # Use the same import closure and lexical Turtle parser as repository sync.
    sys.path.insert(0, str(ROOT / "integrations/agent-turn/scripts"))
    try:
        from repository_ontology import (
            FAMILIES, history_graph, local_git_environment, read_ontology, read_tree_file, statement,
        )
    finally:
        sys.path.pop(0)

    def git_output(*args):
        return subprocess.check_output(["git", *args], cwd=ROOT, env=local_git_environment())

    def read(path):
        return read_tree_file(git_output, revision, path)

    from rdflib import BNode

    def workload(graph, files):
        # Sort by the parser's deterministic labels, then assign wire labels in
        # subject-before-object encounter order across the entire manifest.
        labels = {}
        parts = pack(statement(tuple(labels.setdefault(term, BNode(f"b{len(labels)}"))
                                     if isinstance(term, BNode) else term for term in triple))
                     for triple in sorted(graph, key=statement))
        over = len(parts) > 64 or sum(map(len, parts)) > 2 * 1024**2 or len(graph) > 8192
        return RdfWorkload(parts, "publication-limit" if over else None, tuple(files))

    for family in sorted(FAMILIES):
        ontology = read_ontology(read, family)
        closure = workload(ontology.graph, ontology.paths)
        yield "repo-" + family, closure
        if closure.rejection:
            for path in sorted(ontology.paths):
                label = str(Path(path).relative_to("docs/ontology").with_suffix("")).replace("/", "-")
                yield "file-" + label, workload(history_graph(read(path)), [path])


def rdf_http(origin, signer):
    # The staged fixture times signed requests after signing, including a fresh
    # loopback connection. Keep its raw part handling and receipt decoding.
    post = partial(signed_post, origin, signer, project="/projects/rdf-profile")

    def get(route):
        address = urlsplit(origin)
        target = "/projects/rdf-profile" + route
        authorization = authorize(signer, origin, "GET", target, b"", RDF_SECRET)
        with closing(http.client.HTTPConnection(address.hostname, address.port, timeout=30)) as client:
            client.request("GET", target, headers={"Authorization": authorization})
            response = client.getresponse()
            body = response.read()
            assert response.status == 200, (route, response.status, body)
            return json.loads(body)

    return post, get


def prepare_rdf(post, binding, workload):
    return post(STAGE, {**binding, "expected_version": 0, "manifest": manifest(workload.parts)})


def resume_rdf(post, get, binding, workload, stage, sent):
    reopened = prepare_rdf(post, binding, workload)
    route = f"{STAGE}/{stage['id']}"
    status = get(route)
    assert status["id"] == reopened["id"] == stage["id"]
    assert status["missing"] == reopened["missing"] == list(range(sent, len(workload.parts)))
    return route


def measure_rdf_upload(post, get, binding, workload, observations, *, checkpoint=None):
    stage, sent = checkpoint or (prepare_rdf(post, binding, workload), 0)
    resume_part = min(1, len(workload.parts))
    route = f"{STAGE}/{stage['id']}"
    parts = workload.parts
    if workload.rejection == "publication-limit":
        # The publication gate checks the manifest before activating a revision.
        # Sending every part would only qualify transfer staging.
        reply = post(route + "/commit", {}, status=413, samples=observations["rejected-commit"])
        assert reply["error"] == PUBLICATION_LIMIT, reply
        status, rejection_phase = 413, "commit"
    else:
        if sent == 0 and resume_part:
            post(f"{route}/parts/0", parts[0], samples=observations["part"])
            sent = resume_part
        route = resume_rdf(post, get, binding, workload, stage, sent)
        degree_limit = workload.rejection == "degree-limit"
        degree_error = "RDF adjacency partition exceeds its degree limit"
        rejection_phase = None
        for index in range(sent, len(parts)):
            reply = post(f"{route}/parts/{index}", parts[index], status=(200, 413) if degree_limit else 200,
                         samples=observations["part"])
            if "error" in reply:
                assert degree_limit and index == len(parts) - 1 and reply["error"] == degree_error, reply
                observations["rejected-part"].append(observations["part"].pop())
                status, rejection_phase = 413, "part"
                break
            sent += 1
        if rejection_phase is None:
            expected_error = {
                "blank-limit": (400, TRANSPORT_LIMIT),
                "degree-limit": (413, degree_error),
            }.get(workload.rejection)
            status, error = expected_error or (200, None)
            metric = "advance-before-rejection" if error else "advance"
            for _ in range(1024):
                reply = post(route + "/advance", {}, status=(200, status), samples=observations[metric])
                if "error" in reply:
                    assert reply["error"] == error, reply
                    observations["rejected-advance"].append(observations[metric].pop())
                    rejection_phase = "advance"
                    break
                if reply["validated"]:
                    assert error is None, reply
                    break
            else:
                raise AssertionError("validation did not finish in 1024 advances")

    if workload.rejection:
        post(route + "/abort", {})
        assert post(STAGE + "/version", binding)["version"] == 0
        return {"result": "rejected", "parts_sent": sent, "status": status,
                "phase": rejection_phase, "error": reply["error"]}

    receipt = post(route + "/commit", {}, samples=observations["commit"])
    assert receipt["version"] == 1 and receipt["state"] == "committed", receipt
    assert post(route + "/commit", {}) == receipt
    next_part = 0
    for index, expected in enumerate(parts):
        assert next_part == index
        page = post(STAGE + "/read", {**binding, "version": 1, "part": next_part},
                    samples=observations["part-read"])
        assert page["turtle"].encode() == expected, (binding, index)
        next_part = page["next_part"]
    assert next_part is None
    return {"result": "published", "parts_sent": sent, "parts_already_present_on_resume": resume_part}


def timing_summary(observations):
    return {metric: {
        "n": len(values), "p50_ms": round(statistics.median(values), 3),
        "p95_ms": round(sorted(values)[math.ceil(0.95 * len(values)) - 1], 3),
    } for metric, values in observations.items() if values}


def rdf_publication_mode(state, binding):
    path = project_db(state)
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as db:
        row = db.execute("""
            SELECT p.payload_stage IS NOT NULL, r.ready
            FROM rdf_publications p
            LEFT JOIN rdf_index_revisions r USING (destination, source, version)
            WHERE p.destination=:destination AND p.source=:source AND p.version=1
        """, binding).fetchone()
    assert row is not None, binding
    archived, ready = row
    # The payload records the commit path even if a later backfill adds an index.
    if archived:
        return "archive"
    assert ready == 1, (binding, row)
    return "indexed"


def profile_rdf_uploads(post, get, state, workload, bindings):
    groups = defaultdict(lambda: defaultdict(list))
    modes = []
    for index, binding in enumerate(bindings):
        observations = defaultdict(list)
        result = measure_rdf_upload(post, get, binding, workload, observations)
        mode = (rdf_publication_mode(state, binding)
                if result["result"] == "published" else "rejected")
        modes.append(mode)
        if index:
            for metric, values in observations.items():
                groups[mode][metric].extend(values)
    if result["result"] == "rejected":
        return {**result, "timings": timing_summary(groups["rejected"])}
    return {**result, "warmup_publication_mode": modes[0], "publication_modes": modes[1:],
            "timings": {mode: timing_summary(timings) for mode, timings in groups.items()}}


def rdf_report(**fields):
    print(json.dumps(fields, sort_keys=True), flush=True)


def profile_fanout(post, get, signer, workloads, samples, host, state):
    label = "sqlite" if host is native else "workerd"
    private_predicate = "urn:tixology:node:rdf-profile:private"
    destination = "/spec/fanout/"
    reader_secret = f"{2:064x}"
    reader = subprocess.check_output([signer, "pubkey"], text=True,
                                     env={**os.environ, "TIXOLOGY_SECRET_KEY": reader_secret}).strip()
    post("/nodes", {"id": "private", "path": "/task/profile-private/", "title": "Hidden predicate"}, 201)
    post("/grants", {"id": "fanout-read", "parent_id": "root-spec", "branch": destination,
                     "recipient": reader, "actions": ["read"], "delegable": False}, 201)
    leaves = [f'<urn:profile:visible:{index:04}> <urn:profile:title> "{index}" .\n'.encode()
              for index in range(33)]
    visible = RdfWorkload(pack([*b"".join(workloads["visible"].parts).splitlines(keepends=True), *leaves]))
    binding = {"destination": destination, "source": "fanout-visible"}
    measure_rdf_upload(post, get, binding, visible, defaultdict(list))
    assert rdf_publication_mode(state, binding) == "indexed"
    query = {"root": FANOUT, "predicates": [RELATION, private_predicate], "direction": "outgoing",
             "page_size": 16, "depth": 2}
    over_depth = post(NEIGHBORHOOD, {**query, "depth": 3}, status=400, secret=reader_secret)
    assert over_depth["error"] == "invalid RDF neighborhood query", over_depth

    def walk(observations, first=None):
        pages = []
        cursor = None
        for _ in range(3):
            body = {**query, "cursor": cursor} if cursor else query
            metric = "continuation" if cursor else "first-page"
            page = first if cursor is None and first else post(
                NEIGHBORHOOD, body, samples=observations[metric], secret=reader_secret,
            )
            cursor = page["cursor"]
            pages.append({**page, "cursor": bool(cursor)})
            if cursor is None:
                return pages
        raise AssertionError("expected at most three pages")

    def sample(case):
        before = server_processes(host)
        first = post(NEIGHBORHOOD, query, secret=reader_secret)
        reference = walk(defaultdict(list), first)
        assert [len(page["entities"]) for page in reference] == [16, 16, 2]
        assert [entity["iri"] for page in reference for entity in page["entities"]] == [
            FANOUT, *(f"urn:profile:visible:{index:04}" for index in range(33)),
        ]
        assert [page["cursor"] for page in reference] == [True, True, False]
        assert not any(page.get("complete") is False for page in reference)
        assert reference[-1]["sha256"]
        timings = defaultdict(list)
        # A new first page consumes a session. Two variants share the
        # signer's eight-session allowance, including one warm-up each.
        for index in range(samples):
            if index < 3:
                first = post(NEIGHBORHOOD, query, samples=timings["first-page"], secret=reader_secret)
            assert walk(timings, first) == reference
            assert post(NEIGHBORHOOD, {**query, "hash_only": True},
                        samples=timings["hash-only"], secret=reader_secret)["sha256"] == reference[-1]["sha256"]
        rdf_report(host=label, workload=case, visible_entities=34,
                   page_entities=[16, 16, 2], depth=2, depth_3_status=400, sha256=reference[-1]["sha256"],
                   timings=timing_summary(timings), **rdf_resources(before, server_processes(host)))
        return reference

    public = sample("fanout-public")
    for case in ("hidden", "hidden-over"):
        before = server_processes(host)
        # Only one successful hidden partition enters the reader's source
        # scope. Use a sibling for the other copies.
        bindings = ({"destination": destination if index == samples else "/spec/fanout-bench/",
                     "source": f"fanout-{case}-{index}"} for index in range(samples + 1))
        result = profile_rdf_uploads(post, get, state, workloads[case], bindings)
        if case == "hidden":
            assert result["publication_modes"][-1] == "indexed", result
        rdf_report(host=label, workload=case, assertions=workloads[case].assertions,
                   samples=samples, **result, **rdf_resources(before, server_processes(host)))
    assert public == sample("fanout-hidden")


def rdf_storage(state, label, *, fanout=False):
    path = project_db(state)
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=rw", uri=True)) as db:
        db.execute("PRAGMA query_only = ON")
        revisions = db.execute("""
            SELECT r.source, r.assertions, r.parts,
                   (SELECT count(*) FROM rdf_assertions a WHERE a.revision=r.id)
            FROM rdf_index_revisions r WHERE r.version=1 AND r.ready=1 ORDER BY r.source
        """).fetchall()
        publications = db.execute("SELECT source, count(*) FROM rdf_publications GROUP BY source").fetchall()
        plans = {}
        if fanout:
            sql = (ROOT / "crates/domain/src/imports/rdf_neighborhood_partitions.sql").read_text()
            ids = db.execute("SELECT id FROM rdf_index_revisions WHERE destination='/spec/fanout/' AND ready=1").fetchall()
            ranges = json.dumps([["/spec/fanout/", "/spec/fanout0"]])
            plans["visible_partition_selection"] = [row[3] for row in db.execute(
                "EXPLAIN QUERY PLAN " + sql, (json.dumps([row[0] for row in ids]), 0, f"<{FANOUT}>",
                                            "", 0, ranges, 32),
            )]
            plans["forward_assertion_keyset"] = [row[3] for row in db.execute(
                """EXPLAIN QUERY PLAN SELECT subject,predicate,object FROM rdf_assertions
                   WHERE revision=? AND neighborhood_partition=? AND subject=?
                     AND (predicate,object)>(?,?) ORDER BY predicate,object LIMIT ?""",
                ("fixture", 1, f"<{FANOUT}>", "", "", 24),
            )]
        assert all(declared == stored for _, declared, _, stored in revisions)
        assert all(count == 1 for _, count in publications)
        rdf_report(host=label, fixture="fanout" if fanout else "publication", stored_revisions=[
            dict(source=source, assertions=stored, indexed_parts=parts) for source, _, parts, stored in revisions
        ], publication_rows=dict(publications), plans=plans, final_commit_rows_written=None,
            traversal_rows_scanned=None, sqlite_query_plan_version=sqlite3.sqlite_version,
            sqlite_page_bytes=db.execute("PRAGMA page_count").fetchone()[0]
            * db.execute("PRAGMA page_size").fetchone()[0])


def profile_rdf(args):
    from run import cargo_target

    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    repository_revision = revision
    if args.rdf_repository_revision:
        repository_revision = subprocess.check_output(
            ["git", "rev-parse", "--verify", "--end-of-options", args.rdf_repository_revision + "^{commit}"],
            cwd=ROOT, text=True,
        ).strip()
    workloads = rdf_workloads()
    workloads.update(repository_workloads(repository_revision))
    signer = args.rdf_signer.resolve() if args.rdf_signer else build_signer()
    worker_root = ROOT / "crates/worker"
    bundle = (args.rdf_worker_bundle or worker_root / "build").resolve()
    if args.rdf_host != "sqlite" and args.rdf_worker_bundle is None:
        subprocess.run(["worker-build", "--release", "--locked"], cwd=worker_root, check=True)
    native_executable = args.rdf_native.resolve() if args.rdf_native else None
    if args.rdf_host != "workerd" and native_executable is None:
        native_manifest = ROOT / "crates/native/Cargo.toml"
        subprocess.run(["cargo", "build", "--locked", "--release", "--manifest-path", native_manifest], check=True)
        native_executable = cargo_target(native_manifest) / "release/tixology-native"
    bindings = {
        "sqlite": (native, partial(native, release=True, executable=native_executable)),
        "workerd": (worker, worker),
    }
    rdf_report(revision=revision, repository_revision=repository_revision,
               platform=platform.platform(), samples=args.samples, warmups=1,
               timed_interval="HTTP after signing through complete body",
               cpu_scope="server process CPU including background activity, sampled around each workload")
    for label in (bindings if args.rdf_host == "both" else [args.rdf_host]):
        host, open_host = bindings[label]
        with tempfile.TemporaryDirectory(prefix="tixology-rdf-profile-") as temp:
            directory = Path(temp)
            state = directory / "db"
            if host is worker:
                wrapper = directory / "wrangler.toml"
                template = (worker_root / "wrangler.toml").read_text()
                wrapper.write_text(template.replace('[build]\ncommand = "worker-build --release --locked"\n', "")
                                   .replace('"build/worker/shim.mjs"', json.dumps(str(bundle / "worker/shim.mjs"))))
                open_host = partial(worker, config=wrapper)
            os.environ.update(CLOUDFLARE_CF_FETCH_ENABLED="false",
                              CLOUDFLARE_DEV_REGISTRY_PATH=str(directory / "registry"),
                              XDG_CONFIG_HOME=str(directory / "config"), XDG_STATE_HOME=str(directory / "state"))
            binding = {"destination": REPOSITORY, "source": "restart-check"}
            workload = workloads["named-1000"]
            with open_host(state) as origin:
                post, get = rdf_http(origin, signer)
                post("/bootstrap", {"recipient": OPERATOR}, 201)
                limits = get(STAGE)
                stage = prepare_rdf(post, binding, workload)
                post(f"{STAGE}/{stage['id']}/parts/0", workload.parts[0])
            with open_host(state) as origin:
                post, get = rdf_http(origin, signer)
                resumed = measure_rdf_upload(post, get, binding, workload, defaultdict(list),
                                             checkpoint=(stage, 1))
                assert resumed["result"] == "published"
                rdf_report(host=label, limits=limits, resumed_after_host_restart=True,
                           staged_parts_before_restart=1, restart_publication_version=1,
                           restart_publication_mode=rdf_publication_mode(state, binding))
                for name, workload in workloads.items():
                    if name in {"visible", "hidden", "hidden-over"}:
                        continue
                    before = server_processes(host)
                    sample_bindings = ({"destination": REPOSITORY, "source": f"{name}-{index}"}
                                       for index in range(args.samples + 1))
                    result = profile_rdf_uploads(post, get, state, workload, sample_bindings)
                    rdf_report(host=label, workload=name, assertions=workload.assertions,
                               parts=len(workload.parts), bytes=sum(map(len, workload.parts)), files=workload.files,
                               **result,
                               **rdf_resources(before, server_processes(host)))
            rdf_storage(state, label)
            fanout_state = directory / "fanout-db"
            with open_host(fanout_state) as origin:
                post, get = rdf_http(origin, signer)
                post("/bootstrap", {"recipient": OPERATOR}, 201)
                profile_fanout(post, get, signer, workloads, args.samples, host, fanout_state)
            rdf_storage(fanout_state, label, fanout=True)
    if args.rdf_host != "sqlite":
        size = worker_bundle_size(bundle)
        baseline = worker_bundle_size(args.baseline_worker) if args.baseline_worker else None
        rdf_report(worker_bundle_gzip_bytes=size, baseline_gzip_bytes=baseline,
                   worker_bundle_growth_bytes=size - baseline if baseline is not None else None)


def profile_imports(call, samples, host):
    measurements = {}
    baseline = server_rss_kib(host)
    for fmt, count in [("beads", 7), ("beads", 512), ("turtle", 100), ("turtle", 2048)]:
        if fmt == "beads":
            content = json.dumps([{"id": str(i), "title": f"Issue {i}", "status": "open"}
                                  for i in range(count)], separators=(",", ":"))
            destination = "/task/profile/"
            records = count
        else:
            content = "@prefix : <urn:bench:> .\n" + "\n".join(f":s{i} :p :o ." for i in range(count))
            destination = "/spec/profile/"
            records = 1
        for index in range(samples + 1):
            body = {"destination": destination, "format": fmt,
                    "source": f"{fmt}-{count}-{index}", "content": content}
            for operation, expected in [("create", "created"), ("replay", "skipped")]:
                elapsed, report = call("POST", "/imports", body, 200)
                if report[expected] != records:
                    raise RuntimeError(f"Unexpected import report: {report}")
                if index:
                    measurements.setdefault(f"{fmt} {operation} ({count})", []).append(elapsed)
        rss = server_rss_kib(host)
        print(f"{host.__name__} after {fmt} {count}: server RSS {rss} KiB (baseline {baseline} KiB)", flush=True)
    return measurements


def measure(host, count, task_workload, export_workload, memory_workload, watch_workload, import_workload, phase_workload):
    manifest = ROOT / "crates/identity/Cargo.toml"
    signer = manifest.parent / "target/release/tixology-sign"
    env = {**os.environ, "TIXOLOGY_SECRET_KEY": SECRET}
    pubkey = subprocess.check_output([signer, "pubkey"], env=env, text=True).strip()
    with tempfile.TemporaryDirectory(prefix="tixology-profile-") as state, (native(state, release=True) if host is native else worker(state)) as origin:
        address = urlsplit(origin)
        client = http.client.HTTPConnection(address.hostname, address.port, timeout=10)

        def call(method, path, payload, expected, raw=False):
            body = json.dumps(payload, separators=(",", ":")).encode() if payload is not None else b""
            target = "/projects/profile" + path
            header = subprocess.check_output([signer, "sign", method, origin + target], input=body, env=env).decode().strip()
            start = time.perf_counter_ns()
            client.request(method, target, body, {"Authorization": header, "Content-Type": "application/json"})
            response = client.getresponse()
            data = response.read()
            elapsed = (time.perf_counter_ns() - start) / 1e6
            if response.status != expected:
                raise RuntimeError(f"{method} {path}: HTTP {response.status} {data!r}")
            return elapsed, data if raw else json.loads(data)

        try:
            call("POST", "/bootstrap", {"recipient": pubkey}, 201)
            writes, reads = [], []
            for i in range(count + 1):
                node_id = f"n{i}"
                write, _ = call("POST", "/nodes", {"id": node_id, "path": f"/spec/{node_id}/", "title": node_id}, 201)
                read, node = call("GET", f"/nodes/{node_id}", None, 200)
                if node["id"] != node_id:
                    raise RuntimeError("read returned the wrong node")
                if i:
                    writes.append(write)
                    reads.append(read)
            measurements = {"POST": writes, "GET": reads}
            if export_workload:
                for fmt in ("jsonld", "yaml", "turtle"):
                    times = []
                    for i in range(count + 1):
                        took, document = call("POST", "/exports/" + fmt, {"mode": "forest"}, 200, raw=True)
                        if b"n0" not in document:
                            raise RuntimeError(f"{fmt} response omitted fixture node")
                        if i:
                            times.append(took)
                    measurements[f"export {fmt} ({count + 1} nodes, {len(document)} bytes)"] = times
            if memory_workload:
                for i in range(count + 1):
                    call("POST", "/history", {"id": f"adr{i}", "path": f"/history/adr{i}/",
                         "kind": "adr", "title": f"Decision {i}", "commit": "a" * 40,
                         "affected": ["n0"]}, 201)
                for label, path, body in [
                    ("search", "/search", {"query": "n0", "limit": 1}),
                    ("timeline", "/history/query", {"affected": "n0", "limit": 1}),
                    ("history cap", "/exports/jsonld", {"mode": "subtree", "id": "n0", "history_limit": 1}),
                ]:
                    call("POST", path, body, 200)
                    measurements[label] = [call("POST", path, body, 200)[0] for _ in range(count)]
            if watch_workload:
                subprocess.run(
                    ["cargo", "test", "--locked", "--manifest-path", ROOT / "qa/Cargo.toml",
                     "--test", "watch", "watch_delivery_profile", "--", "--ignored", "--nocapture"],
                    env={**os.environ, "TIXOLOGY_TEST_URL": origin}, check=True,
                )
            if import_workload:
                measurements.update(profile_imports(call, count, host))
            if phase_workload:
                measurements.update(profile_phase_acceptance(call, count))
            if task_workload:
                measurements.update(profile_tasks(call, count))
        finally:
            client.close()
    for label, values in measurements.items():
        p95 = sorted(values)[math.ceil(0.95 * len(values)) - 1]
        print(f"{host.__name__} signed {label} n={len(values)} p50={statistics.median(values):.3f} ms p95={p95:.3f} ms", flush=True)



def profile_federated(host):
    with tempfile.TemporaryDirectory(prefix="tixology-federated-profile-") as state:
        run_host = native(state, release=True) if host is native else worker(state)
        with run_host as origin:
            before = server_rss_kib(host)
            print(f"{host.__name__} federated HTTP at {origin}, baseline RSS {before} KiB", flush=True)
            subprocess.run(
                ["cargo", "test", "--release", "--locked", "--manifest-path", ROOT / "qa/Cargo.toml",
                 "--test", "jwt", "federated_http_profile", "--", "--ignored", "--nocapture"],
                env={**os.environ, "TIXOLOGY_TEST_URL": origin},
                check=True,
            )
            print(f"{host.__name__} after federated HTTP RSS {server_rss_kib(host)} KiB", flush=True)


def worker_bundle_size(bundle):
    modules = ("index.js", "index_bg.wasm", "worker/shim.mjs")
    return sum(len(gzip.compress((bundle / module).read_bytes(), mtime=0)) for module in modules)


def profile_artifact_sizes(baseline_cli, baseline_worker):
    manifest = ROOT / "crates/cli/Cargo.toml"
    subprocess.run(["cargo", "build", "--release", "--locked", "--manifest-path", manifest], check=True)
    cli = manifest.parent / "target/release/tixology"
    worker_bundle = ROOT / "crates/worker/build"

    metrics = [
        ("CLI executable", cli.stat().st_size, baseline_cli.stat().st_size if baseline_cli else None),
        ("Worker gzip module sum", worker_bundle_size(worker_bundle), worker_bundle_size(baseline_worker) if baseline_worker else None),
    ]
    for label, current, baseline in metrics:
        comparison = f" (baseline {baseline} bytes, delta {current - baseline:+} bytes)" if baseline is not None else ""
        print(f"{label}: {current} bytes{comparison}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, help="timed repetitions per workload")
    parser.add_argument("--rdf-only", action="store_true", help="run signed RDF publication and read profiles")
    parser.add_argument("--rdf-host", choices=("both", "sqlite", "workerd"), default="both")
    parser.add_argument("--rdf-native", type=Path, help="prebuilt release native server")
    parser.add_argument("--rdf-signer", type=Path, help="prebuilt release signer")
    parser.add_argument("--rdf-worker-bundle", type=Path, help="directory of modules loaded by the local Worker")
    parser.add_argument("--rdf-repository-revision", help="Git revision for the ontology inputs (default: HEAD)")
    parser.add_argument("--tasks", action="store_true", help="also measure draining a queue with claims, heartbeats and completions")
    parser.add_argument("--phase-acceptance", action="store_true", help="measure explicit batch acceptance and draining ready work past phase gates")
    parser.add_argument("--exports", action="store_true", help="measure all three encodings over the fixture forest")
    parser.add_argument("--memory", action="store_true", help="measure search, timeline and capped context")
    parser.add_argument("--watches", action="store_true", help="measure commit to delivery for 16 sockets over 100 changes")
    parser.add_argument("--imports", action="store_true", help="measure scoped import and replay up to the decoded batch limits")
    parser.add_argument("--federated", action="store_true", help="run 10,000 warm HTTP requests per enabled fixture mechanism and 100-transfer pinned rotated-key bursts")
    parser.add_argument("--federated-only", action="store_true", help="skip ordinary profiles and run only the federated HTTP workload")
    parser.add_argument("--baseline-cli", type=Path, help="optional release CLI executable from the baseline revision")
    parser.add_argument("--baseline-worker", type=Path, help="optional worker-build bundle directory from the baseline revision")
    args = parser.parse_args()
    if args.samples is None:
        args.samples = 3 if args.rdf_only else 100
    if args.samples < 1:
        parser.error("--samples must be positive")
    if args.rdf_only:
        profile_rdf(args)
        raise SystemExit
    print(platform.platform(), flush=True)
    if not args.federated_only:
        subprocess.run(["cargo", "build", "--release", "--locked", "--manifest-path", ROOT / "crates/identity/Cargo.toml"], check=True)
        for host in (native, worker):
            measure(host, args.samples, args.tasks, args.exports, args.memory, args.watches, args.imports, args.phase_acceptance)
    if args.federated or args.federated_only:
        for host in (native, worker):
            profile_federated(host)
        profile_artifact_sizes(args.baseline_cli, args.baseline_worker)
