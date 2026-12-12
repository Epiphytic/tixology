"""Measure signed, fully indexed RDF boundary workloads on isolated hosts."""
from collections import defaultdict
from contextlib import closing
from functools import partial
from hashlib import sha256
import json
from pathlib import Path
import re
import sqlite3
import subprocess
from tempfile import TemporaryDirectory

from rdf_publication_profile import summarize
from rdf_revision_index import (
    DESTINATION, OPERATOR, PROJECT, ROUTE, build_signer, manifest, native, pack,
    project_db, signed_post, validate, worker,
)

IMPORTS = Path(__file__).resolve().parents[1] / "crates/domain/src/imports"
READ = "/imports/rdf-neighborhood"
QUERY = {"root": "urn:root", "direction": "outgoing", "depth": 1, "predicates": ["urn:p"]}
READER = f"{2:064x}"
PUBLIC = [b"<urn:root> <urn:p> <urn:leaf> .\n", b"<urn:leaf> <urn:p> <urn:end> .\n"]


def blank_lines(n):
    # Introduce labels in transport order. The hub and ring form one component.
    lines = [b"<urn:root> <urn:p> _:b0 .\n"]
    lines.extend(f"_:b0 <urn:p> _:b{i} .\n".encode() for i in range(1, n))
    lines.extend(f"_:b{i} <urn:p> _:b{(i+j) % n} .\n".encode()
                 for i in range(1, n) for j in range(1, 8))
    return lines


def hidden_lines(n):
    iri = f"urn:tixology:node:{PROJECT.rsplit('/', 1)[1]}:private"
    return [f"<urn:root> <{iri}> <urn:private:{i}> .\n".encode() for i in range(n)]


def expected(case):
    # Independent two-entity oracle for the framed neighborhood v1 digest.
    h = sha256(b"tix-rdf-neighborhood-v1\n")

    def number(n):
        h.update(n.to_bytes(4, "big"))

    def field(text):
        data = text.encode()
        number(len(data))
        h.update(data)

    blank = case == "blank"
    terms = ["<urn:root>", "_:b0" if blank else "<urn:leaf>"]
    targets = [[terms[1]], sorted(f"_:b{i}" for i in range(1, 256)) if blank else ["<urn:end>"]]
    entities = []
    number(2)
    for depth, term in enumerate(terms):
        number(depth)
        field(term.strip("<>"))
        number(len(targets[depth]))
        statements = []
        for obj in targets[depth]:
            field(f"{term} <urn:p> {obj} .")
            value = ({"type": "blank", "value": obj[2:]} if obj.startswith("_:")
                     else {"type": "iri", "value": obj[1:-1]})
            statements.append({"subject": term, "predicate": "urn:p", "object": value})
        key = {"blank": term[2:]} if term.startswith("_:") else {"iri": term[1:-1]}
        entities.append({**key, "depth": depth, "statements": statements})
    return entities, h.hexdigest()


def check_page(page, entity, digest):
    if page.get("complete", True) is not True or page["entities"] != [entity] or page["sha256"] != digest:
        raise ValueError("incomplete, changed or unauthorized neighborhood")
    cursor = page["cursor"]
    if digest is None and not re.fullmatch("[0-9a-f]{64}", cursor or ""):
        raise ValueError("missing continuation cursor")
    if digest is not None and cursor is not None:
        raise ValueError("unexpected terminal cursor")


def require_index(db, sql, params, table):
    details = [row[3] for row in db.execute("EXPLAIN QUERY PLAN " + sql, params)]
    search = [s for s in details if s.startswith(f"SEARCH {table} USING ")]
    if not search or any(s.startswith(f"SCAN {table}") for s in details):
        raise ValueError(f"no indexed search of {table}")
    return search[0]


def inspection(db, counts):
    rows = db.execute("""
        SELECT r.source,r.id,count(a.revision) FROM rdf_index_revisions r
        JOIN rdf_assertions a ON a.revision=r.id
        WHERE r.retired=0 AND r.ready=1 AND r.adjacency_ready=1 AND r.version=1
        GROUP BY r.id HAVING count(a.revision)=r.assertions ORDER BY r.source
    """).fetchall()
    if ({name: n for name, _, n in rows} != counts
            or db.execute("SELECT count(*) FROM import_graphs").fetchone() != (len(counts),)
            or db.execute("SELECT 1 FROM rdf_publication_parts LIMIT 1").fetchone()):
        raise ValueError("missing active index or unexpected publication")
    if "hidden" in counts:
        targets = db.execute("""
            SELECT count(DISTINCT a.object) FROM rdf_assertions a
            JOIN rdf_index_revisions r ON a.revision=r.id
            WHERE r.source='hidden' AND r.retired=0 AND a.subject='<urn:root>'
        """).fetchone()[0]
        if targets != 4096:
            raise ValueError("incorrect hidden fan-out")
    ids = [revision for _, revision, _ in rows]
    ranges = [[DESTINATION, DESTINATION[:-1] + "0"]]
    partition_sql = (IMPORTS / "rdf_neighborhood_partitions.sql").read_text()
    params = [json.dumps(ids), 0, "<urn:root>", "", 0, json.dumps(ranges), 32]
    partition_plan = require_index(db, partition_sql, params, "degree")
    partitions = db.execute(partition_sql, params).fetchall()
    if len(partitions) != len(counts) - int("hidden" in counts):
        raise ValueError("unexpected visible partitions")
    # Extract the exact outgoing read_partition SQL. Fail closed on layout drift.
    rust = (IMPORTS / "rdf_neighborhood.rs").read_text()
    sql, = re.findall(r'"(SELECT subject,predicate,object FROM rdf_assertions[^"]*ORDER BY predicate,object LIMIT \?6)"', rust)
    statement_plan = require_index(db, sql, [*partitions[0], "<urn:root>", "", "", 24], "rdf_assertions")
    return {"indexed_rows": sum(n for _, _, n in rows), "visible_root_partitions": len(partitions),
            "plans": [partition_plan, statement_plan], "sqlite": sqlite3.sqlite_version}


def upload(post, source, lines, rejection=None):
    parts = pack(lines)
    stage = post(ROUTE, {"destination": DESTINATION, "source": source, "expected_version": 0,
                         "manifest": manifest(parts), "policy": "trust_import"})
    path = f"{ROUTE}/{stage['id']}"
    failure = None
    for i, part in enumerate(parts):
        reply = post(f"{path}/parts/{i}", part, (200, rejection[0]) if rejection else 200)
        if "error" in reply:
            failure = reply
            break
    if not failure:
        failure = validate(post, path + "/commit", error=rejection[0] if rejection else None)
    if rejection:
        if failure.get("error") != rejection[1]:
            raise ValueError("unexpected over-limit result")
        post(path + "/abort", {})
    elif post(path + "/commit", {})["version"] != 1:
        raise ValueError("unexpected version")


def measure(host, state, signer, case, samples):
    entities, digest = expected(case)
    counts = {}
    blank = case == "blank"
    generate, limit = (blank_lines, 256) if blank else (hidden_lines, 4096)
    rejection = ((400, "noncanonical staged RDF transport document") if blank
                 else (413, "RDF adjacency partition exceeds its degree limit"))
    reader = subprocess.check_output([signer, "pubkey"], env={"TIXOLOGY_SECRET_KEY": READER}, text=True).strip()
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        post("/bootstrap", {"recipient": OPERATOR}, 201)
        post("/grants", {"id": "read", "parent_id": "root-spec", "recipient": reader,
                         "branch": DESTINATION, "actions": ["read"], "delegable": False}, 201)
        if not blank:
            post("/nodes", {"id": "private", "path": "/task/private/", "title": "Private"}, 201)
            for source in ("visible", "duplicate"):
                upload(post, source, PUBLIC)
                counts[source] = len(PUBLIC)
            baseline = post(READ, {**QUERY, "page_size": 2}, secret=READER)
            probe = {**QUERY, "depth": 0, "predicates": [], "page_size": 1}
            public = post(READ, probe)
            if public["entities"] != entities[:1] or post(READ, probe, secret=READER) != public:
                raise ValueError("unexpected initial public root")
        rows = generate(limit)
        upload(post, case, rows)
        counts[case] = len(rows)
        if not blank and post(READ, {**QUERY, "page_size": 2}, secret=READER) != baseline:
            raise ValueError("hidden assertions changed authorized response")
        if not blank:
            # Outgoing pages include all readable statements. Predicates only select
            # traversal edges. Prove this without a predicate or any traversal.
            if post(READ, probe, secret=READER) != public:
                raise ValueError("unfiltered read leaked a hidden statement")
            error = post(READ, probe, 429)
            if error["error"] != "visible RDF neighborhood exceeds its work limit":
                raise ValueError("operator did not exceed the 4,096-statement work limit")
        upload(post, "over", generate(limit + 1), rejection)

    timings, sizes = defaultdict(list), defaultdict(list)
    with host(state) as origin:
        def read(label, **extra):
            return signed_post(origin, signer, READ, {**QUERY, "page_size": 1, **extra},
                               secret=READER, samples=timings[label], response_sizes=sizes[label])

        for i in range(samples + 1):
            if i < 8:
                first = read("warm_first" if i else "cold_first")
                check_page(first, entities[0], None)
            check_page(read("continuation", cursor=first["cursor"]), entities[1], digest)

    with closing(sqlite3.connect(project_db(state))) as db:
        evidence = inspection(db, counts)
    return {"case": case, "accepted": limit, "rejected": limit + 1, "rejection_status": rejection[0],
            "visible_statements": sum(len(e["statements"]) for e in entities), "sha256": digest,
            "ms": {name: summarize(values) for name, values in timings.items()},
            "response_bytes": {name: summarize(values) for name, values in sizes.items()}, **evidence}


def run(args):
    hosts = {"native": partial(native, release=True, executable=args.native),
             "workerd": partial(worker, config=args.worker_config)}
    signer = build_signer()
    for label in [args.host] if args.host else hosts:
        for case in ("blank", "hidden"):
            with TemporaryDirectory(prefix="tix-rdf-edge-") as directory:
                result = measure(hosts[label], Path(directory) / "state", signer, case, args.samples)
            print(json.dumps({"host": label, **result}, sort_keys=True), flush=True)
