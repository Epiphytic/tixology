"""Signed publication, replacement and assertion rebuild with real graphs."""
import argparse
from collections import defaultdict
from contextlib import closing
from functools import partial
from hashlib import sha256 as digest
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

from rdflib import Graph, Literal, Namespace, RDF, RDFS, URIRef, XSD
from rdflib.compare import isomorphic

from geas_fixture import GEAS, PIN_PATH, build, read_graph, sha256, verify_pin
from rdf_publication_profile import summarize
from rdf_revision_index import (
    DESTINATION, OPERATOR, ROUTE, build_signer, manifest, native, pack,
    project_db, signed_post, validate, worker,
)

READ = "/imports/rdf-neighborhood"
BINDING = {"destination": DESTINATION, "source": "fixture"}


def repository():
    directory = Path(__file__).resolve().parents[1] / "docs/ontology"
    graph = Graph()
    for kind in ("history", "specification"):
        graph.parse(directory / kind / "rdf-publication.ttl")
    tx = Namespace("urn:tixology:repo:")
    root = tx.bindRdfNeighborhoodDigestToCompleteVisibleResult
    return graph, root, tx.affects, (root, RDFS.label, graph.value(root, RDFS.label, any=False))


def geas(fixture):
    verify_pin(fixture)
    evidence = json.loads(PIN_PATH.read_text())["evidence"]
    root = URIRef(next(item["claim"] for item in evidence if item["stance"] == "questions"))
    return read_graph(fixture.turtle), root, GEAS.supportedBy, (root, GEAS.stance, Literal("questions"))


def line(s, p, o):
    if not isinstance(s, URIRef) or not isinstance(o, (URIRef, Literal)):
        raise ValueError("expected named graph fixture")
    if isinstance(o, Literal):
        term = json.dumps(str(o), ensure_ascii=False)
        if o.language:
            term += "@" + o.language.lower()
        elif o.datatype and o.datatype != XSD.string:
            term += "^^" + o.datatype.n3()
    else:
        term = o.n3()
    return f"{s.n3()} {p.n3()} {term} ."


def transport(graph):
    parts = pack(sorted((line(*triple) + "\n").encode() for triple in graph))
    size = sum(map(len, parts))
    if (not 2 <= len(parts) <= 64 or max(map(len, parts)) > 48 * 1024 or len(graph) > 8192
            or size > 2 * 1024**2 or 8 * size + 512 * len(graph) > 128 * 1024**2):
        raise ValueError("expected a multi-part graph within staging limits")
    return parts


def expected(graph, root, predicate):
    h = digest(b"tix-rdf-neighborhood-v1\n")

    def number(value):
        h.update(value.to_bytes(4, "big"))

    def field(value):
        encoded = value.encode()
        number(len(encoded))
        h.update(encoded)

    subjects = [root, *sorted(graph.objects(root, predicate))]
    if len(subjects) < 2:
        raise ValueError("fixture lost its cross-entity edge")
    entities = []
    number(len(subjects))
    for subject in subjects:
        depth = int(subject != root)
        number(depth)
        field(str(subject))
        rows = sorted((line(subject, p, o), p, o) for p, o in graph.predicate_objects(subject))
        if not rows:
            raise ValueError("fixture missing target")
        number(len(rows))
        statements = []
        for text, p, obj in rows:
            field(text)
            if isinstance(obj, Literal):
                datatype = obj.datatype or (RDF.langString if obj.language else XSD.string)
                value = dict(type="literal", value=str(obj), datatype=str(datatype), language=obj.language)
            else:
                value = dict(type="iri", value=str(obj))
            statements.append(dict(subject=subject.n3(), predicate=str(p), object=value))
        entities.append(dict(iri=str(subject), depth=depth, statements=statements))
    return entities, h.hexdigest()


def check(page, entities, checksum):
    if (page.get("complete", True) is not True or page["cursor"] is not None
            or page["entities"] != entities or page["sha256"] != checksum):
        raise ValueError("incorrect visible neighborhood or digest")


def advance(send, parts):
    for i in range(parts + 2):
        result = send(READ + "/backfill", {**BINDING, "version": 2})
        if result["state"] == "ready" and i + 1 >= parts:
            return
        if result["state"] != "pending":
            break
    raise ValueError("interrupted or stalled rebuild")


def verify(row, sums, parts, count):
    if (not row or not row[0] or row[1:] != (1, 1, count, count, count)
            or sums != [(i, sha256(part)) for i, part in enumerate(parts)]):
        raise ValueError("revision, assertion, adjacency or part mismatch")


def inspect(db, revisions):
    if (db.execute("SELECT 1 FROM rdf_backfill_pending LIMIT 1").fetchone()
            or db.execute("SELECT 1 FROM rdf_publication_parts LIMIT 1").fetchone()
            or db.execute("SELECT version FROM import_graphs").fetchall() != [(2,)]):
        raise ValueError("incomplete rebuild or unexpected archive fallback")
    ids = []
    for version, (graph, parts) in enumerate(revisions, 1):
        row = db.execute("""
            SELECT id, ready, adjacency_ready, assertions, count(a.revision), count(a.neighborhood_partition)
            FROM rdf_index_revisions r LEFT JOIN rdf_assertions a ON a.revision=r.id
            WHERE r.destination=? AND r.source='fixture' AND version=? AND retired=0 AND transport_ready=1
            GROUP BY id
        """, (DESTINATION, version)).fetchone()
        if row is None:
            raise ValueError("missing revision")
        sums = db.execute("SELECT part,digest FROM rdf_index_parts WHERE revision=? ORDER BY part",
                          (row[0],)).fetchall()
        verify(row, sums, parts, len(graph))
        rows = db.execute("SELECT subject,predicate,object FROM rdf_assertions WHERE revision=?", (row[0],))
        if {f"{s} <{p}> {o} ." for s, p, o in rows} != {line(*t) for t in graph}:
            raise ValueError("incorrect indexed assertions")
        ids.append(row[0])
    return ids


def seed(db, revision, count):
    with db:
        db.execute("PRAGMA foreign_keys=ON")
        if db.execute("DELETE FROM rdf_assertions WHERE revision=?", (revision,)).rowcount != count:
            raise ValueError("incorrect deleted count")
        db.execute("UPDATE rdf_index_revisions SET ready=0, adjacency_ready=0 WHERE id=?", (revision,))
        db.execute("""
            INSERT INTO rdf_backfill_pending(destination,source,version)
            SELECT destination,source,version FROM rdf_index_revisions WHERE id=?
        """, (revision,))
    if db.execute("""
        SELECT r.ready, r.adjacency_ready, b.next_part, b.failure, count(a.revision)
        FROM rdf_index_revisions r JOIN rdf_backfill_pending b
          USING(destination,source,version)
        LEFT JOIN rdf_assertions a ON a.revision=r.id WHERE r.id=? GROUP BY r.id
    """, (revision,)).fetchall() != [(0, 0, 0, None, 0)]:
        raise ValueError("expected missing assertions before rebuild")


def publish(send, version, parts):
    upload = send(ROUTE, {**BINDING, "expected_version": version - 1,
                          "manifest": manifest(parts), "policy": "trust_import"})
    path = f"{ROUTE}/{upload['id']}"
    for i, part in enumerate(parts):
        send(f"{path}/parts/{i}", part)
    validate(send, path + "/commit")
    if send(path + "/commit", {})["version"] != version:
        raise ValueError("unexpected receipt")


def export(post, revisions):
    for version, (graph, parts) in enumerate(revisions, 1):
        output = bytearray()
        for i, part in enumerate(parts):
            binding = {**BINDING, "version": version}
            page = post(ROUTE + "/read", {**binding, "part": i})
            content = page["turtle"].encode()
            if (any(page[key] != value for key, value in binding.items()) or part != content
                    or page["next_part"] != (i + 1 if i + 1 < len(parts) else None)):
                raise ValueError("changed retained transport")
            output.extend(content)
        if not isomorphic(graph, read_graph(bytes(output))):
            raise ValueError("signed part export changed graph")


def measure(host, state, signer, fixture, samples):
    original, root, predicate, removed = fixture
    if removed[2] is None or removed not in original:
        raise ValueError("expected retraction target")
    changed = Graph()
    changed += original
    changed.remove(removed)
    revisions = [(graph, transport(graph)) for graph in (original, changed)]
    query = dict(root=str(root), direction="outgoing", depth=1, predicates=[str(predicate)], page_size=8)
    before, after = [expected(graph, root, predicate) for graph, _ in revisions]
    if before[1] == after[1]:
        raise ValueError("replacement left digest unchanged")
    times, sizes = defaultdict(list), defaultdict(list)

    def timed(label, route, body, **kwargs):
        return signed_post(origin, signer, route, body, samples=times[label],
                           response_sizes=sizes[label], **kwargs)

    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        post("/bootstrap", {"recipient": OPERATOR}, 201)
        publish(partial(timed, "import"), 1, revisions[0][1])
        check(post(READ, query), *before)
        publish(partial(timed, "replace"), 2, revisions[1][1])
        check(post(READ, query), *after)
        export(post, revisions)

    db_path = project_db(state)
    with closing(sqlite3.connect(db_path)) as db:
        ids = inspect(db, revisions)
        seed(db, ids[1], len(changed))
    with host(state) as origin:
        advance(partial(timed, "rebuild"), len(revisions[1][1]))
    with closing(sqlite3.connect(db_path)) as db:
        if inspect(db, revisions) != ids:
            raise ValueError("rebuild changed revision identity")
    with host(state) as origin:
        check(timed("cold", READ, query), *after)
        for _ in range(samples):
            check(timed("warm", READ, query), *after)
        export(partial(signed_post, origin, signer), revisions)

    return dict(statements=[len(g) for g, _ in revisions], wire_bytes=[sum(map(len, p)) for _, p in revisions],
                parts=[len(p) for _, p in revisions], sha256=[before[1], after[1]],
                ms={k: summarize(v) for k, v in times.items()},
                total_ms={k: round(sum(times[k]), 3) for k in ("import", "replace", "rebuild")},
                response_bytes={k: summarize(v) for k, v in sizes.items()})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("geas_checkout", type=Path)
    parser.add_argument("--host", choices=("native", "workerd"))
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=lambda p: Path(p).resolve())
    parser.add_argument("--samples", type=int, default=10)
    args = parser.parse_args()
    if args.samples < 1:
        parser.error("positive samples required")
    signer = build_signer()
    hosts = {"native": partial(native, release=True, executable=args.native),
             "workerd": partial(worker, config=args.worker_config)}
    with TemporaryDirectory(prefix="tix-graphs-") as directory:
        fixtures = {"geas": geas(build(args.geas_checkout, Path(directory))),
                    "rdf-publication-modules": repository()}
        for label in [args.host] if args.host else hosts:
            for case, fixture in fixtures.items():
                with TemporaryDirectory(prefix="tix-graph-state-") as root:
                    result = measure(hosts[label], Path(root) / "state", signer, fixture, args.samples)
                print(json.dumps(dict(host=label, case=case, **result), sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
