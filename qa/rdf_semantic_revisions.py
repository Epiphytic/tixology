"""Check signed RDF revision comparison on disposable SQLite and workerd hosts."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sqlite3
import tempfile
from threading import Barrier

from rdf_revision_index import (
    DESTINATION, OPERATOR, ROUTE, build_signer, manifest, native, pack,
    project_db, signed_post, validate, worker,
)


def stage(post, source, version, parts, *, validate_now=True, **options):
    upload = post(ROUTE, {
        "destination": DESTINATION, "source": source, "expected_version": version,
        "manifest": manifest(parts), **options,
    })["id"]
    for part, body in reversed(list(enumerate(parts))):
        post(f"{ROUTE}/{upload}/parts/{part}", body)
    route = f"{ROUTE}/{upload}/commit"
    if validate_now:
        validate(post, route)
    return route


def read(post, source, version, part=0, status=200):
    return post(ROUTE + "/read", {
        "destination": DESTINATION, "source": source, "version": version, "part": part,
    }, status=status)


def cycles(lengths):
    offset = 0
    for length in lengths:
        for i in range(length):
            yield f"_:b{offset + i} <urn:edge> _:b{offset + (i + 1) % length} .\n".encode()
        offset += length


def components(post, samples):
    original = pack(cycles([2] * 128))
    changed = pack(cycles([2] * 126 + [4]))
    first = stage(post, "components", 0, original)
    assert post(first, {}, samples=samples)["version"] == 1
    replacement = stage(post, "components", 1, changed, policy="trust_import")
    assert post(replacement, {}, samples=samples)["version"] == 2
    reordered = pack(cycles([4] + [2] * 126))
    assert manifest(changed) != manifest(reordered)
    replay = post(stage(post, "components", 2, reordered), {}, samples=samples)
    assert replay["version"] == 2 and replay["result"]["skipped"] == 1
    assert read(post, "components", 1)["turtle"].encode() == original[0]
    assert read(post, "components", 2)["turtle"].encode() == changed[0]


def regular_graph(neighbors):
    labels = {}
    predicate = "urn:" + "p" * 9000
    lines = []
    for node in range(16):
        subject = labels.setdefault(node, len(labels))
        for other in range(16):
            if node != other and neighbors(node, other):
                obj = labels.setdefault(other, len(labels))
                lines.append(f"_:b{subject} <{predicate}> _:b{obj} .\n".encode())
    return pack(lines)


def exhaustion(post, samples):
    # Both graphs have 16 vertices of degree six. Only the rook graph has
    # a clique of four. The comparison has to search beyond local signatures.
    rook = regular_graph(lambda a, b: a // 4 == b // 4 or a % 4 == b % 4)
    shrikhande = regular_graph(lambda a, b: (
        (b // 4 - a // 4) % 4, (b % 4 - a % 4) % 4,
    ) in {(1, 0), (3, 0), (0, 1), (0, 3), (1, 1), (3, 3)})
    assert post(stage(post, "budget", 0, rook), {})["version"] == 1
    candidate = stage(post, "budget", 1, shrikhande, validate_now=False, policy="trust_import")
    rejected = validate(post, candidate, error=413, samples=samples)
    assert rejected["error"] == "RDF graph exceeds processing limits", rejected
    assert post(ROUTE + "/version", {
        "destination": DESTINATION, "source": "budget",
    })["version"] == 1
    assert read(post, "budget", 1)["turtle"].encode() == rook[0]
    assert read(post, "budget", 2, status=404)["error"]
    return candidate


def semantic_replay(post, samples):
    shared = b'<urn:subject> <urn:shared> <urn:value> .\n'
    named = [f'<urn:n:{i:05d}> <urn:p> "named" .\n'.encode() for i in range(1024)]
    first = pack([b'_:b0 <urn:label> "a" .\n', shared, *named, shared,
                  b'_:b0 <urn:next> _:b1 .\n', b'_:b1 <urn:label> "b" .\n'])
    second = pack([b'_:b0 <urn:label> "b" .\n', *reversed(named), shared, shared,
                   b'_:b1 <urn:next> _:b0 .\n', b'_:b1 <urn:label> "a" .\n'])
    assert manifest(first) != manifest(second)
    assert post(stage(post, "replay", 0, first), {}, samples=samples)["version"] == 1
    sibling = pack([shared, b'_:b0 <urn:label> "sibling" .\n'])
    assert post(stage(post, "sibling", 0, sibling), {})["version"] == 1
    replay = post(stage(post, "replay", 1, second), {}, samples=samples)
    assert replay["version"] == 1 and replay["result"]["skipped"] == 1
    empty = stage(post, "replay", 1, [], policy="trust_import")
    assert post(empty, {}, samples=samples)["version"] == 2
    assert read(post, "replay", 1, len(first) - 1)["turtle"].encode() == first[-1]
    assert read(post, "sibling", 1)["turtle"].encode() == sibling[0]
    return first


def named_boundary(post, samples):
    lines = [
        f'<urn:s:{subject:03d}> <urn:p> "{"x" * 209}{obj:04d}" .\n'.encode()
        for subject in range(16) for obj in range(512)
    ]
    original = pack(lines)
    reordered = pack(reversed(lines))
    assert sum(map(len, original)) == 8192 * len(lines[0]) < 2 * 1024 * 1024
    assert manifest(original) != manifest(reordered)
    assert post(stage(post, "named-boundary", 0, original), {}, samples=samples)["version"] == 1
    candidate = stage(post, "named-boundary", 1, reordered, validate_now=False)
    advances = []
    validate(post, candidate, samples=advances)
    result = post(candidate, {}, samples=samples)
    assert result["version"] == 1 and result["result"]["skipped"] == 1
    lines[-1] = lines[-1].replace(b"x", b"y")
    late_difference = stage(post, "named-boundary", 1, pack(lines))
    assert post(late_difference, {}, status=409, samples=samples)["error"]
    assert read(post, "named-boundary", 1, len(original) - 1)["turtle"].encode() == original[-1]
    return {"statements": len(lines), "bytes": sum(map(len, original)), "parts": len(original),
            "advances": len(advances), "advance_p50_ms": round(sorted(advances)[len(advances) // 2], 2),
            "advance_max_ms": round(max(advances), 2)}



def concurrent_replacement(post, samples):
    source = "concurrent"
    original = b'<urn:subject> <urn:predicate> "original" .\n'
    assert post(stage(post, source, 0, [original]), {})["version"] == 1
    replacements = [
        b'<urn:subject> <urn:predicate> "left" .\n',
        b'<urn:subject> <urn:predicate> "right" .\n',
    ]
    # Keep the losing upload available to check the version conflict on replay.
    routes = [stage(post, source, 1, [part], policy="trust_import", operation=f"race-{index}")
              for index, part in enumerate(replacements)]
    barrier = Barrier(len(routes))

    def commit(route):
        barrier.wait(timeout=10)
        return post(route, {}, status=(200, 409), samples=samples)

    with ThreadPoolExecutor(max_workers=len(routes)) as executor:
        responses = list(executor.map(commit, routes))
    winners = [index for index, result in enumerate(responses) if result.get("version") == 2]
    assert len(winners) == 1, responses
    winner = winners[0]
    loser = 1 - winner
    assert responses[loser]["error"]
    assert read(post, source, 1)["turtle"].encode() == original
    assert read(post, source, 2)["turtle"].encode() == replacements[winner]
    assert read(post, source, 3, status=404)["error"]
    assert post(routes[winner], {}) == responses[winner]
    assert post(routes[loser], {}, status=409) == responses[loser]


def check_rebuilt(open_host, state, post_at, first):
    with sqlite3.connect(project_db(state)) as db:
        assert db.execute("SELECT value FROM rdf_publication_sequence").fetchone() == (3,)
        assert db.execute(
            "SELECT first_part FROM rdf_assertions JOIN rdf_index_revisions ON revision=id "
            "WHERE source='replay' AND version=1 AND predicate='urn:shared'"
        ).fetchall() == [(0,)]
        assert db.execute(
            "SELECT source,version FROM rdf_source_head_history ORDER BY sequence"
        ).fetchall() == [("replay", 1), ("sibling", 1), ("replay", 2)]
        active = db.execute(
            "SELECT id FROM rdf_index_revisions WHERE source='sibling' AND version=1"
        ).fetchone()[0]
        db.execute("DELETE FROM rdf_assertions WHERE revision=?", (active,))
        db.execute("UPDATE rdf_index_revisions SET ready=0 WHERE id=?", (active,))
        db.execute(
            "INSERT INTO rdf_backfill_pending(destination,source,version) VALUES (?,'sibling',1)",
            (DESTINATION,),
        )
    with open_host(state) as origin:
        post = post_at(origin)
        visible = read(post, "sibling", 1)["turtle"].encode()
        assert b'"sibling"' in visible
        assert read(post, "replay", 1, len(first) - 1)["turtle"].encode() == first[-1]
        reordered = pack(reversed(visible.splitlines(keepends=True)))
        replay = stage(post, "sibling", 1, reordered, operation="during-rebuild")
        assert post(replay, {})["result"]["skipped"] == 1
        for source in ("tick-one", "tick-two"):
            post("/imports", {
                "destination": DESTINATION, "source": source, "format": "turtle", "content": "",
            })
    with sqlite3.connect(project_db(state)) as db:
        assert db.execute("SELECT ready FROM rdf_index_revisions WHERE id=?", (active,)).fetchone() == (1,)
        assert db.execute(
            "SELECT subject FROM rdf_assertions WHERE revision=? ORDER BY subject", (active,)
        ).fetchall() == [("<urn:subject>",), ("_:b0",)]
    with open_host(state) as origin:
        post = post_at(origin)
        replay = stage(post, "sibling", 1, reordered, operation="after-rebuild")
        assert post(replay, {})["result"]["skipped"] == 1
        assert read(post, "sibling", 1)["turtle"].encode() == visible


CASES = (components, exhaustion, semantic_replay, named_boundary, concurrent_replacement)


def exercise(host, open_host, signer, selected_case=None):
    def post_at(origin):
        return lambda route, payload, **kw: signed_post(origin, signer, route, payload, **kw)

    for case in CASES:
        if selected_case and selected_case != case.__name__:
            continue
        with tempfile.TemporaryDirectory(prefix="tix-rdf-b2-") as state:
            samples = []
            with open_host(state) as origin:
                post = post_at(origin)
                post("/bootstrap", {"recipient": OPERATOR}, status=201)
                evidence = case(post, samples)
            if case is semantic_replay:
                check_rebuilt(open_host, state, post_at, evidence)
            if case is exhaustion:
                with sqlite3.connect(project_db(state)) as db:
                    assert db.execute("SELECT value FROM rdf_publication_sequence").fetchone() == (1,)
                    assert db.execute(
                        "SELECT version FROM rdf_publications WHERE source='budget'"
                    ).fetchall() == [(1,)]
                    db.execute("UPDATE rdf_index_revisions SET ready=0 WHERE source='budget' AND version=1")
                with open_host(state) as origin:
                    post = post_at(origin)
                    rejected = validate(post, evidence, error=413, samples=samples)
                    assert rejected["error"] == "RDF graph exceeds processing limits", rejected
                    assert post(ROUTE + "/version", {
                        "destination": DESTINATION, "source": "budget",
                    })["version"] == 1
            print(json.dumps({
                "host": host, "case": case.__name__,
                "commit_ms": [round(sample, 2) for sample in samples],
                **(evidence if isinstance(evidence, dict) else {}),
            }), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--signer", type=Path)
    parser.add_argument("--case", choices=[case.__name__ for case in CASES])
    args = parser.parse_args()

    def open_host(state):
        if args.host == "native":
            return native(state, executable=args.native)
        return worker(state, config=args.worker_config)

    exercise(args.host, open_host, args.signer or build_signer(), args.case)
