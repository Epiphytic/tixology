"""Verify mirror capture on disposable SQLite and workerd hosts."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from functools import partial
from pathlib import Path
import sqlite3
from statistics import median
import subprocess
from tempfile import TemporaryDirectory
from threading import Barrier
from time import monotonic

from rdf_revision_index import (
    OPERATOR, PROJECT, ROUTE as STAGE, build_signer, latest_schema_version, manifest, project_db, signed_post,
    schema_version, validate_signed,
)
from run import native, worker


MIRROR = "/imports/rdf-mirror"
SCOPE = "/spec/mirror/"
GRAPH = {"destination": SCOPE + "graphs/", "source": "sample"}
SIBLING = {**GRAPH, "destination": "/spec/mirror-private/"}
PUBLISHER_SECRET = f"{2:064x}"
QUOTA_BYTES = 16 * 1024 * 1024


def content(value):
    return f'<urn:subject> <urn:predicate> "{value}" .\n'


def write(post, value, graph=GRAPH, status=200):
    return post("/imports", {
        **graph, "format": "turtle", "content": content(value), "policy": "trust_import",
    }, status=status)


def pending(post, **options):
    return post(MIRROR + "/pending", {"scope": SCOPE, **options}, secret=PUBLISHER_SECRET)


def profile(post, state):
    graph = {**SIBLING, "source": "profile"} if state == "disabled" else {**GRAPH, "source": "profile"}
    samples = []
    for index in range(20):
        start = monotonic()
        write(post, f"profile-{state}-{index}", graph)
        samples.append((monotonic() - start) * 1000)
    print(f"20 one-triple writes, mirror {state}: "
          f"p50={median(samples):.2f} ms p95={sorted(samples)[18]:.2f} ms")


def publish_staged(origin, signer, post):
    part = content("fourth").encode()
    stage = post(STAGE, {
        **GRAPH, "expected_version": 3, "manifest": manifest([part]), "policy": "trust_import",
    })["id"]
    route = f"{STAGE}/{stage}"
    post(f"{route}/parts/0", part)
    validate_signed(origin, signer, f"{route}/commit")
    receipt = post(f"{route}/commit", {})
    assert receipt["version"] == 4
    assert post(f"{route}/commit", {}) == receipt


def retained(state):
    with closing(sqlite3.connect(project_db(state))) as db:
        return db.execute("""
            SELECT sequence, version, inline_turtle, staged_version
            FROM rdf_mirror_snapshots WHERE destination=? AND source=? ORDER BY sequence
        """, (GRAPH["destination"], GRAPH["source"])).fetchall()


def binding(publisher):
    return {
        "scope": SCOPE, "repository": "example/graph-mirror", "branch": "tixology-mirror",
        "publishing_actor": publisher,
    }


def mirror_authority(post, publisher, enabled):
    return post(MIRROR + "/authority", {
        "scope": SCOPE, "publishing_actor": publisher, "enabled": enabled,
    })


def capture_baseline(post, publisher):
    bind = binding(publisher)
    post("/bootstrap", {"recipient": OPERATOR}, status=201)
    profile(post, "disabled")
    write(post, "first")
    write(post, "private", SIBLING)
    post("/nodes", {"id": "private-node", "path": SIBLING["destination"], "title": "Private"},
         status=201)
    post("/imports", {
        **GRAPH, "source": "private-reference", "format": "turtle",
        "content": f"<urn:subject> <urn:predicate> <urn:tixology:node:{PROJECT.rsplit('/', 1)[1]}:private-node> .",
    })
    post(MIRROR + "/bind", bind, status=(403, 404), secret=PUBLISHER_SECRET)
    post("/grants", {
        "id": "mirror-publisher-read", "parent_id": "root-spec", "recipient": publisher,
        "branch": SCOPE, "actions": ["read", "suggest"], "delegable": False,
    }, status=201)
    mirror_authority(post, publisher, True)
    barrier = Barrier(2)

    def enable():
        barrier.wait(timeout=10)
        return post(MIRROR + "/bind", bind, secret=PUBLISHER_SECRET)

    def replace():
        barrier.wait(timeout=10)
        return write(post, "race")

    with ThreadPoolExecutor(2) as pool:
        bind_result = pool.submit(enable)
        edit_result = pool.submit(replace)
        result = bind_result.result()
        assert result["coverage"] == "active"
        assert result["previous_coverage_ended"] is False
        edit_result.result()
    baseline = pending(post)["events"]
    assert baseline[0]["operation"] == "baseline"
    assert len(baseline[0]["snapshots"]) == 1
    assert baseline[0]["snapshots"][0]["destination"] == GRAPH["destination"]
    captured = [(event["sequence"], event["snapshots"][0]["version"]) for event in baseline]
    assert captured in ([(0, 1), (1, 2)], [(0, 2)])
    return baseline


def exercise(host, state, signer):
    publisher = subprocess.check_output(
        [signer, "pubkey"], env={"TIXOLOGY_SECRET_KEY": PUBLISHER_SECRET}, text=True,
    ).strip()
    with host(state) as origin:
        baseline = capture_baseline(partial(signed_post, origin, signer), publisher)

    with closing(sqlite3.connect(project_db(state))) as db, db:
        db.execute("""
            CREATE TRIGGER fixture_mirror_queue_failure BEFORE INSERT ON rdf_mirror_events
            WHEN NEW.operation = 'upsert'
            BEGIN SELECT RAISE(ABORT, 'fixture mirror queue failure'); END
        """)
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        write(post, "rollback", status=500)
        assert pending(post)["events"] == baseline
        assert post("/exports/turtle", {**GRAPH, "mode": "import"}) == content("race").encode()
    with closing(sqlite3.connect(project_db(state))) as db, db:
        db.execute("DROP TRIGGER fixture_mirror_queue_failure")

    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        write(post, "third")
        write(post, "third")
        write(post, "private-again", SIBLING)
        post("/imports", {**GRAPH, "format": "turtle", "content": "invalid RDF"}, status=400)
        publish_staged(origin, signer, post)
        write(post, "fifth")
        post(MIRROR + "/delete", {**GRAPH, "expected_version": 4}, status=409)
        deleted = post(MIRROR + "/delete", {**GRAPH, "expected_version": 5})
        assert deleted["version"] == 6
        assert post("/imports/rdf-stage/version", GRAPH)["version"] == 6

    rows = retained(state)
    assert [row[1:] for row in rows[-4:]] == [
        (3, content("third"), None), (4, None, 4),
        (5, content("fifth"), None), (6, None, None),
    ]
    with closing(sqlite3.connect(project_db(state))) as db, db:
        db.execute("UPDATE rdf_publications SET superseded_at=1 WHERE destination=? AND source=?",
                   (GRAPH["destination"], GRAPH["source"]))
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        stage = post(STAGE, {
            **GRAPH, "source": "scratch", "expected_version": 0, "manifest": manifest([]),
        })["id"]
        post(f"{STAGE}/{stage}/abort", {})
        part = post(STAGE + "/read", {**GRAPH, "version": 4, "part": 0})
        assert part["turtle"] == content("fourth")
        first = pending(post, limit=1)
        tail = pending(post, after_sequence=first["next_after_sequence"])["events"]
        events = first["events"] + tail
        assert [e["sequence"] for e in events] == list(range(len(events)))
        assert len({e["event_id"] for e in events}) == len(events)
        assert [e["operation"] for e in events[-4:]] == ["upsert", "upsert", "upsert", "delete"]
        assert [e["snapshots"][0]["version"] for e in events] == [row[1] for row in rows]
        write(post, "recreated")
        assert pending(post)["events"][-1]["snapshots"][0]["version"] == 7

        proposal = post("/proposals", {
            "kind": "ontology_edit",
            "edits": [
                {**GRAPH, "source": name, "expected_version": 0, "content": content(name)}
                for name in ("proposal-a", "proposal-b")
            ],
        }, status=201, secret=PUBLISHER_SECRET)
        last = pending(post)["last_sequence"]
        post(f"/proposals/{proposal['id']}/approve", {})
        [event] = pending(post, after_sequence=last)["events"]
        assert [snapshot["source"] for snapshot in event["snapshots"]] == [
            "proposal-a", "proposal-b",
        ]

        profile(post, "active")

    with closing(sqlite3.connect(project_db(state))) as db, db:
        db.execute("UPDATE rdf_mirror_bindings SET used_bytes=? WHERE scope=?", (QUOTA_BYTES, SCOPE))
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        before = pending(post)
        profile(post, "stalled")
        after = pending(post)
        assert after["coverage"] == "interrupted"
        assert after["last_sequence"] == before["last_sequence"]
        assert after["events"] == before["events"]
        post(MIRROR + "/unbind", {"scope": SCOPE}, secret=PUBLISHER_SECRET)
    assert retained(state) == []

    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        result = post(MIRROR + "/bind", binding(publisher), secret=PUBLISHER_SECRET)
        assert result["previous_coverage_ended"] is True
        assert result["last_sequence"] == 0
        mirror_authority(post, publisher, False)
        write(post, "during-revocation")
        post(MIRROR + "/pending", {"scope": SCOPE}, status=403, secret=PUBLISHER_SECRET)
        mirror_authority(post, publisher, True)
        assert pending(post)["coverage"] == "interrupted"
        assert pending(post)["last_sequence"] == 0

        for index in range(8):
            post(MIRROR + "/bind", {
                "scope": f"/spec/cap-{index}/", "repository": "example/graph-mirror",
                "branch": f"cap-{index}", "publishing_actor": OPERATOR,
            }, status=200 if index < 7 else 429)


def exercise_visibility_loss(host, state, signer):
    publisher = subprocess.check_output(
        [signer, "pubkey"], env={"TIXOLOGY_SECRET_KEY": PUBLISHER_SECRET}, text=True,
    ).strip()
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        capture_baseline(post, publisher)
        private_graph = {
            **GRAPH,
            "format": "turtle",
            "policy": "trust_import",
            "content": (
                f"<urn:subject> <urn:predicate> "
                f"<urn:tixology:node:{PROJECT.rsplit('/', 1)[1]}:private-node> ."
            ),
        }
        before = pending(post)
        hidden_source = {**GRAPH, "source": "private-reference"}
        post("/imports", {**private_graph, "source": hidden_source["source"],
                          "content": private_graph["content"].replace("urn:subject", "urn:other")})
        assert pending(post) == before
        assert post(MIRROR + "/delete", {**hidden_source, "expected_version": 2})["version"] == 3
        assert pending(post) == before
        post("/imports", private_graph)
        visible = before["events"][-1]["snapshots"][0]
        after = pending(post, after_sequence=before["last_sequence"])
        assert after["last_sequence"] == before["last_sequence"] + 1
        [event] = after["events"]
        assert event["operation"] == "withdraw"
        assert event["snapshots"] == [{**GRAPH, "version": visible["version"], "bytes": 0, "withdrawn": 1}]
        post("/imports", private_graph)
        post(MIRROR + "/delete", {**GRAPH, "expected_version": visible["version"] + 1})
        assert pending(post, after_sequence=before["last_sequence"]) == after

        recreated = visible["version"] + 3
        write(post, "public-again")
        proposal_secret = f"{3:064x}"
        proposer = subprocess.check_output(
            [signer, "pubkey"], env={"TIXOLOGY_SECRET_KEY": proposal_secret}, text=True,
        ).strip()
        post("/grants", {
            "id": "mirror-mixed-proposer", "parent_id": "root-spec", "recipient": proposer,
            "branch": "/spec/", "actions": ["read", "suggest"], "delegable": False,
        }, status=201)
        proposal = post("/proposals", {
            "kind": "ontology_edit",
            "edits": [
                {**GRAPH, "expected_version": recreated, "content": private_graph["content"]},
                {**GRAPH, "source": "readable-edit", "expected_version": 0, "content": content("new")},
            ],
        }, status=201, secret=proposal_secret)
        last = pending(post)["last_sequence"]
        post(f"/proposals/{proposal['id']}/approve", {})
        [event] = pending(post, after_sequence=last)["events"]
        assert event["operation"] == "upsert"
        assert event["snapshots"] == [
            {**GRAPH, "source": "readable-edit", "version": 1, "bytes": len(content("new"))},
            {**GRAPH, "version": recreated, "bytes": 0, "withdrawn": 1},
        ]


def exercise_delete_after_visibility_loss(host, state, signer):
    publisher = subprocess.check_output(
        [signer, "pubkey"], env={"TIXOLOGY_SECRET_KEY": PUBLISHER_SECRET}, text=True,
    ).strip()
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        post("/bootstrap", {"recipient": OPERATOR}, status=201)
        for grant, branch in [("mirror-read", SCOPE), ("mirror-private", SIBLING["destination"])]:
            post("/grants", {
                "id": grant, "parent_id": "root-spec", "recipient": publisher,
                "branch": branch, "actions": ["read"], "delegable": False,
            }, status=201)
        post("/nodes", {"id": "private-node", "path": SIBLING["destination"], "title": "Private"},
             status=201)
        post("/imports", {
            **GRAPH, "format": "turtle",
            "content": (
                f"<urn:subject> <urn:predicate> "
                f"<urn:tixology:node:{PROJECT.rsplit('/', 1)[1]}:private-node> ."
            ),
        })
        mirror_authority(post, publisher, True)
        post(MIRROR + "/bind", binding(publisher), secret=PUBLISHER_SECRET)
        assert len(pending(post)["events"][0]["snapshots"]) == 1
        post("/grants/mirror-private/revoke", {})
        assert post(MIRROR + "/delete", {**GRAPH, "expected_version": 1})["version"] == 2
        post(MIRROR + "/pending", {"scope": SCOPE}, status=403, secret=PUBLISHER_SECRET)
        metadata = pending(post, after_sequence=0)
        [event] = metadata["events"]
        assert metadata["last_sequence"] == 1
        assert event["operation"] == "withdraw"
        assert event["snapshots"] == [{**GRAPH, "version": 1, "bytes": 0, "withdrawn": 1}]
    with closing(sqlite3.connect(project_db(state))) as db:
        assert db.execute("SELECT interrupted, last_sequence FROM rdf_mirror_bindings WHERE scope=?",
                          (SCOPE,)).fetchone() == (0, 1)


def exercise_upgrade(previous, host, state, signer):
    request = {**GRAPH, "mode": "import"}
    query = {"root": "urn:subject", "depth": 0, "direction": "outgoing", "predicates": [],
             "page_size": 16, "hash_only": True}
    with previous(state) as origin:
        post = partial(signed_post, origin, signer)
        post("/bootstrap", {"recipient": OPERATOR}, status=201)
        write(post, "before-upgrade")
        original = post("/exports/turtle", request)
        post(MIRROR + "/pending", {"scope": SCOPE}, status=404)
        index = "/imports/rdf-neighborhood/backfill"
        for _ in range(10):
            if post(index, {**GRAPH, "version": 1})["state"] == "ready":
                break
        else:
            raise AssertionError("schema 60 predecessor did not finish neighborhood indexing")
        neighborhood = post("/imports/rdf-neighborhood", query)
    with closing(sqlite3.connect(project_db(state))) as db:
        assert schema_version(db) == 60
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        assert post("/exports/turtle", request) == original
        assert post("/imports/rdf-neighborhood", query) == neighborhood
        post(MIRROR + "/bind", binding(OPERATOR))
        baseline = post(MIRROR + "/pending", {"scope": SCOPE})
        assert baseline["events"][0]["snapshots"][0]["version"] == 1
        write(post, "after-upgrade")
        result = post(MIRROR + "/pending", {"scope": SCOPE})
        assert [event["snapshots"][0]["version"] for event in result["events"]] == [1, 2]
    with closing(sqlite3.connect(project_db(state))) as db:
        assert schema_version(db) == latest_schema_version()


def exercise_equivalent_proposal(host, state, signer):
    publisher = subprocess.check_output(
        [signer, "pubkey"], env={"TIXOLOGY_SECRET_KEY": PUBLISHER_SECRET}, text=True,
    ).strip()
    first = "<urn:subject> <urn:predicate> _:original .\n_:original <urn:predicate> <urn:object> ."
    equivalent = "_:renamed <urn:predicate> <urn:object> .\n<urn:subject> <urn:predicate> _:renamed ."
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        post("/bootstrap", {"recipient": OPERATOR}, status=201)
        post("/imports", {**GRAPH, "format": "turtle", "content": first})
        post("/grants", {
            "id": "mirror-suggester", "parent_id": "root-spec", "recipient": publisher,
            "branch": SCOPE, "actions": ["read", "suggest"], "delegable": False,
        }, status=201)
        proposal = post("/proposals", {"kind": "ontology_edit", "edits": [
            {**GRAPH, "expected_version": 1, "content": equivalent},
        ]}, status=201, secret=PUBLISHER_SECRET)
        result = post(f"/proposals/{proposal['id']}/approve", {})
        assert result["resulting_revisions"] == [{**GRAPH, "version": 2}], result
        assert post(STAGE + "/version", GRAPH)["version"] == 2


def profile_revisions(host, state, signer):
    snapshots = 40
    payload_bytes = 24 * 1024
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        post("/bootstrap", {"recipient": OPERATOR}, status=201)

        def measure(mode):
            samples = []
            for index in range(snapshots):
                prefix = f"{mode}-{index}-"
                value = prefix + "x" * (payload_bytes - len(content(prefix).encode()))
                assert len(content(value).encode()) == payload_bytes
                start = monotonic()
                write(post, value)
                samples.append((monotonic() - start) * 1000)
            print(f"{snapshots} writes of {payload_bytes} Turtle bytes, mirror {mode}: "
                  f"p50={median(samples):.2f} ms p95={sorted(samples)[37]:.2f} ms")

        measure("disabled")
        post(MIRROR + "/bind", binding(OPERATOR))
        measure("active")
        first = post(MIRROR + "/pending", {"scope": SCOPE})
        assert first["last_sequence"] == snapshots
        assert all(
            event["snapshots"][0]["bytes"] == payload_bytes for event in first["events"]
        )
        with closing(sqlite3.connect(project_db(state))) as db:
            entries, retained_bytes = db.execute(
                "SELECT count(*), sum(bytes) FROM rdf_mirror_snapshots WHERE scope=?", (SCOPE,)
            ).fetchone()
            assert (entries, retained_bytes) == (snapshots + 1, (snapshots + 1) * payload_bytes)
        print(f"Mirror retained {entries} revisions and {retained_bytes} Turtle bytes")
    with closing(sqlite3.connect(project_db(state))) as db, db:
        db.execute("UPDATE rdf_mirror_bindings SET used_bytes=? WHERE scope=?", (QUOTA_BYTES, SCOPE))
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        measure("stalled")
        pending_state = post(MIRROR + "/pending", {"scope": SCOPE, "after_sequence": snapshots})
        assert pending_state["coverage"] == "interrupted"
        assert pending_state["events"] == []


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--signer", type=Path)
    parser.add_argument("--previous-native", type=Path)
    parser.add_argument("--previous-worker-config", type=Path)
    parser.add_argument("--case", choices=("full", "visibility-loss", "delete-after-visibility-loss", "equivalent-proposal", "upgrade", "profile"))
    args = parser.parse_args()

    def open_host(state):
        if args.host == "native":
            return native(state, executable=args.native)
        return worker(state, config=args.worker_config)

    cases = {
        "full": exercise,
        "visibility-loss": exercise_visibility_loss,
        "delete-after-visibility-loss": exercise_delete_after_visibility_loss,
        "equivalent-proposal": exercise_equivalent_proposal,
    }
    if args.case == "profile":
        cases["profile"] = profile_revisions
    previous = args.previous_native if args.host == "native" else args.previous_worker_config
    if previous:
        predecessor = partial(native, executable=previous) if args.host == "native" else partial(worker, config=previous)
        cases["upgrade"] = partial(exercise_upgrade, predecessor)
    if args.case and args.case not in cases:
        parser.error("upgrade requires an exact schema 60 predecessor")
    signer = args.signer or build_signer()
    with TemporaryDirectory(prefix="tix-rdf-mirror-") as directory:
        for name in [args.case] if args.case else cases:
            cases[name](open_host, Path(directory) / name, signer)
            print(f"{args.host}: {name} passed")
