"""Qualify signed RDF neighborhood retrieval on SQLite and local workerd."""

import argparse
from contextlib import closing
from functools import partial
import json
import os
from pathlib import Path
import sqlite3
from statistics import median
import subprocess
import tempfile
from time import monotonic

from rdf_revision_index import (
    OPERATOR, build_signer, latest_schema_version, manifest, pack, project_db, schema_version, signed_post, validate,
)
from run import native, worker

PROJECT = "rdf-neighborhood-qualification"
DESTINATION = "/spec/neighborhood/"
ROUTE = "/imports/rdf-neighborhood"
ROOT = "urn:fixture:root"
RELATION = "urn:fixture:related"
BRANCH = [
    f'<{ROOT}> <{RELATION}> <urn:fixture:b> .',
    f'<{ROOT}> <{RELATION}> <urn:fixture:a> .',
    f'<{ROOT}> <{RELATION}> <https://fixture.invalid/external> .',
    f'<{ROOT}> <urn:fixture:title> "root" .',
]
LEAVES = [
    f'<urn:fixture:a> <{RELATION}> <urn:fixture:c> .',
    f'<urn:fixture:b> <{RELATION}> <urn:fixture:c> .',
    f'<urn:fixture:c> <{RELATION}> <{ROOT}> .',
    '<urn:fixture:d> <urn:fixture:other> <urn:fixture:c> .',
    '<urn:fixture:c> <urn:fixture:title> "leaf" .',
]


def commands(cli, origin, directory):
    environment = {key: value for key, value in os.environ.items() if not key.startswith("TIXOLOGY_")}
    environment.update(
        TIXOLOGY_ORIGIN=origin,
        TIXOLOGY_PROJECT=PROJECT,
        XDG_CONFIG_HOME=str(directory / "config"),
        XDG_STATE_HOME=str(directory / "state"),
    )

    def command(actor, *args, payload=None, error=None, text=False, binding=None):
        env = {**environment, "TIXOLOGY_SECRET_KEY": f"{actor:064x}"}
        if binding is not None:
            env["TIXOLOGY_TURN_BINDING"] = str(binding)
        result = subprocess.run(
            [str(cli), *args],
            cwd=directory,
            env=env,
            input=json.dumps(payload).encode() if payload is not None else None,
            capture_output=True,
            timeout=20,
        )
        if error is not None:
            assert result.returncode and error in result.stderr.decode(), (args, result)
            return
        assert not result.returncode, (args, result.stderr.decode())
        if text:
            return result.stdout.decode().strip()
        return json.loads(result.stdout)

    def post(actor, route, payload, error=None):
        return command(actor, "request", "POST", route, "--json", "-", payload=payload, error=error)

    def publish(source, statements):
        return post(1, "/imports", {
            "destination": DESTINATION,
            "source": source,
            "format": "turtle",
            "policy": "trust_import",
            "content": "\n".join(statements),
        })

    return command, post, publish


def check_schema(directory, expected):
    with closing(sqlite3.connect(project_db(directory))) as db:
        assert schema_version(db) == expected, schema_version(db)


def prepare_predecessor(cli, old_host, state, fixture):
    with old_host(state) as origin:
        command, _, publish = commands(cli, origin, fixture)
        command(1, "bootstrap")
        publish("retained", [
            f'<urn:fixture:legacy> <{RELATION}> <urn:fixture:old:{index:02}> .'
            for index in range(50)
        ])
        command(1, "neighborhood", "urn:fixture:legacy", error="route not found")
    check_schema(state, 58)


def exercise(cli, host, label, state, fixture, old_host=None, combined=False):
    if old_host is not None:
        prepare_predecessor(cli, old_host, state, fixture)
    with host(state) as origin:
        command, post, publish = commands(cli, origin, fixture)
        reader = command(2, "pubkey", text=True)
        if old_host is None:
            command(1, "bootstrap")
        else:
            command(1, "neighborhood", "urn:fixture:legacy", error="503 Service Unavailable")
            target = {"destination": DESTINATION, "source": "retained", "version": 1}
            states = [
                post(1, f"{ROUTE}/backfill", target)["state"]
                for _ in range(3)
            ]
            assert states == ["pending", "pending", "ready"], states
            proof = command(1, "neighborhood", "urn:fixture:legacy", "--hash-only")
            assert set(proof) == {"sha256"} and len(proof["sha256"]) == 64

        post(1, "/grants", {
            "id": "fixture-read", "parent_id": "root-spec", "branch": DESTINATION,
            "recipient": reader, "actions": ["read"], "delegable": False,
        })
        post(1, "/nodes", {"id": "hidden", "path": "/task/hidden/", "title": "Hidden"})
        if combined:
            publish("combined", BRANCH + LEAVES)
        else:
            publish("leaves", LEAVES)
            publish("branch", list(reversed(BRANCH)))
        options = (ROOT, "--predicate", RELATION, "--depth", "2")
        measures = []
        for _ in range(5):
            start = monotonic()
            full = command(2, "neighborhood", *options)
            measures.append((monotonic() - start) * 1000)
        assert [entity["iri"] for entity in full["entities"]] == [
            ROOT, "urn:fixture:a", "urn:fixture:b", "urn:fixture:c",
        ]
        assert full["cursor"] is None
        assert [entity["depth"] for entity in full["entities"]] == [0, 1, 1, 2]
        publish("hidden-edge", [
            f'<{ROOT}> <{RELATION}> <urn:tixology:node:{PROJECT}:hidden> .',
        ])
        assert command(2, "neighborhood", *options) == full
        first = command(2, "neighborhood", *options, "--page-size", "2")
        assert first["sha256"] is None and first["entities"] == full["entities"][:2]
        assert len(first["cursor"]) == 64
        continuation = (*options, "--page-size", "2", "--cursor", first["cursor"])
        last = command(2, "neighborhood", *continuation)
        assert last["sha256"] == full["sha256"] and last["entities"] == full["entities"][2:]
        assert command(2, "neighborhood", *continuation) == last
        command(1, "neighborhood", *continuation, error="snapshot unavailable")
        proof = command(2, "neighborhood", *options, "--hash-only",
                        "--expected-sha256", full["sha256"])
        assert proof == {"sha256": full["sha256"], "matches": True}
        mismatched = command(2, "neighborhood", *options, "--hash-only",
                             "--expected-sha256", "0" * 64)
        assert mismatched == {"sha256": full["sha256"], "matches": False}
        incoming = command(2, "neighborhood", "urn:fixture:c", "--direction", "incoming",
                           "--predicate", RELATION, "--depth", "1")
        assert [entity["iri"] for entity in incoming["entities"]] == [
            "urn:fixture:c", "urn:fixture:a", "urn:fixture:b",
        ]
        post(1, "/grants/fixture-read/revoke", {})
        command(2, "neighborhood", *continuation, error="snapshot unavailable")
        command(2, "neighborhood", *options, "--hash-only", error="node not found")
    check_schema(state, latest_schema_version())
    print(json.dumps({"host": label, "upgraded_from": 58 if old_host else None,
                      "combined": combined, "sha256": full["sha256"],
                      "entities": len(full["entities"]), "p50_ms": round(median(measures), 2)}),
          flush=True)
    return full


def check_archive_limits(host, label, state, signer):
    with host(state) as origin:
        signed_post(origin, signer, "/bootstrap", {"recipient": OPERATOR}, 201)
    with closing(sqlite3.connect(project_db(state))) as db:
        with db:
            # Use the ordinary signed fallback when the index has no available space.
            db.execute(
                "INSERT INTO rdf_index_revisions(id,destination,source,bytes) VALUES(?,?,?,?)",
                ("fixture-capacity-sentinel", DESTINATION, "never-activated", 128 * 1024 * 1024),
            )
    with host(state) as origin:
        def post(route, payload, **kwargs):
            return signed_post(origin, signer, route, payload, **kwargs)

        for degree in (4096, 4097):
            statements = [
                f'<{ROOT}> <{RELATION}> <urn:fixture:term:{index:04}> .\n'.encode()
                for index in range(degree)
            ]
            if degree == 4096:
                statements.append(statements[-1])
            parts = pack(statements)
            stage = post("/imports/rdf-stage", {
                "destination": DESTINATION, "source": f"archive-{degree}",
                "expected_version": 0, "manifest": manifest(parts),
            })
            route = f"/imports/rdf-stage/{stage['id']}"
            for index, part in enumerate(parts):
                post(f"{route}/parts/{index}", part)
            if degree == 4096:
                validate(post, f"{route}/commit")
                assert post(f"{route}/commit", {})["version"] == 1
            else:
                failure = validate(post, f"{route}/commit", error=413)
                assert failure["error"] == "RDF adjacency partition exceeds its degree limit"
    with closing(sqlite3.connect(project_db(state))) as db:
        assert db.execute("SELECT source FROM import_graphs ORDER BY source").fetchall() == [
            ("archive-4096",),
        ]
        assert db.execute("SELECT count(*) FROM rdf_transfer_payload_parts").fetchone()[0] >= 16
    print(json.dumps({"host": label, "archive_limit": 4096, "duplicate_accepted": True,
                      "archive_overage_status": 413}), flush=True)


def check_legacy_oversize(label, previous, current, state, signer):
    if previous is None:
        return
    source = "dense-legacy"
    original = [
        f'<{ROOT}> <{RELATION}> <urn:fixture:term:{index:04}> .\n'.encode()
        for index in range(4097)
    ]
    replacement = [f'<{ROOT}> <{RELATION}> <urn:fixture:replacement> .\n'.encode()]

    def stage(origin, statements, version):
        def post(route, payload, **kwargs):
            return signed_post(origin, signer, route, payload, **kwargs)

        parts = pack(statements)
        upload = post("/imports/rdf-stage", {
            "destination": DESTINATION, "source": source, "expected_version": version,
            "manifest": manifest(parts), "policy": "trust_import",
        })
        route = f"/imports/rdf-stage/{upload['id']}"
        for count, part in enumerate(parts):
            post(f"{route}/parts/{count}", part)
        validate(post, f"{route}/commit")
        return post(f"{route}/commit", {})

    binding = {"destination": DESTINATION, "source": source}
    with previous(state) as origin:
        signed_post(origin, signer, "/bootstrap", {"recipient": OPERATOR}, 201)
        assert stage(origin, original, 0)["version"] == 1
        original_export = signed_post(origin, signer, "/exports/turtle", {"mode": "import", **binding})
        assert original_export.count(b"\n") == 4097
    check_schema(state, 58)

    with current(state) as origin:
        query = {"root": ROOT, "predicates": [RELATION], "depth": 0,
                 "direction": "outgoing", "page_size": 1, "hash_only": True}
        for advances in range(1, 180):
            status = signed_post(origin, signer, f"{ROUTE}/backfill", {**binding, "version": 1})
            if status["state"] == "unavailable":
                break
            assert status["state"] == "pending"
        else:
            raise AssertionError("the over-limit legacy index never reached its terminal state")
        assert signed_post(origin, signer, "/exports/turtle", {"mode": "import", **binding}) == original_export
        signed_post(origin, signer, ROUTE, query, status=503)
        assert stage(origin, replacement, 1)["version"] == 2
        verified = signed_post(origin, signer, ROUTE, query)
        assert set(verified) == {"sha256"} and len(verified["sha256"]) == 64
    check_schema(state, latest_schema_version())
    print(json.dumps({"host":label, "legacy_stage_preserved_rows":4097,
                      "legacy_backfill_advances":advances, "replacement_version":2,
                      "replacement_sha256":verified["sha256"]}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--previous-native", type=Path)
    parser.add_argument("--previous-worker-config", type=Path)
    parser.add_argument("--archive-limits", action="store_true")
    args = parser.parse_args()
    cli = args.cli.resolve()
    os.environ["CLOUDFLARE_CF_FETCH_ENABLED"] = "false"

    previous = {
        "sqlite": partial(native, executable=args.previous_native.resolve()) if args.previous_native else None,
        "workerd": partial(worker, config=args.previous_worker_config.resolve()) if args.previous_worker_config else None,
    }
    hosts = {
        "sqlite": partial(native, executable=args.native.resolve() if args.native else None),
        "workerd": partial(worker, config=args.worker_config.resolve() if args.worker_config else None),
    }
    results = []
    with tempfile.TemporaryDirectory(prefix="tixology-rdf-neighborhood-") as temporary:
        directory = Path(temporary)
        os.environ["CLOUDFLARE_DEV_REGISTRY_PATH"] = str(directory / "registry")
        for label, host in hosts.items():
            for combined in (False, True):
                prefix = f"{label}-{'combined' if combined else 'split'}"
                state = directory / f"{prefix}-host"
                fixture = directory / f"{prefix}-cli"
                fixture.mkdir()
                results.append(exercise(cli, host, label, state, fixture,
                                        old_host=previous[label] if not combined else None,
                                        combined=combined))
        if args.archive_limits:
            signer = build_signer()
            for label, host in hosts.items():
                check_archive_limits(host, label, directory / f"{label}-archive", signer)
                check_legacy_oversize(label, previous[label], host,
                                      directory / f"{label}-legacy-limit", signer)
    assert all(result == results[0] for result in results[1:])


if __name__ == "__main__":
    main()
