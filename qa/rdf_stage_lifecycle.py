"""Check signed transfer idle expiry and scheduled cleanup on both local hosts."""

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
from time import monotonic, sleep, time

from rdf_revision_index import (
    DESTINATION, OPERATOR, ROUTE, build_signer, manifest, project_db, schema_version, signed_post, validate_signed,
)
from run import ROOT, native, worker

PART = b"<urn:s> <urn:p> <urn:o> .\n"


def begin(origin, signer, source):
    return signed_post(origin, signer, ROUTE, {
        "destination": DESTINATION, "source": source, "expected_version": 0,
        "manifest": manifest([PART]),
    })


def expiry(host, state, signer):
    with host(state) as origin:
        signed_post(origin, signer, "/bootstrap", {"recipient": OPERATOR}, 201)
        before = int(time())
        first = begin(origin, signer, "expiry")
        idle = first["expires_at"] - before
        assert before + 86400 <= first["expires_at"] <= int(time()) + 86400, idle
        path = f'{ROUTE}/{first["id"]}/parts/0'
        signed_post(origin, signer, path, PART)
    db_path = project_db(state)
    with sqlite3.connect(db_path) as db:
        db.execute("UPDATE rdf_stages SET expires_at=?", (int(time()) + 600,))
    with host(state) as origin:
        before_refresh = int(time())
        rediscovered = begin(origin, signer, "expiry")
        assert rediscovered["id"] == first["id"] and rediscovered["missing"] == []
        assert before_refresh + 86400 <= rediscovered["expires_at"] <= int(time()) + 86400
    with sqlite3.connect(db_path) as db:
        db.execute("UPDATE rdf_stages SET expires_at=?", (int(time()) - 1,))
    with host(state) as origin:
        expired = signed_post(origin, signer, path, PART, status=404)
        unknown = signed_post(origin, signer, f"{ROUTE}/{'0' * 64}/parts/0", PART, status=404)
        assert expired == unknown
        replacement = begin(origin, signer, "expiry")
        assert replacement["id"] != first["id"] and replacement["missing"] == [0]
        signed_post(origin, signer, path, PART, status=404)
    print(json.dumps({"idle_seconds": idle, "rediscovered_after_restart": True,
                      "expired_part_private": True, "new_upload_after_expiry": True}))


def collect(host, state, signer):
    total = 320
    with host(state) as origin:
        signed_post(origin, signer, "/bootstrap", {"recipient": OPERATOR}, 201)
        indexed = begin(origin, signer, "indexed")
        signed_post(origin, signer, f'{ROUTE}/{indexed["id"]}/parts/0', PART)
        live = begin(origin, signer, "live")
        signed_post(origin, signer, f'{ROUTE}/{live["id"]}/parts/0', PART)
    db_path = project_db(state)
    with sqlite3.connect(db_path) as db:
        expired = int(time()) - 1
        db.execute("UPDATE rdf_stages SET expires_at=? WHERE id=?", (expired, indexed["id"]))
        # Seed five legacy uploads. This preserves the previous host's per-upload bound.
        for index in range(total // 64):
            stage = f"{index:064x}"
            db.execute(
                """INSERT INTO rdf_stages (id,owner,intent,automatic,destination,source,
                   expected_version,manifest,policy,bytes,expires_at)
                   VALUES (?,?,?,1,?,?,0,?,'"trust_import"',?,?)""",
                (stage, OPERATOR, stage, DESTINATION, f"legacy-{index}", manifest([PART] * 64),
                 len(PART) * 64, expired),
            )
            db.executemany("INSERT INTO rdf_stage_parts VALUES (?,?,?)",
                           [(stage, part, PART.decode()) for part in range(64)])

    decreases = []
    with host(state) as origin:
        started = monotonic()
        # On workerd the successful write arms the normal project alarm.
        begin(origin, signer, "wake")
        deadline = started + 12
        with closing(sqlite3.connect(db_path)) as db:
            last = total
            while monotonic() < deadline:
                remaining = db.execute("SELECT count(*) FROM rdf_stage_parts").fetchone()[0]
                if remaining < last:
                    decreases.append(last - remaining)
                    last = remaining
                indexed_left = db.execute(
                    "SELECT count(*) FROM rdf_index_revisions WHERE source='indexed'"
                ).fetchone()[0]
                if remaining == indexed_left == 0:
                    break
                sleep(0.05)
            assert remaining == indexed_left == 0, (remaining, indexed_left, decreases)
            assert decreases and max(decreases) <= 256, decreases
            assert db.execute("SELECT count(*) FROM rdf_stages WHERE expires_at<=?", (expired,)).fetchone() == (0,)
        remaining_stage = begin(origin, signer, "live")
        assert remaining_stage["id"] == live["id"] and remaining_stage["missing"] == []
    print(json.dumps({"legacy_rows": total, "decreases": decreases,
                      "cleanup_seconds": round(monotonic() - started, 2)}))


def obsolete(host, state, signer):
    # Leave more fallback parts than can be reclaimed by one maintenance batch.
    legacy_count = 320
    prefix, suffix = b'<urn:s> <urn:p> "', b'" .\n'
    large = prefix + b'x' * (49152 - len(prefix) - len(suffix)) + suffix
    full = manifest([large] * 670)
    stale = manifest([PART] * legacy_count + [large] * (670 - legacy_count))
    second = f"{2:064x}"

    def reserve(origin, source, encoded, **options):
        return signed_post(origin, signer, ROUTE, {
            "destination": DESTINATION, "source": source,
            "expected_version": 0, "manifest": encoded,
        }, **options)

    with host(state) as origin:
        signed_post(origin, signer, "/bootstrap", {"recipient": OPERATOR}, 201)
        signed_post(origin, signer, "/grants", {
            "id": "quota-peer", "parent_id": "root-spec", "branch": DESTINATION,
            "recipient": "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
            "actions": ["read", "write"],
        }, 201)
        upload = reserve(origin, "obsolete", stale)
        for n in range(7):
            options = {"secret": second} if n < 4 else {}
            reserve(origin, f"kept-{n}", full, **options)
    db_path = project_db(state)
    with sqlite3.connect(db_path) as db:
        # Equivalent to the normal fallback when the revision index is full.
        db.executemany("INSERT INTO rdf_stage_parts VALUES (?,?,?)", [
            (upload["id"], part, PART.decode()) for part in range(legacy_count)
        ])

    with host(state) as origin, closing(sqlite3.connect(db_path)) as db:
        assert reserve(origin, "replacement", full, status=429)["error"] == "RDF staging quota exhausted"
        signed_post(origin, signer, "/imports", {
            "destination": DESTINATION, "source": "obsolete", "format": "turtle",
            "content": "<urn:new> <urn:p> <urn:o> .",
        })
        started = monotonic()
        # The replacement now has an owner slot. Its declared bytes still
        # cannot fit until cleanup removes the obsolete transfer.
        assert reserve(origin, "replacement", full, status=429)["error"] == "RDF staging quota exhausted"
        decreases = []
        last = legacy_count
        while monotonic() < started + 12:
            remaining, present = db.execute("""
                SELECT (SELECT count(*) FROM rdf_stage_parts),
                       EXISTS (SELECT 1 FROM rdf_stages WHERE id=?)
            """, (upload["id"],)).fetchone()
            if remaining < last:
                decreases.append(last - remaining)
                last = remaining
            if not present:
                break
            sleep(0.05)
        else:
            raise AssertionError(("obsolete reservation still charged", last, decreases))
        assert remaining == 0 and sum(decreases) == legacy_count, decreases
        replacement = reserve(origin, "replacement", full)
        assert replacement["id"] != upload["id"]
    print(json.dumps({"obsolete": upload["id"], "replacement": replacement["id"],
                      "batch_sizes": decreases, "seconds": round(monotonic() - started, 2)}))


def upgrade(previous, current, state, signer):
    parts = [PART, b"<urn:s> <urn:p> <urn:q> .\n"]
    encoded = manifest(parts, "urn:" + "é" * 100)
    binding = {"destination": DESTINATION, "expected_version": 0, "manifest": encoded}
    legacy = {**binding, "source": "legacy"}
    fresh = {**binding, "source": "modern"}
    wire_bytes = sum(map(len, parts))

    def snapshot():
        with closing(sqlite3.connect(project_db(state))) as db:
            return schema_version(db), dict(db.execute("SELECT source,bytes FROM rdf_stages"))

    with previous(state) as origin:
        signed_post(origin, signer, "/bootstrap", {"recipient": OPERATOR}, 201)
        old = signed_post(origin, signer, ROUTE, legacy)
        signed_post(origin, signer, f'{ROUTE}/{old["id"]}/parts/0', parts[0])
    previous_schema, before = snapshot()
    assert before == {"legacy": wire_bytes}, before
    with current(state) as origin:
        resumed = signed_post(origin, signer, ROUTE, legacy)
        assert resumed["id"] == old["id"] and resumed["missing"] == [1], resumed
        opened = signed_post(origin, signer, ROUTE, fresh)
        expected = (wire_bytes + 128 * len(parts) + len(encoded) + len(DESTINATION)
                    + len(legacy["source"]) + len(OPERATOR) + 512)
        current_schema, actual = snapshot()
        assert current_schema > previous_schema, (previous_schema, current_schema)
        assert actual == {"legacy": expected, "modern": expected}, (actual, expected)
    print(json.dumps({"schema": [previous_schema, current_schema],
                      "wire_bytes": wire_bytes, "reservations": actual,
                      "resumed": resumed, "fresh": opened}))


def ipc(host, state, signer):
    size = 48 * 1024
    parts = []
    for name in b"ab":
        prefix = b'<urn:' + bytes([name]) + b'> <urn:p> "'
        suffix = b'" .\n'
        payload = size - len(prefix) - len(suffix)
        # Four-byte scalars use three JSON digits per byte. ASCII padding
        # keeps that expansion for the bytes that cannot fill another scalar.
        parts.append(prefix + "\U0001f600".encode() * (payload // 4) + b"x" * (payload % 4) + suffix)
    assert list(map(len, parts)) == [size, size]
    encoded_bytes = len(json.dumps(list(parts[0]), separators=(",", ":")).encode())
    fixture = state / "client"
    fixture.mkdir(parents=True)
    with host(state / "server") as origin:
        signed_post(origin, signer, "/bootstrap", {"recipient": OPERATOR}, 201)
        upload = signed_post(origin, signer, ROUTE, {
            "destination": DESTINATION, "source": "ipc-boundary", "expected_version": 0,
            "manifest": manifest(parts),
        })
        env = {key: value for key, value in os.environ.items() if not key.startswith("TIXOLOGY_")}
        if "CARGO_TARGET_DIR" in env:
            env["CARGO_TARGET_DIR"] = str(Path(env["CARGO_TARGET_DIR"]).resolve())
        input_file = fixture / "boundary.ttl"
        input_file.write_bytes(b"".join(parts))
        env.update(TIX_TEST_RDF_IPC_ORIGIN=origin, TIX_TEST_RDF_IPC_UPLOAD=upload["id"],
                   TIX_TEST_RDF_IPC_INPUT=str(input_file), XDG_CONFIG_HOME=str(fixture / "config"),
                   XDG_STATE_HOME=str(fixture / "state"))
        started = monotonic()
        result = subprocess.run(
            ["cargo", "test", "--locked", "--manifest-path", ROOT / "crates/cli/Cargo.toml",
             "--bin", "tixology", "session::tests::staged_rdf_signing_session",
             "--", "--exact", "--ignored", "--nocapture"],
            cwd=fixture, env=env, capture_output=True,
        )
        assert result.returncode == 0, (result.stdout + result.stderr).decode(errors="replace")[-1400:]
        route = f'{ROUTE}/{upload["id"]}/commit'
        validate_signed(origin, signer, route)
        receipt = signed_post(origin, signer, route, {})
        assert receipt["result"]["created"] == 1
        for index, original in enumerate(parts):
            part = signed_post(origin, signer, ROUTE + "/read", {
                "destination": DESTINATION, "source": "ipc-boundary", "version": 1, "part": index,
            })
            assert part["turtle"].encode() == original
    print(json.dumps({"part_bytes": size, "part_byte_array_json_bytes": encoded_bytes,
                      "parts_signed_through_ipc": len(parts),
                      "elapsed_ms": round(1000 * (monotonic() - started), 2)}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=["native", "workerd"])
    parser.add_argument("case", choices=["expiry", "collect", "obsolete", "ipc", "upgrade"])
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--previous-native", type=Path)
    parser.add_argument("--previous-worker-config", type=Path)
    parser.add_argument("--signer", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="rdf-stage-lifecycle-") as temp:
        def host(state):
            return (native(state, executable=args.native) if args.host == "native"
                    else worker(state, config=args.worker_config))

        signer = args.signer or build_signer()
        if args.case == "upgrade":
            if args.host == "native" and args.previous_native:
                previous = lambda state: native(state, executable=args.previous_native)
            elif args.host == "workerd" and args.previous_worker_config:
                previous = lambda state: worker(state, config=args.previous_worker_config)
            else:
                parser.error("upgrade requires the previous host binary or Worker config")
            upgrade(previous, host, Path(temp), signer)
        else:
            {"expiry": expiry, "collect": collect, "obsolete": obsolete,
             "ipc": ipc}[args.case](host, Path(temp), signer)
