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
    DESTINATION, OPERATOR, ROUTE, build_signer, manifest, project_db, signed_post,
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


def ipc(host, state, signer):
    size = 48 * 1024
    parts = []
    for name in b"ab":
        prefix = b'<urn:' + bytes([name]) + b'> <urn:p> "'
        suffix = b'" .\n'
        payload = size - len(prefix) - len(suffix)
        parts.append(prefix + "\u0800".encode() * (payload // 3) + b"x" * (payload % 3) + suffix)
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
        receipt = signed_post(origin, signer, f'{ROUTE}/{upload["id"]}/commit', {})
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
    parser.add_argument("case", choices=["expiry", "collect", "ipc"])
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="rdf-stage-lifecycle-") as temp:
        host = {"native": native, "workerd": worker}[args.host]
        signer = build_signer()
        if args.case == "ipc":
            ipc(host, Path(temp), signer)
        else:
            {"expiry": expiry, "collect": collect}[args.case](host, Path(temp), signer)
