"""Qualify staged RDF receipt saturation and recovery on local host databases."""

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
from statistics import median
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time

from rdf_revision_index import manifest, project_db
from run import native, suite_worker
from workflow_rework_profile import signed


DESTINATION = "/history/repository/"
RDF = b"<urn:fixture:s> <urn:fixture:p> <urn:fixture:o> .\n"
CAPACITY = 4096
RECEIPT_TTL = 7 * 24 * 60 * 60
IDLE_TTL = 24 * 60 * 60
# reap_rdf_stages selects at most 24 ready stages in one pass.
REAP_BATCH = 24
SAMPLES = 12
ROUTE = "/projects/rdf-quota-fixture/imports/rdf-stage"


def receipt_storage_bytes(db):
    try:
        return db.execute("""
            SELECT sum(pgsize) FROM dbstat
            WHERE name = 'rdf_stages' OR name IN (SELECT name FROM pragma_index_list('rdf_stages'))
        """).fetchone()[0]
    except sqlite3.OperationalError as error:
        if str(error) != "no such table: dbstat":
            raise
        return None


def exercise(host, cli, signer, database_root, configuration, capacity, fixture_parts):
    env = {name: value for name, value in os.environ.items() if not name.startswith("TIXOLOGY_")}
    env.update(HOME=str(configuration), XDG_CONFIG_HOME=str(configuration / "config"),
               XDG_STATE_HOME=str(configuration / "state"),
               TIXOLOGY_PROJECT="rdf-quota-fixture", TIXOLOGY_SECRET_KEY=f"{1:064x}")

    def command(origin, *args, data=None, expected=0, budget=None, actor=1):
        call_env = {**env, "TIXOLOGY_ORIGIN": origin, "TIXOLOGY_SECRET_KEY": f"{actor:064x}"}
        if budget is not None:
            call_env["TIXOLOGY_RECOVERY_BUDGET_MS"] = str(budget)
        result = subprocess.run([cli, *args], input=data, env=call_env, cwd=configuration,
                                capture_output=True, timeout=8)
        assert result.returncode == expected, (args, result.returncode, result.stderr)
        return result.stderr if expected else result.stdout

    def publish(origin, source, *, expected=0, budget=None):
        return command(origin, "import", "turtle", DESTINATION, source, "-", "--policy",
                       "conflict_on_change", "--operation", source, "--expected-version", "0",
                       data=RDF, expected=expected, budget=budget)

    def export(origin, source):
        selector = json.dumps(dict(mode="import", destination=DESTINATION, source=source)).encode()
        return command(origin, "export", "turtle", "-", data=selector)

    def version(origin, source):
        selector = json.dumps(dict(destination=DESTINATION, source=source)).encode()
        return json.loads(command(origin, "request", "POST", "/imports/rdf-stage/version", "--json", "-",
                                  data=selector))["version"]

    def quota(origin):
        return json.loads(command(origin, "request", "GET", "/imports/rdf-stage/quota"))

    def status(origin):
        return json.loads(command(origin, "status", "fixture-claim"))

    def begin(origin, source, *, actor=1, expect=200):
        body = dict(destination=DESTINATION, source=source, expected_version=0,
                    manifest=manifest([RDF]), operation=source)
        return signed(origin, signer, "POST", ROUTE, body, actor=actor, expect=expect)

    def check_ttl(stage, before, after, ttl):
        assert before["evaluated_at"] + ttl <= stage["expires_at"] <= after["evaluated_at"] + ttl

    with host(database_root) as origin:
        command(origin, "bootstrap")
        empty = quota(origin)
        assert empty["protocol"] == "rdf-stage-quota-v1"
        assert empty["usage"]["retained_rows"] == 0
        publisher = command(origin, "pubkey", actor=2).decode().strip()
        grant = dict(id="fixture-publication", parent_id="root-history", recipient=publisher,
                     branch=DESTINATION, actions=["read", "append"], delegable=False)
        command(origin, "request", "POST", "/grants", "--json", "-", data=json.dumps(grant).encode())
        for actor in (2, 3):
            error = command(origin, "request", "GET", "/imports/rdf-stage/quota", actor=actor, expected=1)
            assert b"HTTP 403" in error and b"retained_rows" not in error
        node = json.dumps({"id": "fixture-claim", "path": "/task/fixture-claim/", "title": "Fixture"}).encode()
        command(origin, "request", "POST", "/nodes", "--json", "-", data=node)
        command(origin, "claim", "fixture-claim", "--lease-seconds", "900")
        bound = status(origin)
        assert bound["status"] == "claimed"
        before = quota(origin)
        opened = begin(origin, "retained")
        check_ttl(opened, before, quota(origin), IDLE_TTL)
        before = quota(origin)
        committed = publish(origin, "retained")
        original_receipt = begin(origin, "retained")
        assert original_receipt["state"] == "committed" and original_receipt["id"] == opened["id"]
        check_ttl(original_receipt, before, quota(origin), RECEIPT_TTL)
        assert version(origin, "retained") == 1
        assert export(origin, "retained") == RDF

    db_path = project_db(database_root)
    seats = [(f"{index + 1:064x}", f"capacity-{index}") for index in range(capacity - 2)]
    expires = int(time()) + 3600
    fixture_manifest = manifest([f"<urn:fixture:{index}> <urn:fixture:p> <urn:fixture:o> .\n".encode()
                                 for index in range(fixture_parts)])
    with closing(sqlite3.connect(db_path)) as db, db:
        baseline_bytes = receipt_storage_bytes(db)
        db.executemany("""
            INSERT INTO rdf_stages
                (id, owner, intent, automatic, destination, source, expected_version, manifest,
                 policy, updated_at, bytes, expires_at, version, result, mode, operation)
            SELECT ?, owner, intent, 0, destination, ?, expected_version, ?,
                   policy, updated_at, 0, ?, version, result, mode, NULL
              FROM rdf_stages WHERE source='retained'
            """, [(id_, source, fixture_manifest, expires) for id_, source in seats])
        fixture_storage_bytes = None
        if baseline_bytes is None:
            print("SQLite dbstat unavailable. Receipt footprint is not measured.", file=sys.stderr)
        else:
            fixture_storage_bytes = receipt_storage_bytes(db) - baseline_bytes
        rows, committed_rows, recorded_bytes = db.execute(
            "SELECT count(*), count(version), sum(bytes) FROM rdf_stages"
        ).fetchone()
        assert (rows, committed_rows) == (capacity - 1, capacity - 1)
        assert 0 <= recorded_bytes < 1024

    with host(database_root) as origin:
        near_full = quota(origin)
        assert near_full["usage"]["retained_rows"] == capacity - 1
        assert near_full["limits"] == {
            "retained_rows": capacity, "open_transfers": 16,
            "principal_open_transfers": 4, "reserved_bytes": 256 * 1024 * 1024,
        }
        started = monotonic()
        last_slot = begin(origin, "last-slot")
        admission_ms = round((monotonic() - started) * 1000, 2)
        assert last_slot["state"] == "staged"
        check_ttl(last_slot, near_full, quota(origin), IDLE_TTL)
        publish(origin, "last-slot")
        started = monotonic()
        diagnostic = publish(origin, "blocked", expected=3, budget=1400)
        elapsed = round((monotonic() - started) * 1000, 2)
        assert b"request outcome unknown: HTTP 429 Too Many Requests (rdf_staging_receipt_capacity)" in diagnostic, diagnostic
        full = quota(origin)
        assert full["usage"]["retained_rows"] == capacity
        assert full["usage"]["unexpired_receipts"] == capacity
        assert full["usage"]["expired_rows"] == 0
        assert full["usage"]["open_transfers"] == 0
        assert full["usage"]["oldest_receipt_expiry"] == expires
        assert full["limits"]["retained_rows"] == capacity
        assert full["usage"]["reserved_bytes"] == 0
        assert set(full) == {"protocol", "evaluated_at", "usage", "limits"}
        assert begin(origin, "blocked", actor=2, expect=429) == {
            "error": "RDF staging quota exhausted",
        }
        quota_samples, rejected_samples = [], []
        for _ in range(SAMPLES):
            started = monotonic()
            observed = signed(origin, signer, "GET", ROUTE + "/quota")
            quota_samples.append((monotonic() - started) * 1000)
            assert observed["usage"] == full["usage"]
            started = monotonic()
            refusal = begin(origin, "blocked", expect=429)
            rejected_samples.append((monotonic() - started) * 1000)
            assert refusal == {
                "error": "RDF staging quota exhausted", "code": "rdf_staging_receipt_capacity",
            }
        assert publish(origin, "retained") == committed
        assert begin(origin, "retained") == original_receipt
        assert version(origin, "retained") == 1
        assert export(origin, "retained") == RDF
        live = status(origin)
        assert all(live[key] == bound[key] for key in ("status", "claimant", "generation"))

    with closing(sqlite3.connect(db_path)) as db, db:
        assert db.execute("SELECT count(*) FROM rdf_stages WHERE source='blocked'").fetchone() == (0,)
        expiry = int(time()) - 1
        expired_sources = ["retained", *(f"capacity-{index}" for index in range(REAP_BATCH - 1))]
        db.executemany("UPDATE rdf_stages SET expires_at=? WHERE source=?",
                       [(expiry, source) for source in expired_sources])

    with host(database_root) as origin:
        # A read arms the workerd fixture's alarm after restart. The native
        # host schedules the same expiry from the project's on-disk state.
        started = monotonic()
        assert export(origin, "retained") == RDF
        deadline = started + 8
        with closing(sqlite3.connect(db_path)) as db:
            while db.execute("SELECT 1 FROM rdf_stages WHERE expires_at<=? LIMIT 1", (int(time()),)).fetchone():
                assert monotonic() < deadline, "expired fixture receipts were not reaped"
                sleep(0.01)
            assert db.execute("SELECT count(*) FROM rdf_stages").fetchone() == (capacity - REAP_BATCH,)
            assert db.execute("SELECT 1 FROM rdf_stages WHERE source=?",
                              (f"capacity-{REAP_BATCH - 1}",)).fetchone()
        reap_ms = round((monotonic() - started) * 1000, 2)
        signed(origin, signer, "GET", f'{ROUTE}/{original_receipt["id"]}', expect=404)
        assert version(origin, "retained") == 1
        result = publish(origin, "blocked")
        assert publish(origin, "blocked") == result
        assert version(origin, "blocked") == 1
        assert export(origin, "retained") == export(origin, "blocked") == RDF
        live = status(origin)
        assert all(live[key] == bound[key] for key in ("status", "claimant", "generation"))
    print(json.dumps(dict(receipts_at_capacity=capacity, blocked_cli_elapsed_ms=elapsed,
                          admitted_begin_ms=admission_ms, median_rejected_begin_ms=round(median(rejected_samples), 2),
                          exact_replay=True, expiry_recovery=True, claim_preserved=True,
                          published_graph_preserved=True, receipt_and_idle_ttl_checked=True,
                          fixture_manifest_parts=fixture_parts, fixture_stage_and_index_bytes=fixture_storage_bytes,
                          fixture_bytes_per_receipt=(None if fixture_storage_bytes is None
                                                     else round(fixture_storage_bytes / len(seats), 2)),
                          reaped_rows=REAP_BATCH, observed_reap_ms=reap_ms, signed_samples=SAMPLES,
                          median_signed_quota_ms=round(median(quota_samples), 2))))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    host = parser.add_mutually_exclusive_group(required=True)
    host.add_argument("--native", type=Path)
    host.add_argument("--worker-config", type=Path)
    parser.add_argument("--cli", required=True, type=Path)
    parser.add_argument("--signer", required=True, type=Path)
    parser.add_argument("--capacity", type=int, choices=(1024, CAPACITY), default=CAPACITY,
                        help="expected host limit: 1024 for the baseline build or 4096 for the current build")
    parser.add_argument("--fixture-parts", type=int, choices=(1, 64), default=64,
                        help="number of manifest parts in each seeded receipt (default: 64)")
    args = parser.parse_args()
    worker = suite_worker()
    with TemporaryDirectory(prefix="rdf-429-quota-") as scratch:
        root = Path(scratch)
        database, configuration = root / "database", root / "home"
        database.mkdir()
        configuration.mkdir(mode=0o700)
        if args.native:
            exercise(lambda state: native(state, executable=args.native), args.cli, args.signer,
                     database, configuration, args.capacity, args.fixture_parts)
        else:
            exercise(lambda state: worker(state, config=args.worker_config), args.cli, args.signer,
                     database, configuration, args.capacity, args.fixture_parts)


if __name__ == "__main__":
    main()
