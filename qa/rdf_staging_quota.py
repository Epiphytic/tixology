"""Qualify staged RDF receipt saturation and recovery on local host databases."""

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
from statistics import median
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time

from rdf_revision_index import manifest, project_db
from run import native, suite_worker
from workflow_rework_profile import signed


DESTINATION = "/history/repository/"
RDF = b"<urn:fixture:s> <urn:fixture:p> <urn:fixture:o> .\n"
CAPACITY = 1024


def exercise(host, cli, signer, database_root, configuration):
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
        committed = publish(origin, "retained")
        assert version(origin, "retained") == 1
        assert export(origin, "retained") == RDF

    db_path = project_db(database_root)
    seats = [(f"{index + 1:064x}", f"capacity-{index}") for index in range(CAPACITY - 1)]
    expires = int(time()) + 3600
    with closing(sqlite3.connect(db_path)) as db, db:
        db.executemany("""
            INSERT INTO rdf_stages
                (id, owner, intent, automatic, destination, source, expected_version, manifest,
                 policy, updated_at, bytes, expires_at, version, result, mode, operation)
            SELECT ?, owner, intent, 0, destination, ?, expected_version, manifest,
                   policy, updated_at, 0, ?, version, result, mode, NULL
              FROM rdf_stages WHERE source='retained'
            """, [(id_, source, expires) for id_, source in seats])
        rows, committed_rows, recorded_bytes = db.execute(
            "SELECT count(*), count(version), sum(bytes) FROM rdf_stages"
        ).fetchone()
        assert (rows, committed_rows) == (CAPACITY, CAPACITY)
        assert 0 <= recorded_bytes < 1024

    with host(database_root) as origin:
        started = monotonic()
        diagnostic = publish(origin, "blocked", expected=3, budget=1400)
        elapsed = round((monotonic() - started) * 1000, 2)
        assert b"request outcome unknown: HTTP 429 Too Many Requests (rdf_staging_receipt_capacity)" in diagnostic, diagnostic
        full = quota(origin)
        assert full["usage"]["retained_rows"] == CAPACITY
        assert full["usage"]["unexpired_receipts"] == CAPACITY
        assert full["usage"]["expired_rows"] == 0
        assert full["usage"]["open_transfers"] == 0
        assert full["usage"]["oldest_receipt_expiry"] == expires
        assert full["limits"]["retained_rows"] == CAPACITY
        assert full["usage"]["reserved_bytes"] == 0
        assert set(full) == {"protocol", "evaluated_at", "usage", "limits"}
        begin = dict(destination=DESTINATION, source="blocked", expected_version=0, manifest=manifest([RDF]))
        route = "/projects/rdf-quota-fixture/imports/rdf-stage"
        assert signed(origin, signer, "POST", route, begin, actor=2, expect=429) == {
            "error": "RDF staging quota exhausted",
        }
        assert signed(origin, signer, "POST", route, begin, expect=429) == {
            "error": "RDF staging quota exhausted", "code": "rdf_staging_receipt_capacity",
        }
        samples = []
        for _ in range(12):
            started = monotonic()
            observed = signed(origin, signer, "GET", route + "/quota")
            samples.append((monotonic() - started) * 1000)
            assert observed["usage"] == full["usage"]
        assert publish(origin, "retained") == committed
        assert version(origin, "retained") == 1
        assert export(origin, "retained") == RDF
        live = status(origin)
        assert all(live[key] == bound[key] for key in ("status", "claimant", "generation"))

    with closing(sqlite3.connect(db_path)) as db, db:
        assert db.execute("SELECT count(*) FROM rdf_stages WHERE source='blocked'").fetchone() == (0,)
        db.execute("UPDATE rdf_stages SET expires_at=? WHERE source='capacity-0'", (int(time()) - 1,))

    with host(database_root) as origin:
        # A read arms the workerd fixture's alarm after restart. The native
        # host schedules the same expiry from the project's on-disk state.
        assert export(origin, "retained") == RDF
        deadline = monotonic() + 8
        with closing(sqlite3.connect(db_path)) as db:
            while db.execute("SELECT 1 FROM rdf_stages WHERE source='capacity-0'").fetchone():
                assert monotonic() < deadline, "expired fixture receipt was not reaped"
                sleep(0.05)
            assert db.execute("SELECT 1 FROM rdf_stages WHERE source='capacity-1'").fetchone()
        result = publish(origin, "blocked")
        assert publish(origin, "blocked") == result
        assert version(origin, "blocked") == 1
        assert export(origin, "retained") == export(origin, "blocked") == RDF
        live = status(origin)
        assert all(live[key] == bound[key] for key in ("status", "claimant", "generation"))
    print(json.dumps(dict(receipts_at_capacity=CAPACITY, blocked_elapsed_ms=elapsed,
                          exact_replay=True, expiry_recovery=True, claim_preserved=True,
                          published_graph_preserved=True, quota_readback_samples=len(samples),
                          median_signed_quota_ms=round(median(samples), 2))))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    host = parser.add_mutually_exclusive_group(required=True)
    host.add_argument("--native", type=Path)
    host.add_argument("--worker-config", type=Path)
    parser.add_argument("--cli", required=True, type=Path)
    parser.add_argument("--signer", required=True, type=Path)
    args = parser.parse_args()
    worker = suite_worker()
    with TemporaryDirectory(prefix="rdf-429-quota-") as scratch:
        root = Path(scratch)
        database, configuration = root / "database", root / "home"
        database.mkdir()
        configuration.mkdir(mode=0o700)
        if args.native:
            exercise(lambda state: native(state, executable=args.native), args.cli, args.signer, database, configuration)
        else:
            exercise(lambda state: worker(state, config=args.worker_config), args.cli, args.signer, database, configuration)


if __name__ == "__main__":
    main()
