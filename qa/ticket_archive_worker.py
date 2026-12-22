"""Qualify unattended compaction against isolated workerd and local R2."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess
from tempfile import NamedTemporaryFile, TemporaryDirectory
from time import monotonic, sleep, time

from rdf_revision_index import project_db
from run import ROOT, worker
from signing import build_signer
from workflow_rework_profile import BUILDER, PHASE_REVIEWER, signed

PROJECT = "/projects/worker-archive"
ROUTE = "/archive/compaction"
TICKET_COUNT = 4
KEY_VERSION = 7
SCENARIOS = ("success", "faults", "revoke", "breaker")


def public_key(signer, scalar):
    import os

    return subprocess.check_output(
        [signer, "pubkey"], text=True,
        env={**os.environ, "TIXOLOGY_SECRET_KEY": f"{scalar:064x}"},
    ).strip()


def fixture_database(path, generation):
    original = json.dumps({
        "description": "Archive worker verification. " + "Exact evidence café. " * 384,
        "ticket_schema_version": 1,
    }, ensure_ascii=False, separators=(",", ":"))
    with closing(sqlite3.connect(path)) as db, db:
        db.executemany("""
            INSERT INTO grants(id,issuer,recipient,tree,branch,actions,delegable,depth)
            VALUES (?,'fixture',?,?,?,?,1,1)
        """, [
            (f"fixture-root-{tree}", BUILDER, tree, f"/{tree}/", actions)
            for tree, actions in (("task", 7), ("spec", 3), ("history", 9))
        ])
        for index in range(TICKET_COUNT):
            ticket = f"archive-{index}"
            db.execute("""
                INSERT INTO nodes(id,path,title,document,version,task_open)
                VALUES (?,?,'Archive qualification',?,3,0)
            """, (ticket, f"/task/{ticket}/", original))
            db.execute("INSERT INTO task_state(task_id,completed_at) VALUES (?,200)", (ticket,))
            db.execute("""
                INSERT INTO ticket_archive_access(task_id,policy_generation,covered_until)
                VALUES (?,?,300)
            """, (ticket, generation))
    return original


def qualify(state, signer, path, set_config, *, scenario, profile=None):
    cold_root = public_key(signer, 11)
    set_config("")
    with worker(state, cold_root=cold_root, config=path) as origin:
        def call(method, route, body=None, *, actor=2, **kwargs):
            return signed(origin, signer, method, PROJECT + route, body, actor=actor, **kwargs)

        signed(origin, signer, "POST", "/v1/deployment/epochs",
               {"id": "working", "recipient": PHASE_REVIEWER}, actor=11, expect=201)
        call("POST", "/bootstrap", {"recipient": PHASE_REVIEWER}, expect=201)
        generation = call("PUT", "/archive/policy",
                          {"scope": "/task/", "inactivity_seconds": 30, "interval_seconds": 1})["generation"]
    database = project_db(state)
    original = fixture_database(database, generation)
    with worker(state, cold_root=cold_root, config=path) as origin:
        expiry = int(time()) + 240
        call("POST", "/archive/approve", {"generation": generation, "expires_at": expiry}, actor=3)
        call("POST", "/archive/resume", {})
        revision = call("PUT", ROUTE, {
            "expected_revision": 0, "preview_generation": generation,
            "settings": {
                "max_batch_items": TICKET_COUNT, "max_batch_bytes": 65536,
                "max_daily_items": TICKET_COUNT, "max_daily_bytes": 65536,
                "baseline_unread": False,
            },
        })["revision"]
        approval = {"revision": revision, "expires_at": expiry, "acknowledge_eviction": True}
        revision = call("POST", ROUTE + "/approve", approval, actor=3)["revision"]
        call("POST", ROUTE + "/resume", {"revision": revision})
        sleep(2)
        assert call("GET", ROUTE)["last_report"] is None
        call("POST", ROUTE + "/pause", {"revision": revision})

    if profile:
        profile.snapshot(database)
    active_config = 'TIXOLOGY_ARCHIVE_COMPACTION = "1"\n'
    if scenario != "success":
        fault_mode = "all-corrupt" if scenario == "breaker" else "mixed"
        active_config += f'TIXOLOGY_ARCHIVE_COMPACTION_FIXTURE_FAULTS = "{fault_mode}"\n'
    set_config(active_config)
    expected_archived = {"success": TICKET_COUNT, "faults": 1, "revoke": 0, "breaker": 0}[scenario]
    with worker(state, cold_root=cold_root, config=path) as origin:
        if profile:
            call("GET", ROUTE)
            profile.reset(origin)
        started = monotonic()
        call("POST", ROUTE + "/resume", {"revision": revision})
        deadline = started + 22
        foreground_ms = None
        revoked_at = None
        while monotonic() < deadline:
            status = call("GET", ROUTE)
            report = status["last_report"]
            if scenario == "faults" and report and report["reserved"] == TICKET_COUNT and foreground_ms is None:
                before = monotonic()
                detail = call("GET", "/nodes/archive-0?access=foreground")
                assert detail["document"] == json.loads(original)
                foreground_ms = round((monotonic() - before) * 1000, 1)
                assert foreground_ms < 8000, foreground_ms
            if scenario == "revoke" and report and report["reserved"] == TICKET_COUNT:
                if revoked_at is None:
                    signed(origin, signer, "POST", f"/v1/deployment/keys/{BUILDER}/revoke", actor=11)
                    revoked_at = monotonic()
                if monotonic() < revoked_at + 13:
                    sleep(0.2)
                    continue
            if scenario == "breaker":
                if report and report["upload_failed"] == TICKET_COUNT:
                    assert report["quarantined"] == TICKET_COUNT
                    assert status["breaker_until"] > int(time())
                    assert report["archived"] == 0
                    break
            elif report and report["archived"] == expected_archived:
                break
            sleep(0.15)
        else:
            raise AssertionError(f"unattended compaction did not finish: {report}")
        elapsed_ms = round((monotonic() - started) * 1000, 1)
        for index in range(TICKET_COUNT):
            detail = call("GET", f"/nodes/archive-{index}")
            assert detail["document"] == json.loads(original)
            assert detail["version"] == 3

        if profile:
            profile.reads(origin, call)
    if profile:
        profile.finish(database, state)
    with closing(sqlite3.connect(database)) as db:
        archived, = db.execute("SELECT COUNT(*) FROM ticket_archive_documents").fetchone()
        assert archived == expected_archived
        if scenario == "faults":
            assert db.execute("SELECT task_id FROM ticket_archive_documents").fetchall() == [("archive-1",)]
            assert foreground_ms is not None
            assert (report["upload_failed"], report["quarantined"], report["skipped"]) == (2, 1, 1)
            assert not status["breaker_until"]
            failures = db.execute("""
                SELECT task_id,reason,attempts,quarantined
                FROM ticket_archive_compaction_failures ORDER BY task_id
            """).fetchall()
            assert failures == [("archive-2", "integrity", 1, 1), ("archive-3", "timeout", 1, 0)]
        if scenario == "breaker":
            assert db.execute("SELECT COUNT(*) FROM ticket_archive_compaction_failures WHERE quarantined=1").fetchone() == (TICKET_COUNT,)
        if scenario == "revoke":
            assert revoked_at is not None
            assert db.execute("SELECT 1 FROM revoked_keys WHERE principal=?", (BUILDER,)).fetchone()
        items, charged = db.execute("SELECT items,bytes FROM ticket_archive_compaction_usage").fetchone()
        assert (items, charged) == (TICKET_COUNT, TICKET_COUNT * len(original.encode()))
    print({
        "scenario": scenario, "archived": archived, "reserved_bytes": charged,
        "resume_to_archived_ms": elapsed_ms, "foreground_ms": foreground_ms,
    })


def exercise(signer, *, reuse_build=False, scenarios=SCENARIOS, profile=None):
    directory = ROOT / "crates/worker"
    if not reuse_build:
        subprocess.run(
            ["worker-build", "--release", "--locked", "--features", "storage-probe"],
            cwd=directory, check=True,
        )
    config = (directory / "wrangler.toml").read_text().replace(
        '[build]\ncommand = "worker-build --release --locked"\n', "",
    )
    config += """
[[r2_buckets]]
binding = "TIXOLOGY_TICKET_ARCHIVE"
bucket_name = "archive-worker-qualification"

[vars]
"""
    config += f'TIXOLOGY_ARCHIVE_ACTIVE_KEY_VERSION = "{KEY_VERSION}"\n'
    config += f'TIXOLOGY_ARCHIVE_ENCRYPTION_KEY_{KEY_VERSION} = "{bytes([31] * 32).hex()}"\n'
    config += f'TIXOLOGY_ARCHIVE_NAMING_KEY_{KEY_VERSION} = "{bytes([51] * 32).hex()}"\n'
    if profile:
        config = profile.configure(config)
    with NamedTemporaryFile(mode="w", suffix=".toml", dir=directory) as settings:
        def set_config(extra):
            settings.seek(0)
            settings.truncate()
            settings.write(config + extra)
            settings.flush()

        for scenario in scenarios:
            with TemporaryDirectory(prefix="tix-archive-worker-") as state:
                qualify(state, signer, Path(settings.name), set_config, scenario=scenario, profile=profile)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--signer", type=Path)
    parser.add_argument("--reuse-build", action="store_true")
    parser.add_argument("--scenario", action="append", choices=SCENARIOS)
    args = parser.parse_args()
    exercise(
        args.signer or build_signer(), reuse_build=args.reuse_build,
        scenarios=args.scenario or SCENARIOS,
    )
