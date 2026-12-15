"""Verify signed memory lifetime, renewal and collection on both local hosts."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Barrier
from time import monotonic, sleep, time
import tomllib

from rdf_revision_index import latest_schema_version, project_db, schema_version
from run import ROOT, native, suite_worker
from signing import OPERATOR, authorize, build_signer
from slot2_exact_claim import BUILDER, signed

PROJECT = "/projects/ak09-memory"
DRAFT = {"body": "Disposable fixture report", "confidence": "verification", "evidence": ["immutable-run"]}
GRACE = 2
BATCH = 64
WORKFLOW = "https://tixology.dev/workflows/reviewed-build#"
ENROLLMENT = "a" * 64


def criticality(host, state, signer):
    with host(state) as origin:
        def call(method, route, *args, **kwargs):
            return signed(origin, signer, method, PROJECT + route, *args, **kwargs)

        def proof(route, body, session):
            # Public fixture keys model independent logical sessions sharing
            # the same authenticated account, including resumption.
            payload = json.dumps([OPERATOR, body], sort_keys=True, separators=(",", ":")).encode()
            auth = authorize(signer, "https://memory-session.tixology.invalid", "POST",
                             PROJECT + route, payload, f"{session:064x}")
            return body | {"origin_proof": auth}

        call("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
        route = "/memory/importance"
        draft = DRAFT | {"criticality": "critical", "new_for": 5, "lifetime": {"kind": "permanent"}}
        created = call("POST", route, proof(route, draft, 21), expect=201)
        assert created["criticality"] == "critical" and created["meaningful_revision"] == 1
        assert created["published_at"] == created["meaningful_at"] == created["created_at"]
        assert created["new"] and created["new_until"] == created["published_at"] + 5
        assert created["expires_at"] is None
        first = created["origin_session"]
        assert first and first == created["revision_session"] == created["last_change_session"]
        assert call("GET", route) == created
        call("POST", route, proof(route, draft, 21), expect=409)
        call("POST", "/memory/forged-author", draft | {"author": first}, expect=400)
        call("POST", "/memory/forged-session", draft | {"origin_session": first}, expect=400)
        call("POST", "/memory/wrong-proof", proof(route, draft, 21), expect=400)
        call("POST", "/memory/wrong-actor", proof("/memory/wrong-actor", draft, 21), actor=2, expect=400)
        call("POST", "/memory/wrong-body",
             proof("/memory/wrong-body", draft, 21) | {"criticality": "low"}, expect=400)
        call("POST", "/memory/no-new", draft | {"new_for": 86401}, expect=400)

        def change(sequence, session, **fields):
            target = route + "/confirm"
            body = {"expected_sequence": sequence} | fields
            receipt = call("POST", target, proof(target, body, session))
            assert call("GET", f"{route}/receipt/{sequence + 1}")["origin_session"] == receipt["origin_session"]
            return receipt

        demoted = change(0, 22, criticality="low")
        second = demoted["origin_session"]
        assert second and second != first
        record = call("GET", route)
        assert record["criticality"] == "low" and record["meaningful_revision"] == 2
        assert record["origin_session"] == first and record["revision_session"] == second
        assert record["published_at"] == created["published_at"] and record["new_until"] == created["new_until"]
        change(1, 21, criticality="low", evidence=["immutable-run"])
        cosmetic = call("GET", route)
        assert cosmetic["meaningful_revision"] == 2 and cosmetic["meaningful_at"] == record["meaningful_at"]
        assert cosmetic["revision_session"] == second and cosmetic["last_change_session"] == first
        change(2, 21, criticality="high")
        promoted = call("GET", route)
        assert promoted["criticality"] == "high" and promoted["meaningful_revision"] == 3
        assert promoted["revision_session"] == first
        wait = created["new_until"] - time()
        sleep(max(0, wait) + 0.02)
        aged = call("GET", route)
        assert not aged["new"] and aged["criticality"] == "high" and aged["expires_at"] is None
        assert aged["new_until"] == promoted["new_until"] and aged["meaningful_at"] == promoted["meaningful_at"]
        legacy = call("POST", "/memory/unattributed", DRAFT, expect=201)
        assert legacy["criticality"] == "medium" and not legacy["new"]
        assert legacy["origin_session"] is None and legacy["last_change_session"] is None
        replace_route = route + "/replace"
        replacement = {"expected_sequence": 3, "replacement_id": "inherited", "replacement": DRAFT}
        call("POST", replace_route, proof(replace_route, replacement, 21))
        successor = call("GET", "/memory/inherited")
        assert successor["criticality"] == "high" and not successor["new"]
        replace_route = "/memory/inherited/replace"
        replacement = {"expected_sequence": 0, "replacement_id": "override",
                       "replacement": DRAFT | {"criticality": "low", "new_for": 20}}
        call("POST", replace_route, proof(replace_route, replacement, 22))
        overridden = call("GET", "/memory/override")
        assert overridden["criticality"] == "low" and overridden["new"]
        assert overridden["new_until"] == overridden["published_at"] + 20
        print(json.dumps({"criticality_schema": latest_schema_version(), "priority_transitions": 2,
                          "sessions": 2, "resumed": True, "new_expired": True}))


def rewind_criticality(host, state, signer):
    def call(method, route, *args, **kwargs):
        return signed(origin, signer, method, PROJECT + route, *args, **kwargs)

    with host(state) as origin:
        call("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
        seeded = call("POST", "/memory/legacy", DRAFT | {"lifetime": {"kind": "permanent"}}, expect=201)
        call("POST", "/rules/rewind/promote", {"expected_revision": 0, "selector": {"ticket": "rewind-task"},
            "lifecycle": {"admission_fields": ["description"]}}, expect=201)
        call("POST", "/nodes", {"id": "rewind-task", "title": "Rewind", "path": "/task/rewind-task/",
            "document": {"description": "Validate retained policy."}}, expect=201)
        assert call("GET", "/tasks/rewind-task/policy")["admitted_policy"]
    database = project_db(state)
    with closing(sqlite3.connect(database)) as db, db:
        assert schema_version(db) == latest_schema_version()
        db.executescript((ROOT / "qa/fixtures/restore_task_deferral_schema_120.sql").read_text())
        db.executescript((ROOT / "qa/fixtures/restore_ticket_duplicate_schema_118.sql").read_text())
        db.executescript((ROOT / "qa/fixtures/restore_knowledge_memory_schema_117.sql").read_text())
        if db.execute("SELECT 1 FROM sqlite_schema WHERE name='tixology_schema'").fetchone():
            db.execute("UPDATE tixology_schema SET version=117")
        else:
            db.execute("PRAGMA user_version = 117")
        assert schema_version(db) == 117
    with host(state) as origin:
        upgraded = call("GET", "/memory/legacy")
        assert upgraded["body"] == seeded["body"]
        assert upgraded["published_at"] == upgraded["meaningful_at"] == seeded["created_at"]
        assert upgraded["meaningful_revision"] == 1 and upgraded["criticality"] == "medium"
        assert upgraded["origin_session"] is None and upgraded["expires_at"] is None
        assert not upgraded["new"]
        policy = call("GET", "/tasks/rewind-task/policy")
        assert "admitted_policy" not in policy
        assert policy["rules"][0]["lifecycle"]["admission_fields"] == ["description"]
        assert call("POST", "/tasks/rewind-task/accept", {})["admitted_policy"]
    with closing(sqlite3.connect(database)) as db:
        assert schema_version(db) == latest_schema_version()


def exercise(host, state, signer, predecessor):
    def call(method, route, *args, **kwargs):
        return signed(origin, signer, method, PROJECT + route, *args, **kwargs)

    def put(id, lifetime, scope=None, **kwargs):
        draft = dict(DRAFT, lifetime=lifetime)
        if scope is not None:
            draft["scope"] = scope
        return call("POST", f"/memory/{id}", draft, **({"expect": 201} | kwargs))

    previous = None
    with (predecessor or host)(state) as origin:
        call("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
        keep = put("kept", {"kind": "permanent"})
        ttl = put("offline", {"kind": "ttl", "seconds": 2})

    database = project_db(state)
    if predecessor:
        with closing(sqlite3.connect(database)) as db:
            previous = schema_version(db)
            assert previous == 110
    sleep(max(0, ttl["expires_at"] - time()))

    with host(state) as origin:
        upgraded = call("GET", "/memory/kept")
        assert all(upgraded[key] == value for key, value in keep.items())
        assert upgraded["criticality"] == "medium" and upgraded["published_at"] == keep["created_at"]
        keep = upgraded
        missing = call("GET", "/memory/missing", expect=404)
        assert call("GET", "/memory/offline", expect=404) == missing
        assert call("POST", "/memory/offline/confirm", {"expected_sequence": 0}, expect=404) == missing
        assert put("offline", {"kind": "ttl", "seconds": 20}, expect=404) == missing

        assert call("POST", "/memory-retention", {"grace_seconds": GRACE}) == {"grace_seconds": GRACE}
        call("POST", "/memory-retention", {"grace_seconds": 0}, actor=2, expect=403)
        call("POST", "/memory-retention", {"grace_seconds": -1}, expect=400)

        node = call("POST", "/nodes", {"id": "task", "path": "/task/lifetime/", "title": "Lifetime"}, expect=201)
        call("POST", "/phases", {"id": "phase", "path": "/task/phase/"}, expect=201)
        call("POST", "/grants", {"id": "fixture-reader", "parent_id": "root-task", "recipient": BUILDER,
                                "branch": "/task/lifetime/", "actions": ["read"]}, expect=201)
        scoped = {"tickets": ["task"]}
        phase_scoped = {"phases": ["phase"]}
        task_lifetime = {"kind": "ticket", "ticket": "task"}
        first_rev = {"kind": "revision", "ticket": "task", "revision": node["version"]}
        phase = put("phase-bound", {"kind": "phase", "phase": "phase"}, phase_scoped)
        assert call("GET", "/memory/phase-bound") == phase
        put("no-scope", task_lifetime, expect=400)
        put("wrong-phase", {"kind": "phase", "phase": "missing"}, phase_scoped, expect=400)
        put("unknown-run", {"kind": "workflow_run", "ticket": "task", "enrollment": "a" * 64},
            scoped, expect=404)
        ticket = put("ticket-bound", task_lifetime, scoped)
        revision = put("revision-bound", first_rev, scoped)
        assert call("GET", "/memory/revision-bound") == revision
        call("PUT", "/nodes/task", {"expected_version": node["version"], "title": "Lifetime changed"})
        assert call("GET", "/memory/revision-bound", expect=404) == missing
        assert call("GET", "/memory/ticket-bound") == ticket
        call("POST", "/memory/ticket-bound/challenge", {"expected_sequence": 0}, actor=2, expect=403)

        lease = call("POST", "/tasks/task/claim", {"lease_seconds": 30})
        session_lifetime = {"kind": "session", "ticket": "task", "generation": lease["generation"]}
        session = put("session-bound", session_lifetime, scoped)
        assert call("GET", "/memory/session-bound") == session
        call("POST", "/tasks/task/heartbeat", {"token": lease["token"], "lease_seconds": 60})
        assert call("GET", "/memory/session-bound") == session
        call("POST", "/tasks/task/complete", {"token": lease["token"], "revision": lease["revision"]})
        assert call("GET", "/memory/session-bound", expect=404) == missing
        assert call("GET", "/memory/ticket-bound", expect=404) == missing
        assert call("GET", "/memory/phase-bound") == phase

        version_a = {"kind": "version", "track": "cli", "version": "v1"}
        put("version-not-active", version_a, expect=404)
        call("POST", "/memory-versions/cli", {"version": "v1"}, actor=2, expect=403)
        call("POST", "/memory-versions/cli", {"version": "v1"})
        v1 = put("version-bound", version_a)
        assert call("GET", "/memory/version-bound") == v1
        call("POST", "/memory-versions/cli", {"version": "v2"}, expect=409)
        call("POST", "/memory-versions/cli", {"expected_version": "v1", "version": "v2"})
        assert call("GET", "/memory/version-bound", expect=404) == missing
        call("POST", "/memory-versions/cli", {"expected_version": "v2", "version": "v1"}, expect=409)

        target = put("renewed", {"kind": "ttl", "seconds": 10})
        route = "/memory/renewed"
        challenged = call("POST", route + "/challenge", {"expected_sequence": 0, "evidence": ["review-proof"]})
        assert challenged["sequence"] == 1
        assert call("GET", route)["lifecycle"] == {"sequence": 1, "challenged": True}
        race = Barrier(2)

        def renew(seconds):
            race.wait()
            return call("POST", route + "/confirm", {
                "expected_sequence": 1, "lifetime": {"kind": "ttl", "seconds": seconds},
                "evidence": [f"fixture-{seconds}"],
            }, expect=(200, 409))

        started = monotonic()
        with ThreadPoolExecutor(max_workers=2) as pool:
            receipts = list(pool.map(renew, (120, 240)))
        winners = [receipt for receipt in receipts if "sequence" in receipt]
        assert len(winners) == 1 and winners[0]["sequence"] == 2, receipts
        winner = winners[0]
        after = call("GET", route)
        assert after["expires_at"] == winner["expires_at"] > target["expires_at"]
        assert after["created_at"] == target["created_at"]
        assert after["lifecycle"] == {"sequence": 2, "challenged": False}
        assert call("GET", route) == after
        race_ms = (monotonic() - started) * 1000

        replacement = {"expected_sequence": 2, "replacement_id": "successor",
                       "replacement": dict(DRAFT, body="Replacement payload")}
        put("existing", {"kind": "ttl", "seconds": 60})
        call("POST", route + "/replace", replacement | {"replacement_id": "existing"}, expect=409)
        assert call("GET", route) == after
        receipt = call("POST", route + "/replace", replacement)
        assert receipt["replacement_id"] == "successor" and receipt["sequence"] == 3
        assert call("GET", route, expect=404) == missing
        assert call("GET", "/memory/successor")["body"] == "Replacement payload"
        retired = call("POST", "/memory/successor/retire", {"expected_sequence": 0})
        assert retired["action"] == "retire"
        assert call("GET", "/memory/successor", expect=404) == missing
        assert call("POST", "/memory/successor/challenge", {"expected_sequence": 0}, expect=404) == missing
        run_task = call("POST", "/nodes", {"id": "run-task", "path": "/task/run/", "title": "Workflow run"},
                        expect=201)

    # Seed expired project-TTL records while the hosts are stopped. This
    # represents a missed maintenance job with a backlog larger than one batch.
    total = 2 * BATCH + 2
    with closing(sqlite3.connect(database)) as db, db:
        assert schema_version(db) == latest_schema_version()
        now = int(time())
        # Add a retained legacy pin and its immutable enrollment receipt. New
        # admissions of preview packages are fenced on a default build.
        digest = "b" * 64
        db.execute("INSERT INTO workflow_packages VALUES (?, 'urn:fixture:legacy-workflow', '1', '')", (digest,))
        db.execute("INSERT INTO task_workflow_pins (task_id, digest, state) VALUES ('run-task', ?, ?)",
                   (digest, WORKFLOW + "ready"))
        db.execute("""INSERT INTO workflow_transition_receipts
            (task_id, transition, digest, from_state, to_state, actor, event_id,
             idempotency_key, request_digest, work_revision, acceptance_actor, authority_grant,
             authority_lineage, evidence, evidence_digest, recorded_at)
            VALUES ('run-task', ?, ?, ?, ?, ?, ?, 'fixture-enrollment', ?, ?, ?, 'root-task', '[]', '{}', ?, ?)""",
            (WORKFLOW + "enroll-transition", digest, WORKFLOW + "enrollment", WORKFLOW + "ready", OPERATOR,
             ENROLLMENT, digest, run_task["version"], OPERATOR, digest, now * 1_000_000))
        db.execute("""UPDATE workflow_phases SET stage = 'verified_integration', merge_commit = ?
                      WHERE id = 'phase'""", ("c" * 40,))
        db.executemany("""INSERT INTO knowledge_memory
            (id, scope, body, confidence, evidence, lifetime, author, event_id, created_at, expires_at, disposition)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'published')""",
            ((f"backlog-{i:03}", json.dumps({"project": "ak09-memory"}), "x" * 8192,
              "verification", '["immutable-run"]', '{"kind":"ttl","seconds":1}',
              OPERATOR, f"backlog-{i:03}", now - GRACE - 2, now - GRACE - 1)
             for i in range(total))
        )

    started = monotonic()
    observed = []
    with host(state) as origin:
        # Wake the existing DO on workerd, with a read. The native timer also
        # finds the old deadline on startup.
        assert call("GET", "/memory/backlog-000", expect=404) == missing
        assert call("GET", "/memory/phase-bound", expect=404) == missing
        deadline = started + 25
        with closing(sqlite3.connect(database)) as db:
            while monotonic() < deadline:
                remaining, = db.execute(
                    "SELECT count(*) FROM knowledge_memory WHERE id GLOB 'backlog-*' AND pruned_at IS NULL"
                ).fetchone()
                if not observed or remaining != observed[-1]:
                    observed.append(remaining)
                if remaining == 0:
                    break
                sleep(0.02)
            assert observed[-1] == 0, observed
            batches = [count for count, in db.execute("""SELECT count(*) FROM knowledge_memory
                       WHERE id GLOB 'backlog-*' GROUP BY pruned_at ORDER BY pruned_at""")]
            assert sum(batches) == total and max(batches) <= BATCH, batches
            assert db.execute("""SELECT body, scope, evidence FROM knowledge_memory
                                 WHERE id = 'backlog-000'""").fetchone() == ("", "{}", '["immutable-run"]')
            assert db.execute("""SELECT action FROM knowledge_memory_lifecycle WHERE id = 'renewed'
                                 ORDER BY sequence""").fetchall() == [("challenge",), ("confirm",), ("replace",)]
            assert db.execute("SELECT count(*) FROM knowledge_memory WHERE id = 'kept' AND pruned_at IS NULL"
                              ).fetchone() == (1,)
        run_record = put("run-bound", {"kind": "workflow_run", "ticket": "run-task", "enrollment": ENROLLMENT},
                         {"tickets": ["run-task"]})
        assert call("GET", "/memory/run-bound") == run_record
        call("PUT", "/nodes/run-task", {"expected_version": run_task["version"], "title": "New run revision"})
        assert call("GET", "/memory/run-bound", expect=404) == missing
        assert put("backlog-000", {"kind": "ttl", "seconds": 60}, expect=404) == missing
        assert call("GET", "/memory/kept") == keep
    print(json.dumps({"schema": latest_schema_version(), "upgraded_from": previous,
                      "records": total, "body_bytes": 8192, "observed_remaining": observed, "pruned_per_second": batches,
                      "collection_seconds": round(monotonic() - started, 2), "renewal_race_ms": round(race_ms, 2)}))



def exact_worker_boundary(open_worker, configured, root, signer):
    # Use a temporary entry point to replace the Worker clock. The compiled
    # Rust module and project state are the same for both observations.
    config = configured or ROOT / "crates/worker/wrangler.toml"
    settings = tomllib.loads(config.read_text())
    entry = json.dumps(str((config.parent / settings["main"]).resolve(strict=True)))
    frozen = root / "frozen"
    frozen.mkdir()
    state = frozen / "state"
    state.mkdir()
    shim = frozen / "clock.mjs"
    fixture = frozen / "wrangler.toml"
    fixture.write_text(
        'name = "tixology-local"\nmain = "clock.mjs"\n'
        f'compatibility_date = "{settings["compatibility_date"]}"\n'
        '[durable_objects]\nbindings = [{name = "PROJECTS", class_name = "Project"}]\n'
        '[[migrations]]\ntag = "v1"\nnew_sqlite_classes = ["Project"]\n'
    )
    expires_at = int(time()) + 20

    def freeze(second):
        shim.write_text(f"Date.now = () => {second * 1000};\n"
                        f"export * from {entry};\nexport {{ default }} from {entry};\n")

    def call(method, route, *args, **kwargs):
        return signed(origin, signer, method, PROJECT + route, *args, **kwargs)

    freeze(expires_at - 1)
    with open_worker(state, config=fixture) as origin:
        call("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
        saved = call("POST", "/memory/boundary", dict(
            DRAFT, lifetime={"kind": "absolute", "expires_at": expires_at}), expect=201)
        assert saved["created_at"] == expires_at - 1
        assert call("GET", "/memory/boundary") == saved
        fresh = call("POST", "/memory/fresh", dict(DRAFT, new_for=1, criticality="critical"), expect=201)
        assert fresh["new"] and fresh["new_until"] == expires_at

    freeze(expires_at)
    with open_worker(state, config=fixture) as origin:
        missing = call("GET", "/memory/missing", expect=404)
        assert call("GET", "/memory/boundary", expect=404) == missing
        call("POST", "/memory/fresh/confirm", {"expected_sequence": 0, "criticality": "low"})
        aged = call("GET", "/memory/fresh")
        assert not aged["new"] and aged["criticality"] == "low" and aged["meaningful_revision"] == 2
        assert aged["published_at"] == expires_at - 1 and aged["meaningful_at"] == expires_at
    with closing(sqlite3.connect(project_db(state))) as db:
        assert db.execute("SELECT pruned_at FROM knowledge_memory WHERE id = 'boundary'").fetchone() == (None,)
    print(json.dumps({"worker_frozen_expiry_boundary": expires_at}))



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, choices=("native", "workerd"))
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--previous-native", type=Path)
    parser.add_argument("--previous-worker-config", type=Path)
    parser.add_argument("--signer", type=Path)
    parser.add_argument("--criticality-only", action="store_true")
    args = parser.parse_args()
    open_worker = suite_worker()
    if args.host == "native":
        host = lambda state: native(state, executable=args.native)
        previous = (lambda state: native(state, executable=args.previous_native)) if args.previous_native else None
    else:
        host = lambda state: open_worker(state, config=args.worker_config)
        previous = (lambda state: open_worker(state, config=args.previous_worker_config)) if args.previous_worker_config else None
    signer = args.signer or build_signer()
    with TemporaryDirectory(prefix="ak09-state-", dir=ROOT) as state:
        root = Path(state)
        criticality(host, root / "criticality", signer)
        rewind_criticality(host, root / "rewind", signer)
        if not args.criticality_only:
            exercise(host, root / "lifetime", signer, previous)
            if args.host == "workerd":
                exact_worker_boundary(open_worker, args.worker_config, root, signer)


if __name__ == "__main__":
    main()
