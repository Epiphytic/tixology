"""Check suggestion selection SQL against actual signed Native and workerd databases.

The two input hosts are disposable schema 78 preview builds. Pass the
candidate host pair to verify a real hosted upgrade, or apply registered SQL
to a scratch copy when only predecessor executables are available.
"""

import argparse
import json
from contextlib import closing
from hashlib import sha256
import os
from pathlib import Path
import re
import sqlite3
from tempfile import TemporaryDirectory
import tomllib
from unittest.mock import patch

from rdf_revision_index import project_db, schema_version
from run import ROOT, native, worker
from test_lifecycle_staged_admission import build_signer, signed
from workflow_lifecycle_first_event import QUALIFICATION
from workflow_preview_gate import SUGGESTION
from workflow_rework_profile import BUILDER
from workflow_signed_staged_suggestion_intake import DIGEST, PACKAGES, SOURCE, SOURCE_SHA256, UNRECOGNIZED
from workflow_signed_suggestion_witness import seed_signed_witness
from workflow_staged_follow_up_approval import PROJECT, SignedStagedFollowUpApproval

BUILD = "https://tixology.dev/workflows/reviewed-build#"
INITIAL = BUILD + "suggestion-review"
INTAKE = BUILD + "accept-suggestion-transition"
ENROLLMENT = BUILD + "enrollment"
ENROLL = BUILD + "enroll-transition"
READY = BUILD + "ready"
PIN = "INSERT INTO task_workflow_pins (task_id, digest, state, enrollment_issuer) VALUES (?, ?, ?, ?)"
SELECTION_REQUIRED = "staged suggestion pin requires exact selection"


def apply_pending(db):
    manifest = (ROOT / "crates/domain/src/lib.rs").read_text()
    paths = re.findall(r'include_str!\("\.\./\.\./\.\./(migrations/\d{4}_[^"]+\.sql)"\)', manifest)
    version = schema_version(db)
    if version == int(Path(paths[-1]).name[:4]):
        return
    assert version == 78
    for path in paths:
        target = int(Path(path).name[:4])
        if target <= version:
            continue
        assert target == version + 1, path
        metadata = (
            f"UPDATE tixology_schema SET version = {target};"
            if db.execute("SELECT 1 FROM sqlite_schema WHERE name='tixology_schema'").fetchone()
            else f"PRAGMA user_version = {target};"
        )
        db.executescript("BEGIN IMMEDIATE;\n" + (ROOT / path).read_text() + metadata + "\nCOMMIT;")
        version = target
    assert version >= 80 and schema_version(db) == version
    assert not db.execute("PRAGMA foreign_key_check").fetchall()


def rejected(db, statement, args, message):
    before = tuple(db.iterdump())
    try:
        db.execute(statement, args)
    except sqlite3.IntegrityError as error:
        assert str(error) == message, (error, message)
    else:
        raise AssertionError(f"SQL unexpectedly accepted {statement}")
    assert tuple(db.iterdump()) == before, statement


def seed_candidate_package(db, witness):
    source = SOURCE.read_bytes()
    assert sha256(source).hexdigest() == SOURCE_SHA256
    db.execute("INSERT INTO workflow_packages VALUES (?, ?, ?, ?)", (
        DIGEST, "https://tixology.dev/workflows/suggestion-pool-lifecycle-preview",
        "0.5.0-working-preview", source.decode(),
    ))
    db.execute("INSERT INTO workflow_lifecycle_staged_admissions VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (
        DIGEST, QUALIFICATION["harness_revision"], QUALIFICATION["harness_sha256"],
        QUALIFICATION["engine_revision"], QUALIFICATION["engine_version"],
        witness["operator"], "selection-stage-fixture", witness["now_micros"],
    ))


SELECTION = "workflow_staged_suggestion_selections"
INVALID_SELECTION = "staged suggestion selection requires exact approval and fresh task"
INVALID_RECEIPT = "staged suggestion receipt requires exact ordinal-one selection"
INVALID_ENROLLMENT = "staged suggestion enrollment requires exact ordinal-two authority"
PIN_STEP_REQUIRED = "staged suggestion pin requires signed intake or enrollment"
LEGACY_RECEIPT = "staged follow-up approval requires staged suggestion intake"
SELECT = f"""INSERT INTO {SELECTION}
(task_id, proposal_id, digest, work_revision, reviewer, proposal_review_grant_id, review_event_id,
 enrollment_issuer, workflow_grant_id, workflow_lineage, event_id, request_id, request_digest,
 recorded_at, credential_mechanism)
VALUES (:task, :proposal_id, :digest, :revision, :reviewer, :review_grant, :review_event_id,
 :issuer, :workflow_grant, :lineage, :event_id, :request_id, :request_digest, :recorded_at, 'nostr')"""
RECEIPT = """INSERT INTO workflow_transition_receipts
(task_id, transition, digest, from_state, to_state, actor, event_id, idempotency_key, request_digest,
 work_revision, acceptance_actor, builder, authority_grant, authority_lineage, evidence, evidence_digest, recorded_at)
VALUES (:task, :transition, :digest, :from_state, :to_state, :reviewer, :event_id, :request_id,
 :request_digest, :revision, :acceptance_actor, :builder, :workflow_grant, :lineage, :evidence, :request_digest, :recorded_at)"""


def assert_sealed_profile(db):
    binding = db.execute("""
        SELECT p.approval_gate, i.initial_state, i.intake_transition, i.ordinal, c.capability
        FROM workflow_working_profiles p
        JOIN workflow_working_profile_intakes i USING (digest)
        JOIN workflow_working_profile_capabilities c USING (digest)
        WHERE p.digest = ?
    """, (DIGEST,)).fetchone()
    assert binding == (0, INITIAL, INTAKE, 1, "explicit-integration-hold"), binding


def verify(db, witness, parent):
    db.execute("PRAGMA foreign_keys = ON")
    apply_pending(db)
    assert_sealed_profile(db)
    task = witness["task"]
    args = (task, DIGEST, INITIAL, witness["issuer"])

    lineage = json.dumps([
        {"id": witness["workflow_grant"], "parent_id": "root-task",
         "issuer": witness["operator"], "recipient": witness["reviewer"]},
        {"id": "root-task", "parent_id": None,
         "issuer": witness["operator"], "recipient": witness["operator"]},
    ], separators=(",", ":"), sort_keys=True)
    selection = dict(witness, digest=DIGEST, revision=1, lineage=lineage,
                     event_id="selection-event", request_id="select-once", request_digest="a"*64,
                     recorded_at=witness["now_micros"] + 1)
    rejected(db, SELECT, selection, INVALID_SELECTION)
    seed_candidate_package(db, witness)
    rejected(db, PIN, args, SELECTION_REQUIRED)
    db.execute("INSERT INTO workflow_packages VALUES ('legacy-fixture', 'legacy', '1.0.0', 'fixture')")
    db.execute("INSERT INTO nodes (id, path, title) VALUES ('bare', '/task/bare/', 'bare')")
    db.execute(PIN, ("bare", "legacy-fixture", INITIAL, witness["issuer"]))
    db.commit()
    for changed in (
        {"issuer": witness["operator"]}, {"reviewer": witness["operator"]},
        {"revision": 2}, {"review_event_id": "unrelated"}, {"review_grant": witness["workflow_grant"]},
        {"lineage": "[]"}, {"task": "bare"}, {"event_id": witness["review_event_id"]},
    ):
        message = INVALID_SELECTION if "event_id" not in changed else (
            "CHECK constraint failed: length(event_id) > 0 AND event_id <> review_event_id"
        )
        rejected(db, SELECT, dict(selection, **changed), message)
    for denial in (
        "UPDATE nodes SET accepted_at = 1, accepted_by = 'legacy' WHERE id = ?",
        "UPDATE nodes SET version = 2 WHERE id = ?",
        "INSERT INTO task_claim_acquisitions (generation, task_id, owner, acquired_at, forced) VALUES ('past', ?, 'fixture', 1, 0)",
        "INSERT INTO task_leases (task_id, owner, token, expires_at) VALUES (?, 'fixture', 'fixture', 1)",
        "INSERT INTO edges (from_id, to_id, kind) VALUES (?, 'bare', 'depends_on')",
    ):
        db.execute("SAVEPOINT denial")
        db.execute(denial, (task,))
        rejected(db, SELECT, selection, INVALID_SELECTION)
        db.execute("ROLLBACK TO denial")
        db.execute("RELEASE denial")

    if parent == "managed":
        db.execute("SAVEPOINT denial")
        db.execute("INSERT INTO workflow_phases (id, path) VALUES ('producer', '/task/producer/')")
        db.execute("INSERT INTO workflow_phase_prerequisites (consumer_id, producer_id) VALUES ('managed-phase', 'producer')")
        rejected(db, SELECT, selection, INVALID_SELECTION)
        db.execute("ROLLBACK TO denial")
        db.execute("RELEASE denial")
    db.commit()
    original = tuple(db.iterdump())
    db.execute("BEGIN")
    db.execute(SELECT, selection)
    db.execute("CREATE TRIGGER acceptance_fault BEFORE UPDATE OF accepted_at ON nodes "
               "BEGIN SELECT RAISE(ABORT, 'fixture acceptance fault'); END")
    rejected(db, PIN, args, "fixture acceptance fault")
    db.rollback()
    assert tuple(db.iterdump()) == original
    db.execute("BEGIN")
    db.execute(SELECT, selection)
    try:
        db.commit()
    except sqlite3.IntegrityError as error:
        assert str(error) == "FOREIGN KEY constraint failed"
    else:
        raise AssertionError("unpaired selection committed")
    db.rollback()
    assert db.execute(f"SELECT count(*) FROM {SELECTION}").fetchone() == (0,)

    # A fresh selection cannot be paired with either a legacy pin or a
    # different designated enrollment issuer, and no other accept can steal it.
    db.execute("BEGIN")
    db.execute(SELECT, selection)
    rejected(db, PIN, (task, DIGEST, INITIAL, witness["operator"]), SELECTION_REQUIRED)
    rejected(db, PIN, (task, "legacy-fixture", INITIAL, witness["issuer"]), SELECTION_REQUIRED)
    rejected(db, "UPDATE nodes SET accepted_at = 1, accepted_by = 'legacy' WHERE id = ?",
             (task,), "staged suggestion acceptance requires exact selection")
    db.execute("SAVEPOINT late_dependency")
    db.execute("INSERT INTO edges (from_id, to_id, kind) VALUES (?, 'bare', 'depends_on')", (task,))
    rejected(db, PIN, args, SELECTION_REQUIRED)
    db.execute("ROLLBACK TO late_dependency")
    db.execute("RELEASE late_dependency")
    db.execute(PIN, args)
    db.commit()
    assert db.execute("SELECT state, enrollment_issuer FROM task_workflow_pins WHERE task_id = ?", (task,)).fetchone() == (INITIAL, witness["issuer"])
    assert db.execute("SELECT accepted_at, accepted_by, accepted_implicitly FROM nodes WHERE id = ?", (task,)).fetchone() == (selection["recorded_at"], witness["reviewer"], 0)
    assert db.execute("SELECT task_id FROM task_queue_dirty WHERE task_id = ?", (task,)).fetchone() == (task,)
    rejected(db, "UPDATE task_workflow_pins SET state = ? WHERE task_id = ?",
             (ENROLLMENT, task), PIN_STEP_REQUIRED)
    rejected(db, f"UPDATE {SELECTION} SET recorded_at = recorded_at", (), "staged suggestion selection is immutable")
    rejected(db, f"DELETE FROM {SELECTION}", (), "staged suggestion selection is immutable")
    rejected(db, SELECT.replace("INSERT", "INSERT OR REPLACE", 1), selection, INVALID_SELECTION)

    receipt = dict(selection, transition=INTAKE, from_state=INITIAL, to_state=ENROLLMENT,
                   event_id="intake-event", request_id="ordinal-one", acceptance_actor=witness["reviewer"],
                   builder=None, evidence="{}")
    for changed in (
        {"reviewer": witness["operator"]}, {"revision": 2}, {"event_id": selection["event_id"]},
        {"task": "bare"}, {"from_state": READY},
        {"workflow_grant": witness["review_grant"]}, {"lineage": "[]"},
    ):
        rejected(db, RECEIPT, dict(receipt, **changed), INVALID_RECEIPT)
    rejected(db, RECEIPT, dict(receipt, digest="legacy-fixture"), LEGACY_RECEIPT)
    rejected(db, RECEIPT, dict(receipt, transition=ENROLL), INVALID_ENROLLMENT)
    db.execute("SAVEPOINT stale_intake")
    db.execute("UPDATE nodes SET version = 2 WHERE id = ?", (task,))
    rejected(db, RECEIPT, receipt, INVALID_RECEIPT)
    db.execute("ROLLBACK TO stale_intake")
    db.execute("RELEASE stale_intake")
    db.execute("CREATE TRIGGER intake_fault BEFORE UPDATE OF state ON task_workflow_pins "
               "BEGIN SELECT RAISE(ABORT, 'fixture intake fault'); END")
    rejected(db, RECEIPT, receipt, "fixture intake fault")
    db.execute("DROP TRIGGER intake_fault")
    db.execute(RECEIPT, receipt)
    assert db.execute("SELECT state FROM task_workflow_pins WHERE task_id = ?", (task,)).fetchone() == (ENROLLMENT,)
    rejected(db, RECEIPT.replace("INSERT", "INSERT OR REPLACE", 1), receipt, INVALID_RECEIPT)
    rejected(db, "UPDATE task_workflow_pins SET state = ? WHERE task_id = ?", (READY, task), PIN_STEP_REQUIRED)
    enrollment = dict(receipt, transition=ENROLL, from_state=ENROLLMENT, to_state=READY,
                      event_id="enroll-event", request_id="ordinal-two")
    rejected(db, RECEIPT, enrollment, INVALID_ENROLLMENT)
    enrollment = seed_enrollment(db, witness, enrollment)
    for change in (
        {"reviewer": witness["reviewer"]}, {"builder": witness["reviewer"]},
        {"workflow_grant": witness["workflow_grant"]}, {"lineage": "[]"}, {"revision": 2},
        {"from_state": INITIAL}, {"to_state": BUILD + "in-progress"}, {"evidence": "{}"},
        {"digest": "legacy-fixture"},
    ):
        rejected(db, RECEIPT, dict(enrollment, **change), INVALID_ENROLLMENT if "digest" not in change else INVALID_RECEIPT)
    db.execute("SAVEPOINT stale_enrollment")
    db.execute("UPDATE nodes SET version = 2 WHERE id = ?", (task,))
    rejected(db, RECEIPT, enrollment, INVALID_ENROLLMENT)
    db.execute("ROLLBACK TO stale_enrollment")
    db.execute("RELEASE stale_enrollment")
    db.execute(RECEIPT, enrollment)
    assert db.execute("SELECT state FROM task_workflow_pins WHERE task_id = ?", (task,)).fetchone() == (READY,)
    # After exact ordinal two, later exact-profile receipts use the common guard.
    db.execute(RECEIPT, dict(receipt, transition=BUILD + "fixture-later-transition",
               from_state=READY, to_state=READY, event_id="later-event", request_id="later-step"))
    assert not db.execute("PRAGMA foreign_key_check").fetchall()


def seed_enrollment(db, witness, receipt):
    root = witness["operator"]
    issuer = witness["issuer"]
    task = witness["task"]
    path, = db.execute("SELECT path FROM nodes WHERE id = ?", (task,)).fetchone()
    db.execute("""INSERT INTO grants (id, parent_id, issuer, recipient, tree, branch, actions, delegable, depth)
                  VALUES ('fixture-issuer', 'root-task', ?, ?, 'task', '/task/', 4, 1, 2)""", (root, issuer))
    db.execute("""INSERT INTO grants (id, parent_id, issuer, recipient, tree, branch, actions, delegable, depth)
                  VALUES ('fixture-builder', 'fixture-issuer', ?, ?, 'task', ?, 4, 0, 3)""", (issuer, BUILDER, path))
    db.execute("INSERT INTO workflow_enrollment_grants VALUES ('fixture-builder', ?, ?, 1, ?)",
               (task, DIGEST, json.dumps(["fixture-builder"])))
    lineage = json.dumps([
        {"id": "fixture-builder", "parent_id": "fixture-issuer", "issuer": issuer, "recipient": BUILDER},
        {"id": "fixture-issuer", "parent_id": "root-task", "issuer": root, "recipient": issuer},
        {"id": "root-task", "parent_id": None, "issuer": root, "recipient": root},
    ], separators=(",", ":"), sort_keys=True)
    evidence = json.dumps({"kind": "worktreeEnrollment", "source": "workflowBoundCredentialProvision",
                          "issuer": issuer, "intake_event_id": "intake-event"})
    return dict(receipt, reviewer=BUILDER, builder=BUILDER, workflow_grant="fixture-builder",
                lineage=lineage, evidence=evidence)


def prepare_legacy_replay(send, parent):
    case = SignedStagedFollowUpApproval()
    task, proposal, route, _, _ = case.prepare(send, parent, "retained-legacy")
    approve = route + "/approve"
    reviewed = send("POST", approve, {}, actor=2, raw=True)
    replays = [(approve, {}, reviewed)]
    if parent == "managed":
        task_route = f"{PROJECT}/tasks/{task}"
        send("POST", task_route + "/accept", {"workflow_digest": SUGGESTION})
        transition = {
            "workflow_digest": SUGGESTION, "transition": INTAKE, "expected_state": INITIAL,
            "expected_revision": 1, "proposal_id": proposal["id"], "idempotency_key": "retained-legacy-intake",
        }
        events = task_route + "/workflow/events"
        replays.append((events, transition, send("POST", events, transition, actor=2, raw=True)))
    return replays


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-bin", type=Path, required=True)
    parser.add_argument("--worker-config", type=Path, required=True)
    parser.add_argument("--candidate-native-bin", type=Path)
    parser.add_argument("--candidate-worker-config", type=Path)
    args = parser.parse_args()
    if bool(args.candidate_native_bin) != bool(args.candidate_worker_config):
        parser.error("Supply both candidate hosts for hosted migration")
    def worker_config(path):
        config = path.resolve(strict=True)
        settings = tomllib.loads(config.read_text())
        if "build" in settings or not (config.parent / settings["main"]).is_file():
            parser.error("Worker configuration must point to a prebuilt local shim")
        return config
    config = worker_config(args.worker_config)
    hosts = (
        ("SQLite", native, {"executable": args.native_bin.resolve(strict=True)}),
        ("workerd", worker, {"config": config}),
    )
    candidate = {}
    if args.candidate_native_bin:
        candidate = {
            "SQLite": {"executable": args.candidate_native_bin.resolve(strict=True)},
            "workerd": {"config": worker_config(args.candidate_worker_config)},
        }
    failures = []
    with TemporaryDirectory(prefix="suggestion-selection-schema-") as root:
        environment = {name: value for name, value in os.environ.items() if not name.startswith("TIXOLOGY_")}
        environment.update(XDG_CONFIG_HOME=root, XDG_STATE_HOME=root, CLOUDFLARE_CF_FETCH_ENABLED="false",
                           CLOUDFLARE_DEV_REGISTRY_PATH=str(Path(root) / "registry"),
                           WRANGLER_LOG_PATH=str(Path(root) / "wrangler.log"))
        with patch.dict(os.environ, environment, clear=True):
            signer = build_signer()
            for label, host, options in hosts:
                for parent in ("managed", "standalone"):
                    state = Path(root) / f"{label}-{parent}"
                    state.mkdir()
                    with host(state, **options) as origin:
                        witness = seed_signed_witness(origin, signer, parent)
                        retained = prepare_legacy_replay(
                            lambda *a, **kw: signed(origin, signer, *a, **kw), parent,
                        )
                    if label in candidate:
                        with host(state, **candidate[label]) as origin:
                            def send(*args, **kwargs):
                                return signed(origin, signer, *args, **kwargs)

                            replay = send("POST", witness["review_route"], witness["review_body"], actor=2, raw=True)
                            assert replay.hex() == witness["review_receipt_hex"]
                            for legacy_route, legacy_body, original in retained:
                                assert send("POST", legacy_route, legacy_body, actor=2, raw=True) == original
                            assert send("POST", PACKAGES, {
                                "digest": DIGEST, "turtle": SOURCE.read_text(), "staged_qualification": QUALIFICATION,
                            }, expected=400) == UNRECOGNIZED
                            case = SignedStagedFollowUpApproval()
                            case.assert_legacy_control(send, state)
                            task, _, _, route, body = case.prepare(send, parent, "ordinary-compatible")
                            send("POST", route, body, actor=2)
                            ordinary = send("POST", f"{PROJECT}/tasks/{task}/accept", {})
                            assert ordinary["id"] == task and "workflow" not in ordinary
                        with closing(sqlite3.connect(project_db(state))) as state_db:
                            assert state_db.execute(
                                "SELECT 1 FROM sqlite_schema WHERE name = ?", (SELECTION,),
                            ).fetchone() == (1,)
                    with closing(sqlite3.connect(project_db(state))) as persisted, closing(sqlite3.connect(":memory:")) as scratch:
                        persisted.backup(scratch)
                        try:
                            verify(scratch, witness, parent)
                        except AssertionError as failure:
                            failures.append(f"{label}/{parent}: {failure}")
                        else:
                            print(f"{label}/{parent}: passed applied schema {schema_version(scratch)}", flush=True)
    if failures:
        raise SystemExit("\n".join(failures))


if __name__ == "__main__":
    main()
