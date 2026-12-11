"""Exercise task approval evidence in migrated SQLite without admitting a live profile."""

from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import sqlite3
import unittest
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.request import urlopen


MIGRATIONS = Path(__file__).resolve().parents[1] / "migrations"
ENABLED = "df48a573935ff13a617407960f2a39fac13ddbdca62e0da957bfe7ec21be3e71"
DISABLED = "e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91"
HELD = "7ef1b8490f6726a445e257da7fef6a8d12f11d8fb7cea55eb57da4bc824b1805"
SUGGESTION = "36253b37447c9227649a4e3e5aa09b6706da3dc0167cca03aa3e4c0606ec6e73"
PROFILES = sorted([(DISABLED, 0), (HELD, 0), (SUGGESTION, 0), (ENABLED, 1)])
BUILD = "https://tixology.dev/workflows/reviewed-build#"
HEAD = "c" * 40
TASK = "task"
REQUEST_ID = "request-1"
REQUEST_DIGEST = "d" * 64
DECISION_DIGEST = "e" * 64
AUTHORITY = "workflow_working_task_approval_authority"
REQUESTS = "workflow_working_task_approval_requests"
DECISIONS = "workflow_working_task_approval_decisions"
EVENTS = "workflow_working_role_events"
NOTICES = "workflow_handoff_notifications"



def migrations():
    return [path.read_text() for path in sorted(MIGRATIONS.glob("[0-9]*.sql"))
            if int(path.name[:4]) < 85]


def approval_migration():
    return MIGRATIONS / "0085_workflow_working_task_approval.sql"


@unittest.skipUnless(os.environ.get("TIXOLOGY_TEST_WORKERD_APPROVAL_STORAGE") == "1", "requires local workerd")
class WorkingTaskApprovalWorkerd(unittest.TestCase):
    def test_migration_seals_the_profile_without_enrolling_a_package(self):
        from run import worker

        sqls = json.dumps([*migrations(), approval_migration().read_text()])
        source = """
const migrations = __MIGRATIONS__;
export class Database {
    constructor(ctx) { this.storage = ctx.storage; }
    fetch(request) {
        if (new URL(request.url).pathname !== "/probe") return Response.json({});
        const sql = this.storage.sql;
        try {
            for (const migration of migrations)
                this.storage.transactionSync(() => { sql.exec(migration); });
            return Response.json({
                count: [...sql.exec("SELECT COUNT(*) AS rows FROM workflow_working_task_approval_requests")][0].rows,
                profiles: [...sql.exec("SELECT digest, approval_gate FROM workflow_working_profiles ORDER BY digest")],
                admissions: [...sql.exec("SELECT COUNT(*) AS rows FROM workflow_lifecycle_staged_admissions")][0].rows,
                foreignKeys: [...sql.exec("PRAGMA foreign_key_check")],
            });
        } catch (error) {
            return Response.json({error: String(error)}, {status: 400});
        }
    }
}
export default {
    fetch(request, env) { return env.PROJECTS.get(env.PROJECTS.idFromName("approval")).fetch(request); }
};
"""
        with TemporaryDirectory(prefix="working-approval-workerd-") as directory:
            root = Path(directory)
            (root / "worker.mjs").write_text(source.replace("__MIGRATIONS__", sqls))
            config = root / "wrangler.jsonc"
            config.write_text(json.dumps({
                "name": "approval-storage-fixture", "main": "worker.mjs",
                "compatibility_date": "2026-01-01",
                "durable_objects": {"bindings": [{"name": "PROJECTS", "class_name": "Database"}]},
                "migrations": [{"tag": "v1", "new_sqlite_classes": ["Database"]}],
            }))
            environment = {key: val for key, val in os.environ.items() if not key.startswith("TIXOLOGY_")}
            environment.update(XDG_CONFIG_HOME=directory, XDG_STATE_HOME=directory,
                               CLOUDFLARE_CF_FETCH_ENABLED="false", CLOUDFLARE_DEV_REGISTRY_PATH=str(root / "registry"))
            with patch.dict(os.environ, environment, clear=True), worker(root / "state", config=config) as origin:
                with urlopen(origin + "/probe", timeout=20) as response:
                    self.assertEqual(json.load(response), {
                        "count": 0, "admissions": 0, "foreignKeys": [],
                        "profiles": [{"digest": digest, "approval_gate": gate} for digest, gate in PROFILES],
                    })


@unittest.skipUnless(os.environ.get("TIXOLOGY_APPROVAL_SQL_BASE") and os.environ.get("TIXOLOGY_APPROVAL_SQL_CANDIDATE"),
                     "requires schema 84 and 85 signed qualification hosts")
class WorkingTaskApprovalLegacyReceipts(unittest.TestCase):
    def test_signed_ungated_receipts_survive_actual_upgrade(self):
        from rdf_revision_index import project_db, schema_version
        from run import native, worker
        from workflow_approval_enabled_lifecycle import active_technical_review
        from workflow_disabled_approval_fence import approve, signed_snapshot, snapshot
        from workflow_lifecycle_first_event import request as signed_request
        from workflow_staged_working_roles import WORKING_ROLE_PACKAGE

        base = Path(os.environ["TIXOLOGY_APPROVAL_SQL_BASE"]).resolve(strict=True)
        candidate = Path(os.environ["TIXOLOGY_APPROVAL_SQL_CANDIDATE"]).resolve(strict=True)
        signer = Path(os.environ["TIXOLOGY_APPROVAL_SQL_SIGNER"]).resolve(strict=True)
        for name, open_host, setting, asset in (
            ("SQLite", native, "executable", "native"),
            ("workerd", worker, "config", "wrangler.toml"),
        ):
            with self.subTest(host=name), TemporaryDirectory(prefix="working-approval-legacy-") as directory:
                root = Path(directory)
                state = root / "project"
                environment = {key: value for key, value in os.environ.items() if not key.startswith("TIXOLOGY_")}
                environment.update(XDG_CONFIG_HOME=directory, XDG_STATE_HOME=directory,
                                   CLOUDFLARE_CF_FETCH_ENABLED="false", CLOUDFLARE_DEV_REGISTRY_PATH=str(root / "registry"))
                with patch.dict(os.environ, environment, clear=True):
                    with open_host(state, **{setting: base / asset}) as origin:
                        send = signed_request(origin, signer)
                        route, body, _, _ = active_technical_review(send, WORKING_ROLE_PACKAGE)
                        with closing(sqlite3.connect(project_db(state))) as db:
                            version = schema_version(db)
                        self.assertEqual(version, 84)
                        receipt = approve(send, state, version, route, body)
                        readback = signed_snapshot(send)
                        rows = snapshot(state, version)
                    with open_host(state, **{setting: candidate / asset}) as origin:
                        send = signed_request(origin, signer)
                        self.assertEqual(send("POST", route, body, actor=5, raw=True), receipt)
                        self.assertEqual(signed_snapshot(send), readback)
                        self.assertEqual(snapshot(state, 85), rows)
                    with closing(sqlite3.connect(project_db(state))) as db:
                        self.assertEqual(schema_version(db), 85)
                        self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
                    print(f"{name} schema {version}->85: raw ungated reply and retained rows identical", flush=True)

def insert(db, table, fields):
    names = ", ".join(fields)
    binds = ", ".join(":" + name for name in fields)
    db.execute(f"INSERT INTO {table} ({names}) VALUES ({binds})", fields)


def lineage(actor, grant=None, parent="root", issuer="root-holder"):
    leaf = {"id": grant or actor, "parent_id": parent, "issuer": issuer, "recipient": actor}
    root = {"id": "root", "parent_id": None, "issuer": "root-holder", "recipient": "root-holder"}
    return json.dumps([leaf, root], separators=(",", ":"))


@contextmanager
def seed_only(db):
    """Install synthetic prerequisite rows, then restore the real migrated guards."""
    triggers = db.execute("SELECT name, sql FROM sqlite_schema WHERE type = 'trigger'").fetchall()
    for name, _ in triggers:
        db.execute(f'DROP TRIGGER "{name}"')
    yield
    for _, sql in triggers:
        db.execute(sql)


def event(db, event_id, actor, sequence, source, transition, destination, **changes):
    fields = dict(task_id=TASK, digest=ENABLED, work_revision=1, event_id=event_id,
                  artifact_event_id="artifact", actor=actor, grant_id=actor, sequence=sequence,
                  from_state=BUILD + source, transition=BUILD + transition + "-transition",
                  to_state=BUILD + destination, request_id=event_id, request_digest=REQUEST_DIGEST,
                  authority_lineage=lineage(actor), recorded_at=5_000_000)
    insert(db, EVENTS, fields | changes)


def notice(db, event_id, **changes):
    db.row_factory = sqlite3.Row
    try:
        row = db.execute(f"""SELECT task_id, digest AS workflow_digest, 1 AS attempt,
                    work_revision, transition, from_state, to_state, actor, request_id, event_id, recorded_at
                    FROM {EVENTS} WHERE event_id = ?""", (event_id,)).fetchone()
    finally:
        db.row_factory = None
    insert(db, NOTICES, dict(row) | changes)


def seed_gated_prerequisites(db):
    with db, seed_only(db):
        for digest, version in ((DISABLED, '0.5'), (ENABLED, '0.6')):
            db.execute("INSERT INTO workflow_packages VALUES (?, 'reviewed-build', ?, '')", (digest, version))
            db.execute("INSERT INTO workflow_lifecycle_staged_admissions VALUES (?, '', '', '', '', '', '', 0)", (digest,))
        db.execute("INSERT INTO nodes (id, path, title) VALUES (?, '/task/release/task/', 'Task')", (TASK,))
        db.execute("INSERT INTO task_workflow_pins (task_id, digest, state, enrollment_issuer) VALUES (?, ?, ?, 'issuer')",
                   (TASK, ENABLED, BUILD + "approval-request-ready"))
        db.execute("INSERT INTO task_work_revisions (task_id, revision, author, recorded_at, content) VALUES (?, 1, 'acceptor', 0, '{}')",
                   (TASK,))
        db.execute("INSERT INTO task_work_state (task_id, effective_revision) VALUES (?, 1)", (TASK,))
        insert(db, "grants", dict(id="root", issuer="root-holder", recipient="root-holder", tree="task", branch="/task/",
                                  actions=33, delegable=1, depth=1))
        for actor in ("issuer", "acceptor", "builder", "ontology", "technical", "dispatcher", "requester", "approver"):
            branch = "/task/release/" if actor == "requester" else "/task/release/task/"
            insert(db, "grants", dict(id=actor, parent_id="root", issuer="root-holder", recipient=actor,
                                      tree="task", branch=branch, actions=33, delegable=0, depth=2))
        db.execute("INSERT INTO workflow_phase_authority VALUES ('requester', 'root-holder', 0)")
        db.execute("""INSERT INTO workflow_transition_receipts
            (task_id, transition, digest, from_state, to_state, actor, event_id, idempotency_key,
             request_digest, work_revision, acceptance_actor, builder, authority_grant, authority_lineage,
             evidence, evidence_digest, recorded_at)
            VALUES (?, ?, ?, '', '', 'builder', 'enroll', 'enroll', ?, 1, 'acceptor',
                    'builder', 'builder', ?, '{}', ?, 0)""",
                   (TASK, BUILD + "enroll-transition", ENABLED, REQUEST_DIGEST, lineage("builder"), REQUEST_DIGEST))
        event(db, "start", "builder", 4, "claimed", "start-build", "in-progress", artifact_event_id=None)
        db.execute("""INSERT INTO workflow_working_artifacts
            (task_id, event_id, start_event_id, work_revision, actor, base, head, sha256, bytes, patch, recorded_at)
            VALUES (?, 'artifact', 'start', 1, 'builder', ?, ?, ?, 1, 'x', 2)""",
                   (TASK, "a" * 40, HEAD, "b" * 64))
        event(db, "dispatch", "dispatcher", 6, "committed", "dispatch-artifact", "ontology-ready")
        event(db, "ontology-review", "ontology", 8, "ontology-in-review", "approve-ontology", "technical-review-ready")
        event(db, "technical-review", "technical", 10, "technical-in-review", "approve-technical-with-gate",
              "approval-request-ready")
        for reviewer, role, prior in (("ontology", "ontology-reviewer", None),
                                      ("technical", "technical-reviewer", "ontology-review")):
            db.execute("""INSERT INTO workflow_working_reviews VALUES (?, ?, 'artifact', ?, 1, ?, ?, ?, ?,
                                                                     'approve', ?, ?, ?, 'fixture', 4)""",
                       (TASK, reviewer + "-review", prior, BUILD + role, reviewer, reviewer, lineage(reviewer),
                        "a" * 40, HEAD, "b" * 64))

    # The natural active root admission isn't included in this storage slice.
    # Disable only the existing gate-off ledger insert guard for simulated new
    # events. Keep the ordinary pin projection and every new proof guard active.
    db.execute("DROP TRIGGER workflow_working_event_guard")


def request_event(db, **changes):
    event(db, REQUEST_ID, "requester", 11, "approval-request-ready", "request-approval", "waiting-for-approval", **changes)


def request(db, *, authenticated=True, **changes):
    fields = dict(task_id=TASK, digest=ENABLED, work_revision=1, round=0, enrollment_event_id="enroll",
                  artifact_event_id="artifact", technical_event_id="technical-review", head=HEAD, sequence=11,
                  actor="requester", grant_id="requester", authority_lineage=lineage("requester"),
                  event_id=REQUEST_ID, request_id=REQUEST_ID, request_digest=REQUEST_DIGEST, recorded_at=5_000_000)
    values = fields | changes
    if authenticated:
        db.execute("INSERT OR IGNORE INTO consumed_events VALUES (?, 60)", (values["event_id"],))
    insert(db, REQUESTS, values)


def decision(db, *, authenticated=True, **changes):
    fields = dict(task_id=TASK, request_event_id=REQUEST_ID, request_digest=REQUEST_DIGEST,
                  sequence=12, outcome="approve", reason=None, actor="approver", grant_id="approver",
                  authority_lineage=lineage("approver"), event_id="decision", decision_id="decision",
                  decision_digest=DECISION_DIGEST, recorded_at=5_000_000)
    values = fields | changes
    if authenticated:
        db.execute("INSERT OR IGNORE INTO consumed_events VALUES (?, 60)", (values["event_id"],))
    insert(db, DECISIONS, values)


def designate(db, *, authenticated=True):
    if authenticated:
        db.execute("INSERT INTO consumed_events VALUES ('designation', 10)")
    root = {"id": "root", "parent_id": None, "issuer": "root-holder", "recipient": "root-holder"}
    insert(db, AUTHORITY, dict(task_id=TASK, grant_id="approver", designated_by="root-holder",
                              designator_grant_id="root", designator_lineage=json.dumps([root]),
                              event_id="designation", recorded_at=1_000_000))


class WorkingTaskApprovalStorage(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("PRAGMA foreign_keys = ON")
        for sql in migrations():
            self.db.executescript("BEGIN IMMEDIATE;\n" + sql + "\nCOMMIT;")
        draft = approval_migration()
        if draft.exists():
            self.db.executescript("BEGIN IMMEDIATE;\n" + draft.read_text() + "\nCOMMIT;")

    def test_migration_seals_the_profile_and_keeps_storage_empty(self):
        self.assertEqual(self.db.execute(
            "SELECT digest, approval_gate FROM workflow_working_profiles ORDER BY digest",
        ).fetchall(), PROFILES)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM workflow_lifecycle_staged_admissions").fetchone(), (0,))
        for table in (AUTHORITY, REQUESTS, DECISIONS):
            self.assertEqual(self.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone(), (0,))
        self.assertEqual(self.db.execute("PRAGMA foreign_key_check").fetchall(), [])

    def open_request(self):
        with self.db:
            request(self.db)
            request_event(self.db)
            notice(self.db, REQUEST_ID)

    def test_approver_designation_requires_authenticated_designator(self):
        seed_gated_prerequisites(self.db)
        with self.assertRaisesRegex(sqlite3.IntegrityError, "signed workflow root"), self.db:
            designate(self.db, authenticated=False)

    def test_request_requires_live_designated_approver(self):
        seed_gated_prerequisites(self.db)
        with self.assertRaisesRegex(sqlite3.IntegrityError, "live approver"), self.db:
            self.open_request()
        self.assertEqual(self.db.execute(f"SELECT COUNT(*) FROM {REQUESTS}").fetchone(), (0,))

    def test_task_approval_and_hold_designations_are_disjoint(self):
        seed_gated_prerequisites(self.db)

        def hold_designation():
            self.db.execute("INSERT INTO workflow_hold_authority VALUES (?, ?, 'root-holder', 'hold', 1000000)",
                            ("approver", TASK))

        self.db.execute("SAVEPOINT hold_first")
        hold_designation()
        with self.assertRaisesRegex(sqlite3.IntegrityError, "exact approver designation"):
            designate(self.db)
        self.db.execute("ROLLBACK TO hold_first")
        self.db.execute("RELEASE hold_first")
        with self.db:
            designate(self.db)
        with self.assertRaisesRegex(sqlite3.IntegrityError, "cannot designate hold authority"), self.db:
            hold_designation()

    def test_approval_edge_requires_consumed_signature(self):
        seed_gated_prerequisites(self.db)
        with self.db:
            designate(self.db)
        with self.assertRaisesRegex(sqlite3.IntegrityError, "exact current work and requester"), self.db:
            request(self.db, authenticated=False)
        self.open_request()
        with self.assertRaisesRegex(sqlite3.IntegrityError, "exact active request and approver"), self.db:
            decision(self.db, authenticated=False)

    def test_approval_context_cannot_reuse_a_start_older_than_the_exact_enrollment(self):
        seed_gated_prerequisites(self.db)
        with self.db, seed_only(self.db):
            self.db.execute("INSERT INTO workflow_enrollment_grants VALUES ('builder', ?, ?, 1, '{}')", (TASK, ENABLED))
            self.db.execute(
                "INSERT INTO task_handoffs (principal, idempotency_key, request_digest, response) VALUES ('issuer', 'new', ?, '{}')",
                (REQUEST_DIGEST,),
            )
            insert(self.db, "workflow_working_rework_bindings",
                   dict(task_id=TASK, round=1, generation=1, rejection_event_id="technical-review",
                        artifact_event_id="artifact", origin_role=BUILD + "approver", digest=ENABLED,
                        work_revision=1, issuer="issuer", builder="builder", grant_id="builder",
                        provision_key="new", provision_event_id="new-provision", recorded_at=5_000_001))
            self.db.execute("INSERT INTO workflow_working_rework_enrollments VALUES (?, 1, 1, ?, 1, 'builder', 'builder', 'new-enroll', 5000002)",
                            (TASK, ENABLED))
            event(self.db, "new-enroll", "builder", 11, "rework-enrollment", "enroll-rework", "ready",
                  artifact_event_id=None, recorded_at=5_000_002)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM workflow_working_task_approval_context").fetchone(), (0,))

    def test_exact_approval_projects_pin_and_is_append_only(self):
        seed_gated_prerequisites(self.db)
        with self.db:
            designate(self.db)
        self.open_request()
        with self.db:
            decision(self.db)
            event(self.db, "decision", "approver", 12, "waiting-for-approval", "approve-task", "ready-to-push",
                  request_digest=DECISION_DIGEST)
            notice(self.db, "decision")
        self.assertEqual(self.db.execute("SELECT state FROM task_workflow_pins").fetchone(), (BUILD + "ready-to-push",))
        self.assertEqual(self.db.execute("PRAGMA foreign_key_check").fetchall(), [])
        for table in (AUTHORITY, REQUESTS, DECISIONS):
            with self.assertRaisesRegex(sqlite3.IntegrityError, "immutable"), self.db:
                self.db.execute(f"DELETE FROM {table}")

    def test_wrong_request_epoch_head_and_authority_roll_back(self):
        seed_gated_prerequisites(self.db)
        with self.db:
            designate(self.db)
        for wrong in (
            {"digest": DISABLED}, {"work_revision": 2}, {"round": 1}, {"head": "0" * 40},
            {"enrollment_event_id": "old"}, {"technical_event_id": "ontology-review"}, {"sequence": 12},
            {"artifact_event_id": "old-artifact"}, {"actor": "technical"}, {"grant_id": "root"},
            {"authority_lineage": lineage("approver")},
        ):
            with self.subTest(wrong=wrong), self.assertRaises(sqlite3.IntegrityError), self.db:
                request(self.db, **wrong)
        self.assertEqual(self.db.execute(f"SELECT COUNT(*) FROM {REQUESTS}").fetchone(), (0,))

    def test_wrong_active_request_scope_and_decision_grant_roll_back(self):
        seed_gated_prerequisites(self.db)
        with self.db:
            designate(self.db)
        self.open_request()
        for wrong in (
            {"request_event_id": "old-request"}, {"request_digest": "0" * 64}, {"sequence": 11},
            {"actor": "requester", "grant_id": "requester"}, {"grant_id": "root"}, {"outcome": "reject"},
        ):
            with self.subTest(wrong=wrong), self.assertRaises(sqlite3.IntegrityError), self.db:
                decision(self.db, **wrong)
        self.assertEqual(self.db.execute(f"SELECT COUNT(*) FROM {DECISIONS}").fetchone(), (0,))

    def test_expired_and_revoked_approver_cannot_commit_decision(self):
        seed_gated_prerequisites(self.db)
        with self.db:
            designate(self.db)
        self.open_request()
        for field in ("expires_at", "revoked_at"):
            with self.subTest(field=field):
                self.db.execute(f"UPDATE grants SET {field} = 5 WHERE id = 'approver'")
                with self.assertRaisesRegex(sqlite3.IntegrityError, "active request and approver"):
                    decision(self.db)
                self.db.rollback()
        self.assertEqual(self.db.execute(f"SELECT COUNT(*) FROM {DECISIONS}").fetchone(), (0,))

    def test_requester_revocation_before_decision_invalidates_the_active_request(self):
        seed_gated_prerequisites(self.db)
        with self.db:
            designate(self.db)
        self.open_request()
        self.db.execute("UPDATE grants SET revoked_at = 5 WHERE id = 'requester'")
        with self.assertRaisesRegex(sqlite3.IntegrityError, "exact active request"), self.db:
            decision(self.db)

    def test_rejected_request_is_closed_and_fresh_round_can_request_in_same_revision(self):
        seed_gated_prerequisites(self.db)
        with self.db:
            designate(self.db)
        self.open_request()
        with self.db:
            decision(self.db, outcome="reject", reason="Follow-up needed")
            event(self.db, "decision", "approver", 12, "waiting-for-approval", "reject-task", "rework-enrollment",
                  request_digest=DECISION_DIGEST)
            notice(self.db, "decision")
        with self.assertRaisesRegex(sqlite3.IntegrityError, "exact active request"), self.db:
            decision(self.db, event_id="second-decision", decision_id="second-decision")
        with self.db, seed_only(self.db):
            insert(self.db, "grants", dict(id="new-builder", parent_id="root", issuer="root-holder", recipient="builder",
                                         tree="task", branch="/task/release/task/", actions=33, delegable=0, depth=2))
            self.db.execute("INSERT INTO workflow_enrollment_grants VALUES ('new-builder', ?, ?, 1, '{}')", (TASK, ENABLED))
            self.db.execute("INSERT INTO task_handoffs (principal, idempotency_key, request_digest, response) VALUES ('issuer', 'replacement', ?, '{}')", (REQUEST_DIGEST,))
            insert(self.db, "workflow_working_rework_bindings",
                   dict(task_id=TASK, round=1, generation=1, rejection_event_id="decision",
                        artifact_event_id="artifact", origin_role=BUILD + "approver", digest=ENABLED,
                        work_revision=1, issuer="issuer", builder="builder", grant_id="new-builder",
                        provision_key="replacement", provision_event_id="provision", recorded_at=5_000_001))
            self.db.execute("""INSERT INTO workflow_working_rework_enrollments VALUES
                (?, 1, 1, ?, 1, 'builder', 'new-builder', 'new-enroll', 5000002)""", (TASK, ENABLED))
            event(self.db, "new-enroll", "builder", 13, "rework-enrollment", "enroll-rework", "ready",
                  artifact_event_id=None, grant_id="new-builder")
            event(self.db, "new-start", "builder", 15, "claimed", "start-build", "in-progress",
                  artifact_event_id=None, grant_id="new-builder")
            self.db.execute("""INSERT INTO workflow_working_artifacts
                (task_id, event_id, start_event_id, work_revision, actor, base, head, sha256, bytes, patch, recorded_at)
                VALUES (?, 'new-artifact', 'new-start', 1, 'builder', ?, ?, ?, 1, 'y', 5000003)""",
                           (TASK, "a" * 40, HEAD, "b" * 64))
            for new_event, actor, sequence, src, transition, dst in (
                ("new-dispatch", "dispatcher", 17, "committed", "dispatch-artifact", "ontology-ready"),
                ("new-ontology", "ontology", 19, "ontology-in-review", "approve-ontology", "technical-review-ready"),
                ("new-technical", "technical", 21, "technical-in-review", "approve-technical-with-gate", "approval-request-ready"),
            ):
                event(self.db, new_event, actor, sequence, src, transition, dst,
                      artifact_event_id="new-artifact", recorded_at=5_000_004)
            for reviewer, prior in (("ontology", None), ("technical", "new-ontology")):
                self.db.execute("""INSERT INTO workflow_working_reviews VALUES (?, ?, 'new-artifact', ?, 1, ?, ?, ?,
                                                ?, 'approve', ?, ?, ?, 'replacement fixture', 5000004)""",
                                (TASK, "new-" + reviewer, prior, BUILD + reviewer + "-reviewer",
                                 reviewer, reviewer, lineage(reviewer), "a" * 40, HEAD, "b" * 64))
            self.db.execute("UPDATE task_workflow_pins SET state = ? WHERE task_id = ?",
                            (BUILD + "approval-request-ready", TASK))

        changes = dict(round=1, enrollment_event_id="new-enroll", artifact_event_id="new-artifact",
                       technical_event_id="new-technical", sequence=22, event_id="request-2",
                       request_id="request-2", recorded_at=5_000_005)
        for wrong in ({"round": 0}, {"artifact_event_id": "artifact"}, {"enrollment_event_id": "enroll"}):
            with self.subTest(wrong=wrong), self.assertRaises(sqlite3.IntegrityError), self.db:
                request(self.db, **(changes | wrong))
        with self.db:
            request(self.db, **changes)
            event(self.db, "request-2", "requester", 22, "approval-request-ready", "request-approval",
                  "waiting-for-approval", artifact_event_id="new-artifact", recorded_at=5_000_005)
            notice(self.db, "request-2")
        self.assertEqual(self.db.execute(f"SELECT round, work_revision, head FROM {REQUESTS} ORDER BY round").fetchall(),
                         [(0, 1, HEAD), (1, 1, HEAD)])
        self.assertEqual(self.db.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_partial_or_mismatched_effect_does_not_leave_request_or_pin(self):
        seed_gated_prerequisites(self.db)
        with self.db:
            designate(self.db)
        for missing in ("event", "notice", "matching-notice", "matching-event"):
            with self.subTest(missing=missing), self.assertRaises(sqlite3.IntegrityError), self.db:
                request(self.db)
                if missing != "event":
                    request_event(self.db, **({"request_digest": "0" * 64} if missing == "matching-event" else {}))
                if missing not in ("event", "notice"):
                    notice(self.db, REQUEST_ID, **({"actor": "approver"} if missing == "matching-notice" else {}))
            self.assertEqual(self.db.execute(f"SELECT COUNT(*) FROM {REQUESTS}").fetchone(), (0,))
            self.assertEqual(self.db.execute("SELECT state FROM task_workflow_pins").fetchone(),
                             (BUILD + "approval-request-ready",))


if __name__ == "__main__":
    unittest.main()
