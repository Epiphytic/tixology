"""Fast SQLite contract checks for the 0.5 append-only working role ledger."""

import json
import sqlite3
import unittest
from pathlib import Path
from contextlib import closing

MIGRATIONS = Path(__file__).resolve().parents[1] / "migrations"
WORKING_MIGRATION = MIGRATIONS / "0060_workflow_staged_working_roles.sql"
REWORK_MIGRATION = MIGRATIONS / "0062_workflow_working_rework.sql"
BUILD = "https://tixology.dev/workflows/reviewed-build#"
DIGEST = "e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91"
OLD_DIGEST = "2641eb047a84c7e355cdfa139c635492cc62755b61d6d8f48c6484f2c5897c63"


class WorkingRoleSchema(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        for migration in sorted(MIGRATIONS.glob("[0-9]*.sql")):
            if migration.name < WORKING_MIGRATION.name:
                self.db.executescript(migration.read_text())
        self.db.execute("PRAGMA foreign_keys = ON")
        for task, digest, version in (("new", DIGEST, "0.5"), ("old", OLD_DIGEST, "0.4")):
            self.db.execute(
                "INSERT INTO workflow_packages VALUES (?, 'preview', ?, 'fixture')",
                (digest, version),
            )
            self.db.execute(
                "INSERT INTO workflow_lifecycle_staged_admissions "
                "VALUES (?, 'harness', 'hash', 'engine', 'version', 'admin', ?, 0)",
                (digest, task + "-admission"),
            )
            self.db.execute(
                "INSERT INTO nodes (id, path, title, accepted_at, accepted_by) "
                "VALUES (?, ?, ?, 0, 'owner')",
                (task, f"/task/{task}/", task),
            )
            self.db.execute(
                "INSERT INTO task_workflow_pins (task_id, digest, state, enrollment_issuer) "
                "VALUES (?, ?, ?, 'issuer')",
                (task, digest, BUILD + "design-scoped" if task == "new" else BUILD + "ready"),
            )
            self.db.execute(
                "INSERT INTO task_work_revisions (task_id, revision, author, recorded_at, content) "
                "VALUES (?, 1, 'owner', 0, '{}')",
                (task,),
            )
            self.db.execute(
                "INSERT INTO task_work_state (task_id, effective_revision) VALUES (?, 1)",
                (task,),
            )
            for actor, actions in (("builder", 4), ("dispatch", 32), ("reviewer", 32), ("technical", 32)):
                self.db.execute(
                    "INSERT INTO grants (id, issuer, recipient, tree, branch, actions, delegable, depth) "
                    "VALUES (?, 'issuer', ?, 'task', ?, ?, 0, 1)",
                    (f"{task}-{actor}", actor, f"/task/{task}/", actions),
                )
            self.db.execute(
                "INSERT INTO workflow_enrollment_grants VALUES (?, ?, ?, 1, '{}')",
                (task + "-builder", task, digest),
            )
            if task == "new":
                self.db.execute(
                    "UPDATE task_workflow_pins SET state = ? WHERE task_id = 'new'",
                    (BUILD + "enrollment",),
                )
                self.db.execute(
                    "UPDATE task_workflow_pins SET state = ? WHERE task_id = 'new'",
                    (BUILD + "ready",),
                )
            self.db.execute(
                "INSERT INTO workflow_transition_receipts VALUES "
                "(?, ?, ?, ?, ?, 'builder', ?, 'enroll', 'hash', 1, 'owner', 'builder', ?, '{}', '{}', 'hash', 1)",
                (task, BUILD + "enroll-transition", digest, BUILD + "enrollment", BUILD + "ready",
                 task + "-enroll", task + "-builder"),
            )

    def apply_working_migration(self):
        self.db.executescript(WORKING_MIGRATION.read_text())

    def test_recent_rewinds_replay_all_later_migrations(self):
        fixtures = Path(__file__).resolve().parent / "fixtures"
        migrations = sorted(MIGRATIONS.glob("[0-9]*.sql"))
        catalog = "SELECT type, name, tbl_name FROM sqlite_schema"
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("PRAGMA foreign_keys = ON")
            for migration in migrations:
                db.executescript(migration.read_text())
            latest = db.execute(catalog).fetchall()
            for version, name in [(120, "task_deferral"), (118, "ticket_duplicate"),
                                  (117, "knowledge_memory")]:
                db.executescript((fixtures / f"restore_{name}_schema_{version}.sql").read_text())
                with self.subTest(version=version), closing(sqlite3.connect(":memory:")) as replay:
                    self.assertEqual(db.execute(
                        "SELECT name FROM sqlite_schema WHERE name GLOB 'human_condition_*'"
                    ).fetchall(), [])
                    for object_name in ("task_turn_updates_turns", "scoped_secret_recipients"):
                        self.assertIsNone(db.execute(
                            "SELECT 1 FROM sqlite_schema WHERE name=?", [object_name],
                        ).fetchone())
                    db.backup(replay)
                    replay.execute("PRAGMA foreign_keys = ON")
                    for migration in migrations:
                        if int(migration.name[:4]) > version:
                            replay.executescript(migration.read_text())
                    self.assertCountEqual(replay.execute(catalog).fetchall(), latest)
                    self.assertEqual(replay.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_protected_tasks_and_managed_claims_cannot_be_combined(self):
        with closing(sqlite3.connect(":memory:")) as db:
            for migration in sorted(MIGRATIONS.glob("[0-9]*.sql")):
                db.executescript(migration.read_text())
            document = json.dumps({"execution_requirements": {"renderer": "metal"}})
            for task in ("managed", "protected"):
                db.execute("INSERT INTO nodes(id,path,title,document) VALUES (?,?,?,?)",
                           (task, f"/task/{task}/", task, document))
            db.execute("INSERT INTO workflow_packages VALUES ('fixture', 'workflow', '1', 'fixture')")
            pin = "INSERT INTO task_workflow_pins (task_id,digest,state) VALUES (?,'fixture','ready')"
            db.execute(pin, ["managed"])
            fields = json.dumps({"renderer": {"mode": "mandatory"}})
            policy = "INSERT INTO project_eligibility_policy_revisions VALUES (1,1,?,'admin','policy',1)"
            with self.assertRaisesRegex(sqlite3.IntegrityError, "workflow does not support protected"):
                db.execute(policy, [fields])
            db.execute("UPDATE nodes SET document='{}' WHERE id='managed'")
            db.execute(policy, [fields])
            with self.assertRaisesRegex(sqlite3.IntegrityError, "workflow does not support protected"):
                db.execute(pin, ["protected"])
            with self.assertRaisesRegex(sqlite3.IntegrityError, "workflow does not support protected"):
                db.execute("UPDATE nodes SET document=? WHERE id='managed'", [document])
            self.assertEqual(db.execute("SELECT task_id FROM task_workflow_pins").fetchall(), [("managed",)])

    def test_shared_worker_rewind_recreates_working_ledger(self):
        fixture = Path(__file__).resolve().parent / "fixtures/restore_workflow_schema_25.sql"
        migrations = sorted(MIGRATIONS.glob("[0-9]*.sql"))
        schema_25 = [migration for migration in migrations if migration.name < "0026"]
        replay = [migration for migration in migrations if migration.name >= "0026"]
        catalog = "SELECT type, name, tbl_name FROM sqlite_schema"
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("PRAGMA foreign_keys = ON")
            for migration in schema_25:
                db.executescript(migration.read_text())
            original_catalog = db.execute(catalog).fetchall()
            for migration in replay:
                db.executescript(migration.read_text())
            latest_catalog = db.execute(catalog).fetchall()
            db.executescript("""
                INSERT INTO nodes (id, path, title, document)
                    VALUES ('retained', '/task/retained/', 'Retained', '{"error_signature":"retained-error"}');
                INSERT INTO task_secret_authoring_policy VALUES (1, 1, '{}');
                INSERT INTO project_eligibility_policy_revisions VALUES (1, 1, '{}', 'actor', 'policy-event', 1);
                INSERT INTO claim_eligibility_sessions VALUES
                    ('session', 'worker', 'issuer', '/task/', 1, '{}', 20, 'attestation-event', NULL);
                INSERT INTO task_completion_suggestions VALUES ('retained', 'actor', 'claim', 1, 'scope', '{}');
                INSERT INTO phase_plan_receipts VALUES ('actor', 'fixture-plan', 'digest', '{}');
                INSERT INTO task_deferral_events VALUES ('retained', 1, 'actor', 'defer', 'digest', 2, 'fixture', 1);
                INSERT INTO task_deferrals VALUES ('retained', 1, 2);
                INSERT INTO task_lifecycle_pins VALUES ('retained', 'policy');
                INSERT INTO task_lifecycle_review_evidence VALUES ('retained', 'policy', 'binding', '{}', 'reviewer', 'evidence-event');
                INSERT INTO workflow_root_budgets VALUES ('retained', '{}', 1);
                INSERT INTO workflow_budget_findings VALUES ('retained', 'finding', 'retained', NULL);
                INSERT INTO workflow_budget_finding_evidence
                    VALUES ('retained', 'finding', 'retained', 1, 'evidence', 'actor', 'event');
                INSERT INTO registry_identity VALUES (1, 'https://fixture.invalid');
                INSERT INTO registry_manifests VALUES
                    ('digest', 'https://fixture.invalid', 'publisher', 'fixtures', 'sample', '1', '{}', '{}', '{}', '{}');
                INSERT INTO registry_revocations VALUES ('digest', '{}');
                INSERT INTO task_progress_handoffs (task_id, sequence, generation, operation_id, actor, record)
                    VALUES ('retained', 1, 'generation', 'operation', 'actor', '{}');
                INSERT INTO knowledge_policy_revisions VALUES ('policy', 1, 1, NULL, '{}', 'actor', 'rule', 1);
                INSERT INTO knowledge_memory
                    (id, scope, body, confidence, evidence, lifetime, author, event_id, created_at, disposition)
                    VALUES ('memory', '{}', 'Discarded', 'observation', '[]', '{"kind":"permanent"}',
                            'actor', 'memory-event', 1, 'published');
                INSERT INTO knowledge_memory_lifecycle
                    (id, sequence, action, event_id, actor, recorded_at, evidence, previous_lifetime)
                    VALUES ('memory', 1, 'challenge', 'challenge-event', 'actor', 2, '[]', '{"kind":"permanent"}');
            """)
            select = """
                SELECT type, name, sql FROM sqlite_schema
                WHERE name GLOB 'workflow_working_*' OR name GLOB 'workflow_budget_*'
                   OR name GLOB 'workflow_dispatch_*' OR name GLOB 'registry_*'
                   OR name GLOB 'knowledge_*' OR name GLOB 'ticket_duplicate_*' OR name GLOB 'task_lifecycle_*'
                   OR name GLOB 'task_deferral*' OR name = 'task_completion_suggestions'
                   OR name IN ('workflow_root_budgets', 'rdf_local_sources', 'task_progress_handoffs')
                   OR name = 'task_turn_updates_turns' OR name GLOB 'human_condition_*'
                ORDER BY name
            """
            before = db.execute(select).fetchall()
            self.assertTrue(before)
            self.assertIn("task_completion_suggestions", [row[1] for row in before])
            self.assertEqual(db.execute("SELECT count(*) FROM task_completion_suggestions").fetchone(), (1,))
            db.executescript(fixture.read_text())
            self.assertCountEqual(db.execute(catalog).fetchall(), original_catalog)
            self.assertEqual(db.execute(select).fetchall(), [])
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
            for migration in replay:
                db.executescript(migration.read_text())
            self.assertCountEqual(db.execute(catalog).fetchall(), latest_catalog)
            self.assertEqual(db.execute(select).fetchall(), before)
            self.assertEqual(db.execute("SELECT id, title FROM nodes").fetchall(), [("retained", "Retained")])
            self.assertEqual(db.execute("""
                SELECT ticket_id, value FROM ticket_duplicate_signals
            """).fetchall(), [("retained", "retained-error")])
            for table in ("workflow_root_budgets", "workflow_budget_finding_evidence", "registry_revocations",
                          "task_progress_handoffs", "knowledge_policy_revisions", "knowledge_memory",
                          "knowledge_memory_lifecycle", "task_lifecycle_pins", "task_lifecycle_review_evidence",
                          "task_deferral_events", "task_deferrals", "task_completion_suggestions",
                          "task_secret_authoring_policy", "project_eligibility_policy_revisions"):
                self.assertEqual(db.execute(f"SELECT count(*) FROM {table}").fetchone(), (0,))
            self.assertEqual(db.execute("""
                SELECT title FROM knowledge_search_fts WHERE knowledge_search_fts MATCH 'Retained OR Discarded'
            """).fetchall(), [("Retained",)])
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_upgrade_preserves_previous_package_events_and_pin(self):
        self.db.execute(
            "INSERT INTO workflow_staged_builder_leases VALUES "
            "('old', 1, ?, 1, 'builder', 'old-builder', 'old-claim', 2, 12)",
            (OLD_DIGEST,),
        )
        self.db.execute(
            "INSERT INTO workflow_staged_role_events VALUES "
            "('old', 3, ?, 1, ?, ?, ?, 'builder', 'old-claim', 'old-key', 'old-hash', 1, 2)",
            (OLD_DIGEST, BUILD + "claim-build-transition", BUILD + "ready", BUILD + "claimed"),
        )
        before = self.db.execute("SELECT * FROM workflow_staged_role_events").fetchall()
        self.assertEqual(self.state("old"), BUILD + "claimed")

        self.apply_working_migration()

        self.assertEqual(self.db.execute("SELECT * FROM workflow_staged_role_events").fetchall(), before)
        self.assertEqual(self.state("old"), BUILD + "claimed")
        self.assertEqual(self.db.execute("SELECT * FROM workflow_working_role_events").fetchall(), [])
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute(
                "UPDATE task_workflow_pins SET state = ? WHERE task_id = 'old'", (BUILD + "in-progress",)
            )
        self.db.execute(
            "INSERT INTO workflow_staged_role_events VALUES "
            "('old', 4, ?, 1, ?, ?, ?, 'builder', 'old-start', 'old-start-key', 'old-hash', 1, 4)",
            (OLD_DIGEST, BUILD + "start-build-transition", BUILD + "claimed", BUILD + "in-progress"),
        )
        self.assertEqual(self.state("old"), BUILD + "in-progress")
        self.assertEqual(self.db.execute("PRAGMA foreign_key_check").fetchall(), [])

    def state(self, task="new"):
        return self.db.execute(
            "SELECT state FROM task_workflow_pins WHERE task_id = ?", (task,)
        ).fetchone()[0]

    def lease(self, role="builder", generation=1, *, task="new", actor="builder",
              event_id="claim", recorded_at=2, expires_at=12, grant=None):
        digest = DIGEST if task == "new" else OLD_DIGEST
        self.db.execute(
            "INSERT INTO workflow_working_role_leases "
            "(task_id, role, generation, digest, work_revision, holder, grant_id, event_id, recorded_at, expires_at) "
            "VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?)",
            (task, BUILD + role, generation, digest, actor, f"{task}-{grant or actor}", event_id,
             recorded_at, expires_at),
        )

    def event(self, sequence, transition, start, end, event_id, *,
              actor="builder", grant=None, role="builder", generation=1,
              artifact_event_id=None, recorded_at=2, request_id=None, lineage=None):
        self.db.execute(
            "INSERT INTO workflow_working_role_events "
            "(task_id, sequence, digest, work_revision, transition, from_state, to_state, actor, "
            "grant_id, event_id, request_id, request_digest, lease_role, lease_generation, "
            "artifact_event_id, authority_lineage, recorded_at) VALUES ('new', ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (sequence, DIGEST, BUILD + transition + "-transition", BUILD + start, BUILD + end,
             actor, "new-" + (grant or actor), event_id, request_id or event_id, "request-hash",
             BUILD + role if role else None, generation, artifact_event_id,
             lineage if role or transition == "enroll-rework" else json.dumps([{"id": "new-" + (grant or actor), "recipient": actor}]),
             recorded_at),
        )

    def claim(self):
        self.lease()
        self.event(3, "claim-build", "ready", "claimed", "claim")

    def start(self):
        self.claim()
        self.event(4, "start-build", "claimed", "in-progress", "start", recorded_at=4)

    def renew(self, recorded_at=8, expires_at=20, request_id="renew"):
        self.db.execute(
            "INSERT INTO workflow_working_role_renewals "
            "(task_id, role, generation, event_id, actor, request_id, request_digest, recorded_at, expires_at) "
            "VALUES ('new', ?, 1, ?, 'builder', ?, 'request-hash', ?, ?)",
            (BUILD + "builder", request_id, request_id, recorded_at, expires_at),
        )

    def artifact(self, start_event_id="start", *, recorded_at=10):
        self.db.execute(
            "INSERT INTO workflow_working_artifacts "
            "(task_id, event_id, start_event_id, work_revision, actor, base, head, sha256, bytes, patch, recorded_at) "
            "VALUES ('new', 'commit', ?, 1, 'builder', ?, ?, ?, 5, 'patch', ?)",
            (start_event_id, "a" * 40, "b" * 40, "c" * 64, recorded_at),
        )

    def test_signed_submission_retires_builder_fence_and_keeps_deadline(self):
        self.apply_working_migration()
        self.start()
        self.renew()
        self.artifact()
        self.event(5, "submit", "in-progress", "committed", "commit",
                   artifact_event_id="commit", recorded_at=10)
        self.db.executescript(REWORK_MIGRATION.read_text())
        self.assertEqual(self.db.execute(
            "SELECT generation, expires_at, effective_expires_at, retired_at, active_until "
            "FROM workflow_working_lease_fences WHERE task_id = 'new'"
        ).fetchone(), (1, 12, 20, 10, 10))

    def test_new_pin_starts_at_design_scope(self):
        self.apply_working_migration()
        self.db.execute("INSERT INTO nodes (id, path, title) VALUES ('skip', '/task/skip/', 'skip')")
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute(
                "INSERT INTO task_workflow_pins (task_id, digest, state) VALUES ('skip', ?, ?)",
                (DIGEST, BUILD + "ready"),
            )
        self.db.execute(
            "INSERT INTO task_workflow_pins (task_id, digest, state) VALUES ('skip', ?, ?)",
            (DIGEST, BUILD + "design-scoped"),
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute(
                "UPDATE task_workflow_pins SET state = ? WHERE task_id = 'skip'", (BUILD + "claimed",)
            )

    def test_exact_claim_fences_pin_and_cannot_apply_to_previous_digest(self):
        self.apply_working_migration()
        with self.assertRaisesRegex(sqlite3.IntegrityError, "matching ledger event"):
            self.db.execute(
                "UPDATE task_workflow_pins SET state = ? WHERE task_id = 'new'", (BUILD + "claimed",)
            )
        with self.assertRaises(sqlite3.IntegrityError):
            self.lease(task="old")
        self.lease()
        with self.assertRaises(sqlite3.IntegrityError):
            self.event(4, "claim-build", "ready", "claimed", "claim")
        self.event(3, "claim-build", "ready", "claimed", "claim")
        self.assertEqual(self.state(), BUILD + "claimed")
        self.assertEqual(self.state("old"), BUILD + "ready")
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE workflow_working_role_leases SET expires_at = 24")
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("DELETE FROM workflow_working_role_events")

    def test_renewal_is_append_only_and_cannot_resurrect_expired_generation(self):
        self.apply_working_migration()
        self.start()
        self.renew()
        with self.assertRaises(sqlite3.IntegrityError):
            self.renew(recorded_at=20, expires_at=28, request_id="late")
        with self.assertRaises(sqlite3.IntegrityError):
            self.renew(recorded_at=10, expires_at=30, request_id="start")
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("DELETE FROM workflow_working_role_renewals")
        self.assertEqual(self.db.execute(
            "SELECT expires_at FROM workflow_working_role_leases"
        ).fetchone(), (12,))

    def commit_artifact(self):
        self.start()
        self.artifact()
        self.event(5, "submit", "in-progress", "committed", "commit",
                   artifact_event_id="commit", recorded_at=10)

    def claim_review(self):
        self.event(6, "dispatch-artifact", "committed", "ontology-ready", "dispatch",
                   actor="dispatch", role=None, generation=None, artifact_event_id="commit", recorded_at=11)
        self.lease("ontology-reviewer", actor="reviewer", event_id="review-claim",
                   recorded_at=12, expires_at=24)
        self.event(7, "claim-ontology-review", "ontology-ready", "ontology-in-review",
                   "review-claim", actor="reviewer", role="ontology-reviewer",
                   artifact_event_id="commit", recorded_at=12)

    def test_non_dispatch_events_cannot_claim_authority_lineage(self):
        self.apply_working_migration()
        self.claim()
        with self.assertRaises(sqlite3.IntegrityError):
            self.event(4, "start-build", "claimed", "in-progress", "start", recorded_at=4,
                       lineage='[{"recipient":"builder"}]')
        self.assertEqual(self.state(), BUILD + "claimed")

    def test_dispatch_receipt_carries_authority_lineage(self):
        self.apply_working_migration()
        self.commit_artifact()
        self.event(6, "dispatch-artifact", "committed", "ontology-ready", "dispatch",
                   actor="dispatch", role=None, generation=None, artifact_event_id="commit", recorded_at=11)
        self.assertEqual(self.db.execute(
            "SELECT json_extract(authority_lineage, '$[0].recipient') FROM workflow_working_role_events WHERE event_id = 'dispatch'"
        ).fetchone(), ("dispatch",))

    def test_submit_and_dispatch_require_the_current_proven_artifact(self):
        self.apply_working_migration()
        self.start()
        with self.assertRaises(sqlite3.IntegrityError):
            self.artifact("claim")
        with self.assertRaises(sqlite3.IntegrityError):
            self.event(5, "submit", "in-progress", "committed", "commit", recorded_at=10)
        self.artifact()
        self.event(5, "submit", "in-progress", "committed", "commit",
                   artifact_event_id="commit", recorded_at=10)
        with self.assertRaises(sqlite3.IntegrityError):
            self.event(6, "dispatch-artifact", "committed", "ontology-ready", "dispatch",
                       actor="dispatch", role=None, generation=None, recorded_at=11)
        self.event(6, "dispatch-artifact", "committed", "ontology-ready", "dispatch",
                   actor="dispatch", role=None, generation=None, artifact_event_id="commit", recorded_at=11)
        self.lease("ontology-reviewer", actor="reviewer", event_id="review-claim",
                   recorded_at=12, expires_at=24)
        self.event(7, "claim-ontology-review", "ontology-ready", "ontology-in-review",
                   "review-claim", actor="reviewer", role="ontology-reviewer",
                   artifact_event_id="commit", recorded_at=12)
        self.assertEqual(self.state(), BUILD + "ontology-in-review")
        self.assertEqual(self.db.execute("PRAGMA foreign_key_check").fetchall(), [])

    def review(self, *, event_id="ontology-approval", recorded_at=13, ontology_event_id=None,
               role="ontology-reviewer", actor="reviewer", sha256=None, disposition="approve"):
        self.db.execute(
            "INSERT INTO workflow_working_reviews "
            "(task_id, event_id, artifact_event_id, ontology_event_id, work_revision, role, "
            "actor, grant_id, authority_lineage, disposition, base, head, sha256, findings, recorded_at) "
            "VALUES ('new', ?, 'commit', ?, 1, ?, ?, ?, '[]', ?, ?, ?, ?, 'evidence', ?)",
            (event_id, ontology_event_id, BUILD + role, actor, "new-" + actor, disposition,
             "a" * 40, "b" * 40, sha256 or "c" * 64, recorded_at),
        )

    def test_rejected_decision_projects_exact_rework_round(self):
        self.apply_working_migration()
        self.commit_artifact()
        self.claim_review()
        self.review(event_id="requested-changes", disposition="request-changes")
        self.event(8, "request-ontology-changes", "ontology-in-review", "rework-enrollment", "requested-changes",
                   actor="reviewer", role="ontology-reviewer", artifact_event_id="commit", recorded_at=13)
        self.assertEqual(self.state(), BUILD + "rework-enrollment")
        self.db.executescript(REWORK_MIGRATION.read_text())
        self.assertEqual(self.db.execute(
            "SELECT round, sequence, event_id, artifact_event_id, role, actor, work_revision "
            "FROM workflow_working_rework_rounds WHERE task_id = 'new'"
        ).fetchone(), (1, 8, "requested-changes", "commit", BUILD + "ontology-reviewer", "reviewer", 1))

    def test_working_replacement_binding_requires_latest_rejection_and_scoped_grant(self):
        self.apply_working_migration()
        self.commit_artifact()
        self.claim_review()
        self.review(event_id="requested-changes", disposition="request-changes")
        self.event(8, "request-ontology-changes", "ontology-in-review", "rework-enrollment", "requested-changes",
                   actor="reviewer", role="ontology-reviewer", artifact_event_id="commit", recorded_at=13)
        self.db.executescript(REWORK_MIGRATION.read_text())
        def provision(grant_id):
            self.db.execute(
                "INSERT INTO task_handoffs (principal, idempotency_key, request_digest, response) "
                "VALUES ('issuer', ?, 'proof', ?)",
                (f"workflow-working-rework:{grant_id}", json.dumps({"grants": [{"id": grant_id}]})),
            )

        def create_claim_grant(grant_id, builder):
            self.db.execute(
                "INSERT INTO grants (id, issuer, recipient, tree, branch, actions, delegable, depth) "
                "VALUES (?, 'issuer', ?, 'task', '/task/new/', 4, 0, 1)", (grant_id, builder),
            )
            self.db.execute("INSERT INTO workflow_enrollment_grants VALUES (?, 'new', ?, 1, ?)",
                            (grant_id, DIGEST, json.dumps([grant_id])))
            provision(grant_id)

        def bind(rejection, generation=1, *, grant_id="new-replacement", builder="replacement"):
            self.db.execute(
                "INSERT INTO workflow_working_rework_bindings "
                "(task_id, round, generation, rejection_event_id, artifact_event_id, origin_role, digest, "
                "work_revision, issuer, builder, grant_id, provision_key, provision_event_id, recorded_at) "
                "VALUES ('new', 1, ?, ?, 'commit', ?, ?, 1, 'issuer', ?, ?, ?, ?, 14)",
                (generation, rejection, BUILD + "ontology-reviewer", DIGEST, builder, grant_id,
                 f"workflow-working-rework:{grant_id}", f"issue-{grant_id}"),
            )

        provision("new-builder")
        with self.subTest("an original enrollment grant is not a replacement"):
            self.db.execute("SAVEPOINT original_grant")
            try:
                with self.assertRaises(sqlite3.IntegrityError):
                    bind("requested-changes", grant_id="new-builder", builder="builder")
            finally:
                self.db.execute("ROLLBACK TO original_grant")
                self.db.execute("RELEASE original_grant")
        create_claim_grant("new-replacement", "replacement")

        with self.assertRaises(sqlite3.IntegrityError):
            bind("dispatch")
        with self.assertRaises(sqlite3.IntegrityError):
            bind("requested-changes", generation=2)
        bind("requested-changes")
        self.assertEqual(self.db.execute(
            "SELECT round, generation, grant_id FROM workflow_working_rework_bindings"
        ).fetchall(), [(1, 1, "new-replacement")])
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("DELETE FROM workflow_working_rework_bindings")

        for sql in (
            "UPDATE task_handoffs SET response = '{}' WHERE idempotency_key = 'workflow-working-rework:new-replacement'",
            "DELETE FROM task_handoffs WHERE idempotency_key = 'workflow-working-rework:new-replacement'",
            "INSERT OR REPLACE INTO task_handoffs (principal, idempotency_key, request_digest, response) "
            "SELECT principal, idempotency_key, 'other', '{}' FROM task_handoffs WHERE idempotency_key = 'workflow-working-rework:new-replacement'",
        ):
            with self.assertRaisesRegex(sqlite3.IntegrityError, "working rework provision receipts are immutable"):
                self.db.execute(sql)

        def enrollment(grant="new-replacement", generation=1):
            self.db.execute(
                "INSERT INTO workflow_working_rework_enrollments VALUES "
                "('new', 1, ?, ?, 1, 'replacement', ?, 'enroll-replacement', 15)",
                (generation, DIGEST, grant),
            )

        with self.assertRaises(sqlite3.IntegrityError):
            enrollment("new-builder")
        with self.assertRaises(sqlite3.IntegrityError):
            enrollment(generation=2)

        def enroll_event():
            self.event(9, "enroll-rework", "rework-enrollment", "ready", "enroll-replacement",
                       actor="replacement", role=None, generation=None, recorded_at=15)

        with self.assertRaises(sqlite3.IntegrityError):
            enroll_event()
        enrollment()
        create_claim_grant("second-replacement", "second")
        with self.assertRaises(sqlite3.IntegrityError):
            bind("requested-changes", generation=2, grant_id="second-replacement", builder="second")
        enroll_event()
        self.assertEqual(self.state(), BUILD + "ready")
        with self.assertRaises(sqlite3.IntegrityError):
            self.lease(generation=2, event_id="old-again", recorded_at=16, expires_at=25)
        self.lease(generation=2, actor="replacement", event_id="replacement-claim", recorded_at=16, expires_at=25)
        self.event(10, "claim-build", "ready", "claimed", "replacement-claim",
                   actor="replacement", generation=2, recorded_at=16)
        self.assertEqual(self.state(), BUILD + "claimed")
        self.event(11, "start-build", "claimed", "in-progress", "replacement-start",
                   actor="replacement", generation=2, recorded_at=17)

        def submit_replacement_artifact(head, sha256):
            self.db.execute(
                "INSERT INTO workflow_working_artifacts VALUES "
                "('new', 'replacement-artifact', 'replacement-start', 1, 'replacement', "
                "?, ?, ?, 5, 'patch', 18)",
                ("a" * 40, head, sha256),
            )

        for head, sha256 in (("b" * 40, "d" * 64), ("d" * 40, "c" * 64)):
            with self.subTest(head=head, sha256=sha256):
                self.db.execute("SAVEPOINT repeated_artifact")
                try:
                    with self.assertRaisesRegex(sqlite3.IntegrityError, "fresh head and patch"):
                        submit_replacement_artifact(head, sha256)
                finally:
                    self.db.execute("ROLLBACK TO repeated_artifact")
                    self.db.execute("RELEASE repeated_artifact")
        submit_replacement_artifact("d" * 40, "d" * 64)
        self.event(12, "submit", "in-progress", "committed", "replacement-artifact",
                   actor="replacement", generation=2, artifact_event_id="replacement-artifact",
                   recorded_at=18)
        self.assertEqual(self.state(), BUILD + "committed")
        self.assertEqual(self.db.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_claim_lease_checks_direct_reviewer_separation(self):
        self.apply_working_migration()
        self.commit_artifact()
        self.event(6, "dispatch-artifact", "committed", "ontology-ready", "dispatch",
                   actor="dispatch", role=None, generation=None, artifact_event_id="commit", recorded_at=11)
        self.db.execute(
            "INSERT INTO grants (id, issuer, recipient, tree, branch, actions, delegable, depth) "
            "VALUES ('new-builder-review', 'issuer', 'builder', 'task', '/task/new/', 32, 0, 1)"
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.lease("ontology-reviewer", actor="builder", grant="builder-review", event_id="bad-claim",
                       recorded_at=12, expires_at=24)
        self.lease("ontology-reviewer", actor="reviewer", event_id="review-claim", recorded_at=12, expires_at=24)
        self.event(7, "claim-ontology-review", "ontology-ready", "ontology-in-review", "review-claim",
                   actor="reviewer", role="ontology-reviewer", artifact_event_id="commit", recorded_at=12)
        self.review()
        self.event(8, "approve-ontology", "ontology-in-review", "technical-review-ready", "ontology-approval",
                   actor="reviewer", role="ontology-reviewer", artifact_event_id="commit", recorded_at=13)
        with self.assertRaises(sqlite3.IntegrityError):
            self.lease("technical-reviewer", actor="reviewer", event_id="other-review-claim",
                       recorded_at=14, expires_at=25)
        self.lease("technical-reviewer", actor="technical", event_id="technical-claim",
                   recorded_at=14, expires_at=25)

    def test_decision_requires_exact_artifact_and_technical_causal_approval(self):
        self.apply_working_migration()
        self.commit_artifact()
        self.claim_review()
        with self.assertRaises(sqlite3.IntegrityError):
            self.event(8, "approve-ontology", "ontology-in-review", "technical-review-ready",
                       "ontology-approval", actor="reviewer", role="ontology-reviewer",
                       artifact_event_id="commit", recorded_at=13)
        with self.assertRaises(sqlite3.IntegrityError):
            self.review(sha256="d" * 64)
        self.review()
        self.event(8, "approve-ontology", "ontology-in-review", "technical-review-ready",
                   "ontology-approval", actor="reviewer", role="ontology-reviewer",
                   artifact_event_id="commit", recorded_at=13)
        self.lease("technical-reviewer", actor="technical", event_id="technical-claim",
                   recorded_at=14, expires_at=26)
        self.event(9, "claim-technical-review", "technical-review-ready", "technical-in-review",
                   "technical-claim", actor="technical", role="technical-reviewer",
                   artifact_event_id="commit", recorded_at=14)
        with self.assertRaises(sqlite3.IntegrityError):
            self.review(event_id="technical-approval", recorded_at=15, ontology_event_id="review-claim",
                        role="technical-reviewer", actor="technical")
        self.review(event_id="technical-approval", recorded_at=15, ontology_event_id="ontology-approval",
                    role="technical-reviewer", actor="technical")
        self.event(10, "approve-technical", "technical-in-review", "ready-to-push",
                   "technical-approval", actor="technical", role="technical-reviewer",
                   artifact_event_id="commit", recorded_at=15)
        self.assertEqual(self.state(), BUILD + "ready-to-push")

    def test_working_expiry_requires_typed_unconfirmed_hold_at_effective_deadline(self):
        self.apply_working_migration()
        self.start()
        self.renew()

        def hold(recorded_at, lease_event_id="claim"):
            self.db.execute(
                "INSERT INTO workflow_working_unconfirmed_holds "
                "(task_id, event_id, role, generation, lease_event_id, work_revision, from_state, "
                "trigger_actor, trigger_event_id, recorded_at) "
                "VALUES ('new', 'hold', ?, 1, ?, 1, ?, 'admin', 'trigger-event', ?)",
                (BUILD + "builder", lease_event_id, BUILD + "in-progress", recorded_at),
            )

        def expire():
            self.event(5, "in-progress-expire-working-role", "in-progress", "builder-hold-unconfirmed",
                       "hold", actor="system:staged-working-role-expiry", grant="builder", recorded_at=20)

        with self.assertRaises(sqlite3.IntegrityError):
            expire()
        with self.assertRaises(sqlite3.IntegrityError):
            hold(19)
        with self.assertRaises(sqlite3.IntegrityError):
            hold(20, "start")
        hold(20)
        expire()
        self.assertEqual(self.state(), BUILD + "builder-hold-unconfirmed")
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("DELETE FROM workflow_working_unconfirmed_holds")


if __name__ == "__main__":
    unittest.main()
