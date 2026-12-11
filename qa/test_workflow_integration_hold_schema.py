"""Check the migration boundary for explicit integration hold evidence."""

import json
import sqlite3
import unittest

from test_staged_approval_schema import BUILD, DIGEST, MIGRATIONS, seed_terminal_evidence, snapshot

CAPABILITIES = "workflow_working_profile_capabilities"
CAPABILITY = "explicit-integration-hold"
CAPABILITY_SEALED = "working workflow profile capabilities are sealed"
PINNED_MERGE = "explicit hold cannot invalidate an observed merge"
HOLD_MIGRATION = next(MIGRATIONS.glob("00*_workflow_staged_integration_hold.sql"))
AUTHORIZATIONS = "workflow_working_integration_authorizations"
REPLACED_SQL = {
    "workflow_working_role_transitions",
    "workflow_working_lease_fences",
    "workflow_working_request_keys",
    "workflow_working_integrator_resume_event_guard",
    "workflow_working_integrator_recovery_exclusions",
    "workflow_working_rework_rounds",
    "workflow_working_live_integration_authorizations",
    "workflow_working_integration_authorization_guard",
}


def applied_catalog(db):
    return db.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY rowid",
    ).fetchall()


def compare_applied_catalog(before, after):
    retained = {name: definition for _, name, _, definition in before}
    actual = {name: definition for _, name, _, definition in after}
    assert retained.keys() <= actual.keys()
    assert {name for name in retained if retained[name] != actual[name]} == REPLACED_SQL
    for table in {table for kind, _, table, _ in before if kind == "trigger"}:
        expected = [name for kind, name, owner, _ in before if kind == "trigger" and owner == table]
        observed = [name for kind, name, owner, _ in after
                    if kind == "trigger" and owner == table and name in retained]
        assert observed == expected, (table, expected, observed)

def apply_migration(db, path):
    db.executescript("BEGIN IMMEDIATE;\n" + path.read_text() + "\nCOMMIT;")


def migrate_before_hold(db):
    db.execute("PRAGMA foreign_keys = ON")
    for path in sorted(MIGRATIONS.glob("[0-9][0-9][0-9][0-9]_*.sql")):
        if path.name[:4] < HOLD_MIGRATION.name[:4]:
            apply_migration(db, path)


def check_sealed_capabilities(db):
    assert db.execute(f"SELECT * FROM {CAPABILITIES}").fetchall() == []
    assert db.execute(
        "SELECT wr, strict FROM pragma_table_list WHERE name = ?", (CAPABILITIES,),
    ).fetchone() == (1, 1)
    assert db.execute(f"PRAGMA foreign_key_list({CAPABILITIES})").fetchall() == [
        (0, 0, "workflow_working_profiles", "digest", "digest", "NO ACTION", "NO ACTION", "NONE"),
    ]
    for sql, args in (
        (f"INSERT INTO {CAPABILITIES} VALUES (?, ?)", (DIGEST, CAPABILITY)),
        (f"INSERT OR REPLACE INTO {CAPABILITIES} VALUES (?, ?)", (DIGEST, CAPABILITY)),
        (f"INSERT INTO {CAPABILITIES} VALUES (?, ?) ON CONFLICT DO NOTHING", (DIGEST, CAPABILITY)),
    ):
        try:
            db.execute(sql, args)
        except sqlite3.IntegrityError as error:
            assert str(error) == CAPABILITY_SEALED, error
        else:
            raise AssertionError(f"the capability table accepted {sql}")


def check_signed_intake_scope(db, task, approval_event, claim_event):
    """Exercise the applied authorization guard on an in-memory host copy."""
    db.rollback()
    db.execute("PRAGMA foreign_keys = OFF")
    db.execute("SAVEPOINT intake_probe")
    try:
        receipt = db.execute(
            f"SELECT * FROM {AUTHORIZATIONS} WHERE task_id = ? AND event_id = ?",
            (task, approval_event),
        ).fetchone()
        assert receipt is not None
        initial, transition, ordinal = db.execute(
            "SELECT initial_state, intake_transition, ordinal FROM workflow_working_profile_intakes WHERE digest = ?",
            (DIGEST,),
        ).fetchone()
        assert (initial, transition, ordinal) == (BUILD + "design-scoped", BUILD + "accept-phase-transition", 1)
        for trigger in (
            "workflow_working_pin_guard",
            "workflow_working_integration_authorization_no_delete",
            "workflow_working_event_no_delete",
            "workflow_transition_receipts_no_update",
        ):
            db.execute(f"DROP TRIGGER {trigger}")
        db.execute(f"DELETE FROM {AUTHORIZATIONS} WHERE task_id = ? AND event_id = ?", (task, approval_event))
        db.execute("DELETE FROM workflow_working_role_events WHERE task_id = ? AND event_id = ?", (task, claim_event))
        db.execute("UPDATE task_workflow_pins SET state = ? WHERE task_id = ?", (BUILD + "ready-to-push", task))
        # The same genuine signed receipt is eligible with the original
        # scope and ineligible if the intake's initial state is changed.
        change_intake = "UPDATE workflow_transition_receipts SET from_state = ? WHERE task_id = ? AND transition = ?"
        assert db.execute(change_intake, (BUILD + "ready", task, transition)).rowcount == 1
        placeholders = ", ".join("?" for _ in receipt)
        insert = f"INSERT INTO {AUTHORIZATIONS} VALUES ({placeholders})"
        try:
            db.execute(insert, receipt)
        except sqlite3.IntegrityError as error:
            assert str(error) == "working integration authorization requires the current reviewed artifact and exact authority"
        else:
            raise AssertionError("an intake with the wrong initial state authorized integration")
        assert db.execute(change_intake, (initial, task, transition)).rowcount == 1
        assert db.execute(insert, receipt).rowcount == 1
    finally:
        db.execute("ROLLBACK TO intake_probe")
        db.execute("RELEASE intake_probe")
        db.execute("PRAGMA foreign_keys = ON")


class IntegrationHoldSchema(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        migrate_before_hold(self.db)

    def upgrade(self):
        apply_migration(self.db, HOLD_MIGRATION)

    def test_upgrade_preserves_existing_profile_guard_order(self):
        before = applied_catalog(self.db)
        self.upgrade()
        compare_applied_catalog(before, applied_catalog(self.db))

    def test_upgrade_preserves_legacy_evidence_and_profile_admission(self):
        seed_terminal_evidence(self.db)
        before = snapshot(self.db)
        self.upgrade()
        self.assertEqual(snapshot(self.db), before)
        self.assertEqual(self.db.execute("SELECT * FROM workflow_working_profiles").fetchall(), [(DIGEST, 0)])
        self.assertEqual(self.db.execute("PRAGMA foreign_key_check").fetchall(), [])
        self.assertEqual(self.db.execute(
            "SELECT * FROM workflow_working_integrator_observations",
        ).fetchall(), [])
        self.assertEqual(self.db.execute(
            "SELECT * FROM workflow_working_integration_hold_proofs",
        ).fetchall(), [])

    def test_capabilities_start_empty_and_sealed(self):
        self.upgrade()
        check_sealed_capabilities(self.db)
        self.db.execute("SAVEPOINT seal_probe")
        try:
            # An empty table cannot exercise a row-level UPDATE/DELETE seal.
            # Seed one marker in scratch to prove the other seals and FK.
            self.db.execute("DROP TRIGGER workflow_working_profile_capability_no_insert")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "FOREIGN KEY"):
                self.db.execute(f"INSERT INTO {CAPABILITIES} VALUES (?, ?)", ("0" * 64, CAPABILITY))
            self.db.execute(f"INSERT INTO {CAPABILITIES} VALUES (?, ?)", (DIGEST, CAPABILITY))
            for sql in (
                f"UPDATE {CAPABILITIES} SET capability = capability",
                f"DELETE FROM {CAPABILITIES}",
            ):
                with self.assertRaisesRegex(sqlite3.IntegrityError, CAPABILITY_SEALED):
                    self.db.execute(sql)
        finally:
            self.db.execute("ROLLBACK TO seal_probe")
            self.db.execute("RELEASE seal_probe")
        check_sealed_capabilities(self.db)

    def test_legacy_digest_cannot_acquire_an_explicit_hold_sidecar(self):
        seed_terminal_evidence(self.db)
        self.upgrade()
        with self.assertRaisesRegex(sqlite3.IntegrityError, "requires exact qualified integration scope"):
            self.db.execute("""
                INSERT INTO workflow_working_integration_hold_proofs
                    (task_id, event_id, digest, work_revision, authorization_event_id,
                     approval_digest, lease_event_id, action, reason)
                VALUES ('task', 'attempt', ?, 1, 'approval', ?, 'claim', 'request', 'Pause')
            """, (DIGEST, "a" * 64))

    def test_old_pinned_merge_defends_observation_and_invalidation_independently(self):
        seed_terminal_evidence(self.db)
        self.upgrade()
        self.db.execute("SAVEPOINT pin_probe")
        try:
            # Isolate the pin checks from the scope and lifecycle checks in
            # this negative test. These deliberately invalid sidecars cannot
            # be committed. No profile is enrolled or enabled even here.
            for trigger in (
                "workflow_working_unconfirmed_hold_guard",
                "workflow_working_integrator_observation_guard",
                "workflow_working_integration_hold_proof_scope",
                "workflow_working_integration_hold_observation_guard",
            ):
                self.db.execute(f"DROP TRIGGER IF EXISTS {trigger}")
            self.db.execute("""
                INSERT INTO workflow_working_unconfirmed_holds
                VALUES ('task', 'auto-expired', ?, 1, 'claim', 1, ?, 'owner', 'trigger', 10)
            """, (BUILD + "integrator", BUILD + "integrating"))
            pinned = {"kind": "merged", "proof": {"merge_commit": "a" * 40}}
            self.db.execute("""
                INSERT INTO workflow_working_integrator_observations
                VALUES ('task', 'old-observation', 'auto-expired', 'approval', ?, 5, 'maintainer',
                        'grant', '[]', 'old-observe', 'digest', 10, 10, ?, '{}')
            """, ("a" * 64, json.dumps(pinned)))
            self.db.execute("""
                INSERT INTO workflow_working_integration_hold_proofs
                    (task_id, event_id, digest, work_revision, authorization_event_id,
                     approval_digest, lease_event_id, action, reason)
                VALUES ('task', 'request', ?, 1, 'approval', ?, 'claim', 'request', 'Pause')
            """, (DIGEST, "a" * 64))
            self.db.execute("""
                INSERT INTO workflow_working_integration_hold_proofs
                    (task_id, event_id, digest, work_revision, authorization_event_id,
                     approval_digest, lease_event_id, action, hold_event_id)
                VALUES ('task', 'closeout', ?, 1, 'approval', ?, 'claim', 'expire', 'request')
            """, (DIGEST, "a" * 64))
            observed = """
                INSERT INTO workflow_working_integration_hold_observations
                VALUES ('task', 'observation', 'closeout', 'maintainer', 'grant', '[]',
                        'new-observe', 'digest', 10, 10, ?, ?, '{}')
            """
            for kind, evidence in (("changed", {"kind": "open"}),
                                   ("merged", {"kind": "merged", "proof": {"merge_commit": "b" * 40}})):
                with self.subTest(kind=kind):
                    self.db.execute("SAVEPOINT observation_probe")
                    try:
                        with self.assertRaisesRegex(sqlite3.IntegrityError, "conflicts with pinned merge"):
                            self.db.execute(observed, (kind, json.dumps(evidence)))
                    finally:
                        self.db.execute("ROLLBACK TO observation_probe")
                        self.db.execute("RELEASE observation_probe")
            self.db.execute(observed, ("merged", json.dumps(pinned)))
            with self.assertRaisesRegex(sqlite3.IntegrityError, PINNED_MERGE):
                self.db.execute("""
                    INSERT INTO workflow_working_integration_hold_proofs
                        (task_id, event_id, digest, work_revision, authorization_event_id,
                         approval_digest, lease_event_id, action, hold_event_id, resolution_event_id, observation_event_id)
                    VALUES ('task', 'invalidated', ?, 1, 'approval', ?, 'claim', 'invalidate',
                            'request', 'closeout', 'observation')
                """, (DIGEST, "a" * 64))
        finally:
            self.db.execute("ROLLBACK TO pin_probe")
            self.db.execute("RELEASE pin_probe")

    def test_both_held_destinations_use_direct_rework(self):
        self.upgrade()
        rows = self.db.execute("""
            SELECT from_state, to_state FROM workflow_working_role_transitions
            WHERE transition LIKE '%invalidate-%-integration-hold-head-transition'
            ORDER BY from_state
        """).fetchall()
        self.assertEqual(rows, [
            (BUILD + "integrating-hold-confirmed", BUILD + "rework-enrollment"),
            (BUILD + "integrating-hold-unconfirmed", BUILD + "rework-enrollment"),
        ])

    def test_migration_runs_with_workerd_compound_select_limit(self):
        self.db.setlimit(sqlite3.SQLITE_LIMIT_COMPOUND_SELECT, 5)
        with self.assertRaisesRegex(sqlite3.OperationalError, "too many terms"):
            self.db.execute(" UNION ALL ".join(["SELECT 1"] * 6))
        self.upgrade()
        for (name,) in self.db.execute("SELECT name FROM sqlite_schema WHERE type = 'view'").fetchall():
            with self.subTest(view=name):
                quoted = '"' + name.replace('"', '""') + '"'
                self.db.execute(f"SELECT * FROM {quoted} LIMIT 1").fetchall()


if __name__ == "__main__":
    unittest.main()
