"""SQLite contract for adding the working-profile foreign key to retained leases."""

import sqlite3
import unittest

from test_lifecycle_approval_enabled_refusal import DIGEST as ENABLED_DIGEST
from test_staged_approval_schema import DIGEST, MIGRATIONS, seed_terminal_evidence

LEASES = "workflow_working_role_leases"
PROFILES = "workflow_working_profiles"
STAGED = "working_profile_migration_leases"
COPY_GUARD = "working_profile_migration_guard"
LEASE_VIEWS = ("workflow_working_effective_leases", "workflow_working_lease_fences")
SEALS = {
    "workflow_working_profile_no_insert",
    "workflow_working_profile_no_update",
    "workflow_working_profile_no_delete",
}


def lease_triggers(db):
    return db.execute(
        "SELECT name, sql FROM sqlite_schema WHERE type = 'trigger' AND tbl_name = ? ORDER BY rowid",
        (LEASES,),
    ).fetchall()


def schema_objects(db):
    return {
        (kind, name): sql for kind, name, sql in db.execute(
            "SELECT type, name, sql FROM sqlite_schema WHERE sql IS NOT NULL",
        )
    }


class WorkingProfilesSchema(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("PRAGMA foreign_keys = ON")
        self.paths = sorted(MIGRATIONS.glob("[0-9][0-9][0-9][0-9]_*.sql"))

    def migrate(self, version, *, minimum=1):
        for path in self.paths:
            migration = int(path.name[:4])
            if minimum <= migration <= version:
                self.db.executescript(
                    "BEGIN IMMEDIATE;\n" + path.read_text() + f"\nPRAGMA user_version = {migration};\nCOMMIT;",
                )

    def test_fresh_schema_seals_the_disabled_profile_without_admitting_a_package(self):
        self.migrate(75)
        self.assertEqual(self.db.execute(
            "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?", (PROFILES,),
        ).fetchone(), (1,), "schema must install the working-profile registry")
        self.assertEqual(self.db.execute(f"SELECT * FROM {PROFILES}").fetchall(), [(DIGEST, 0)])
        self.assertEqual(self.db.execute("SELECT * FROM workflow_lifecycle_staged_admissions").fetchall(), [])
        self.assertEqual(self.db.execute("SELECT * FROM workflow_packages").fetchall(), [])
        for sql, params in (
            (f"INSERT INTO {PROFILES} (digest, approval_gate) VALUES (?, 1)", (ENABLED_DIGEST,)),
            (f"INSERT OR REPLACE INTO {PROFILES} (digest, approval_gate) VALUES (?, 1)", (DIGEST,)),
            (f"UPDATE {PROFILES} SET approval_gate = 1", ()),
            (f"DELETE FROM {PROFILES}", ()),
        ):
            with self.subTest(sql=sql):
                with self.assertRaisesRegex(sqlite3.IntegrityError, "working workflow profiles are sealed"):
                    self.db.execute(sql, params)
        self.assertEqual(self.db.execute(f"SELECT * FROM {PROFILES}").fetchall(), [(DIGEST, 0)])
        self.assertEqual(self.db.execute("PRAGMA foreign_key_check").fetchall(), [])
        self.assertEqual(self.db.execute("PRAGMA integrity_check").fetchall(), [("ok",)])

    def test_upgrade_preserves_referenced_leases_with_exact_rowids_and_triggers(self):
        self.migrate(74)
        seed_terminal_evidence(self.db)
        # Exercise a non-contiguous rowid without altering its referenced keys.
        triggers = lease_triggers(self.db)
        for name, _ in triggers:
            self.db.execute(f"DROP TRIGGER {name}")
        self.db.execute(f"UPDATE {LEASES} SET rowid = 37")
        for _, sql in triggers:
            self.db.execute(sql)
        self.db.commit()
        before_schema = schema_objects(self.db)
        before_triggers = lease_triggers(self.db)
        before_columns = self.columns()
        before_data = self.snapshot()
        self.migrate(75, minimum=75)

        self.assertEqual(self.snapshot(), before_data)
        self.assertEqual(self.columns(), before_columns)
        self.assertEqual(len(before_triggers), 6)
        self.assertEqual(lease_triggers(self.db), before_triggers)
        self.assertEqual(self.db.execute("PRAGMA foreign_keys").fetchone(), (1,))
        self.assertEqual(self.db.execute("PRAGMA defer_foreign_keys").fetchone(), (0,))
        foreign_keys = {
            (table, source, target)
            for _, _, table, source, target, *_ in self.db.execute(f"PRAGMA foreign_key_list({LEASES})")
        }
        self.assertIn((PROFILES, "digest", "digest"), foreign_keys)
        self.assertIn(("workflow_lifecycle_staged_admissions", "digest", "digest"), foreign_keys)
        after_schema = schema_objects(self.db)
        self.assertEqual(
            {key for key in before_schema.keys() | after_schema.keys()
             if before_schema.get(key) != after_schema.get(key)},
            {("table", LEASES), ("table", PROFILES)} | {("trigger", name) for name in SEALS},
        )
        self.assertEqual(self.db.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_copy_assertion_aborts_if_a_referenced_lease_would_be_lost(self):
        restore = "ORDER BY rid;"
        omission = f"WHERE rid <> (SELECT MIN(rid) FROM {STAGED})\n{restore}"
        self.assert_copy_failure(restore, omission)

    def test_copy_assertion_aborts_if_a_lease_rowid_changes_with_no_foreign_key_violation(self):
        self.assert_copy_failure("\nSELECT rid, task_id", "\nSELECT rid + 100, task_id")

    def assert_copy_failure(self, original_clause, altered_clause):
        self.migrate(74)
        seed_terminal_evidence(self.db)
        before_schema = schema_objects(self.db)
        before_data = self.snapshot()
        original = self.migration_sql()
        self.assertEqual(original.count(original_clause), 1)
        with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK constraint failed"):
            self.apply_profile_migration(original.replace(original_clause, altered_clause))
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()
        self.assertEqual(self.db.execute("PRAGMA user_version").fetchone(), (74,))
        self.assertEqual(schema_objects(self.db), before_schema)
        self.assertEqual(self.snapshot(), before_data)
        self.assertEqual(self.db.execute("PRAGMA foreign_key_check").fetchall(), [])
        self.assertNotIn(("table", COPY_GUARD), schema_objects(self.db))
        self.apply_profile_migration()
        self.assertEqual(self.snapshot(), before_data)

    def columns(self):
        return (self.db.execute(f"PRAGMA table_xinfo({LEASES})").fetchall(),
                *(self.db.execute(f"PRAGMA table_info({view})").fetchall() for view in LEASE_VIEWS))

    def migration_sql(self):
        matches = [path for path in self.paths if path.name.startswith("0075_")]
        self.assertEqual(len(matches), 1)
        return matches[0].read_text()

    def apply_profile_migration(self, sql=None):
        sql = self.migration_sql() if sql is None else sql
        self.db.executescript("BEGIN IMMEDIATE;\n" + sql + "\nPRAGMA user_version = 75;\nCOMMIT;")

    def snapshot(self):
        return {
            table: self.db.execute(f"SELECT rowid, * FROM {table} ORDER BY rowid").fetchall()
            for table in (LEASES, "workflow_working_role_events", "workflow_working_integration_proofs",
                          "workflow_working_closeouts", "workflow_handoff_notifications", "task_workflow_pins")
        }


if __name__ == "__main__":
    unittest.main()
