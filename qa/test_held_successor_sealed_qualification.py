"""Prove the sealed local held-successor tuple and transactional rollback."""

import json
import os
from pathlib import Path
import sqlite3
import unittest
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.request import urlopen


MIGRATIONS = Path(__file__).resolve().parents[1] / "migrations"
PREREQUISITES = Path(os.environ.get("TIXOLOGY_QA_HELD_PREREQUISITES_DIR", MIGRATIONS))
DRAFT = MIGRATIONS / "0083_workflow_held_successor_qualification.sql"
LEGACY = "e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91"
HELD = "7ef1b8490f6726a445e257da7fef6a8d12f11d8fb7cea55eb57da4bc824b1805"
BUILD = "https://tixology.dev/workflows/reviewed-build#"
PROFILES = "workflow_working_profiles"
INTAKES = "workflow_working_profile_intakes"
CAPABILITIES = "workflow_working_profile_capabilities"
TABLES = (PROFILES, INTAKES, CAPABILITIES)


def baseline_migrations():
    prerequisites = [list(PREREQUISITES.glob(f"00{schema}_*.sql")) for schema in (81, 82)]
    if not all(len(paths) == 1 for paths in prerequisites):
        raise unittest.SkipTest("requires exact 0081 and 0082 migration artifacts")
    baseline = [m for m in sorted(MIGRATIONS.glob("[0-9]*.sql")) if int(m.name[:4]) <= 80]
    return [*baseline, *(paths[0] for paths in prerequisites)]


def interrupted(draft):
    return draft.replace(
        "DROP TABLE working_held_successor_qualification_assertion;",
        "INSERT INTO working_held_successor_qualification_assertion VALUES (0);",
    )


class HeldSuccessorSealedQualification(unittest.TestCase):
    def setUp(self):
        paths = baseline_migrations()
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("PRAGMA foreign_keys = ON")
        for migration in paths:
            self.apply(migration.read_text())

    def apply(self, sql):
        try:
            self.db.executescript("BEGIN IMMEDIATE;\n" + sql + "\nCOMMIT;")
        except sqlite3.Error:
            self.db.rollback()
            raise

    def seals(self):
        return self.db.execute(
            "SELECT name, sql FROM sqlite_schema WHERE type = 'trigger' AND tbl_name IN (?, ?, ?) ORDER BY name",
            TABLES,
        ).fetchall()

    def rows(self):
        return tuple(self.db.execute(f"SELECT * FROM {table} ORDER BY digest").fetchall() for table in TABLES)

    def test_adds_only_held_profile_and_keeps_every_seal(self):
        before = self.seals()
        self.assertEqual(len(before), 9)
        if DRAFT.exists():
            self.apply(DRAFT.read_text())
        old_intake = (LEGACY, BUILD + "design-scoped", BUILD + "accept-phase-transition", 1)
        held_intake = (HELD, *old_intake[1:])
        self.assertEqual(self.rows(), (
            [(HELD, 0), (LEGACY, 0)], [held_intake, old_intake], [(HELD, "explicit-integration-hold")],
        ))
        self.assertEqual(self.seals(), before)
        self.assertEqual(self.db.execute("PRAGMA foreign_key_check").fetchall(), [])

        for sql in (
            f"INSERT INTO {PROFILES} VALUES ('{'0' * 64}', 0)",
            f"UPDATE {PROFILES} SET approval_gate = 1",
            f"DELETE FROM {PROFILES}",
            f"INSERT INTO {INTAKES} VALUES ('{'0' * 64}', 'other', 'opening', 1)",
            f"UPDATE {INTAKES} SET initial_state = 'other'",
            f"DELETE FROM {INTAKES}",
            f"INSERT INTO {CAPABILITIES} VALUES ('{LEGACY}', 'explicit-integration-hold')",
            f"UPDATE {CAPABILITIES} SET digest = '{LEGACY}'",
            f"DELETE FROM {CAPABILITIES}",
        ):
            with self.subTest(sql=sql), self.assertRaisesRegex(sqlite3.IntegrityError, "sealed"), self.db:
                self.db.execute(sql)

    def test_inconsistent_predecessor_or_interrupted_addition_cannot_partially_activate(self):
        sql = DRAFT.read_text()
        before, guards = self.rows(), self.seals()
        with self.assertRaises(sqlite3.IntegrityError):
            self.apply(interrupted(sql))
        self.assertEqual(self.rows(), before)
        self.assertEqual(self.seals(), guards)

        name = "workflow_working_profile_intake_no_update"
        restore = dict(guards)[name]
        with self.db:
            self.db.execute(f"DROP TRIGGER {name}")
            self.db.execute(f"UPDATE {INTAKES} SET initial_state = 'wrong'")
            self.db.execute(restore)
        inconsistent = self.rows()
        with self.assertRaises(sqlite3.IntegrityError):
            self.apply(sql)
        self.assertEqual(self.rows(), inconsistent)
        self.assertEqual(self.seals(), guards)


@unittest.skipUnless(os.environ.get("TIXOLOGY_QA_HELD_REGISTRY_WORKERD") == "1", "requires local workerd")
class HeldSuccessorWorkerdRegistry(unittest.TestCase):
    def test_reseals_roles_and_rolls_back_interrupted_activation(self):
        from run import worker

        migrations = [path.read_text() for path in baseline_migrations()]
        draft = DRAFT.read_text()
        payload = json.dumps([migrations, interrupted(draft), draft])
        module = """
const [migrations, interrupted, draft] = __SQL__;
export class Database {
    constructor(ctx) { this.storage = ctx.storage; }
    fetch(request) {
        if (new URL(request.url).pathname !== "/probe") return Response.json({});
        const sql = this.storage.sql;
        const apply = migration => this.storage.transactionSync(() => { sql.exec(migration); });
        const seals = () => [...sql.exec("SELECT name, sql FROM sqlite_schema WHERE type = 'trigger' AND tbl_name IN ('workflow_working_profiles', 'workflow_working_profile_intakes', 'workflow_working_profile_capabilities') ORDER BY name")];
        const profiles = () => [...sql.exec("SELECT digest, approval_gate FROM workflow_working_profiles ORDER BY digest")];
        try {
            for (const migration of migrations) apply(migration);
            const oldSeals = JSON.stringify(seals());
            const oldProfiles = JSON.stringify(profiles());
            let rejected = false;
            try { apply(interrupted); } catch (error) { rejected = String(error).includes("CHECK constraint"); }
            const rolledBack = rejected && oldSeals === JSON.stringify(seals()) && oldProfiles === JSON.stringify(profiles());
            apply(draft);
            return Response.json({
                rolledBack,
                resealed: oldSeals === JSON.stringify(seals()) && seals().length === 9,
                profiles: profiles(),
                capabilities: [...sql.exec("SELECT digest, capability FROM workflow_working_profile_capabilities")],
                foreignKeys: [...sql.exec("PRAGMA foreign_key_check")],
            });
        } catch (error) {
            return Response.json({error: String(error)});
        }
    }
}
export default {
    fetch(request, env) { return env.PROJECTS.get(env.PROJECTS.idFromName("held-profile")).fetch(request); }
};
"""
        with TemporaryDirectory(prefix="held-successor-registry-") as directory:
            root = Path(directory)
            (root / "worker.mjs").write_text(module.replace("__SQL__", payload))
            config = root / "wrangler.jsonc"
            config.write_text(json.dumps({
                "name": "held-successor-registry-fixture", "main": "worker.mjs",
                "compatibility_date": "2026-01-01",
                "durable_objects": {"bindings": [{"name": "PROJECTS", "class_name": "Database"}]},
                "migrations": [{"tag": "v1", "new_sqlite_classes": ["Database"]}],
            }))
            environment = {key: value for key, value in os.environ.items() if not key.startswith("TIXOLOGY_")}
            environment.update(XDG_CONFIG_HOME=directory, XDG_STATE_HOME=directory,
                               CLOUDFLARE_CF_FETCH_ENABLED="false", CLOUDFLARE_DEV_REGISTRY_PATH=str(root / "registry"))
            with patch.dict(os.environ, environment, clear=True), worker(root / "state", config=config) as origin:
                with urlopen(origin + "/probe", timeout=20) as response:
                    self.assertEqual(json.load(response), {
                        "rolledBack": True, "resealed": True, "foreignKeys": [],
                        "profiles": [{"digest": HELD, "approval_gate": 0}, {"digest": LEGACY, "approval_gate": 0}],
                        "capabilities": [{"digest": HELD, "capability": "explicit-integration-hold"}],
                    })


if __name__ == "__main__":
    unittest.main()
