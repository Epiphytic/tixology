"""Fingerprint applied staged SQL and test the sealed working ledger boundary."""

from contextlib import closing
from hashlib import sha256
import sqlite3

from rdf_revision_index import project_db, schema_version
from test_lifecycle_staged_admission import CLAIM_DIGEST, PACKAGES, WORKING_DIGEST


PHASE_DIGEST = PACKAGES["predetermined-tree"][0]
UNREGISTERED_DIGEST = "f" * 64
SQL_INVENTORY = {
    "workflow_closeout_managed_pins": ("view", WORKING_DIGEST,
        "f59257105fdd7a5abcb23f4f9b02de902c79aa664441163cb2caf7b83ab5f51d", "terminal pin routing"),
    "workflow_hold_authority_guard": ("trigger", WORKING_DIGEST,
        "6eda637c13b671624708e109aefb7b73d8a5fbe7b47f8eaa451722d5462c5e1e", "hold grant scope"),
    "workflow_staged_builder_lease_guard": ("trigger", CLAIM_DIGEST,
        "a7933f2f813d0afee4096bb6a5fb157641094a3f567a137c946fd60c165d6bbb", "builder grant and lease"),
    "workflow_staged_claim_pin_guard": ("trigger", CLAIM_DIGEST,
        "ec02989f1a9f2c3d185b8694e7a988ad1fcd5f0ad2fd473100ee67c015663ebb", "builder ledger pin update"),
    "workflow_working_closeout_apply": ("trigger", WORKING_DIGEST,
        "767c585ade1caddcdef4390d2f3c23548b3c983664f5ffcf37773fb753ace7ad", "terminal completion witness"),
    "workflow_working_event_guard": ("trigger", WORKING_DIGEST,
        "285638ddb0a4e48e8692fb90a4bf7a81926827afc2bad3821d14a791ddcfa773", "ordered role event evidence"),
    "workflow_working_integration_authority_guard": ("trigger", WORKING_DIGEST,
        "8e684a75243b749042e0d0f3ef9d7a706162c51ac2662a90f4a347bad592f59d", "integration role grant"),
    "workflow_working_integration_authorization_guard": ("trigger", WORKING_DIGEST,
        "e98a48a0d94006a1f677c2532dc42003ffffdaf5610069bad16718dc8c50ac3c", "independent integration approval"),
    "workflow_working_integration_candidates": ("view", WORKING_DIGEST,
        "a9367494e79156620aaf1f86db81e460eb5c52ab47501d2e5c5e14d6ea658e52", "integration queue eligibility"),
    "workflow_working_pin_guard": ("trigger", WORKING_DIGEST,
        "9cc104e0e19fbdda40925dd8be746bab36c565c53f4180cce22ad518c1668515", "working ledger pin update"),
    "workflow_working_pin_initial_guard": ("trigger", WORKING_DIGEST,
        "d84cc0089cac7b29deb51b1e6da3dc535a04cbebbded4e263d46c1a77b4118cc", "working pin initial state"),
}


def check_schema(db):
    digests = (PHASE_DIGEST, CLAIM_DIGEST, WORKING_DIGEST)
    actual = {}
    for kind, name, sql in db.execute(
        "SELECT type, name, sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY name"
    ):
        hits = tuple(digest for digest in digests if digest in sql)
        if hits:
            actual[name] = kind, hits, sha256(" ".join(sql.split()).encode()).hexdigest()
    guard_sql, = db.execute(
        "SELECT sql FROM sqlite_schema WHERE name = 'workflow_working_event_guard'"
    ).fetchone()
    profile_driven = "workflow_working_profile_intakes" in guard_sql
    expected = {
        name: (kind, (digest,), fingerprint)
        for name, (kind, digest, fingerprint, _) in SQL_INVENTORY.items()
        if not profile_driven or digest != WORKING_DIGEST
    }
    assert actual == expected, (actual, expected)
    expected_profiles = [(WORKING_DIGEST, 0)]
    version = schema_version(db)
    if version >= 83:
        expected_profiles.append(("7ef1b8490f6726a445e257da7fef6a8d12f11d8fb7cea55eb57da4bc824b1805", 0))
    if version >= 84:
        expected_profiles.append(("36253b37447c9227649a4e3e5aa09b6706da3dc0167cca03aa3e4c0606ec6e73", 0))
    if version >= 85:
        expected_profiles.append(("df48a573935ff13a617407960f2a39fac13ddbdca62e0da957bfe7ec21be3e71", 1))
    if version >= 87:
        expected_profiles.append(("ec201a6de1ef4eeecb3c574f26aa5eadb865d65320e1f6d43181126fec346a7d", 0))
    if version >= 89:
        expected_profiles.append(("5979638877927382d24c2da8e21839f8d2c88db291f42e36d4f29a571f4dd5ca", 0))
    assert db.execute("SELECT digest, approval_gate FROM workflow_working_profiles ORDER BY digest").fetchall() == (
        sorted(expected_profiles)
    )
    assert ("workflow_working_profiles", "digest", "digest") in {
        columns[2:5] for columns in db.execute("PRAGMA foreign_key_list(workflow_working_role_leases)")
    }
    return actual


def rejected_sql(db, sql, args, message):
    try:
        db.execute(sql, args)
    except sqlite3.IntegrityError as error:
        assert str(error) == message, (str(error), message)
    else:
        raise AssertionError(f"SQL unexpectedly succeeded: {sql}")


def check_pin_guards(db, working_probe):
    pins = db.execute(
        "SELECT min(task_id), digest FROM task_workflow_pins GROUP BY digest"
    ).fetchall()
    assert {digest for _, digest in pins} == {PHASE_DIGEST, CLAIM_DIGEST, WORKING_DIGEST}
    for task, digest in pins:
        rejected_sql(db, "UPDATE task_workflow_pins SET digest = ? WHERE task_id = ?",
                     (UNREGISTERED_DIGEST, task), "workflow digest pins are immutable")
        if digest in (CLAIM_DIGEST, WORKING_DIGEST):
            message = "staged claim" if digest == CLAIM_DIGEST else "working workflow"
            rejected_sql(db, "UPDATE task_workflow_pins SET state = 'unwitnessed' WHERE task_id = ?",
                         (task,), f"{message} pin requires a matching ledger event")
    for sql, args in (
        ("INSERT INTO workflow_working_profiles VALUES (?, 0)", (UNREGISTERED_DIGEST,)),
        ("UPDATE workflow_working_profiles SET approval_gate = 1", ()),
        ("DELETE FROM workflow_working_profiles", ()),
    ):
        rejected_sql(db, sql, args, "working workflow profiles are sealed")
    rejected_sql(db, "INSERT INTO task_workflow_pins (task_id, digest, state) VALUES (?, ?, ?)",
                 (working_probe, WORKING_DIGEST, "wrong-initial"),
                 "working workflow pin requires its initial design scope")


def copy_before_claim(state):
    memory = sqlite3.connect(":memory:")
    try:
        with closing(sqlite3.connect(project_db(state))) as persisted:
            persisted.backup(memory)
        memory.execute("PRAGMA foreign_keys = ON")
        return memory
    except BaseException:
        memory.close()
        raise


def insert_row(db, table, row):
    names = ", ".join(row.keys())
    params = ", ".join("?" for _ in row)
    db.execute(f"INSERT INTO {table} ({names}) VALUES ({params})", tuple(row.values()))


def check_unregistered_working_ledger(before, state, event_id):
    tables = ("workflow_working_role_leases", "workflow_working_role_events")
    with closing(sqlite3.connect(project_db(state))) as persisted:
        persisted.row_factory = sqlite3.Row
        lease, event = (
            dict(persisted.execute(f"SELECT * FROM {table} WHERE event_id = ?", (event_id,)).fetchone())
            for table in tables
        )
    task = event["task_id"]
    # The signed positive control provides every column of both real writes.
    before.execute("SAVEPOINT registered_claim")
    insert_row(before, tables[0], lease)
    insert_row(before, tables[1], event)
    assert before.execute("SELECT state FROM task_workflow_pins WHERE task_id = ?", (task,)).fetchone() == (
        event["to_state"],
    )
    before.execute("ROLLBACK TO registered_claim")
    before.execute("RELEASE registered_claim")

    # Retarget the supporting rows in the disposable copy to isolate the
    # working-profile foreign key from the stage admission and grant checks.
    # Restore the fixture setup triggers before attempting either ledger write.
    for table in ("workflow_packages", "workflow_lifecycle_staged_admissions"):
        before.row_factory = sqlite3.Row
        template = dict(before.execute(f"SELECT * FROM {table} WHERE digest = ?", (WORKING_DIGEST,)).fetchone())
        before.row_factory = None
        template["digest"] = UNREGISTERED_DIGEST
        if table == "workflow_packages":
            template["workflow_id"] = "urn:tixology:test:unregistered-working-profile"
        insert_row(before, table, template)
    targets = ("task_workflow_pins", "workflow_enrollment_grants", "workflow_transition_receipts")
    triggers = before.execute(
        "SELECT name, sql FROM sqlite_schema WHERE type = 'trigger' "
        "AND name IN ('task_workflow_pins_no_rebind', 'workflow_transition_receipts_no_update')"
    ).fetchall()
    assert len(triggers) == 2
    for name, _ in triggers:
        before.execute(f"DROP TRIGGER {name}")
    for table in targets:
        before.execute(f"UPDATE {table} SET digest = ? WHERE task_id = ?", (UNREGISTERED_DIGEST, task))
    for _, sql in triggers:
        before.execute(sql)

    shadow_lease = {**lease, "digest": UNREGISTERED_DIGEST}
    shadow_event = {**event, "digest": UNREGISTERED_DIGEST}
    before.execute("SAVEPOINT unregistered_claim")
    try:
        insert_row(before, tables[0], shadow_lease)
        insert_row(before, tables[1], shadow_event)
    except sqlite3.IntegrityError as error:
        assert str(error) == "FOREIGN KEY constraint failed", error
    else:
        raise AssertionError("working lease and event accepted the unregistered digest")
    finally:
        before.execute("ROLLBACK TO unregistered_claim")
        before.execute("RELEASE unregistered_claim")

    # Check the event independently, with its otherwise valid lease supplied
    # under a deferred FK in the scratch copy. Never commit this probe.
    before.execute("PRAGMA defer_foreign_keys = ON")
    before.execute("SAVEPOINT unregistered_event")
    try:
        insert_row(before, tables[0], shadow_lease)
        try:
            insert_row(before, tables[1], shadow_event)
        except sqlite3.IntegrityError as error:
            assert str(error) == "working ledger event conflicts with the current pin, lease or evidence", error
        else:
            raise AssertionError("working event accepted the unregistered digest")
    finally:
        before.execute("ROLLBACK TO unregistered_event")
        before.execute("RELEASE unregistered_event")
        before.execute("PRAGMA defer_foreign_keys = OFF")
    for table in tables:
        assert before.execute(f"SELECT count(*) FROM {table} WHERE task_id = ?", (task,)).fetchone() == (0,)
    assert before.execute("SELECT state FROM task_workflow_pins WHERE task_id = ?", (task,)).fetchone() == (
        event["from_state"],
    )
