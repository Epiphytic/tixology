"""Check the unqualified suggestion successor on signed disposable hosts.

Run with `PYTHONPATH=qa python3 qa/workflow_staged_suggestion_intake.py`.
The default matrix requires refusal. Add --expect-success for the first
positive admission RED in the bound preview build on both hosts.
"""

from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from rdf_revision_index import latest_schema_version, project_db, schema_version
import run
from test_lifecycle_admission_rollback import project_snapshot
from test_lifecycle_staged_admission import (
    ACTIVATIONS, BINDING_ENV, BRANCH, OPERATOR, PACKAGES, PACKAGES_ROUTE, PROJECT, ROOT,
    build_signer, qualification_at_head, qualification_worker_config, signed,
)
from workflow_lifecycle_first_event import BUILD, REVIEWER, seed
from workflow_preview_gate import SUGGESTION

VERSION = "0.4.0-working-preview"
SOURCE = ROOT / "crates/workflow/tests/fixtures/suggestion-pool-lifecycle-working-preview.ttl"
SOURCE_SHA256 = "02ed8d5f5c8b0e00a1ecf9d9e17d0945eedd49d4a6b536ea59d1bfd2747d4b75"
DIGEST = "38eb8535e770c7983321d8a00b6d6e4abf3957c93cb7cb7e8a444b81f571be6f"
RELABELED = "cb56a720312d1426ce85221d1dd40428f70788170a88b3f8af1832531f71c09d"
OLD_SOURCE = ROOT / "crates/workflow/packages/suggestion-pool-lifecycle-preview.ttl"
OLD_DIGEST, OLD_SOURCE_SHA256 = PACKAGES["suggestion-pool"]
WORKFLOW_IRI = "https://tixology.dev/workflows/suggestion-pool-lifecycle-preview"
PROPOSER = "e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13"
TASK_ID = "successor-followup"
TASK = f"{PROJECT}/tasks/{TASK_ID}"
UNKNOWN_DIGEST = "unknown workflow package digest"
EXPECT_SUCCESS = False


class StagedSuggestionIntake(unittest.TestCase):
    def test_default(self):
        self.run_hosts(preview=False, bound=False)

    def test_preview_unbound(self):
        self.run_hosts(preview=True, bound=False)

    def test_preview_bound(self):
        self.run_hosts(preview=True, bound=True, expect_success=EXPECT_SUCCESS)

    def run_hosts(self, *, preview, bound, expect_success=False):
        self.assertEqual(sha256(SOURCE.read_bytes()).hexdigest(), SOURCE_SHA256)
        self.assertEqual(sha256(OLD_SOURCE.read_bytes()).hexdigest(), OLD_SOURCE_SHA256)
        qualification = qualification_at_head()
        with TemporaryDirectory(prefix="suggestion-intake-fixture-") as settings:
            settings = Path(settings)
            environment = {
                name: value for name, value in os.environ.items()
                if not name.startswith("TIXOLOGY_")
            }
            environment.update(
                XDG_CONFIG_HOME=str(settings), XDG_STATE_HOME=str(settings),
                CLOUDFLARE_CF_FETCH_ENABLED="false",
                CLOUDFLARE_DEV_REGISTRY_PATH=str(settings / "registry"),
            )
            if bound:
                environment.update({
                    key: qualification[field] for field, key in BINDING_ENV.items()
                })
                environment["TIXOLOGY_LIFECYCLE_WORKING_ROLES"] = "1"
            with patch.dict(os.environ, environment, clear=True):
                signer = build_signer()
                for host in ("native", "worker"):
                    with self.subTest(host=host), TemporaryDirectory(dir=settings) as state:
                        if host == "native":
                            opened = run.native(state, workflow_role_preview=preview)
                        else:
                            config = qualification_worker_config(
                                ROOT, preview, settings, {}, environment, {},
                            )
                            opened = run.worker(state, config=config)
                        with opened as origin:
                            def send(*args, **kwargs):
                                return signed(origin, signer, *args, **kwargs)

                            self.exercise(send, state, qualification, preview, bound, expect_success)
                        if not expect_success:
                            schema = self.check_storage(state, preview, bound)
                            print(
                                f"{host} preview={preview} binding={bound} schema={schema} "
                                f"candidate refused; legacy_intake={preview}; durable checks passed",
                                flush=True,
                            )

    def exercise(self, send, state, qualification, preview, bound, expect_success):
        seed(lambda *args, status=200, **kw: send(*args, expected=status, **kw))
        turtle = SOURCE.read_text()
        admission = {"digest": DIGEST, "turtle": turtle}
        staged = {**admission, "staged_qualification": qualification}
        if expect_success:
            # This is the first intended positive Host RED. Run it before new
            # proposal provenance or enrollment adapters are exercised.
            self.assertEqual(send("POST", PACKAGES_ROUTE, staged)["status"], "staged")
            return

        if preview and bound:
            old = {
                "digest": OLD_DIGEST, "turtle": OLD_SOURCE.read_text(),
                "staged_qualification": qualification,
            }
            route = f"{PACKAGES_ROUTE}/{OLD_DIGEST}/staged-admission"
            send("GET", route, expected=404)
            posted = send("POST", PACKAGES_ROUTE, old, raw=True)
            self.assertEqual(send("POST", PACKAGES_ROUTE, old, raw=True), posted)
            self.assertEqual(send("GET", route), json.loads(posted))
            self.assertEqual(json.loads(posted)["version"], "0.3.0-preview")

        proposal = self.approve_followup(send)

        def readback():
            return (
                send("GET", TASK + "/status", raw=True),
                send("GET", TASK + "/workflow", raw=True),
                send("GET", PROJECT + "/tasks/ready", raw=True),
                send("GET", ACTIVATIONS, raw=True),
            )

        before = readback()
        self.assertIsNone(json.loads(before[1])["workflow"])
        self.assertEqual(json.loads(before[2]), [])
        durable = project_snapshot(state)

        def refuse(method, route, body, status, message=None):
            result = send(method, route, body, expected=status)
            if message == "unknown field `staged_qualification`":
                self.assertIn(message, result["error"])
            elif message is not None:
                self.assertEqual(result, {"error": message})
            self.assertEqual(readback(), before)
            self.assertEqual(project_snapshot(state), durable)

        refuse(
            "POST", PACKAGES_ROUTE, staged, 400,
            "unrecognized staged lifecycle package source" if preview
            else "unknown field `staged_qualification`",
        )
        refuse(
            "POST", PACKAGES_ROUTE, admission, 400,
            "workflow package requires a reserved +project. version" if preview
            else "invalid workflow package",
        )
        refuse("POST", PACKAGES_ROUTE, {
            "digest": RELABELED,
            "turtle": turtle.replace(VERSION, VERSION + "+project.p"),
        }, 400, "workflow package contract is not approved" if preview else "invalid workflow package")
        for digest in (DIGEST, RELABELED):
            refuse("GET", f"{PACKAGES_ROUTE}/{digest}/staged-admission", None, 404)
            refuse("POST", ACTIVATIONS, {
                "workflow": WORKFLOW_IRI, "digest": digest,
                "expected_generation": 0, "idempotency_key": "unqualified-" + digest[:12],
            }, 400, UNKNOWN_DIGEST)
        for digest in (DIGEST, RELABELED, OLD_DIGEST):
            refuse("POST", TASK + "/accept", {"workflow_digest": digest}, 400, UNKNOWN_DIGEST)
            refuse("POST", TASK + "/accept", {
                "workflow_digest": digest, "enrollment_issuer": OPERATOR,
            }, 400, UNKNOWN_DIGEST)
        refuse(
            "POST", TASK + "/claim", {"lease_seconds": 30}, 409,
            "task is not available to claim",
        )

        if preview:
            send("POST", TASK + "/accept", {"workflow_digest": SUGGESTION})
            body = {
                "workflow_digest": SUGGESTION, "expected_state": BUILD + "suggestion-review",
                "transition": BUILD + "accept-suggestion-transition", "expected_revision": 1,
                "proposal_id": proposal["id"], "idempotency_key": "legacy-suggestion-intake",
            }
            events = TASK + "/workflow/events"
            send("POST", events, body, actor=4, expected=403)
            send("POST", events, {**body, "expected_revision": 2}, actor=2, expected=409)
            receipt = send("POST", events, body, actor=2, raw=True)
            after = project_snapshot(state)
            self.assertEqual(send("POST", events, body, actor=2, raw=True), receipt)
            self.assertEqual(project_snapshot(state), after)
            view = send("GET", TASK + "/workflow", actor=2)
            self.assertEqual(view["workflow"]["state"], BUILD + "enrollment")
            self.assertEqual(view["receipts"], [json.loads(receipt)])
            self.assertEqual(send("GET", PROJECT + "/tasks/ready"), [])

    def approve_followup(self, send):
        for identifier, recipient, actions in (
            ("proposer", PROPOSER, ["read", "suggest", "approve"]),
            ("reviewer", REVIEWER, ["read", "approve", "write"]),
        ):
            send("POST", PROJECT + "/grants", {
                "id": identifier, "parent_id": "root-task", "recipient": recipient,
                "branch": BRANCH, "actions": actions, "delegable": False,
            }, expected=201)
        send("POST", PROJECT + "/phases/authority", {"grant": "reviewer"}, expected=201)
        parent = send("GET", PROJECT + "/nodes/lifecycle")
        proposal = send("POST", PROJECT + "/proposals", {
            "kind": "follow_up", "parent_id": "lifecycle",
            "expected_version": parent["version"], "id": TASK_ID, "title": "Successor follow-up",
        }, actor=4, expected=201)
        decision = f"{PROJECT}/proposals/{proposal['id']}/approve"
        send("POST", decision, {}, actor=4, expected=403)
        approved = send("POST", decision, {}, actor=2)
        self.assertEqual(approved["outcome"], "approved")
        self.assertEqual(approved["resulting_revisions"], [{"id": TASK_ID, "version": 1}])
        self.assertEqual(send("POST", decision, {}, actor=2), approved)
        return approved

    def check_storage(self, state, preview, bound):
        path = project_db(state)
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as db:
            schema = schema_version(db)
            self.assertEqual(schema, latest_schema_version())
            for table in (
                "workflow_packages", "workflow_package_admissions",
                "workflow_lifecycle_staged_admissions", "workflow_activations",
                "task_workflow_pins", "workflow_working_profiles", "workflow_working_role_leases",
                "workflow_transition_receipts", "workflow_working_role_events",
            ):
                self.assertEqual(db.execute(
                    f"SELECT digest FROM {table} WHERE digest IN (?, ?)", (DIGEST, RELABELED)
                ).fetchall(), [], table)
            self.assertEqual(db.execute(
                "SELECT workflow_digest FROM workflow_handoff_notifications WHERE workflow_digest IN (?, ?)",
                (DIGEST, RELABELED),
            ).fetchall(), [])
            self.assertEqual(db.execute(
                "SELECT digest FROM task_workflow_pins WHERE task_id = ?", (TASK_ID,),
            ).fetchall(), [(SUGGESTION,)] if preview else [])
            self.assertEqual(db.execute(
                "SELECT digest FROM workflow_lifecycle_staged_admissions WHERE digest = ?", (OLD_DIGEST,),
            ).fetchall(), [(OLD_DIGEST,)] if preview and bound else [])
            self.assertEqual(db.execute(
                "SELECT task_id FROM workflow_working_role_leases WHERE task_id = ?", (TASK_ID,),
            ).fetchall(), [])
            return schema


if __name__ == "__main__":
    if "--expect-success" in sys.argv:
        sys.argv.remove("--expect-success")
        EXPECT_SUCCESS = True
        sys.argv.append("StagedSuggestionIntake.test_preview_bound")
    unittest.main()
