"""Check signed refusal of the unqualified approval-enabled fixture."""

from contextlib import closing
from hashlib import sha256
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import patch

from rdf_revision_index import latest_schema_version, project_db, schema_version
import run
from test_lifecycle_admission_rollback import project_snapshot
from test_lifecycle_staged_admission import (
    ACTIVATIONS, BINDING_ENV, BRANCH, CANDIDATE, OPERATOR, PACKAGES_ROUTE, PROJECT,
    ROOT, TASK, TREE, WORKFLOW_IRI, build_signer, qualification_at_head,
    qualification_worker_config, signed,
)

VERSION = "0.5.0-approval-enabled-preview"
SOURCE = ROOT / (
    "crates/workflow/tests/fixtures/predetermined-tree-lifecycle-approval-enabled-preview.ttl"
)
SOURCE_SHA256 = "910f2445b6820f901fda880c4461a2eab65b5b1dc40c8e451bff141cd8230207"
DIGEST = "03353a92c47e6507251edd4fc3a47919b7951cf00cab5382a1df188a998e077b"
RELABELED_DIGEST = "e6fa4810c7e3008dc84be5bb83e72facd004d8e619354bc5b31b62e6e49743ab"
UNKNOWN_DIGEST = "unknown workflow package digest"


class LifecycleApprovalEnabledRefusal(unittest.TestCase):
    def test_preview_bound_build(self):
        self.run_hosts(preview=True, bound=True)

    def test_preview_unbound_build(self):
        self.run_hosts(preview=True, bound=False)

    def test_default_build(self):
        self.run_hosts(preview=False, bound=False)

    def run_hosts(self, *, preview, bound):
        source = SOURCE.read_bytes()
        self.assertEqual(sha256(source).hexdigest(), SOURCE_SHA256)
        qualification = qualification_at_head()
        with TemporaryDirectory(prefix="approval-enabled-refusal-") as scratch:
            scratch = Path(scratch)
            environment = {
                name: value for name, value in os.environ.items()
                if not name.startswith("TIXOLOGY_")
            }
            environment.update(
                XDG_CONFIG_HOME=str(scratch),
                XDG_STATE_HOME=str(scratch),
                CLOUDFLARE_CF_FETCH_ENABLED="false",
                CLOUDFLARE_DEV_REGISTRY_PATH=str(scratch / "registry"),
            )
            if bound:
                environment.update({
                    variable: qualification[field] for field, variable in BINDING_ENV.items()
                })
            with patch.dict(os.environ, environment, clear=True):
                signer = build_signer()
                for host in ("native", "worker"):
                    with self.subTest(host=host), TemporaryDirectory(dir=scratch) as state:
                        run_started = monotonic()
                        if host == "native":
                            opened = run.native(state, workflow_role_preview=preview)
                        else:
                            config = qualification_worker_config(
                                ROOT, preview, scratch, {}, environment, {},
                            )
                            opened = run.worker(state, config=config)
                        with opened as origin:
                            results, elapsed = self.exercise(
                                origin, signer, state, source.decode(), qualification, preview,
                            )
                        schema = self.check_storage(state, preview)
                        print(
                            f"{host} preview={preview} build_binding={bound} "
                            f"signed={results} schema={schema} "
                            f"host_wall_seconds={monotonic() - run_started:.3f} "
                            f"request_and_readback_seconds={elapsed:.3f}",
                            flush=True,
                        )

    def exercise(self, origin, signer, state, turtle, qualification, preview):
        def send(*args, **kwargs):
            return signed(origin, signer, *args, **kwargs)

        send("POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, expected=201)
        send("POST", PROJECT + "/phases", {"id": "release", "path": BRANCH}, expected=201)
        send("POST", PROJECT + "/phases/release/accept", {"tasks": []})
        send("POST", ACTIVATIONS, {
            "workflow": WORKFLOW_IRI + "predetermined-tree", "digest": TREE,
            "expected_generation": 0, "idempotency_key": "existing-activation",
        })
        send("POST", PROJECT + "/nodes", {
            "id": "lifecycle-candidate", "path": BRANCH + "lifecycle-candidate/",
            "title": "Approval enabled qualification candidate",
        }, expected=201)
        if preview:
            send("POST", PROJECT + "/nodes", {
                "id": "archived-preview-pin", "path": BRANCH + "archived-preview-pin/",
                "title": "Existing managed work",
            }, expected=201)
            send("POST", TASK + "/accept", {"workflow_digest": TREE})

        def read_state():
            return (
                send("GET", ACTIVATIONS),
                send("GET", CANDIDATE + "/status"),
                send("GET", CANDIDATE + "/workflow"),
                send("GET", TASK + "/workflow") if preview else None,
            )

        before = read_state()
        self.assertIsNone(before[2]["workflow"])
        durable = project_snapshot(state)
        started = monotonic()
        statuses = {}
        body = {"digest": DIGEST, "turtle": turtle}

        def refuse(label, route, request, error):
            with self.subTest(request=label):
                reply = send("POST", route, request, expected=400)
                if error is None:
                    self.assertIn("unknown field `staged_qualification`", reply["error"])
                else:
                    self.assertEqual(reply, {"error": error})
                self.assertEqual(read_state(), before)
                self.assertEqual(project_snapshot(state), durable)
                statuses[label] = 400

        refuse(
            "staged-admission", PACKAGES_ROUTE, {**body, "staged_qualification": qualification},
            "unrecognized staged lifecycle package source" if preview else None,
        )
        send("GET", f"{PACKAGES_ROUTE}/{DIGEST}/staged-admission", expected=404)
        statuses["staged-receipt"] = 404
        refuse(
            "plain-admission", PACKAGES_ROUTE, body,
            ("workflow package requires a reserved +project. version"
             if preview else "invalid workflow package"),
        )
        if preview:
            refuse("relabeled-admission", PACKAGES_ROUTE, {
                "digest": RELABELED_DIGEST,
                "turtle": turtle.replace(VERSION, VERSION + "+project.p"),
            }, "workflow package contract is not approved")
            refuse("activation", ACTIVATIONS, {
                "workflow": WORKFLOW_IRI + "predetermined-tree-lifecycle-preview",
                "digest": DIGEST, "expected_generation": 0, "idempotency_key": "unqualified-activation",
            }, UNKNOWN_DIGEST)
        refuse("accept", CANDIDATE + "/accept", {"workflow_digest": DIGEST}, UNKNOWN_DIGEST)
        refuse("accept-with-issuer", CANDIDATE + "/accept", {
            "workflow_digest": DIGEST, "enrollment_issuer": OPERATOR,
        }, UNKNOWN_DIGEST)
        return statuses, monotonic() - started

    def check_storage(self, state, preview):
        path = project_db(state)
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as db:
            schema = schema_version(db)
            self.assertEqual(schema, latest_schema_version())
            for table in (
                "workflow_packages", "workflow_package_admissions",
                "workflow_lifecycle_staged_admissions", "workflow_activations", "task_workflow_pins",
            ):
                with self.subTest(table=table):
                    self.assertEqual(db.execute(
                        f"SELECT digest FROM {table} WHERE digest IN (?, ?)",
                        (DIGEST, RELABELED_DIGEST),
                    ).fetchall(), [])
            self.assertEqual(db.execute(
                "SELECT accepted_at FROM nodes WHERE id = ?", ("lifecycle-candidate",),
            ).fetchone(), (None,))
            self.assertEqual(db.execute(
                "SELECT digest FROM task_workflow_pins ORDER BY task_id",
            ).fetchall(), [(TREE,)] if preview else [])
            return schema


if __name__ == "__main__":
    unittest.main()
