"""Check that refusal of a lifecycle package preserves existing managed work."""

from collections import Counter
from contextlib import closing
from hashlib import sha256
import importlib.util
import os
from pathlib import Path
import select
import sqlite3
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from run import ROOT, native, worker

sys.path.insert(0, str(ROOT / "crates/native/scripts"))
from workflow_preview_gate import BRANCH, BUILD, PROJECT, REVIEWER, TASK, TREE, WORKFLOW, signed
from signing import OPERATOR, build_signer


PACKAGES = {
    "predetermined-tree": (
        "cc161ab704e1432894db3de8bdbc7f106c81709540fcbc82523681487313ce13",
        "0f19db30b88a900fd8de808a762e6ef271a6287b996d0d54d338b3b14fd00db7",
    ),
    "suggestion-pool": (
        "7be7a1e562b7ff7bf5b86defe14da2f40a8dbf723a2f57d94f2e4d93915a33f4",
        "040d8076639e248fc37fd98c52edc7819a27a3bcb9731e6b9387ee15dd6ac992",
    ),
}


watch_spec = importlib.util.spec_from_file_location(
    "local_worker_watch", ROOT / "crates/worker/tests/local.py")
watch = importlib.util.module_from_spec(watch_spec)
watch_spec.loader.exec_module(watch)


def project_snapshot(state):
    snapshots = []
    for path in Path(state).rglob("*.sqlite*"):
        if path.suffix not in (".sqlite", ".sqlite3"):
            continue
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as db:
            db.execute("BEGIN")
            tables = {
                name for (name,) in db.execute("SELECT name FROM sqlite_schema WHERE type = 'table'")
                if not name.startswith(("sqlite_", "_cf_"))
            }
            if "workflow_transition_receipts" not in tables:
                continue
            # Signed requests can consume an authentication event. Compare the
            # project writes, including receipts and the watch dirty queues.
            tables.discard("consumed_events")
            snapshots.append({
                name: Counter(db.execute('SELECT * FROM "' + name.replace('"', '""') + '"'))
                for name in tables
            })
    snapshot, = snapshots
    return snapshot


class LifecycleAdmissionRollback(unittest.TestCase):
    def test_refusal_preserves_existing_pin(self):
        with TemporaryDirectory(prefix="workflow-admission-settings-") as settings:
            environment = {
                name: value for name, value in os.environ.items() if not name.startswith("TIXOLOGY_")
            }
            environment.update(
                XDG_CONFIG_HOME=settings, XDG_STATE_HOME=settings,
                CLOUDFLARE_CF_FETCH_ENABLED="false",
                CLOUDFLARE_DEV_REGISTRY_PATH=str(Path(settings) / "registry"),
            )
            with patch.dict(os.environ, environment, clear=True):
                signer = build_signer()
                results = {}
                for host in (native, worker):
                    name = host.__name__
                    with self.subTest(host=name), TemporaryDirectory(prefix=f"workflow-{name}-") as state:
                        results[name] = self.exercise(host, state, signer)
                if len(results) == 2:
                    self.assertEqual(results["native"], results["worker"])

    def exercise(self, host, state, signer):
        with host(state, workflow_role_preview=True) as origin:
            def send(*args, **kwargs):
                return signed(origin, signer, *args, **kwargs)

            send("POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, expected=201)
            send("POST", PROJECT + "/phases", {"id": "release", "path": BRANCH}, expected=201)
            send("POST", PROJECT + "/phases/release/accept", {"tasks": []})
            send("POST", PROJECT + "/grants", {
                "id": "phase-reviewer", "parent_id": "root-task", "recipient": REVIEWER,
                "branch": BRANCH, "actions": ["read", "approve"], "delegable": False,
            }, expected=201)
            send("POST", PROJECT + "/phases/authority", {"grant": "phase-reviewer"}, expected=201)
            send("POST", PROJECT + "/nodes", {
                "id": "archived-preview-pin", "path": BRANCH + "archived-preview-pin/",
                "title": "Existing managed work",
            }, expected=201)
            send("POST", TASK + "/accept", {"workflow_digest": TREE})
            receipt = send("POST", WORKFLOW + "/events", {
                "idempotency_key": "existing-phase-approval", "workflow_digest": TREE,
                "expected_state": BUILD + "phase-dependency-review",
                "expected_revision": send("GET", WORKFLOW)["work_revision"],
                "transition": BUILD + "accept-phase-transition",
            }, actor=2)
            ordinary = PROJECT + "/tasks/ordinary"
            send("POST", PROJECT + "/nodes", {
                "id": "ordinary", "path": BRANCH + "ordinary/", "title": "Ready queue control",
            }, expected=201)
            send("POST", ordinary + "/accept", {})

            def readback():
                return {
                    "activations": send("GET", PROJECT + "/workflow/activations"),
                    "workflow": send("GET", WORKFLOW),
                    "task": send("GET", TASK + "/status"),
                    "ready": [row["id"] for row in send("GET", PROJECT + "/tasks/ready")],
                }

            before = readback()
            self.assertEqual(before["workflow"]["workflow"]["digest"], TREE)
            self.assertEqual(before["workflow"]["receipts"], [receipt])
            self.assertEqual(before["ready"], ["ordinary"])
            watch_route = PROJECT + "/watch?branch=" + BRANCH
            with watch.watch_socket(urlsplit(origin).port, watch_route, signer) as (socket, stream):
                durable = project_snapshot(state)
                errors = {}
                for family, (digest, source_hash) in PACKAGES.items():
                    source = ROOT / "crates/workflow/packages" / f"{family}-lifecycle-preview.ttl"
                    turtle = source.read_bytes()
                    self.assertEqual(sha256(turtle).hexdigest(), source_hash)
                    errors[family] = send("POST", PROJECT + "/workflow/packages", {
                        "turtle": turtle.decode("utf-8"), "digest": digest,
                    }, expected=400)
                    self.assertEqual(errors[family], {
                        "error": "workflow package requires a reserved +project. version",
                    })
                    self.assertEqual(readback(), before, family)
                    self.assertFalse(select.select([socket], [], [], 0.25)[0], family)
                    observed = project_snapshot(state)
                    self.assertEqual(observed.keys(), durable.keys(), family)
                    for table in durable:
                        self.assertEqual(observed[table], durable[table], f"{family}: {table}")

                send("POST", ordinary + "/claim", {"lease_seconds": 30})
                watch.check_watch_frame(stream, "ordinary", BRANCH + "ordinary/", "claimed")

            return {
                "errors": errors, "ready": before["ready"],
                "state": before["workflow"]["workflow"]["state"],
                "revision": before["workflow"]["work_revision"],
                "digest": before["workflow"]["workflow"]["digest"],
            }
