"""Check lifecycle package refusal on both default service hosts."""

from hashlib import sha256
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from test_lifecycle_admission_rollback import (
    BRANCH, OPERATOR, PACKAGES, PROJECT, ROOT, build_signer, native,
    project_snapshot, signed, worker,
)


class LifecycleDefaultAdmission(unittest.TestCase):
    def test_refusal_preserves_ordinary_work(self):
        with TemporaryDirectory(prefix="workflow-default-settings-") as settings:
            environment = {
                name: value for name, value in os.environ.items()
                if not name.startswith("TIXOLOGY_")
            }
            environment.update(
                XDG_CONFIG_HOME=settings,
                XDG_STATE_HOME=settings,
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
        with host(state, workflow_role_preview=False) as origin:
            def send(*args, **kwargs):
                return signed(origin, signer, *args, **kwargs)

            ordinary = PROJECT + "/tasks/ordinary"
            candidate = PROJECT + "/tasks/candidate"
            activations = PROJECT + "/workflow/activations"
            send("POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, expected=201)
            send("POST", PROJECT + "/phases", {"id": "release", "path": BRANCH}, expected=201)
            send("POST", PROJECT + "/phases/release/accept", {"tasks": []})
            for task in ("ordinary", "candidate"):
                send("POST", PROJECT + "/nodes", {
                    "id": task, "path": BRANCH + task + "/", "title": task,
                }, expected=201)
            send("POST", ordinary + "/accept", {})

            def readback():
                return {
                    "activations": send("GET", activations),
                    "ordinary": send("GET", ordinary + "/status"),
                    "candidate": send("GET", candidate + "/status"),
                    "ordinary_workflow": send("GET", ordinary + "/workflow"),
                    "candidate_workflow": send("GET", candidate + "/workflow"),
                    "ready": send("GET", PROJECT + "/tasks/ready"),
                }

            before = readback()
            self.assertEqual(before["activations"], [])
            self.assertIsNone(before["ordinary_workflow"]["workflow"])
            self.assertIsNone(before["candidate_workflow"]["workflow"])
            self.assertEqual([row["id"] for row in before["ready"]], ["ordinary"])
            durable = project_snapshot(state)
            refusals = {}
            for family, (digest, source_hash) in PACKAGES.items():
                source = ROOT / "crates/workflow/packages" / f"{family}-lifecycle-preview.ttl"
                turtle = source.read_bytes()
                self.assertEqual(sha256(turtle).hexdigest(), source_hash)
                operations = (
                    ("admit", PROJECT + "/workflow/packages", {
                        "turtle": turtle.decode("utf-8"), "digest": digest,
                    }, "invalid workflow package"),
                    ("activate", activations, {
                        "workflow": f"https://tixology.dev/workflows/{family}-lifecycle-preview",
                        "digest": digest, "expected_generation": 0,
                        "idempotency_key": f"activate-{family}",
                    }, "unknown workflow package digest"),
                    ("accept", candidate + "/accept", {
                        "workflow_digest": digest,
                    }, "unknown workflow package digest"),
                )
                for action, route, body, message in operations:
                    reply = send("POST", route, body, expected=400)
                    label = f"{family}: {action}"
                    self.assertEqual(reply, {"error": message}, label)
                    self.assertEqual(readback(), before, label)
                    observed = project_snapshot(state)
                    self.assertEqual(observed.keys(), durable.keys(), label)
                    for table in durable:
                        self.assertEqual(observed[table], durable[table], f"{label}: {table}")
                    refusals[family, action] = reply
            claim = send("POST", ordinary + "/claim", {"lease_seconds": 30})
            self.assertTrue(claim)
            self.assertEqual([row["id"] for row in send("GET", PROJECT + "/tasks/ready")], [])
            return refusals
