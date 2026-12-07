import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


HOOK = Path(__file__).resolve().parents[1] / "integrations/agent-turn/scripts/turn-update.py"
SHA = "a" * 40
GENERATION = "b" * 64


class ReviewReadyTests(unittest.TestCase):
    def test_replay_after_restart_and_wrong_generation(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            binding = root / "binding.json"
            binding.write_text(json.dumps({
                "project": "fixture", "ticket": "job", "claim": "claim",
                "generation": GENERATION,
            }))
            context = root / "context.json"
            context.write_text(json.dumps({"task": {"id": "job"}, "revision": 3}))
            cli = root / "tix"
            cli.write_text(f"#!{sys.executable}\n" + """
import json
import os
from pathlib import Path
import sys

command = sys.argv[1]
if command == "pubkey":
    print(os.environ.get("FIXTURE_SIGNER", "worker"))
elif command == "status":
    print(json.dumps({"id": "job", "status": "claimed", "claimant": "worker",
                      "generation": os.environ["FIXTURE_GENERATION"]}))
elif command == "request":
    assert sys.argv[2] == "GET"
    if sys.argv[3] == "/tasks/job/intake":
        print(json.dumps({"project": "fixture", "ticket": "job", "claim_id": "claim",
                          "revision": int(os.environ.get("FIXTURE_REVISION", "3"))}))
    else:
        update = json.loads(Path(os.environ["FIXTURE_RECORD"]).read_text())
        turn = update["turn_id"]
        assert sys.argv[3] == f"/tasks/job/review-readiness/{turn}"
        print(json.dumps({"task_id": "job", "claim_id": os.environ.get("FIXTURE_CLAIM", "claim"),
                          "generation": update["generation"], "revision": update["revision"],
                          "turn_id": turn, "owner": "worker", "current": True,
                          "artifact_head": update["review_ready"]["artifact_head"],
                          "disposition": {"decision": "changes_requested",
                                          "reviewer": "reviewer", "evidence": "Run the gate fixture."}}))
elif command == "turn-update":
    update = json.load(sys.stdin)
    record = Path(os.environ["FIXTURE_RECORD"])
    if record.exists():
        assert json.loads(record.read_text()) == update
    record.write_text(json.dumps(update))
    if os.environ.get("FIXTURE_DROP_RECEIPT") and not record.with_suffix(".lost").exists():
        record.with_suffix(".lost").touch()
        sys.exit(3)
    print(json.dumps({"task_id": update["ticket"], "claim_id": update["claim"],
                      "turn_id": update["turn_id"], "state": update["state"]}))
else:
    sys.exit(2)
""")
            cli.chmod(0o700)
            record = root / "record.json"
            env = {key: value for key, value in os.environ.items()
                   if not key.startswith("TIXOLOGY_")}
            env.update(TIXOLOGY_TURN_BINDING=str(binding), TIXOLOGY_CLAIM_CONTEXT=str(context),
                       TIXOLOGY_TURN_BINARY=str(cli), TIXOLOGY_PROFILE="worker",
                       FIXTURE_GENERATION=GENERATION, FIXTURE_RECORD=str(record))
            command = [sys.executable, str(HOOK), "review-ready", SHA, "Verified fixture."]
            lost = subprocess.run(command, env={**env, "FIXTURE_DROP_RECEIPT": "1"},
                                  capture_output=True, text=True)
            self.assertNotEqual(lost.returncode, 0)
            self.assertTrue(record.exists())
            first = subprocess.run(command, env=env, capture_output=True, text=True)
            self.assertEqual(first.returncode, 0, first.stderr)
            second = subprocess.run(command, env=env, capture_output=True, text=True, check=True)
            self.assertEqual(first.stdout, second.stdout)
            update = json.loads(record.read_text())
            self.assertEqual(update["state"], "in_progress")
            self.assertEqual(update["revision"], 3)
            self.assertEqual(update["review_ready"], {"artifact_head": SHA, "generation": GENERATION})
            self.assertIn(SHA, update["comment"])
            self.assertIn(GENERATION, update["comment"])
            status = [sys.executable, str(HOOK), "review-status", update["turn_id"]]
            readback = subprocess.run(status, env=env, capture_output=True, text=True)
            self.assertEqual(readback.returncode, 0, readback.stderr)
            self.assertEqual(json.loads(readback.stdout)["disposition"]["evidence"], "Run the gate fixture.")
            wrong_claim = subprocess.run(status, env={**env, "FIXTURE_CLAIM": "other"},
                                         capture_output=True, text=True)
            self.assertNotEqual(wrong_claim.returncode, 0)
            record.unlink()
            env["FIXTURE_GENERATION"] = "c" * 64
            stale = subprocess.run(command, env=env, capture_output=True, text=True)
            self.assertNotEqual(stale.returncode, 0)
            self.assertFalse(record.exists())
            env["FIXTURE_GENERATION"] = GENERATION
            for key, value in (("FIXTURE_SIGNER", "other-worker"), ("FIXTURE_REVISION", "4")):
                with self.subTest(key=key):
                    denied = subprocess.run(command, env={**env, key: value},
                                            capture_output=True, text=True)
                    self.assertNotEqual(denied.returncode, 0)
                    self.assertFalse(record.exists())
