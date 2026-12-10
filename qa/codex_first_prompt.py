"""Capture the real installed Codex CLI's first request against a local provider."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "integrations/agent-turn/scripts"))
from codex_preflight import SigningPreflightBlocked, require_bound_claim_read, worker_command
from intake import CONTEXT, launch_environment, prepare_command, save_payload, start_content, startup_marker, worker_content


class CodexFirstPrompt(unittest.TestCase):
    @unittest.skipUnless(shutil.which("codex"), "requires the installed Codex CLI")
    def test_worker_assignment_is_model_visible_and_large_ontology_stays_retrievable(self):
        codex = shutil.which("codex")
        captured = []

        class Capture(BaseHTTPRequestHandler):
            def do_POST(self):
                captured.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                # The first request suffices. No model credentials or completion are needed.
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":{"message":"first request captured","type":"invalid_request_error"}}')

            def log_message(self, *args):
                pass

        with tempfile.TemporaryDirectory(prefix="tix-codex-first-turn-") as directory, \
                ThreadingHTTPServer(("127.0.0.1", 0), Capture) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(server.shutdown)
            home = Path(directory)
            workspace = home / "workspace"
            workspace.mkdir()
            binding = home / "binding.json"
            binding.write_text(json.dumps({"project": "fixture", "ticket": "probe", "claim": "a" * 64}))
            binding.chmod(0o600)
            context = home / "context.json"
            save_payload(context, {
                "task": {"id": "probe", "title": "TASK-FIRST-MARKER-8ee712",
                         "document": {"description": "INSTRUCTIONS-FIRST-MARKER-5ae083"}},
                "revision": 4,
                "handoff_protocol": "detached-review-v1",
                "context": {"revision": 4, "rules": ["RULE-FIRST-MARKER-25f4b2"]},
                "intake": {"revision": 4, "specifications": [], "decisions": [],
                           "detached_review_feedback": {
                               "artifact_head": "b" * 40,
                               "builder_feedback": "SCOPED-FEEDBACK-MARKER",
                           },
                           "project_ontologies": [
                               {"destination": "/spec/repository/", "source": "aaa-evidence", "version": 1,
                                "turtle": "# Earlier evidence is not the canonical repository specification"},
                               {"destination": "/spec/repository/", "source": "specification", "version": 4,
                                "turtle": "# ONTOLOGY-FIRST-MARKER-f9217e\n" + "# " + "x" * 150_000 +
                                          "\n# ONTOLOGY-TAIL-MARKER-3c65aa"},
                               {"destination": "/spec/repository/", "source": "staged-evidence", "version": 3,
                                "delivery": {"protocol": "rdf-stage-v1", "route": "/imports/rdf-stage/read",
                                             "parts": 4, "bytes": 150000}},
                           ]},
            })
            env = {"PATH": os.environ["PATH"], "HOME": directory, "CODEX_HOME": directory,
                   "TIXOLOGY_TURN_BINDING": str(binding), CONTEXT: str(context)}
            for args in (("plugin", "marketplace", "add", str(ROOT)), ("plugin", "add", "agent-turn@tixology")):
                subprocess.run([codex, *args], cwd=workspace, env=env, check=True,
                               capture_output=True, timeout=30)
            with (home / "config.toml").open("a") as config:
                config.write(f'\n[model_providers.fixture]\nname="fixture"\n'
                             f'base_url="http://127.0.0.1:{server.server_port}"\nwire_api="responses"\n')
            host = [codex, "exec", "--skip-git-repo-check",
                    "--ephemeral", "--json", "--sandbox", "read-only", "-c", 'model_provider="fixture"',
                    "-c", 'model="gpt-5.4"']
            host = worker_command(host)
            host.insert(2, "--dangerously-bypass-hook-trust")
            env = launch_environment(host, binding, managed=True, bootstrap=True, env=env)
            command = prepare_command(host, env)
            result = subprocess.run(command, cwd=workspace, env=env, stdin=subprocess.DEVNULL,
                                    capture_output=True, text=True, timeout=40)
            self.assertEqual(len(captured), 1, result.stderr)
            self.assertTrue(startup_marker(context).is_file())
            messages = captured[0]["input"]
            developer_text = [
                content["text"] for message in messages if message.get("role") == "developer"
                for content in message.get("content", []) if "Current repository specification:" in content.get("text", "")
            ]
            self.assertEqual(len(developer_text), 1)
            intake = developer_text[0]
            self.assertLessEqual(len(intake.encode()), 2 * 1024, "the full ontology crowded the assignment")
            self.assertIn("Current project: fixture", intake)
            self.assertNotIn("tix read probe", intake)
            for marker in ("TASK-FIRST-MARKER-8ee712", "INSTRUCTIONS-FIRST-MARKER-5ae083",
                           "RULE-FIRST-MARKER-25f4b2", "ONTOLOGY-FIRST-MARKER-f9217e",
                           "ONTOLOGY-TAIL-MARKER-3c65aa"):
                self.assertNotIn(marker, intake)
                self.assertIn(marker, context.read_text())
                self.assertFalse(any(marker in argument for argument in command))
            self.assertIn('select(.source == "specification") | .turtle', intake)
            self.assertNotIn("aaa-evidence", intake)
            self.assertIn('read-ontology.py" --destination /spec/repository/ -- staged-evidence', intake)
            self.assertIn("prepare-review-handoff FULL_GIT_SHA", intake)
            self.assertIn("jq '.intake.detached_review_feedback'", intake)
            self.assertNotIn("SCOPED-FEEDBACK-MARKER", intake)
            self.assertIn("prepare-hold-handoff NEXT_OWNER", intake)
            snapshot = json.loads(context.read_text())
            canonical = next(s for s in snapshot["intake"]["project_ontologies"]
                             if s["destination"] == "/spec/repository/" and s["source"] == "specification")
            self.assertIn("ONTOLOGY-FIRST-MARKER-f9217e", canonical["turtle"])
            self.assertIn("TIXOLOGY_CLAIM_CONTEXT", intake)
            self.assertIn("Phase: no verified phase ID", intake)
            self.assertIn("Related ADR: no verified decision link", intake)
            user_messages = [item["text"] for m in messages if m.get("role") == "user"
                             for item in m.get("content", []) if "text" in item]
            self.assertEqual(user_messages[-1], "tix claim-next --wait")


    def test_worker_uses_negotiated_linked_intake_without_requesting_an_export(self):
        from worker_loop import claimed_context

        with tempfile.TemporaryDirectory() as directory:
            context = Path(directory) / "context.json"
            binding = {"ticket": "probe", "project": "fixture", "claim": "current",
                       "generation": "generation"}
            claim = {
                "task": {"id": "probe"}, "claim_id": "current", "generation": "generation",
                "revision": 2, "context_route": "/tasks/probe/context/linked",
                "intake_route": "/tasks/probe/intake/linked",
                "context": {"project": "fixture", "revision": 2, "next_cursor": None,
                            "rules": [{"id": "pinned"}],
                            "specifications": [{"id": "pinned-spec"}],
                            "decisions": [{"id": "pinned-decision"}],
                            "secrets": [{"label": "INTERNAL-CATALOG"}],
                            "detached_review_feedback": {"status": "recorded", "builder_feedback": "Retest"}},
                "intake": {"format": "rdf-neighborhood-v1", "project": "fixture",
                           "ticket": "probe", "claim_id": "current", "generation": "generation",
                           "revision": 2, "selection": {"root": "urn:fixture:root"},
                           "neighborhood": {"entities": [], "cursor": "opaque"}},
            }
            pinned, intake = claimed_context("/missing-cli", claim, binding, {})
            self.assertNotIn("secrets", pinned)
            self.assertEqual(pinned["specifications"], [{"id": "pinned-spec"}])
            self.assertEqual(pinned["decisions"], [{"id": "pinned-decision"}])
            save_payload(context, {"task": claim["task"], "revision": 2,
                                   "context": pinned, "intake": intake})
            text = worker_content(context, binding)
            self.assertIn(".intake.neighborhood.entities", text)
            self.assertIn("request POST /tasks/probe/intake/linked --json -", text)
            self.assertIn("Pinned assignment and rules", text)
            self.assertIn("jq '.context.detached_review_feedback'", text)
            self.assertIn(".context.specifications", text)
            self.assertIn(".context.decisions", text)
            self.assertIn("tix neighborhood IRI", text)
            self.assertNotIn(".project_ontologies[]", text)
            claim["intake"]["claim_id"] = "different"
            with self.assertRaisesRegex(ValueError, "linked intake"):
                claimed_context("/missing-cli", claim, binding, {})

    def test_large_linked_page_keeps_the_work_assignment_launchable(self):
        with tempfile.TemporaryDirectory() as directory:
            context = Path(directory) / "context.json"
            save_payload(context, {
                "task": {"id": "probe"}, "revision": 2,
                "context": {"rules": [{"id": "pinned-rule"}]},
                "intake": {"format": "rdf-neighborhood-v1", "selection": {"root": "urn:fixture:root"},
                           "neighborhood": {"entities": [{"description": "x" * 200_000}],
                                            "cursor": "original-cursor"}},
            })
            payload = json.loads(context.read_text())
            self.assertEqual(payload["context"]["rules"], [{"id": "pinned-rule"}])
            self.assertEqual(payload["intake"]["selection"]["root"], "urn:fixture:root")
            self.assertNotIn("neighborhood", payload["intake"])
            text = worker_content(context, {"ticket": "probe", "project": "fixture"})
            self.assertIn(".intake.selection | .page_size = 1", text)
            self.assertIn(".intake.selection | .page_size = 1", start_content(context))
            self.assertNotIn("original-cursor", text)

    def test_worker_without_repo_or_decision_grant_does_not_offer_empty_selectors(self):
        with tempfile.TemporaryDirectory() as directory:
            context = Path(directory) / "context.json"
            save_payload(context, {
                "task": {"id": "probe", "title": "Fixture", "phase_id": "phase-1"},
                "revision": 1,
                "context": {"rules": []},
                "intake": {"project_ontologies": [], "specifications": [], "decisions": []},
            })
            text = worker_content(context, {"ticket": "probe", "project": "fix\x1bture"})
            self.assertIn("Current project: fixture", text)
            self.assertIn("Linked phase: phase-1", text)
            self.assertIn("no authorized repository source", text)
            self.assertIn("no verified decision link", text)
            self.assertNotIn(".project_ontologies[]", text)
            self.assertEqual(context.stat().st_mode & 0o777, 0o600)


    def test_worker_includes_negotiated_handoff_and_staged_repository_reader(self):
        with tempfile.TemporaryDirectory() as directory:
            context = Path(directory) / "context.json"
            save_payload(context, {
                "task": {"id": "probe"},
                "revision": 1,
                "context": {"rules": []},
                "intake": {"decisions": [], "project_ontologies": [{
                    "destination": "/spec/repository/", "source": "specification", "version": 3,
                    "delivery": {"protocol": "rdf-stage-v1", "route": "/imports/rdf-stage/read",
                                 "parts": 4, "bytes": 150000},
                }]},
                "handoff_protocol": "detached-review-v1",
            })
            text = worker_content(context, {"ticket": "probe", "project": "fixture"})
            self.assertIn("Current repository specification:", text)
            self.assertIn('read-ontology.py" --destination /spec/repository/ -- specification', text)
            self.assertIn("prepare-review-handoff", text)
            self.assertIn("prepare-hold-handoff", text)
            self.assertNotIn("no authorized repository source", text)

    def test_generic_bootstrap_requires_a_cli_that_reads_existing_binding(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "tix"
            binary.write_text("#!/bin/sh\nexit 2\n")
            binary.chmod(0o700)
            with self.assertRaisesRegex(SigningPreflightBlocked, "read-only bound claim-next"):
                require_bound_claim_read(binary)
            binary.write_text("#!/bin/sh\n" + """test "$*" = 'claim-next --capabilities' || exit 2
printf '%s\n' '{"protocols":["bound-claim-next-v1"]}'
""")
            require_bound_claim_read(binary)
            explicit = ["codex", "exec", "--json", "custom prompt"]
            self.assertEqual(worker_command(explicit), explicit)


if __name__ == "__main__":
    unittest.main()
