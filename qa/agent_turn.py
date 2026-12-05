"""Adapter regression tests with a controlled tix process at the delivery boundary."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

PLUGIN = Path(__file__).resolve().parents[1] / "integrations/agent-turn"
HOOK = PLUGIN / "scripts/turn-update.py"


class AgentTurn(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name).resolve()
        self.binding = self.directory / "binding.json"
        self.binding.write_text(json.dumps({"project": "p", "ticket": "t", "claim": "c"}))
        self.lifecycle_log = self.directory / "lifecycle.jsonl"
        self.binary_log = self.directory / "deliveries.jsonl"
        binary = self.directory / "tix"
        binary.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys, time\n"
            "if sys.argv[1:3] == ['credentials', 'workspace']:\n"
            "    if not os.environ.get('TEST_WORKSPACE'): sys.exit(2)\n"
            "    wrong_workspace = os.getcwd() == os.environ.get('TEST_OTHER_WORKSPACE')\n"
            "    workspace = json.loads(os.environ['TEST_WORKSPACE'])\n"
            "    if wrong_workspace: workspace.update(profile='different-worktree', public_key='b' * 64)\n"
            "    print(json.dumps(workspace))\n"
            "    sys.exit(0)\n"
            "if sys.argv[1] == 'credentials':\n"
            "    with open(os.environ['TEST_LIFECYCLE_LOG'], 'a') as output:\n"
            "        print(json.dumps(sys.argv[2:]), file=output)\n"
            "    sys.exit(0)\n"
            "from pathlib import Path\n"
            "calls = Path(os.environ['TEST_BINARY_LOG']).with_suffix('.claims')\n"
            "if sys.argv[1] == 'claim-next':\n"
            "    assert '--wait' in sys.argv\n"
            "    path = Path(sys.argv[sys.argv.index('--turn-binding') + 1])\n"
            "    with calls.open('a') as log: print(path, file=log)\n"
            "    ticket = 'ticket-' + str(len(calls.read_text().splitlines()))\n"
            "    path.write_text(json.dumps(dict(project='p', ticket=ticket, claim=ticket)))\n"
            "    print(json.dumps(dict(task=dict(id=ticket))))\n"
            "    sys.exit(0)\n"
            "if sys.argv[1] == 'comments':\n"
            "    after = int(sys.argv[sys.argv.index('--after') + 1])\n"
            "    rows = [] if after >= 5 else [dict(sequence=5,kind='comment',comment='UNTRUSTED')]\n"
            "    print(json.dumps(dict(updates=rows,cursor=5,next_cursor=None)))\n"
            "    sys.exit(0)\n"
            "if sys.argv[1] == 'status':\n"
            "    rows = [json.loads(row)[1] for row in Path(os.environ['TEST_BINARY_LOG']).read_text().splitlines()]\n"
            "    done = any(row['ticket'] == sys.argv[2] and row.get('state') == 'completed' for row in rows)\n"
            "    print(json.dumps(dict(status='completed' if done else 'claimed')))\n"
            "    sys.exit(0)\n"
            "assert sys.argv[1:] == ['turn-update', '--stdin']\n"
            "with Path(os.environ['TEST_BINARY_LOG']).open('a') as output:\n"
            "    if os.environ.get('TIXOLOGY_IDENTITY_FILE'):\n"
            "        profile = json.loads(Path(os.environ['TIXOLOGY_IDENTITY_FILE']).read_text())['profile']\n"
            "    else:\n"
            "        profile = os.environ.get('TIXOLOGY_PROFILE') or json.loads(os.environ['TEST_WORKSPACE'])['profile']\n"
            "        if os.getcwd() == os.environ.get('TEST_OTHER_WORKSPACE'): profile = 'different-worktree'\n"
            "    print(json.dumps([profile, json.load(sys.stdin)]), file=output)\n"
            "time.sleep(float(os.environ.get('TEST_DELAY', '0')))\n"
            "sys.exit(int(os.environ.get('TEST_EXIT_STATUS', '0')))\n"
        )
        binary.chmod(0o700)
        self.env = {
            **os.environ,
            "TIXOLOGY_PROFILE": "fixture",
            "TIXOLOGY_TURN_BINDING": str(self.binding),
            "TIXOLOGY_TURN_BINARY": str(binary),
            "TEST_BINARY_LOG": str(self.binary_log),
            "TEST_LIFECYCLE_LOG": str(self.lifecycle_log),
        }
        for option in ("TIXOLOGY_TURN_STATE", "TIXOLOGY_TURN_COMMENT"):
            self.env.pop(option, None)
        self.codex = {
            "hook_event_name": "Stop",
            "turn_id": "codex-turn-1",
            "last_assistant_message": "private response",
        }

    def invoke(self, event=None, mode="stop", **overrides):
        return subprocess.run(
            [sys.executable, str(HOOK), mode],
            input=json.dumps(event or self.codex),
            env={**self.env, **overrides}, cwd=self.directory,
            capture_output=True, text=True,
        )

    def deliveries(self):
        if self.binary_log.exists():
            return [json.loads(line) for line in self.binary_log.read_text().splitlines()]
        return []

    def test_comment_hook_resumes_without_repeating_or_injecting_peer_text(self):
        for host, event, field in (
            ("codex", {"hook_event_name": "PostToolUse"}, "hookSpecificOutput"),
            ("antigravity", {"hookEventName": "PreInvocation"}, "injectSteps"),
        ):
            if host == "antigravity":
                self.binding = self.directory / "other.json"
                self.binding.write_text(json.dumps(dict(project="p", ticket="t", claim="other")))
                self.env["TIXOLOGY_TURN_BINDING"] = str(self.binding)
            result = self.invoke(event, mode="comments")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(field, json.loads(result.stdout))
            self.assertIn("tix comments t --after 0", result.stdout)
            self.assertNotIn("UNTRUSTED", result.stdout)
            again = self.invoke(event, mode="comments")
            self.assertEqual(json.loads(again.stdout), {})

    def test_stop_sends_one_comment_without_assistant_text_or_state(self):
        for _ in range(2):
            result = self.invoke()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), {})
        self.assertEqual(self.deliveries(), [["fixture", {
            "project": "p", "ticket": "t", "claim": "c", "turn_id": "codex:codex-turn-1",
            "comment": "Codex turn finished.",
        }]])

    def test_completion_records_expected_revision(self):
        result = self.invoke(TIXOLOGY_TURN_STATE="completed", TIXOLOGY_TURN_REVISION="12")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.deliveries()[0][1]["revision"], 12)

    def test_claude_distinguishes_two_prompts_in_one_session(self):
        for prompt in ("first", "second"):
            response = self.invoke({"hook_event_name": "Stop", "session_id": "claude-session", "prompt_id": prompt})
            self.assertEqual(response.returncode, 0, response.stderr)
        self.assertEqual([payload["turn_id"] for _, payload in self.deliveries()], [
            "claude:claude-session:first", "claude:claude-session:second",
        ])

    def test_antigravity_ignores_background_stop_and_distinguishes_identical_prompts(self):
        transcript = self.directory / "transcript.jsonl"
        event = {
            "hookEventName": "Stop", "conversationId": "antigravity-session",
            "transcriptPath": str(transcript), "fullyIdle": False,
        }
        self.assertEqual(self.invoke(event).returncode, 0)
        self.assertEqual(self.deliveries(), [])
        event["fullyIdle"] = True
        steps = [
            {"type": "USER_INPUT", "step_index": 0, "created_at": "23:50", "content": "same"},
            {"type": "PLANNER_RESPONSE", "step_index": 1},
            {"type": "USER_INPUT", "step_index": 2, "created_at": "23:51", "content": "same"},
        ]
        for index in (1, 1, 3):
            transcript.write_text("".join(json.dumps(step) + "\n" for step in steps[:index]))
            response = self.invoke(event)
            self.assertEqual(response.returncode, 0, response.stderr)
        deliveries = self.deliveries()
        self.assertEqual(len(deliveries), 2)
        self.assertNotEqual(deliveries[0][1]["turn_id"], deliveries[1][1]["turn_id"])

    def test_network_retry_replays_frozen_payload_and_explicit_state_is_one_use(self):
        attempt = self.invoke(TEST_EXIT_STATUS="3", TIXOLOGY_TURN_STATE="completed", TIXOLOGY_TURN_COMMENT="verified")
        self.assertNotEqual(attempt.returncode, 0)
        self.assertIn("pending", attempt.stderr)
        attempt = self.invoke(mode="retry")
        self.assertEqual(attempt.returncode, 0, attempt.stderr)
        response = self.invoke({**self.codex, "turn_id": "codex-turn-2"}, TIXOLOGY_TURN_STATE="completed")
        self.assertEqual(response.returncode, 0, response.stderr)
        deliveries = self.deliveries()
        self.assertEqual(deliveries[0], deliveries[1])
        self.assertEqual(deliveries[1][1]["state"], "completed")
        self.assertEqual(deliveries[1][1]["comment"], "verified")
        self.assertNotIn("state", deliveries[2][1])

    def test_concurrent_stop_is_durable_while_another_delivery_runs(self):
        with ThreadPoolExecutor(max_workers=1) as executor:
            first = executor.submit(self.invoke, TEST_DELAY="1")
            for _ in range(50):
                if len(self.deliveries()) == 1:
                    break
                time.sleep(0.02)
            self.assertEqual(len(self.deliveries()), 1)
            second = self.invoke({**self.codex, "turn_id": "codex-turn-2"})
            self.assertIn("pending", second.stderr)
            self.assertEqual(first.result().returncode, 0)
        self.assertEqual([payload["turn_id"] for _, payload in self.deliveries()],
                         ["codex:codex-turn-1", "codex:codex-turn-2"])

    def test_launcher_attaches_exact_host_pid_and_collects_after_exit(self):
        launcher = HOOK.with_name("agent-launch.py")
        host_pid = self.directory / "host.pid"
        fake_host = "import os,sys; open(sys.argv[1], 'w').write(str(os.getpid()))"
        result = subprocess.run(
            [sys.executable, str(launcher), "--", sys.executable, "-c", fake_host, str(host_pid)],
            capture_output=True, text=True, env=self.env, cwd=self.directory,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        lifecycle = [json.loads(line) for line in self.lifecycle_log.read_text().splitlines()]
        self.assertEqual(lifecycle, [["attach", "--pid", host_pid.read_text()], ["gc"]])

    def worker_loop(self, complete):
        launcher = HOOK.with_name("agent-launch.py")
        state_dir = self.directory / "worker"
        state_dir.mkdir(mode=0o700)
        fake_host = self.directory / "fake-host.py"
        fake_host.write_text("""
import json, os, subprocess, sys
from pathlib import Path
hook = sys.argv[1]
assert Path(os.environ["TIXOLOGY_CLAIM_CONTEXT"]).is_file()
if sys.argv[2] == "complete":
    subprocess.run([sys.executable, hook, "prepare-completion", "Verified fixture."], check=True)
subprocess.run([sys.executable, hook, "stop"], text=True, check=True,
               input=json.dumps(dict(hook_event_name="Stop", turn_id=str(os.getpid()))))
""")
        result = subprocess.run(
            [sys.executable, launcher, "--loop", state_dir, "--max-tickets", "2", "--",
             sys.executable, fake_host, HOOK, "complete" if complete else "comment"],
            env=self.env, cwd=self.directory, text=True, capture_output=True,
        )
        return result, state_dir

    def test_worker_loop_waits_for_accepted_completion_then_launches_a_fresh_host(self):
        self.env.pop("TIXOLOGY_PROFILE")
        self.env["TEST_WORKSPACE"] = self.workspace()
        result, state_dir = self.worker_loop(complete=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        payloads = [payload for _, payload in self.deliveries()]
        self.assertEqual([(p["ticket"], p["state"], p["comment"]) for p in payloads], [
            ("ticket-1", "completed", "Verified fixture."), ("ticket-2", "completed", "Verified fixture."),
        ])
        self.assertNotEqual(payloads[0]["turn_id"], payloads[1]["turn_id"])
        self.assertEqual(list(state_dir.iterdir()), [])

    def test_worker_loop_stops_with_original_binding_if_turn_does_not_complete(self):
        result, state_dir = self.worker_loop(complete=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(self.deliveries()), 1)
        self.assertNotIn("state", self.deliveries()[0][1])
        retained = list(state_dir.glob("*/binding.json"))
        self.assertEqual(len(retained), 1)
        self.assertIn(str(retained[0]), result.stderr)
        self.assertEqual(json.loads(retained[0].read_text())["ticket"], "ticket-1")

    def test_rejection_is_reported_and_never_retried(self):
        attempt = self.invoke(TEST_EXIT_STATUS="1")
        self.assertNotEqual(attempt.returncode, 0)
        self.assertIn("rejected", attempt.stderr)
        status = self.invoke(mode="status")
        self.assertEqual(json.loads(status.stdout), [{
            "turn_id": "codex:codex-turn-1", "state": None, "delivery": "rejected",
        }])
        self.assertEqual(self.invoke(mode="retry").returncode, 0)
        self.assertEqual(len(self.deliveries()), 1)

    def test_outbox_cannot_retry_for_different_profile_or_claim(self):
        self.invoke(TEST_EXIT_STATUS="3")
        retry = self.invoke(mode="retry", TIXOLOGY_PROFILE="different")
        self.assertNotEqual(retry.returncode, 0)
        self.binding.write_text(json.dumps({"project": "p", "ticket": "t", "claim": "another"}))
        retry = self.invoke(mode="retry")
        self.assertNotEqual(retry.returncode, 0)
        self.assertEqual(len(self.deliveries()), 1)

    def workspace(self, **changes):
        return json.dumps({
            "project": "p", "origin": "http://127.0.0.1:8787",
            "profile": "scoped-profile", "public_key": "a" * 64, **changes,
        })

    def test_bound_worktree_launches_and_delivers_without_signer_environment(self):
        self.env.pop("TIXOLOGY_PROFILE")
        self.env["TEST_WORKSPACE"] = self.workspace()
        result = subprocess.run(
            [sys.executable, HOOK.with_name("agent-launch.py"), "--", sys.executable, HOOK, "stop"],
            env=self.env, cwd=self.directory, text=True, capture_output=True,
            input=json.dumps(self.codex),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.deliveries()[0][0], "scoped-profile")
        lifecycle = [json.loads(line)[0] for line in self.lifecycle_log.read_text().splitlines()]
        self.assertEqual(lifecycle, ["attach", "gc"])

    def test_launcher_rejects_an_unbound_workspace_without_an_explicit_signer(self):
        self.env.pop("TIXOLOGY_PROFILE")
        result = subprocess.run(
            [sys.executable, HOOK.with_name("agent-launch.py"), "--", sys.executable, "-c",
             "print('host started')"],
            env=self.env, cwd=self.directory, text=True, capture_output=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("host started", result.stdout)
        self.assertFalse(self.lifecycle_log.exists())

    def test_launcher_pins_worktree_when_host_changes_directory(self):
        other_workspace = self.directory / "other"
        other_workspace.mkdir()
        self.env.pop("TIXOLOGY_PROFILE")
        self.env["TEST_WORKSPACE"] = self.workspace()
        self.env["TEST_OTHER_WORKSPACE"] = str(other_workspace)
        changed_directory = "import os, sys; os.chdir(sys.argv[1]); os.execv(sys.executable, sys.argv[2:])"
        result = subprocess.run(
            [sys.executable, HOOK.with_name("agent-launch.py"), "--", sys.executable,
             "-c", changed_directory, other_workspace, sys.executable, HOOK, "stop"],
            env=self.env, cwd=self.directory, text=True, capture_output=True,
            input=json.dumps(self.codex),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.deliveries()[0][0], "scoped-profile")

    def test_worktree_outbox_is_pinned_to_its_configured_signer(self):
        self.env.pop("TIXOLOGY_PROFILE")
        attempt = self.invoke(TEST_WORKSPACE=self.workspace(), TEST_EXIT_STATUS="3")
        self.assertIn("pending", attempt.stderr)
        retry = self.invoke(mode="retry", TEST_WORKSPACE=self.workspace(public_key="b" * 64))
        self.assertNotEqual(retry.returncode, 0)
        self.assertEqual(len(self.deliveries()), 1)

    def test_unbound_or_wrong_project_fails_closed_before_delivery(self):
        self.env.pop("TIXOLOGY_PROFILE")
        for configuration in ("", self.workspace(project="another")):
            result = self.invoke(TEST_WORKSPACE=configuration)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(self.deliveries(), [])
            self.assertFalse(self.binding.with_suffix(".json.sqlite3").exists())
        no_binding = self.invoke(TIXOLOGY_TURN_BINDING="", TIXOLOGY_TURN_BINARY="unusable")
        self.assertEqual(no_binding.returncode, 0, no_binding.stderr)

    def test_explicit_pointer_can_select_profile_without_overriding_the_pin(self):
        pointer = self.directory / "identity.json"
        identity = {"profile": "pinned-profile", "public_key": "a" * 64}
        pointer.write_text(json.dumps(identity))
        self.env.pop("TIXOLOGY_PROFILE")
        options = {"TIXOLOGY_IDENTITY_FILE": str(pointer)}
        response = self.invoke(**options)
        self.assertEqual(response.returncode, 0, response.stderr)
        self.assertEqual(self.deliveries()[0][0], "pinned-profile")
        identity["public_key"] = "b" * 64
        pointer.write_text(json.dumps(identity))
        self.assertNotEqual(self.invoke(mode="retry", **options).returncode, 0)

    def test_opt_out_does_not_read_binding_or_call_tix(self):
        self.binding.unlink()
        response = self.invoke(TIXOLOGY_TURN_BINDING="")
        self.assertEqual(response.returncode, 0, response.stderr)
        self.assertEqual(self.deliveries(), [])


if __name__ == "__main__":
    unittest.main()
