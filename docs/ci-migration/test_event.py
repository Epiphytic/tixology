"""Offline PR delivery tests with a simulated GitHub API and Tix transport."""
from hashlib import sha256
import hmac
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / ".github/scripts"))
from tix_event import admit, Refused


def digest(value):
    return sha256(json.dumps(value, separators=(",", ":"), sort_keys=True).encode()).hexdigest()


class Admission(unittest.TestCase):
    def setUp(self):
        self.repo = dict(id=20, full_name="example/code")
        self.pull = dict(number=7, state="open", base=dict(sha="b"*40, ref="main", repo=self.repo),
                         head=dict(sha="a"*40, repo=self.repo))
        self.event = dict(action="opened", number=7, repository=self.repo,
                          pull_request=self.pull, title="never-forward-this")
        self.plan = dict(repository="example/code", head="a"*40, tree="c"*40,
                         policy_sha256="d"*64, execution_sha256="e"*64,
                         execution=dict(approval="f"*64, image="sha256:"+"a"*64),
                         checks=[dict(check_id="build", kind="command", argv=["fixture"], version="1")])
        self.pin = dict(repository_id=20, pr=7, base="b"*40, ticket="ticket", project="example",
                        revision=2, plan_sha256=digest(self.plan), expires_at=200)
        self.secret = b"test"*10
        self.calls = []
        self.tree = "c"*40
        self.tip = "b"*40
        self.state = "waiting_for_listener"
        self.live = self.pull

    def github(self, path):
        if path == "git/ref/heads/main":
            return {"object": {"type": "commit", "sha": self.tip}}
        if path == "pulls/7":
            return self.live
        self.assertEqual(path, "git/commits/"+"a"*40)
        return dict(sha="a"*40, tree=dict(sha=self.tree))

    def tix(self, *args):
        self.calls.append(args)
        request = {k: self.plan[k] for k in ("repository","head","tree","policy_sha256","checks")}
        request.update({k: self.pin[k] for k in ("project","ticket","revision","plan_sha256")})
        request.update(state="ready_for_ci", version=1)
        request["request_id"] = digest(request)
        if args[0] == "request":
            return request
        self.assertEqual(args, ("inspect", "ticket", request["request_id"]))
        return dict(request=request, dispatch=dict(state=self.state))

    def run_event(self, corrupt=False):
        raw = json.dumps(self.event).encode()
        signature = "sha256=" + hmac.digest(self.secret, raw, "sha256").hex()
        return admit(self.pin, self.plan, self.secret, signature, raw + b" "*corrupt,
                     self.github, self.tix, now=lambda: 100)

    def test_replay(self):
        key = self.run_event()
        self.event["action"] = "synchronize"
        self.assertEqual(self.run_event(), key)
        self.assertEqual(self.calls[0], self.calls[2])
        self.assertNotIn("never-forward-this", str(self.calls))
        self.assertIn("--operation-key", self.calls[0])
        self.assertIn("build", self.calls[0])

    def test_bad_signature_and_unsupported_event(self):
        with self.assertRaises(Refused):
            self.run_event(True)
        self.event["action"] = "closed"
        with self.assertRaises(Refused):
            self.run_event()
        self.assertFalse(self.calls)

    def test_wrong_target_or_stale_ref(self):
        for ref in [dict(sha="e"*40), dict(repo=dict(self.repo, id=123))]:
            self.live = dict(self.pull, head=dict(self.pull["head"], **ref))
            with self.assertRaises(Refused):
                self.run_event()
        self.live = self.pull
        self.tree = "e"*40
        with self.assertRaises(Refused):
            self.run_event()
        self.assertFalse(self.calls)

    def test_expired_or_mutated_approval(self):
        self.pin["expires_at"] = 100
        with self.assertRaises(Refused):
            self.run_event()
        self.pin["expires_at"] = 200
        self.plan["checks"][0]["kind"] = "pr_review"
        with self.assertRaises(Refused):
            self.run_event()
        self.pin["plan_sha256"] = digest(self.plan)
        with self.assertRaises(Refused):
            self.run_event()
        self.assertFalse(self.calls)

    def test_reject_superseded_idempotent_reply(self):
        self.state = "superseded"
        with self.assertRaises(Refused):
            self.run_event()

    def test_retargeted_or_forked_event(self):
        for change in [dict(base=dict(self.pull["base"], ref="dev")),
                       dict(head=dict(self.pull["head"], repo=dict(self.repo, id=123))),
                       dict(number=8), dict(state="closed")]:
            self.event["pull_request"] = self.pull | change
            with self.assertRaises(Refused):
                self.run_event()
        self.assertFalse(self.calls)

    def test_changed_plan_digest(self):
        self.plan["checks"][0]["argv"].append("tampered")
        with self.assertRaises(Refused):
            self.run_event()
        self.assertFalse(self.calls)

    def test_live_main_is_newer_than_pr(self):
        self.tip = "f"*40
        with self.assertRaises(Refused):
            self.run_event()
        self.assertFalse(self.calls)

    def test_move_after_submit(self):
        original = self.tix
        def move(*args):
            self.live = dict(self.pull, state="closed")
            return original(*args)
        self.tix = move
        with self.assertRaisesRegex(Refused, "Inspect request [a-f0-9]{64}"):
            self.run_event()
        self.assertEqual(self.calls[0][0], "request")

    def test_reject_unknown_or_empty_plan_fields(self):
        original = self.plan
        for extra in (dict(optional_checks=[]), dict(review_accounts={}), dict(extra=True)):
            self.plan = original | extra
            self.pin["plan_sha256"] = digest(self.plan)
            with self.assertRaises(Refused):
                self.run_event()
        self.assertFalse(self.calls)

    def test_lost_response(self):
        original = self.tix
        def lost(*args):
            original(*args)
            raise TimeoutError
        self.tix = lost
        with self.assertRaises(TimeoutError):
            self.run_event()
        self.tix = original
        self.pin["expires_at"] += 1
        self.event["action"] = "reopened"
        self.run_event()
        self.assertEqual(self.calls[0], self.calls[1])

    def test_cli_private_inputs_and_environment(self):
        import io
        import os
        import subprocess
        import tempfile
        from unittest.mock import patch
        from tix_event import main

        def invoke(command, env, **options):
            for value in ["fake-token", "never-forward-this", self.secret.decode()]:
                self.assertNotIn(value, str((env, command)))
            result = self.tix(*command[command.index("ci")+1:])
            return subprocess.CompletedProcess(command, 0, json.dumps(result), b"")

        with tempfile.TemporaryDirectory() as root:
            for name, data in [("admission.json", json.dumps(self.pin | {"expires_at": 4102444800})),
                               ("plan.json", json.dumps(self.plan)), ("hook.key", self.secret.decode()),
                               ("github.token", "fake-token")]:
                path = Path(root, name)
                path.write_text(data)
                path.chmod(0o600)
            raw = json.dumps(self.event).encode()
            signature = hmac.digest(self.secret, raw, "sha256").hex().encode()
            argv = ["event", root, "--tix", "/trusted/tix", "--profile", "writer",
                    "--origin", "https://example.org", "--submit"]
            with patch.object(sys, "argv", argv), patch("tix_event.github_client", return_value=self.github), \
                    patch.dict(os.environ, {"GH_TOKEN": "fake-token"}), patch("sys.stdin") as stdin, \
                    patch("subprocess.run", invoke), patch("builtins.print"):
                stdin.buffer = io.BytesIO(b"sha256="+signature+b"\n"+raw)
                main()
                path.chmod(0o644)
                stdin.buffer.seek(0)
                with self.assertRaises(Refused):
                    main()
            self.assertEqual(len(self.calls), 2)
