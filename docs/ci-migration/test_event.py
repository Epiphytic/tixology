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

    def test_moved_pr_head_raises_awaiting_plan(self):
        from tix_event import AwaitingPlan
        stale_pull = {**self.pull, "head": {**self.pull["head"], "sha": "9" * 40}}
        self.live = stale_pull
        self.event["action"] = "synchronize"
        self.event["pull_request"] = stale_pull
        with self.assertRaises(AwaitingPlan):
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
                with patch("tix_event.cancel_stale", return_value=[]) as reconcile:
                    argv[-1:] = ["--cancel-stale", "a"*64]
                    main()
                    reconcile.assert_called_once()
                    argv[-2:] = ["--submit"]
                path.chmod(0o644)
                stdin.buffer.seek(0)
                with self.assertRaises(Refused):
                    main()
            self.assertEqual(len(self.calls), 2)

    def cancellation(self):
        self.request = self.tix("request")
        self.key = self.request["request_id"]
        op = self.key + ".0"
        self.job = sha256(f'ci-run:"{op}":1'.encode()).hexdigest()
        self.check = dict(check_id="build", operation_id=op, run_id=self.job,
                          attempt=1, state="running", required=1, retry_authorized=0)
        self.writes = []
        self.lose_reply = False
        self.finish = "cancelled"
        self.rows = [self.check]

        def transport(*args):
            if args[0] == "cancel":
                self.writes.append(args)
                next(c for c in self.rows if c["run_id"] == args[-1])["state"] = self.finish if len(self.writes) == 1 else "cancelled"
                if self.lose_reply:
                    raise TimeoutError
                return {}
            self.assertEqual(args, ("inspect", "ticket", self.key))
            return dict(request=self.request, dispatch=dict(state=self.state, checks=[c.copy() for c in self.rows]))

        from tix_event import cancel_stale
        self.transport = transport
        return lambda: cancel_stale(self.pin, self.plan, self.key, self.github, transport, now=lambda: 100)

    def test_stale_head_or_closed_stops_exact_attempt_once(self):
        for pull in (dict(self.pull, state="closed"),
                     dict(self.pull, head=dict(self.pull["head"], sha="d"*40))):
            cancel = self.cancellation()
            self.live = pull
            self.assertEqual(cancel(), [self.job])
            self.assertEqual(cancel(), [])
            self.assertEqual(self.writes, [("cancel", "ticket", self.key, self.job)])

    def test_ambiguous_or_current_target_never_cancels(self):
        cancel = self.cancellation()
        with self.assertRaises(Refused):
            cancel()
        for change in (dict(number=8), dict(state="missing"),
                       dict(head=dict(self.pull["head"], sha="bad")),
                       dict(base=dict(self.pull["base"], repo=dict(self.repo, id=2)))):
            self.live = dict(self.pull, **change)
            with self.assertRaises(Refused):
                cancel()
        self.assertFalse(self.writes)

    def test_bad_attempt_or_expired_pin_never_cancels(self):
        self.live = dict(self.pull, state="closed")
        for change in (dict(run_id="a"*64), dict(operation_id="other"), dict(attempt=True)):
            cancel = self.cancellation()
            self.check.update(change)
            with self.assertRaises(Refused):
                cancel()
            self.assertFalse(self.writes)
        cancel = self.cancellation()
        self.pin["expires_at"] = 100
        with self.assertRaises(Refused):
            cancel()
        self.assertFalse(self.writes)

    def test_lease_and_lost_reply(self):
        self.live = dict(self.pull, state="closed")
        for state in ("leased", "expired"):
            cancel = self.cancellation()
            self.state = "superseded"
            self.check["state"] = state
            self.lose_reply = True
            self.assertEqual(cancel(), [self.job])
            self.assertEqual(len(self.writes), 1)

    def test_queued_work_needs_operator(self):
        from tix_event import Unconfirmed
        cancel = self.cancellation()
        self.check.update(state="queued", attempt=None, run_id=None)
        self.live = dict(self.pull, state="closed")
        with self.assertRaises(Unconfirmed):
            cancel()
        self.assertFalse(self.writes)

    def test_prevalidate_all_checks_and_recheck_before_each_write(self):
        self.plan["checks"].append(dict(self.plan["checks"][0], check_id="second"))
        self.pin["plan_sha256"] = digest(self.plan)
        cancel = self.cancellation()
        self.live = dict(self.pull, state="closed")
        op = self.key + ".1"
        self.rows.append(dict(self.check, operation_id=op, check_id="second"))
        with self.assertRaises(Refused):
            cancel()
        self.assertFalse(self.writes)
        self.rows[1]["run_id"] = sha256(f'ci-run:"{op}":1'.encode()).hexdigest()
        self.github = lambda path: self.pull if self.writes else self.live
        with self.assertRaises(Refused):
            cancel()
        self.assertEqual(self.writes, [("cancel", "ticket", self.key, self.job)])

    def test_foreign_request_never_cancels(self):
        cancel = self.cancellation()
        self.live = dict(self.pull, state="closed")
        self.request["tree"] = "a" * 40
        with self.assertRaises(Refused):
            cancel()
        self.assertFalse(self.writes)

    def test_exhausted_attempts_are_terminal(self):
        self.live = dict(self.pull, state="closed")
        for state in ("timeout", "infrastructure_error"):
            cancel = self.cancellation()
            job = sha256(f'ci-run:"{self.key}.0":3'.encode()).hexdigest()
            self.check.update(state=state, attempt=3, run_id=job)
            self.assertEqual(cancel(), [])
            self.assertFalse(self.writes)

    def test_completed_during_cancel(self):
        self.live = dict(self.pull, state="closed")
        for outcome in ("passed", "failed", "timeout", "infrastructure_error"):
            self.state = "superseded"
            cancel = self.cancellation()
            self.finish = outcome
            self.lose_reply = True
            self.assertEqual(cancel(), [])
            self.assertEqual(len(self.writes), 1)

    def test_equals_form_reports_cancellation_error(self):
        import subprocess
        import tempfile
        import tix_event
        with tempfile.TemporaryDirectory() as root:
            result = subprocess.run([sys.executable, "-IB", tix_event.__file__, root,
                                     "--tix", "/trusted/tix", "--profile", "operator",
                                     "--origin", "https://example.org", "--cancel-stale=bad"],
                                    capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"Cancellation", result.stderr)


    def test_final_timeout_does_not_prevent_second_cancellation(self):
        self.plan["checks"].append(dict(self.plan["checks"][0], check_id="other"))
        self.pin["plan_sha256"] = digest(self.plan)
        self.live = dict(self.pull, state="closed")
        for state in ("timeout", "infrastructure_error"):
            cancel = self.cancellation()
            op = self.key + ".1"
            second = sha256(f'ci-run:"{op}":1'.encode()).hexdigest()
            self.rows.append(dict(self.check, operation_id=op, check_id="other", run_id=second))
            self.check.update(attempt=3, run_id=sha256(f'ci-run:"{self.key}.0":3'.encode()).hexdigest())
            self.finish = state
            self.lose_reply = True
            self.assertEqual(cancel(), [second])
            self.assertEqual(len(self.writes), 2)

    def test_supersede_atomic_racing_lease_lost_reply_and_replay(self):
        from tix_event import supersede_stale
        self.cancellation()
        self.calls = []
        self.check.update(state="queued", attempt=None, run_id=None)
        self.live = dict(self.pull, state="closed")
        self.superseded_at = None

        def atomic(*args):
            if args[0] == "supersede":
                self.calls.append(args)
                self.state = "superseded"
                self.superseded_at = 1700000001
                self.check.update(state="cancelled", attempt=1, run_id=self.job)
                raise TimeoutError
            response = self.transport(*args)
            if self.superseded_at is not None:
                response["dispatch"]["superseded_at"] = self.superseded_at
            return response

        def reconcile():
            return supersede_stale(self.pin, self.plan, self.key, self.github, atomic, now=lambda: 100)

        self.assertEqual(reconcile(), [self.job])
        self.assertEqual(reconcile(), [self.job])
        self.assertEqual(self.calls, [("supersede", "ticket", self.key)])
        self.assertEqual(self.writes, [])

    def test_supersede_validation_refusal_and_unconfirmed(self):
        from tix_event import supersede_stale, Unconfirmed
        for bad_ts in (0, -1, True, "123"):
            with self.subTest(superseded_at=bad_ts):
                self.cancellation()
                self.calls = []
                self.state = "superseded"
                self.live = dict(self.pull, state="closed")

                def bad_inspect(*args):
                    if args[0] == "supersede":
                        self.calls.append(args)
                        return {}
                    response = self.transport(*args)
                    response["dispatch"]["superseded_at"] = bad_ts
                    return response

                with self.assertRaises(Refused):
                    supersede_stale(self.pin, self.plan, self.key, self.github, bad_inspect, now=lambda: 100)
                self.assertEqual(self.calls, [])

        # Current (non-stale) PR raises Refused without calling supersede.
        self.cancellation()
        self.calls = []
        self.live = self.pull
        with self.assertRaises(Refused):
            supersede_stale(self.pin, self.plan, self.key, self.github,
                            lambda *a: (self.calls.append(a) if a[0] == "supersede" else None) or self.transport(*a),
                            now=lambda: 100)
        self.assertEqual(self.calls, [])

        # Approval expiring within 60s raises Refused without calling supersede.
        self.cancellation()
        self.calls = []
        self.live = dict(self.pull, state="closed")
        self.pin["expires_at"] = 160
        with self.assertRaises(Refused):
            supersede_stale(self.pin, self.plan, self.key, self.github,
                            lambda *a: (self.calls.append(a) if a[0] == "supersede" else None) or self.transport(*a),
                            now=lambda: 100)
        self.assertEqual(self.calls, [])
        self.pin["expires_at"] = 200

        # Supersede failure with no durable superseded_at raises Unconfirmed with zero cancel calls.
        self.cancellation()
        self.calls = []
        self.live = dict(self.pull, state="closed")

        def refused(*args):
            if args[0] == "supersede":
                self.calls.append(args)
                raise Refused()
            return self.transport(*args)

        with self.assertRaises(Unconfirmed):
            supersede_stale(self.pin, self.plan, self.key, self.github, refused, now=lambda: 100)
        self.assertEqual(self.calls, [("supersede", "ticket", self.key)])
        self.assertEqual(self.writes, [])

        # Durable superseded_at with an active attempt still raises Unconfirmed.
        for active_state in ("leased", "running", "expired"):
            with self.subTest(active_state=active_state):
                self.cancellation()
                self.calls = []
                self.state = "superseded"
                self.check["state"] = active_state
                self.live = dict(self.pull, state="closed")

                def still_active(*args):
                    response = self.transport(*args)
                    response["dispatch"]["superseded_at"] = 1700000001
                    return response

                with self.assertRaises(Unconfirmed):
                    supersede_stale(self.pin, self.plan, self.key, self.github, still_active, now=lambda: 100)
                self.assertEqual(self.writes, [])

    def test_supersede_closed_ticket_without_tombstone(self):
        from tix_event import supersede_stale, Unconfirmed
        self.cancellation()
        self.calls = []
        self.state = "superseded"
        self.live = dict(self.pull, state="closed")
        self.superseded_at = None

        def tombstone(*args):
            if args[0] == "supersede":
                self.calls.append(args)
                self.superseded_at = 1700000002
                self.check["state"] = "cancelled"
                return {"request_id": self.key, "state": "superseded", "superseded_at": self.superseded_at}
            response = self.transport(*args)
            if self.superseded_at is not None:
                response["dispatch"]["superseded_at"] = self.superseded_at
            return response

        self.assertEqual(
            supersede_stale(self.pin, self.plan, self.key, self.github, tombstone, now=lambda: 100),
            [self.job],
        )
        self.assertEqual(self.calls, [("supersede", "ticket", self.key)])
        self.assertEqual(self.writes, [])

        # If supersede fails and re-inspection still lacks superseded_at, raise Unconfirmed.
        self.cancellation()
        self.calls = []
        self.state = "superseded"
        self.live = dict(self.pull, state="closed")

        def fails_without_tombstone(*args):
            if args[0] == "supersede":
                self.calls.append(args)
                raise TimeoutError
            return self.transport(*args)

        with self.assertRaises(Unconfirmed):
            supersede_stale(self.pin, self.plan, self.key, self.github, fails_without_tombstone, now=lambda: 100)
        self.assertEqual(self.calls, [("supersede", "ticket", self.key)])
        self.assertEqual(self.writes, [])

    def test_supersede_cli_flag_and_mutual_exclusivity(self):
        import io
        import subprocess
        import tempfile
        from unittest.mock import patch
        import tix_event

        with tempfile.TemporaryDirectory() as root:
            for name, data in [("admission.json", json.dumps(self.pin | {"expires_at": 4102444800})),
                               ("plan.json", json.dumps(self.plan)), ("hook.key", self.secret.decode()),
                               ("github.token", "fake-token")]:
                path = Path(root, name)
                path.write_text(data)
                path.chmod(0o600)
            base = ["event", root, "--tix", "/trusted/tix", "--profile", "operator",
                    "--origin", "https://example.org"]
            with patch("tix_event.github_client", return_value=self.github), \
                    patch("tix_event.supersede_stale", return_value=["b" * 64]) as sup, \
                    patch("builtins.print") as out:
                with patch.object(sys, "argv", base + ["--supersede-stale", "a" * 64]):
                    tix_event.main()
                sup.assert_called_once()
                out.assert_called_once_with(json.dumps({"request_id": "a" * 64, "cancelled": ["b" * 64]}))
            for conflict in (["--supersede-stale", "a" * 64, "--cancel-stale", "a" * 64],
                             ["--supersede-stale", "a" * 64, "--submit"]):
                with patch.object(sys, "argv", base + conflict), patch("sys.stderr", io.StringIO()):
                    with self.assertRaises(SystemExit) as cm:
                        tix_event.main()
                    self.assertNotEqual(cm.exception.code, 0)
            result = subprocess.run([sys.executable, "-IB", tix_event.__file__, root,
                                     "--tix", "/trusted/tix", "--profile", "operator",
                                     "--origin", "https://example.org", "--supersede-stale=bad"],
                                    capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"Supersession", result.stderr)
