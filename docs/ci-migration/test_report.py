"""Exercise the shadow reporter without network credentials."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / ".github/scripts"))
from tix_shadow import publish, Refused


class Report(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name)
        self.pin = dict(repository="example/repo", repository_id=1, head="a"*40, base="b"*40,
                        tree="c"*40, pr=7, app=18, run_id="d"*64, request_id="e"*64,
                        ticket="task", project="dev", revision=1, check_id="unit")
        self.rows = []
        self.repo = dict(full_name="example/repo", id=1)
        self.pull = dict(state="open", number=7, head=dict(repo=self.repo, sha="a"*40),
                         base=dict(repo=self.repo, sha="b"*40))
        self.writes = 0
        self.lost = False
        self.outcome = "passed"

    def github(self, path, body=None):
        if path == "pulls/7":
            return self.pull
        if path == "git/commits/" + "a"*40:
            return dict(sha="a"*40, tree=dict(sha="c"*40))
        if path.startswith("commits/" + "a"*40 + "/check-runs?"):
            return dict(total_count=len(self.rows), check_runs=self.rows)
        self.assertEqual(path, "check-runs")
        self.writes += 1
        self.rows.append(dict(body, app=dict(id=18), id=10))
        if self.lost:
            raise TimeoutError
        return self.rows[-1]

    def report(self):
        return publish(self.pin, lambda: self.outcome, self.github, self.state)

    def test_duplicate_and_lost_reply(self):
        self.lost = True
        with self.assertRaises(TimeoutError):
            self.report()
        self.assertEqual(self.report(), 10)
        self.assertEqual(self.writes, 1)
        self.assertEqual(self.rows[0]["conclusion"], "neutral")
        self.assertEqual(self.rows[0]["output"]["title"], "Shadow command passed")
        self.assertTrue(self.rows[0]["name"].startswith("Tix shadow "))
        self.assertNotIn("task", str(self.rows))
        self.rows.clear()
        with self.assertRaises(Refused):
            self.report()
        self.assertEqual(self.writes, 1)

    def test_failed(self):
        self.outcome = "failed"
        self.report()
        self.assertEqual(self.rows[0]["conclusion"], "neutral")
        self.assertEqual(self.rows[0]["output"]["title"], "Shadow command failed")

    def test_stale_fork_or_closed(self):
        for edit in [dict(state="closed"), dict(head=dict(repo=self.repo, sha="b"*40)),
                     dict(base=dict(repo=self.repo, sha="a"*40)),
                     dict(head=dict(repo=dict(full_name="fork/repo", id=2), sha="a"*40))]:
            old = self.pull
            self.pull = old | edit
            with self.assertRaises(Refused):
                self.report()
            self.pull = old
        self.assertEqual(self.writes, 0)

    def test_conflicting_identity(self):
        self.report()
        self.rows[0]["app"]["id"] = 19
        with self.assertRaises(Refused):
            self.report()
        self.assertEqual(self.writes, 1)

    def test_wrong_repo_id(self):
        self.repo["id"] = 2
        with self.assertRaises(Refused):
            self.report()

    def test_head_moves_during_verification(self):
        def verify():
            self.pull["head"]["sha"] = "f"*40
            return "passed"
        with self.assertRaises(Refused):
            publish(self.pin, verify, self.github, self.state)
        self.assertEqual(self.writes, 0)

    def test_tree_and_outcome(self):
        self.pin["tree"] = "e"*40
        with self.assertRaises(Refused):
            self.report()
        self.pin["tree"] = "c"*40
        self.outcome = "cancelled"
        with self.assertRaises(Refused):
            self.report()
        self.assertEqual(self.writes, 0)

    def test_extra_input_cannot_create_second_identity(self):
        self.report()
        self.pin["irrelevant"] = "second-event"
        self.rows.clear()
        with self.assertRaises(Refused):
            self.report()
        self.assertEqual(self.writes, 1)

    def test_wrong_summary_or_multiple_results(self):
        self.report()
        original = self.rows[0]["output"]["summary"]
        self.rows[0]["output"]["summary"] = "conflicting content"
        with self.assertRaises(Refused):
            self.report()
        self.rows[0]["output"]["summary"] = original
        self.rows *= 2
        with self.assertRaises(Refused):
            self.report()

    def test_wrong_app_on_create(self):
        self.pin["app"] = 30
        with self.assertRaises(Refused):
            self.report()
        with self.assertRaises(Refused):
            self.report()
        self.assertEqual(self.writes, 1)

    def test_cli_separates_app_token_from_tix(self):
        import json
        from unittest.mock import patch
        from tix_shadow import main

        pin = self.state / "pin.json"
        pin.write_text(json.dumps(self.pin))
        pin.chmod(0o600)
        token = self.state / "token"
        token.write_text("test-installation-token")
        token.chmod(0o600)

        def verify(pin, command, trust, env):
            self.assertNotIn(str(token), str((pin, command, trust, env)))
            self.assertNotIn(token.read_text(), str((pin, command, trust, env)))
            return "passed"

        argv = ["report", str(self.state), "--tix", "/opt/tix", "--profile", "reader",
                "--origin", "https://example.org", "--publish", str(token)]
        with patch.object(sys, "argv", argv), patch("tix_shadow.verify_attempt", verify), \
                patch("tix_shadow.http.client.HTTPSConnection") as connect, patch("builtins.print"):
            client = connect.return_value
            def request(method, path, body, headers):
                self.assertEqual(headers["Authorization"], "Bearer " + token.read_text())
                self.assertNotIn(token.read_text(), str(body))
                self.assertTrue(path.startswith("/repos/example/repo/"))
                result = self.github(path.removeprefix("/repos/example/repo/"),
                                     json.loads(body) if body else None)
                response = client.getresponse.return_value
                response.status = {"GET": 200, "POST": 201}[method]
                response.read.return_value = json.dumps(result).encode()
            client.request.side_effect = request
            main()
            main()
            self.assertEqual(self.writes, 1)
            for call in connect.call_args_list:
                self.assertEqual(call.args, ("api.github.com",))

    def test_truncated_list(self):
        def truncated(path, body=None):
            row = self.github(path, body)
            if "check-runs?" in path:
                row["total_count"] += 1
            return row
        with self.assertRaises(Refused):
            publish(self.pin, lambda: "passed", truncated, self.state)
        self.assertEqual(self.writes, 0)

    def test_signal_failure_and_current_dispatch(self):
        import json
        import subprocess
        from unittest.mock import patch
        from tix_shadow import verify_attempt

        trust = self.state / "trust.json"
        trust.write_text('{"admitted_at_ms": 1}')
        trust.chmod(0o600)
        run = dict(self.pin, check=dict(kind="command", check_id="unit"), attempt=1,
                   archive=dict(complete=True), result_code="failed", exit_code=None, signal="TERM")
        row = dict(run_id=run["run_id"], check_id="unit", attempt=1, state="failed")
        def invoke(args, **options):
            if "verify" in args:
                data = dict(run=run, verification="signature_and_assignment")
            elif "logs" in args:
                self.assertEqual(options["stdout"], subprocess.DEVNULL)
                data = None
            elif args[-1] == run["run_id"]:
                data = dict(run=run, verified_outcome="failed", archive_key_version=1)
            else:
                data = dict(dispatch=dict(state="blocked", checks=[row]))
            return subprocess.CompletedProcess(args, 0, json.dumps(data), b"")
        with patch("tix_shadow.subprocess.run", invoke):
            self.assertEqual(verify_attempt(self.pin, ["tix"], trust, {}), "failed")
            row["attempt"] = 2
            with self.assertRaises(Refused):
                verify_attempt(self.pin, ["tix"], trust, {})
