import json
import unittest
from unittest.mock import Mock, patch

from watcher import Rules, sample, poll, correct, local_model


def ready(now, **changes):
    row = dict(id="job", eligible=True, lease=None, blockers=[], next_action="claim",
               observed_at=now, downstream_count=3, work_revision=1, node_version=2)
    return dict(row, **changes)


class Watcher(unittest.TestCase):
    def test_one_old_acceptance_is_not_ready_history(self):
        snapshot = ready(1797827182, downstream_count=5, node_version=1)
        state, alert = sample(None, snapshot, 1797553600473000)
        self.assertIsNone(alert)
        self.assertEqual(state["since"], snapshot["observed_at"])
        for change in (dict(eligible=False), dict(next_action="wait"),
                       dict(lease={}), dict(blockers=["held"]), dict(downstream_count=0),
                       dict(observed_at=None), dict(work_revision=None)):
            self.assertEqual(sample(state, dict(snapshot, **change), None), (None, None))
        self.assertEqual(sample(state, {"id": "job"}, None), (None, None))

    def test_progress_gap_and_recovery(self):
        state = {}
        model = Mock(return_value="Ask an operator")
        def run(now, **kw):
            return poll(state, [ready(now, **kw)], {"job": 1000000}, model, Rules(20, 3, 15))
        self.assertEqual(run(100), [])
        self.assertEqual(run(110), [])
        self.assertEqual(run(110), [])
        self.assertEqual(run(120, work_revision=2), [])
        self.assertEqual(run(200), [])
        self.assertEqual(run(210), [])
        model.assert_not_called()
        result = run(220, title="private", node_version=3)
        self.assertEqual(result[0]["advice"], "Ask an operator")
        evidence = model.call_args.args[0]
        self.assertEqual(evidence["ready_span_seconds"], 20)
        self.assertEqual(evidence["acceptance_age_seconds"], 219)
        self.assertNotIn("private", json.dumps(evidence))
        self.assertEqual(run(230, node_version=4, description="changed"), [])
        self.assertEqual(model.call_count, 1)
        poll(state, [], {}, model)
        for now in (240, 250, 260):
            run(now)
        self.assertEqual(model.call_count, 2)

    def test_unknown_acceptance_and_model_failure(self):
        model = Mock(side_effect=TimeoutError())
        state = {}
        for now in (1, 11, 21):
            alerts = poll(state, [ready(now)], {}, model, Rules(20, 3, 15))
        self.assertIsNone(alerts[0]["evidence"]["acceptance_age_seconds"])
        self.assertIn("unavailable", alerts[0]["advice"])
        self.assertEqual(len(model.mock_calls), 1)

    def test_local_handoff_is_text_only(self):
        with patch("watcher.HTTPConnection") as conn:
            api = conn.return_value
            api.getresponse.return_value.status = 200
            api.getresponse.return_value.read.return_value = b'{"choices":[{"message":{"content":"Contact the owner"}}]}'
            self.assertEqual(local_model("model", 9001, {"id": "job"}), "Contact the owner")
            self.assertEqual(conn.call_args.args[0], "127.0.0.1")
            self.assertNotIn("tools", json.loads(api.request.call_args.args[2]))

    def test_no_ambient_permission_and_retry(self):
        calls = {}
        def fixture(action, target, version, text, key):
            if key in calls:
                return calls[key]
            if version != 2:
                raise ValueError("stale")
            calls[key] = (action, target, text)
            return calls[key]
        alert = {"evidence": {"id": "job", "node_version": 2, "since": 1}, "advice": "check"}
        for grants in ({}, {("create", "other"): fixture}):
            with self.assertRaises(PermissionError):
                correct(alert, "create", grants)
        for action in ("create", "revise"):
            grants = {(action, "job"): fixture}
            self.assertEqual(correct(alert, action, grants), correct(alert, action, grants))
            with self.assertRaisesRegex(ValueError, "stale"):
                correct(dict(alert, evidence=dict(alert["evidence"], node_version=1)), action, grants)
        self.assertEqual(len(calls), 2)

    def test_pre_block_observation_is_a_baseline(self):
        task = "plan-c9f429b290582cda37b40c2221a15ac3544d0f11c5ab4f43557383afee08d41d"
        row = ready(1797827182, id=task, node_version=1, downstream_count=5,
                    assigned_priority=100, effective_priority=500)
        state = {}
        model = Mock()
        self.assertEqual(poll(state, [row], {task: 1797553600473000}, model), [])
        self.assertEqual(state[task]["count"], 1)
        self.assertEqual(state[task]["since"], 1797827182)
        model.assert_not_called()

    def test_restart_and_loopback_transport(self):
        import contextlib
        import io
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from pathlib import Path
        import tempfile
        import threading
        from watcher import main

        calls = []

        class Server(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                calls.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"choices":[{"message":{"content":"Ask for help"}}]}')

        with HTTPServer(("127.0.0.1", 0), Server) as server, tempfile.TemporaryDirectory() as tmp:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(thread.join, 2)
            self.addCleanup(server.shutdown)
            args = ["watcher", str(Path(tmp, "state")), "--model", "fixture", "--port",
                    str(server.server_port), "--seconds", "10", "--observations", "2"]
            for i in range(3):
                replies = [{"environment": dict(origin="local", project="qa", principal="one")},
                           {"tasks": [{"explanation": ready(10 + 10*i, title="secret")}]},
                           {"items": []}]
                with patch("sys.argv", args), patch("watcher.read", side_effect=replies), \
                        contextlib.redirect_stdout(io.StringIO()) as output:
                    main()
                self.assertEqual(len(json.loads(output.getvalue())["alerts"]), int(i == 1))
            self.assertEqual(len(calls), 1)
            self.assertNotIn("secret", json.dumps(calls))

    def test_duplicate_or_reversed_sample_cannot_trigger(self):
        model = Mock()
        state = {}
        poll(state, [ready(20)], {}, model)
        poll(state, [ready(10)], {}, model)
        self.assertEqual(state["job"]["since"], 10)
        with self.assertRaises(ValueError):
            poll(state, [ready(30, blockers=["held"]), ready(30)], {}, model)
        model.assert_not_called()

    def test_full_window_fails_closed_and_open_list_pages(self):
        from watcher import observations
        full = {"tasks": [{"explanation": ready(1, id=str(i))} for i in range(100)]}
        with patch("watcher.read", return_value=full), self.assertRaises(ValueError):
            observations()
        with patch("watcher.read", side_effect=[
            {"tasks": [{"task": {"id": "job"}, "explanation": ready(5)}]},
            {"items": [], "next_cursor": "token"},
            {"items": [{"id": "job", "accepted_at": 500}]}]):
            self.assertEqual(observations(), ([ready(5)], {"job": 500}))

    def test_material_changes_reset(self):
        state, _ = sample(None, ready(1))
        for change in (dict(role="reviewer"), dict(downstream_count=2)):
            updated, alert = sample(state, ready(2, **change))
            self.assertEqual(updated["since"], 2)
            self.assertIsNone(alert)
