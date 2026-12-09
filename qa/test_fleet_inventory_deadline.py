"""Verify the fleet inventory deadline with synthetic responses on Python 3.11+.

Set FLEET_OPERATOR_DIR to the reviewed host operator bundle and FLEET_GITHUB_API
to the deployed github_api.py. From the repository root, verify the inputs with

    (cd "$FLEET_OPERATOR_DIR" && shasum -a 256 resize_live.py resize_operator.py test_resize_operator.py)
    shasum -a 256 "$FLEET_GITHUB_API"

The corrected operator and its supporting files have these SHA-256 digests.

    e0d36b034ec017a6b52e52107e9c9c1cbed3148fbc5196dc4a28bdbdd5a83fbc  resize_live.py
    76ee440920a17ab25763e1bd16c9979cec18ef402abd3d3777875925fa021844  resize_operator.py
    d8d6b1c9e7036a46a5bbdce2ad75114aa9431f397ec8fc695bd8446e5c15210a  test_resize_operator.py
    37faa794bd33d2c370b14bab523818a58e005b9eed5b9d62ca129857e901bb21  github_api.py

Run python3 -B qa/test_fleet_inventory_deadline.py -v with both variables exported.
"""

import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit


ACCOUNTS = [
    {"login": "fixture-org", "kind": "organization", "installation_id": 1},
    {"login": "fixture-one", "kind": "user", "installation_id": 2},
    {"login": "fixture-two", "kind": "user", "installation_id": 3},
]
REPOS = {
    2: [f"fixture-one/r{i}" for i in range(101)],
    3: [f"fixture-two/r{i}" for i in range(23)],
}
RUNNER_PATHS = ["/orgs/fixture-org/actions/runners"] + [
    f"/repos/{name}/actions/runners" for repos in REPOS.values() for name in repos
]
LAST = RUNNER_PATHS[-1]


class Response(io.BytesIO):
    def __init__(self, data, headers, status, on_read):
        super().__init__(json.dumps(data).encode())
        self.code = status
        self.headers = headers
        self.on_read = on_read

    def read(self, size=-1):
        self.on_read()
        return super().read(size)


class InventoryFixture:
    def __init__(self):
        self.now = 0.0
        self.calls = []
        self.fault = None

    def open(self, request, *, timeout):
        url = urlsplit(request.full_url)
        assert url.netloc == "api.github.com", url.netloc
        path = url.path
        page = parse_qs(url.query).get("page", ["1"])[0]
        method = request.get_method()
        if method == "POST":
            assert path in {f"/app/installations/{i}/access_tokens" for i in (1, 2, 3)}, path
            permissions = json.loads(request.data)["permissions"]
            assert permissions and set(permissions.values()) == {"read"}, permissions
        else:
            assert method == "GET", method

        self.calls.append((path, page, timeout))
        self.now += 1.3 if self.fault == "deadline" else 0.8
        headers = {}
        status = 200
        lag = 0
        if method == "POST":
            iid = path.split("/")[3]
            data = {"token": f"fixture-{iid}", "expires_at": "2099-01-01T00:00:00Z"}
        elif path == "/app/installations":
            data = [
                {"id": item["installation_id"],
                 "account": {"login": item["login"], "type": item["kind"].title()}}
                for item in ACCOUNTS
            ]
            if self.fault == "missing-installation":
                data.pop()
        elif path == "/installation/repositories":
            iid = int(request.headers["Authorization"].rsplit("-", 1)[1])
            names = REPOS[iid]
            if page == "1" and len(names) > 100:
                headers["Link"] = f'<https://api.github.com{path}?page=2>; rel="next"'
            selection = names[:100] if page == "1" else names[100:]
            data = {"repositories": [{"full_name": name} for name in selection]}
        elif path in RUNNER_PATHS:
            data = {"runners": []}
            if path == LAST:
                if self.fault == "busy" and page == "1":
                    headers["Link"] = f'<https://api.github.com{path}?page=2>; rel="next"'
                elif self.fault == "busy":
                    data["runners"] = [{"name": "laptop-ci-" + "f" * 32, "id": 1, "busy": True}]
                elif self.fault == "missing-runners":
                    data = {}
                elif self.fault == "unavailable":
                    status = 503
                elif self.fault == "late-body":
                    lag = 180
        else:
            raise AssertionError(f"Unexpected request {method} {path}")

        def on_read():
            self.now += lag

        return Response(data, headers, status, on_read)


def load_api(path):
    spec = importlib.util.spec_from_file_location("fixture_github_api", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@unittest.skipUnless(
    os.environ.get("FLEET_OPERATOR_DIR") and os.environ.get("FLEET_GITHUB_API"),
    "Set FLEET_OPERATOR_DIR and FLEET_GITHUB_API to the reviewed inputs",
)
class DeadlineQualification(unittest.TestCase):
    def setUp(self):
        for target in ("socket.create_connection", "socket.socket.connect", "subprocess.Popen"):
            self.enterContext(patch(target, side_effect=AssertionError(f"Unexpected {target}")))
        self.enterContext(patch.object(sys, "path", [os.environ["FLEET_OPERATOR_DIR"], *sys.path]))
        import resize_live
        import resize_operator
        import test_resize_operator

        self.live = resize_live
        self.operator = resize_operator
        self.operator_tests = test_resize_operator
        self.transport = InventoryFixture()
        api = load_api(os.environ["FLEET_GITHUB_API"])
        self.enterContext(patch.object(api.GitHubClient, "_jwt", return_value="fixture-jwt"))
        self.enterContext(patch.object(api.urllib.request, "build_opener",
                                      side_effect=lambda *_a, **_kw: SimpleNamespace(open=self.transport.open)))
        self.enterContext(patch.object(self.live.time, "monotonic", side_effect=lambda: self.transport.now))
        self.fleet = object.__new__(self.live.LiveFleet)
        self.fleet.api = api
        self.fleet.cfg = Mock(return_value={"app_id": 1, "app_key_file": "/fixture", "accounts": ACCOUNTS})
        self.fleet.observed = {}
        self.status = {
            "workers": {}, "vms": {"laptop-linux": "stopped", "laptop-macos": "suspended"},
            "admission": {"queue": [], "leases": [], "paused": False},
        }
        self.fleet.guard = SimpleNamespace(quiescent=lambda status, paused: not any(
            (status["admission"]["queue"], status["admission"]["leases"],
             status["admission"]["paused"] is not paused)
        ))
        self.fleet.pressure = Mock()
        self.fleet.snapshot = Mock(return_value=(None, self.status))
        self.fleet.ledger = Mock(return_value={"installation": "laptop-ci", "intents": {}, "runners": {}})
        self.fleet.linux_state = Mock(return_value=(False, 6144))
        self.fleet.instance = Mock(return_value=(None, "suspended"))
        self.fleet.verify_listener_cleanup = Mock()

    def assert_full_scan(self, final_page=False):
        paths = [(path, page) for path, page, _ in self.transport.calls if path in RUNNER_PATHS]
        expected = [(path, "1") for path in RUNNER_PATHS]
        if final_page:
            expected.append((LAST, "2"))
        self.assertEqual(paths, expected)
        self.assertEqual(
            [page for path, page, _ in self.transport.calls if path == "/installation/repositories"],
            ["1", "2", "1"],
        )

    def test_full_delayed_inventory(self):
        self.fleet.gate(False, True, natural=True)
        self.assert_full_scan()
        self.assertEqual(self.fleet.observed["runner_installations"], 3)
        self.assertEqual(self.fleet.observed["runner_scopes"], 125)
        self.assertGreater(self.transport.now, 45)
        self.assertLess(self.transport.now, 180)
        self.assertEqual(self.fleet.snapshot.call_count, 2)
        print(f"idle inventory: {len(self.transport.calls)} requests, {self.transport.now:.1f}s virtual time")

    def test_busy_on_final_page_blocks_gate(self):
        self.transport.fault = "busy"
        with self.assertRaisesRegex(self.operator.DrainHold, "^registration-without-idle-worker$"):
            self.fleet.gate(False, True, natural=True)
        self.assert_full_scan(final_page=True)
        self.assertEqual(self.fleet.observed["assigned"], 1)

    def test_incomplete_inventory_holds(self):
        for fault in ("missing-installation", "missing-runners", "unavailable"):
            with self.subTest(fault=fault):
                self.transport.fault = fault
                self.fleet.snapshot.reset_mock()
                with self.assertRaises(self.operator.DrainHold):
                    self.fleet.gate(False, True, natural=True)
                self.assertEqual(self.fleet.snapshot.call_count, 1)
        final_requests = [p for p, _, _ in self.transport.calls if p == LAST]
        self.assertEqual(len(final_requests), 5)

    def test_deadline_bounds_transport_retry(self):
        self.transport.fault = "deadline"

        def timeout_last(request, timeout):
            started = self.transport.now
            response = self.transport.open(request, timeout=timeout)
            if urlsplit(request.full_url).path == LAST:
                response.close()
                self.transport.now = started + timeout
                raise TimeoutError
            return response

        self.fleet.api.urllib.request.build_opener.side_effect = (
            lambda *_a, **_kw: SimpleNamespace(open=timeout_last)
        )
        with self.assertRaisesRegex(self.operator.DrainHold, "^github-inventory-deadline$"):
            self.fleet.gate(False, True, natural=True)
        self.assert_full_scan()
        self.assertEqual(self.fleet.snapshot.call_count, 1)

    def test_final_body_after_deadline_holds(self):
        self.transport.fault = "late-body"
        with self.assertRaisesRegex(self.operator.DrainHold, "^github-inventory-deadline$"):
            self.fleet.gate(False, True, natural=True)
        self.assert_full_scan()

    def test_local_work_arrives_during_inventory(self):
        latest = {**self.status, "admission": {**self.status["admission"], "queue": ["new-work"]}}
        self.fleet.snapshot.side_effect = [(None, self.status), (None, latest)]
        with self.assertRaisesRegex(self.operator.DrainHold, "^broker-work-or-listeners$"):
            self.fleet.gate(False, True, natural=True)
        self.assert_full_scan()

    def test_operator_retries_after_post_pause_hold(self):
        mock_fleet = self.operator_tests.Fake()
        original = mock_fleet.files.copy()
        plan = self.operator.Plan(self.operator_tests.NEW, self.operator.sha(self.operator_tests.OLD),
                                  {key: self.operator.sha(value) for key, value in original.items()})
        stop = mock_fleet.stop_agent
        fixture_gate = mock_fleet.gate

        def gate(paused, online, *, natural=False):
            check = self.fleet.gate if online else fixture_gate
            check(paused, online, natural=natural)

        mock_fleet.gate = gate

        def snapshot():
            status = {**self.status, "admission": {**self.status["admission"], "paused": mock_fleet.paused}}
            return None, status

        self.fleet.snapshot.side_effect = snapshot

        def stop_after_scan():
            self.transport.fault = "unavailable"
            self.fleet.gate(True, True, natural=True)
            stop()

        mock_fleet.stop_agent = stop_after_scan
        with tempfile.TemporaryDirectory() as work:
            journal = self.operator.Journal(Path(work).resolve())
            with self.assertRaises(self.operator.DrainHold):
                self.operator.run(mock_fleet, journal, plan, "apply")
            self.assertEqual(mock_fleet.calls, ["pause", "resume"])
            self.assertEqual(mock_fleet.files, original)
            self.assertEqual(journal.receipt()["next"], 0)
            self.transport.fault = None

            def retry_stop():
                self.fleet.gate(True, True, natural=True)
                stop()

            mock_fleet.stop_agent = retry_stop
            self.assertEqual(self.operator.run(mock_fleet, journal, plan, "apply"), "applied")
            self.assertEqual(mock_fleet.calls.count("stop-agent"), 1)


if __name__ == "__main__":
    unittest.main()
