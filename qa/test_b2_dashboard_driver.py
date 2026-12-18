"""Deterministic checks for the combined qualification driver."""
from contextlib import redirect_stderr
from copy import deepcopy
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock

import b2_dashboard_driver as driver


class ScopeTests(unittest.TestCase):
    def test_local_is_default_and_dev_needs_a_reviewed_scope_and_journal(self):
        self.assertFalse(driver.options([]).dev)
        for args in (
            ["--dev"],
            ["--dev", "--origin", "https://tix.epiphytic.org", "--project", "tixology"],
            ["--scope", "/no-scope.json"],
        ):
            with self.subTest(args=args), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                driver.options(args)

    def test_reviewed_dev_grant_chain_and_terminal_are_exact(self):
        run = "sample01"
        child, parent = f"qa-dash-{run}-managed", "qa-parent"
        branch = f"/task/{parent}/"
        expires = 2000
        roles = ("issuer", "operator", "worker", "reviewer")
        keys = {name: str(index + 1) * 64 for index, name in enumerate(roles)}
        profiles = {name: f"qa-dash-{run}-{name}" for name in roles}

        def grant(role, parent_id, path, actions, delegable):
            return {"id": profiles[role], "parent_id": parent_id, "recipient": keys[role],
                    "branch": path, "actions": actions, "delegable": delegable, "expires_at": expires}

        permissions = ["read", "write", "claim", "approve"]
        issuer = grant("issuer", "standing-parent", branch, permissions, True) | {
            "issuer": "a" * 64, "tree": "task", "depth": 2, "revoked_at": None,
        }
        operator = grant("operator", issuer["id"], branch, permissions, True) | {
            "issuer": keys["issuer"], "tree": "task", "depth": 3, "revoked_at": None,
        }
        child_path = branch + child + "/"
        manifest = {"target": list(driver.DEV), "revision": "a" * 40, "run_id": run, "parent": parent,
                    "parent_path": branch, "child": child, "child_path": child_path, "keys": keys,
                    "profiles": profiles, "expires": expires, "issuer_grant": issuer, "operator_grant": operator,
                    "worker_grant": grant("worker", operator["id"], child_path, ["read", "claim"], False),
                    "reviewer_grant": grant("reviewer", operator["id"], child_path, ["read", "approve"], False),
                    "terminal": {"child": child, "pre_release": ["worker", "complete", child],
                                 "post_release": ["operator", "closeout", child]},
                    "quota_available": 1, "journal_directory": "/private/fixture",
                    "cli_sha256": "b" * 64, "fault_cli_sha256": "c" * 64}
        self.assertEqual(driver.verify_manifest(manifest, 1000).child, child)
        for field, key, value in (
            ("worker_grant", "branch", branch),
            ("reviewer_grant", "actions", ["claim", "read"]),
            ("operator_grant", "delegable", False),
            ("issuer_grant", "revoked_at", 999),
            ("terminal", "pre_release", ["operator", "revoke", child]),
            ("keys", "reviewer", keys["worker"]),
        ):
            updated = deepcopy(manifest)
            updated[field][key] = value
            with self.subTest(field=field, key=key), self.assertRaises(ValueError):
                driver.verify_manifest(updated, 1000)

    def test_exact_selection_excludes_wrong_route_run_and_redaction(self):
        target = driver.Target("http://127.0.0.1:8765", "fixture", "child")
        event = {"event_id": "event-1", "type": "command_execution",
                 "payload": {"command": "git [redacted]", "exit_code": 0}}
        body = json.dumps({"run_id": "enrolled", "events": [event]}).encode()
        self.assertIsNone(driver.select_batch(target, "/tasks/other/actions", body, "enrolled"))
        self.assertIsNone(driver.select_batch(target, target.actions, body, "other-run"))
        changed = body.replace(b"git [redacted]", b"secret")
        self.assertIsNone(driver.select_batch(target, target.actions, changed, "enrolled"))
        self.assertEqual(driver.select_batch(target, target.actions, body, "enrolled"),
                         (hashlib.sha256(body).hexdigest(), ["event-1"]))
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            driver.select_batch(target, target.actions,
                                json.dumps({"run_id": "enrolled", "events": [event, event]}).encode(),
                                "enrolled")


class RecoveryTests(unittest.TestCase):
    def test_fault_off_control_fails_pending_assertion(self):
        with self.assertRaisesRegex(ValueError, "pending transport"):
            driver.pending_witness("accepted", None)
        driver.pending_witness("pending", "transport_or_session_unavailable")

    def test_receipt_and_order_must_match_before_and_after_retry(self):
        receipt = {"receipts": [{"event_id": "first", "cursor": "1" * 32},
                                {"event_id": "second", "cursor": "2" * 32}]}
        rows = [{"event_id": name, "run_id": "run", "generation": "generation",
                 "command": "git [redacted]", "exit_code": 0} for name in ("second", "first")]
        driver.recovery_witness(receipt, receipt, rows, rows, "run", "generation")
        for recovered, after in ((receipt, rows[::-1]), (receipt, rows + rows[:1]),
                                 ({"receipts": receipt["receipts"][::-1]}, rows)):
            with self.assertRaises(ValueError):
                driver.recovery_witness(receipt, recovered, rows, after, "run", "generation")

    def test_dev_journal_blocks_a_second_child_while_disposition_is_pending(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            first = root / "qa-dash-before-managed.json"
            planned = root / "qa-dash-after0-managed.json"
            target = driver.Target(*driver.DEV, planned.stem)
            state = {"target": list(driver.DEV), "parent": "/task/fixture/", "phase": "review"}
            with driver.new_journal(first, state):
                with self.assertRaisesRegex(ValueError, "unresolved"):
                    with driver.dev_journal_guard(planned, target, state["parent"]):
                        self.fail("admitted a second child")
            driver.save(first, state | {"phase": "complete"})
            with driver.dev_journal_guard(planned, target, state["parent"]):
                self.assertFalse(planned.exists())

    def test_uncertain_review_write_reads_exact_receipt_before_any_retry(self):
        body = {"operation_id": "operation"}
        receipt = {"operation_id": "operation", "state": "accepted"}
        sessions = Mock()
        sessions.call.side_effect = driver.CommandFailed("write lost", status=502)
        sessions.get.return_value = receipt
        self.assertEqual(driver.review_receipt(sessions, "reviewer", "/decision", "/receipts/operation", body),
                         (receipt, True))
        sessions.call.assert_called_once_with("reviewer", "request", "POST", "/decision", body=body)
        sessions.get.assert_called_once_with("reviewer", "/receipts/operation")
        sessions.reset_mock()
        sessions.get.side_effect = driver.CommandFailed("missing", status=404)
        with self.assertRaises(driver.CommandFailed):
            driver.review_receipt(sessions, "reviewer", "/decision", "/receipts/operation", body)
        sessions.call.assert_called_once()

    def test_journal_will_not_reuse_existing_or_symlinked_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            journal = Path(tmp).resolve() / "journal.json"
            with driver.new_journal(journal, {"child": "fixture"}) as state:
                self.assertEqual(json.loads(journal.read_text()), state)
                self.assertEqual(journal.stat().st_mode & 0o777, 0o600)
                with self.assertRaisesRegex(ValueError, "already exists"):
                    with driver.new_journal(journal, {}):
                        self.fail("opened existing journal")
            link = journal.with_name("link")
            link.symlink_to(journal)
            with self.assertRaisesRegex(ValueError, "already exists"):
                with driver.new_journal(link, {}):
                    self.fail("opened linked journal")


def broker_case(root, cli, variant, case):
    """Run product HostRun delivery with a fixture-only native broker."""
    from activity import HostRun, Outbox
    from b2_dashboard_transport import wrapper
    from dev_command_history import FIRST, PROJECT, request
    from test_action_response_loss import OPERATOR, WORKER

    env = dict(os.environ)
    target = driver.Target(env["TIXOLOGY_ORIGIN"], PROJECT, FIRST)
    witness = {key: value for key, value in env.items() if not key.startswith("TIXOLOGY_SESSION_")}
    witness["TIXOLOGY_SECRET_KEY"] = f"{1:064x}"

    class Witness:
        def get(self, role, route):
            assert role == "operator"
            return request(cli, witness, "GET", route)[0]

    reader = Witness()
    reader.target = target
    assert request(cli, witness, "GET", target.task + "/status")[0]["status"] == "open"
    assert OPERATOR != WORKER
    claim, _ = request(cli, env, "POST", target.task + "/claim", json.dumps({"lease_seconds": 120}))
    status = reader.get("operator", target.task + "/status")
    assert (status["generation"], status["claimant"]) == (claim["generation"], WORKER)
    transport = driver.managed.private_dir(root / "transport")
    armed = case != "control"
    if case == "abandoned":
        # Simulate termination after durable custody of the first attempt but
        # before proof of the result. Neither a receipt nor a retry is safe.
        (transport / "attempted").touch()
    driver.save(transport / "claim.json", {"generation": claim["generation"]})
    executable = wrapper(transport, cli, variant, {
        "target": driver.asdict(target), "signer": WORKER, "armed": armed,
    })
    directory = root / "state/tixology/action-outbox"
    outbox = Outbox(directory, "335e563d22634e43ac41813ef7ef8a72")
    enrolled = (target.origin, WORKER, target.project)
    run_id = outbox.begin(*enrolled, FIRST, claim["generation"], "codex")
    now = int(time.time() * 1000)
    assert outbox.record(run_id, [("command_execution", {
        "command": driver.REDACTED, "completed_at_ms": now, "exit_code": 0,
    })], now // 1000)
    host = HostRun(outbox, executable, enrolled, env, run_id)
    host.start()
    if case == "abandoned":
        try:
            driver.managed.until(lambda: outbox.deliveries(run_id)[-1][2], limit=6)
            assert not (transport / "lost.json").exists(), "an unresolved first send was retried"
            assert all(row["type"] != "command_execution" for row in reader.get("operator", target.actions)["actions"])
            driver.pending_witness(*outbox.deliveries(run_id)[-1][1:])
            driver.save(root / "result.json", {"abandoned_attempt_blocked": True})
        finally:
            host.stopped.set()
            host.thread.join(6)
        return
    try:
        # Wait for the built caller fault, signed read and exact product retry.
        report = driver.observe_loss(root, transport, reader, armed)
    finally:
        assert host.finish(0)
    driver.save(root / "result.json", report)


RUNTIME_KEYS = ("TIX_COMBINED_CLI", "TIX_COMBINED_FAULT_CLI", "TIX_COMBINED_BROKER")


@unittest.skipUnless(all(os.environ.get(key) for key in RUNTIME_KEYS),
                     "set the normal, QA fault and libtest broker binary paths")
class TransportIntegrationTests(unittest.TestCase):
    def qualify(self, *, native=None, workerd=None):
        from dev_command_history import FIRST, PROJECT, ServiceRelay, fixture_environment, request, serving
        from run import native as sqlite, worker
        from test_action_response_loss import OPERATOR, WORKER, harness

        cli, variant, broker = (Path(os.environ[key]).resolve() for key in RUNTIME_KEYS)
        reports = []
        for case in ("control", "armed", "abandoned"):
            armed = case == "armed"
            relay = ServiceRelay()
            with tempfile.TemporaryDirectory(prefix="b2-driver-http-", dir="/tmp") as directory:
                root = Path(directory).resolve()
                with serving(relay.handler()) as (_, origin):
                    env = fixture_environment(root) | {"TIXOLOGY_ORIGIN": origin, "TIXOLOGY_PROJECT": PROJECT}
                    local = (sqlite(root / "service", executable=native, environment=env, advertised_origin=origin)
                             if native else worker(root / "service", config=workerd, advertised_origin=origin))
                    with local as upstream:
                        relay.upstream = driver.urlsplit(upstream).port
                        issuer = env | {"TIXOLOGY_SECRET_KEY": f"{1:064x}"}
                        for path, body in (
                            ("/bootstrap", {"recipient": OPERATOR}),
                            ("/nodes", {"id": FIRST, "path": f"/task/{FIRST}/", "title": "Combined response loss"}),
                            ("/grants", {"id": "worker", "parent_id": "root-task", "recipient": WORKER,
                                         "branch": f"/task/{FIRST}/", "actions": ["read", "claim"]}),
                        ):
                            request(cli, issuer, "POST", path, json.dumps(body))
                        command = [sys.executable, "-B", str(Path(__file__).resolve()), "_broker",
                                   str(root), str(cli), str(variant), case]
                        env["TIX_QA_BROKER_COMMAND"] = json.dumps(command)
                        subprocess.run(harness(broker, "fixture_broker"), env=env, cwd=root, check=True, timeout=45)
                        result = driver.read(root / "result.json")
                        if case == "abandoned":
                            self.assertEqual(result, {"abandoned_attempt_blocked": True})
                            self.assertEqual(relay.counts[f"POST /projects/{PROJECT}/tasks/{FIRST}/actions"], 1)
                            continue
                        self.assertEqual(result["losses"], int(armed))
                        self.assertEqual(result["commands"], 1)
                        reports.append(result)
                        all_batches = relay.counts[f"POST /projects/{PROJECT}/tasks/{FIRST}/actions"]
                        # Start, command and end batches. The faulted run also replays the command.
                        self.assertEqual(all_batches, 3 + int(armed))
                        self.assertEqual(relay.counts[f"POST /projects/{PROJECT}/tasks/{FIRST}/actions/runs"], 1)
                        self.assertFalse(relay.lost)
        print(json.dumps(reports, sort_keys=True))

    @unittest.skipUnless(os.environ.get("TIX_COMBINED_NATIVE"), "supply the SQLite backend")
    def test_sqlite(self):
        self.qualify(native=Path(os.environ["TIX_COMBINED_NATIVE"]))

    @unittest.skipUnless(os.environ.get("TIX_COMBINED_WORKER_CONFIG"), "supply the local workerd config")
    def test_workerd(self):
        self.qualify(workerd=Path(os.environ["TIX_COMBINED_WORKER_CONFIG"]))


class DevGuestTests(unittest.TestCase):
    def test_isolated_guest(self):
        import socket
        from unittest.mock import patch
        with tempfile.TemporaryDirectory(dir="/tmp") as root, socket.socket(socket.AF_UNIX) as bus:
            path = Path(root).resolve()
            (path/"home").mkdir(mode=0o700)
            bus.bind(str(path / "bus"))
            env = {"TIX_QA_PRIVATE_SESSION": "1", "TIX_QA_LINUX_VM": "1", "HOME": str(path/"home"),
                   "DBUS_SESSION_BUS_ADDRESS": "unix:path=" + str(path / "bus"),
                   "XDG_RUNTIME_DIR": str(path)}
            with patch.dict(os.environ, env, clear=True), patch.object(sys, "platform", "linux"), \
                 patch.object(driver.socket, "if_nameindex", return_value=[(1, "lo")]) as interfaces, \
                 patch.object(driver.socket, "getaddrinfo", return_value=[(None, None, None, None, ("127.0.0.2", 443))]) as dns, \
                 patch.object(driver.subprocess, "run", return_value=Mock(returncode=1, stdout="none")) as container, \
                 patch.object(driver.subprocess, "check_output", return_value="apple\n") as vm, \
                 patch.object(Path, "read_text", return_value="1 0 8:1 / / rw - ext4 /dev/root rw\n") as mounts:
                self.assertEqual(driver.dev_keyring(), {k: env[k] for k in (
                    "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR")})
                self.assertEqual(container.call_args.args[0][0], "/usr/bin/bwrap")
                with patch.object(driver.subprocess, "check_output", side_effect=subprocess.CalledProcessError(1, "vm")), self.assertRaises(ValueError):
                    driver.dev_keyring()
                with patch.object(driver.subprocess, "run", side_effect=[
                    Mock(returncode=1, stdout="none"), subprocess.CalledProcessError(1, "bwrap")
                ]), self.assertRaisesRegex(ValueError, "worker credential isolation failed"):
                    driver.dev_keyring()
                with patch.object(Path, "read_text", side_effect=[
                    "1 0 8:1 / / rw - ext4 /dev/root rw\n",
                    "0000: 0002 0000 10000 0001 01 123 @private-bus\n",
                ]), self.assertRaisesRegex(ValueError, "abstract"):
                    driver.dev_keyring()
                for key in (*env, "SSH_AUTH_SOCK"):
                    with self.subTest(key=key), patch.dict(os.environ, {key: "invalid"}), self.assertRaises(ValueError):
                        driver.dev_keyring()
                for mock, value in [(interfaces, [(1, "lo"), (2, "eth0")]),
                                    (dns, [(None, None, None, None, ("192.0.2.1", 443))]),
                                    (container, Mock(returncode=0, stdout="docker")), (vm, "none\n"), (mounts, "2 0 8:2 / /Users rw - virtiofs host rw\n")]:
                    previous, mock.return_value = mock.return_value, value
                    with self.assertRaises(ValueError):
                        driver.dev_keyring()
                    mock.return_value = previous

    def test_worker_hides_private_bus_and_home(self):
        args = driver.isolate_worker(["python3", "_launch"], {"XDG_RUNTIME_DIR": "/tmp/private"})
        self.assertIn("--unshare-pid", args)
        self.assertIn("--proc", args)
        self.assertGreater(args.index("--dev"), args.index("--bind"))
        self.assertEqual(args[args.index("--dev") + 1], "/dev")
        self.assertEqual(args[args.index("--tmpfs") + 1], "/tmp/private")
        self.assertIn(("--tmpfs", "/run"), list(zip(args, args[1:])))
        self.assertIn("DBUS_SESSION_BUS_ADDRESS", args)
        self.assertIn("XDG_RUNTIME_DIR", args)
        self.assertEqual(args[-2:], ["python3", "_launch"])
        self.assertEqual(driver.isolate_worker(["local"], {}), ["local"])

    def test_macos_still_requires_vm(self):
        from unittest.mock import patch
        with patch.object(sys, "platform", "darwin"), patch.object(driver.managed, "require_isolated_vm") as gate:
            self.assertEqual(driver.dev_keyring(), {})
            gate.assert_called_once()


if __name__ == "__main__":
    if sys.argv[1:2] == ["_broker"]:
        broker_case(*(Path(value) for value in sys.argv[2:5]), sys.argv[5])
    else:
        unittest.main()
