"""Check the standalone dashboard qualification inputs."""

from copy import deepcopy
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import time
import unittest

from dashboard_standalone import check_browser, completed_cases
from dev_command_history import fixture_environment
from run import native


PARENT = "/task/fixture/"
TICKETS = ["fixture-first", "fixture-second"]
RECORDS = [
    [("git [redacted]", 0, 105), ("git [redacted]", 7, 104), ("git [redacted]", 0, 103)],
    [("[redacted]", 1, 106)],
]


def receipt():
    return {
        "target": ["https://tix.dev.epiphytic.org", "tixology"],
        "parent": PARENT,
        "created": TICKETS,
        "disposition": {
            ticket: {"id": ticket, "path": PARENT + ticket + "/", "status": "completed"}
            for ticket in TICKETS
        },
        "grants": {"old-reader": {"revocation": {"id": "old-reader", "revoked_at": 100}}},
        "retired": {"old-reader": {"id": "old-reader", "revoked_at": 100}},
        "worker": [
            {"ticket": ticket, "records": [
                {"command": command, "exit_code": code, "completed_at_ms": time}
                for command, code, time in records
            ]}
            for ticket, records in zip(TICKETS, RECORDS)
        ],
    }


class CompletedCases(unittest.TestCase):
    def test_preserves_exact_order_and_separates_the_siblings(self):
        cases = completed_cases(receipt())
        self.assertEqual([case["ticket"] for case in cases], TICKETS)
        self.assertEqual([case["sibling"] for case in cases], TICKETS[::-1])
        self.assertEqual([case["entries"] for case in cases],
                         [[list(record) for record in records] for records in RECORDS])

    def test_refuses_incomplete_out_of_scope_or_unredacted_evidence(self):
        original = receipt()
        for name, change in (
            ("unsettled", lambda row: row["disposition"][TICKETS[0]].update(status="open")),
            ("outside", lambda row: row["disposition"][TICKETS[0]].update(path="/task/outside/")),
            ("grant", lambda row: row["retired"].clear()),
            ("empty grants", lambda row: (row["grants"].clear(), row["retired"].clear())),
            ("order", lambda row: row["worker"][0]["records"].reverse()),
            ("unredacted", lambda row: row["worker"][0]["records"][0].update(command="private")),
            ("target", lambda row: row.update(target=["https://example.invalid", "tixology"])),
        ):
            with self.subTest(name=name):
                row = deepcopy(original)
                change(row)
                with self.assertRaises(ValueError):
                    completed_cases(row)


@unittest.skipUnless(os.environ.get("TIX_QA_STANDALONE_TEST"), "requires the CLI test and native binaries")
class StandaloneLoopback(unittest.TestCase):
    def test_native_reader_and_chrome(self):
        test = Path(os.environ["TIX_QA_STANDALONE_TEST"]).resolve(strict=True)
        server = Path(os.environ["TIX_QA_STANDALONE_NATIVE"]).resolve(strict=True)
        saved = os.environ.get("TIX_QA_STANDALONE_RECEIPT")
        cases = completed_cases(json.loads(Path(saved).read_text()) if saved else receipt())
        with tempfile.TemporaryDirectory(prefix="tix-standalone-local-") as directory:
            root = Path(directory)
            env = fixture_environment(root)
            store = root / "mock-key-store"
            store.mkdir(mode=0o700)
            env.update(HOME=directory, TIX_TEST_WORKER_STORE=str(store))
            with native(root / "db", executable=server, environment=env) as origin:
                self.exercise(root, env, test, origin, cases)

    def exercise(self, root, env, test, origin, cases):
        project = "dashboard-standalone"
        cli = root / "tix"
        invocation = [test, "--exact", "dashboard::native_tests::dashboard_standalone_fixture_cli",
                      "--ignored", "--nocapture", "--"]
        cli.write_text("#!/bin/sh\nexec " + shlex.join(map(str, invocation)) + ' "$@"\n')
        cli.chmod(0o700)

        def call(*args, actor=1, identity=None, body=None, denied=False):
            credentials = {"TIXOLOGY_SECRET_KEY": f"{actor:064x}"} if identity is None else {}
            signer = [] if identity is None else ["--identity-file", identity]
            result = subprocess.run([cli, "--origin", origin, "--project", project, *signer, *args],
                                    cwd=root, env=env | credentials,
                                    input=json.dumps(body) if body is not None else "",
                                    text=True, capture_output=True, timeout=10)
            if denied:
                self.assertNotEqual(result.returncode, 0)
                self.assertRegex(result.stderr, r"HTTP (403|404)\b")
                return
            self.assertEqual(result.returncode, 0, result.stderr)
            return result.stdout.splitlines()[-1]

        def post(route, body, actor=1):
            return json.loads(call("request", "POST", route, "--json", "-", actor=actor, body=body))

        post("/bootstrap", {"recipient": call("pubkey")})
        post("/nodes", {"id": "private", "path": "/task/private/", "title": "Private control"})
        now = int(time.time())
        for index, case in enumerate(cases):
            ticket = case["ticket"]
            route = "/tasks/" + ticket
            post("/nodes", {"id": ticket, "path": case["path"], "title": ticket})
            claim = post(route + "/claim", {"lease_seconds": 60})
            run = f"{now * 1000:012x}70008000{index + 1:012x}"
            post(route + "/actions/runs", dict(project=project, task=ticket, generation=claim["generation"],
                                             run_id=run, worktree_id="3" * 32, host="codex"))
            events = [dict(event_id=f"record-{i}", observed_at=now, version=1, type="command_execution",
                           payload=dict(command=command, exit_code=code, completed_at_ms=completed))
                      for i, (command, code, completed) in enumerate(reversed(case["entries"]))]
            post(route + "/actions", {"run_id": run, "events": events})
            post(route + "/complete", {"token": claim["token"], "revision": claim["revision"]})

        expires = now + 180
        operator = call("pubkey", actor=2)
        for index, case in enumerate(cases):
            post("/grants", dict(id=f"scoped-provisioner-{index}", parent_id="root-task", branch=case["path"],
                                 recipient=operator, actions=["read"], delegable=True, expires_at=expires))
        identity = root / "reader.json"
        scopes = [scope for case in cases for scope in ("--grant", "read:" + case["path"])]
        provision = json.loads(call("subagent", "new", "--nogrants", "--operation", "fixture-reader",
                                    "--identity-out", identity, *scopes, actor=2))
        reader = provision["identity"]["public_key"]
        self.assertEqual(json.loads(identity.read_text()), provision["identity"])
        self.assertEqual(
            [(g["recipient"], g["parent_id"], g["branch"], g["actions"], g["delegable"], g["expires_at"])
             for g in provision["result"]["grants"]],
            [(reader, f"scoped-provisioner-{i}", c["path"], ["read"], False, expires)
             for i, c in enumerate(cases)],
        )
        # This file contains public lifecycle metadata. The key is in the mock store.
        [inventory] = (Path(env["XDG_STATE_HOME"]) / "tixology/credentials").glob("*.json")
        profile = provision["identity"]["profile"]
        lifecycle = json.loads(inventory.read_text())["workers"][profile]
        self.assertEqual((lifecycle["public_key"], lifecycle["origin"], lifecycle["project"]),
                         (reader, origin, project))
        self.assertEqual(lifecycle["dashboard_branches"], sorted(c["path"] for c in cases))
        call("read", "private", identity=identity, denied=True)
        for case in cases:
            result = check_browser(cli, identity, case, cwd=root, env=env, target=(origin, project))
            self.assertEqual(result["rendered_commands"], len(case["entries"]))
            self.assertEqual(result["sibling_http_status"], 404)
            print(json.dumps(result))
        wrong = deepcopy(cases[0])
        wrong["entries"][-1][1] += 1
        with self.assertRaisesRegex(RuntimeError, "Standalone Chrome projection check failed"):
            check_browser(cli, identity, wrong, cwd=root, env=env, target=(origin, project))
        revoked = json.loads(call("subagent", "revoke", reader, actor=2))
        self.assertEqual((revoked["assignee"], revoked["revoked"]), (reader, len(cases)))
        for case in cases:
            call("read", case["ticket"], identity=identity, denied=True)
        self.assertTrue(json.loads(inventory.read_text())["workers"][profile]["processes"])
        call("credentials", "gc")
        self.assertNotIn(profile, json.loads(inventory.read_text())["workers"])
        self.assertFalse((Path(env["TIX_TEST_WORKER_STORE"]) / profile).exists())


if __name__ == "__main__":
    unittest.main()
