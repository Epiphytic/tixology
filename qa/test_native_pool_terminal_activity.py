"""Qualify retained terminal activity against staged native-pool source."""
import argparse
from contextlib import closing
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from agent_activity import Outbox, send_action
from run import native

SOURCE = Path(__file__).resolve().parents[1] / "integrations/native-pool"
NOW = 1796878800
ACTOR = "a" * 64
SCOPE = ("https://tix.dev.epiphytic.org", ACTOR, "tixology")


def load(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def record_history(box, run, observed, *, extended=False):
    commands = [("git_command", dict(operation="status", outcome="success", elapsed_ms=i))
                for i in range(22 if extended else 14)]
    gaps = [("coverage_gap", {"count": 1, "reason": "unavailable", "from": observed, "to": observed})] * 12
    extra = [
        ("file_batch", {"changes": [{"operation": "modify", "path": "src/main.rs"}]}),
        ("git_ref_update", {"ref": "HEAD", "scope": "worktree", "new": "a" * 40}),
    ] if extended else []
    return box.record(run, [*commands, *gaps, *extra], observed)


class TerminalActivity(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        for name in ("guardian.py", "expired_reassignment.py", "recovery-common.py",
                     "detached_release.py", "builder_roster.py", "provider_capacity.py", "launch.py",
                     "detached_reassignment.py"):
            source = options.runtime / name
            if name == "expired_reassignment.py" and options.source:
                source = options.source
            if name in ("launch.py", "detached_reassignment.py") and not source.exists():
                continue
            shutil.copyfile(source, self.root / name)
        self.enterContext(patch.object(sys, "path", [str(self.root), *sys.path]))
        for name in ("expired_reassignment", "detached_release", "provider_capacity", "builder_roster"):
            self.addCleanup(sys.modules.pop, name, None)
        self.guardian = load(self.root / "guardian.py")
        self.expiry = self.guardian.expiry
        self.operator = load((SOURCE if options.source else options.runtime) / "detached_reassignment.py")
        self.git_dir = self.root / "fixture-git-dir"
        self.git_dir.mkdir()
        self.state = {"XDG_STATE_HOME": str(self.root / "state")}
        self.box = Outbox(self.root / "state/tixology/action-outbox", "b" * 32)
        info = self.git_dir.stat()
        marker = self.git_dir / "tixology-activity-worktree"
        marker.write_text(f"{self.box.worktree} {info.st_dev} {info.st_ino}\n")
        marker.chmod(0o600)
        self.old = dict(ticket="custody", owner=ACTOR, generation="c" * 64,
                        expires_at=NOW - 1, worktree=str(self.git_dir), path="/task/pool/custody/")
        self.reads = {}
        self.calls = []

    def read(self, route):
        self.calls.append(route)
        if "/actions?" in route:
            route, limit = route.rsplit("&limit=", 1)
            page = self.reads[route]
            actions = page["actions"][:int(limit)]
            return {**page, "actions": actions,
                    "has_more": page["has_more"] or len(actions) < len(page["actions"]),
                    "next_cursor": actions[-1]["cursor"] if actions else None}
        return self.reads.get(route)

    def fake_history(self):
        for i, ticket in enumerate(("earlier", "qualification")):
            generation = str(i + 1) * 64
            run = self.box.begin(*SCOPE, ticket, generation, "codex", now=NOW - 20 + i)
            route = f"/tasks/{ticket}"
            self.assertTrue(record_history(self.box, run, NOW - 18, extended=bool(i)))
            self.box.end(run, "success", now=NOW - 2)
            binding = {}
            actions = []

            def deliver(path, body):
                if path.endswith("/runs"):
                    binding.update(body, reporter=ACTOR)
                    return "accepted", None
                if body["events"][0]["type"] == "run_end":
                    return "undelivered", "action_stale_claim"
                for event in body["events"]:
                    actions.append({**event, "binding": binding, "cursor": f"{len(actions) + 1:032x}",
                                    "received_at": NOW - 18, "future_clock": False})
                return "accepted", None

            self.assertTrue(self.box.flush(*SCOPE, deliver))
            self.assertEqual(len(actions), (27, 37)[i])
            self.reads[f"{route}/actions?run_id={run}"] = {"actions": actions, "has_more": False}
            task = dict(id=ticket, path=f"/task/history/{ticket}/")
            self.reads[f"{route}/status"] = {**task, "status": "completed"}
            self.reads[f"{route}/revision/effective"] = dict(
                task=task, completion=dict(generation=generation, owner=ACTOR, completed_at=NOW - 5))
        self.assertEqual(sum(self.counts.values()), 2)

    @property
    def counts(self):
        with closing(sqlite3.connect(self.box.path.as_uri() + "?mode=ro", uri=True)) as db:
            return dict(db.execute("SELECT delivery, count(*) FROM queue WHERE delivery IS NOT 'accepted' GROUP BY delivery"))

    def prove(self, *, scope=SCOPE, old=None, now=NOW, read=None):
        return self.operator.retained_terminal_activity(
            self.expiry.activity_database, self.old if old is None else old, self.state, scope,
            read or self.read, now,
        )

    def test_installed_guardian_denies_both_independent_blockers(self):
        self.fake_history()
        before = self.box.path.read_bytes()
        self.assertEqual(self.counts, {"undelivered": 2})
        self.assertFalse(self.expiry.activity_settled(self.git_dir, self.state))
        slot = self.root / "slot-3"
        binding = slot / "loop/claim-custody/binding.json"
        binding.parent.mkdir(parents=True)
        claim = dict(ticket=self.old["ticket"], generation=self.old["generation"],
                     claim="9" * 64, signer=ACTOR, origin=SCOPE[0], project=SCOPE[2])
        for file in (slot / "active.json", binding):
            file.write_text(json.dumps(claim))
        candidate = {**self.old, "binding": str(binding), "claim": claim["claim"]}
        original = {**candidate, "supervisor_pid": 12121}
        held = {"id": self.old["ticket"], "path": self.old["path"], "status": "held",
                "generation": None, "claimant": None, "expires_at": None}
        claimed = {**held, "status": "claimed", "generation": "d" * 64,
                   "claimant": "e" * 64, "expires_at": NOW + 100}
        g = self.guardian
        with (patch.object(g.expiry, "prior_binding", wraps=g.expiry.prior_binding) as verify_binding,
              patch.object(g, "clean_checkout", return_value="a" * 40),
              patch.object(g, "keeper_alive", return_value=True),
              patch.object(g.expiry, "retired", return_value=True),
              patch.object(g, "runtime", return_value=("unused", self.state)),
              patch.object(g.expiry, "settled", side_effect=AssertionError("journal gate too early")),
              patch.object(g, "signed_command", side_effect=AssertionError("unexpected signed call")),
              patch.object(g, "atomic", side_effect=AssertionError("unexpected checkpoint")),
              patch.object(g, "start_idle", side_effect=AssertionError("unexpected launch"))):
            for status, binding_reads in ((held, 0), (claimed, 1)):
                self.assertFalse(g.restart_reassigned(slot, 3, {}, 12121, NOW, original, None,
                                                      candidate, status))
                self.assertEqual(verify_binding.call_count, binding_reads)
        self.assertEqual(self.box.path.read_bytes(), before)

    def test_proves_only_two_exact_historical_rows(self):
        self.fake_history()
        before = self.box.path.read_bytes()
        evidence = self.prove()
        self.assertEqual([row["task"] for row in evidence], ["earlier", "qualification"])
        self.assertEqual(len({row["sha256"] for row in evidence}), 2)
        self.assertEqual(
            [route for route in self.calls if "/actions?" in route],
            [f"/tasks/{row['task']}/actions?run_id={row['run_id']}&limit=100" for row in evidence],
        )
        self.assertEqual(self.prove(), evidence)
        self.assertFalse(self.expiry.activity_settled(self.git_dir, self.state))
        self.assertEqual(self.box.path.read_bytes(), before)
        self.assertEqual(self.counts, {"undelivered": 2})

    def qualification_page(self):
        return next(page for route, page in self.reads.items()
                    if route.startswith("/tasks/qualification/actions?"))

    def test_hidden_additional_signed_page_denies(self):
        self.fake_history()
        self.qualification_page()["has_more"] = True
        self.assertIsNone(self.prove())

    def test_unexpected_signed_run_end_denies(self):
        self.fake_history()
        with self.box.database() as db:
            raw, = db.execute("""
                SELECT q.body FROM queue q JOIN runs r ON r.id=q.run
                 WHERE r.task='qualification' AND q.kind='run_end'
            """).fetchone()
        event, = json.loads(raw)["events"]
        actions = self.qualification_page()["actions"]
        actions.append({**event, "binding": actions[0]["binding"], "cursor": "f" * 32,
                        "received_at": NOW - 2, "future_clock": False})
        self.assertIsNone(self.prove())

    def test_locally_accepted_event_without_signed_evidence_denies(self):
        self.fake_history()
        with self.box.database() as db:
            end_sequence, = db.execute("SELECT max(sequence) FROM queue").fetchone()
            db.execute("UPDATE queue SET sequence=? WHERE sequence=?", (end_sequence + 1, end_sequence))
            db.execute("""
                INSERT INTO queue (sequence, run, kind, body, observed_at, delivery, reason)
                SELECT ?, run, kind, json_set(body, '$.events[0].event_id', ?),
                       observed_at, delivery, reason FROM queue WHERE kind='file_batch'
            """, (end_sequence, "f" * 32))
        self.assertIsNone(self.prove())

    def test_later_signed_event_mismatch_denies(self):
        self.fake_history()
        page = self.qualification_page()
        original = page["actions"][-1]
        for change in (
            {"payload": {"ref": "HEAD", "new": "b" * 40}},
            {"event_id": "f" * 32},
            {"observed_at": NOW - 19},
            {"version": True},
            {"type": "coverage_gap"},
            {"binding": {**original["binding"], "reporter": "f" * 64}},
            {"unknown": True},
        ):
            with self.subTest(change=change):
                page["actions"][-1] = {**original, **change}
                self.assertIsNone(self.prove())
        page["actions"][-1] = original
        page["actions"][1:3] = reversed(page["actions"][1:3])
        self.assertIsNone(self.prove())

    def test_local_mismatches_deny_before_signed_reads(self):
        cases = (
            "UPDATE queue SET delivery='pending' WHERE sequence=(SELECT max(sequence) FROM queue)",
            "UPDATE queue SET reason='other' WHERE kind='run_end'",
            "UPDATE queue SET kind='file_batch' WHERE kind='run_end'",
            "UPDATE queue SET body='{}' WHERE kind='run_end'",
            "UPDATE queue SET body=json_set(body,'$.events[0].type','run_start') WHERE kind='run_end'",
            "UPDATE runs SET project='different' WHERE task='qualification'",
            "UPDATE runs SET origin='https://other.invalid' WHERE task='qualification'",
            "UPDATE runs SET signer=printf('%064d',0) WHERE task='qualification'",
            "UPDATE runs SET task='custody' WHERE task='qualification'",
            "UPDATE runs SET outcome=NULL WHERE task='qualification'",
            "UPDATE runs SET outcome='unknown-to-native' WHERE task='qualification'",
            "UPDATE runs SET registration_error='action_stale_claim' WHERE task='qualification'",
            "DELETE FROM queue WHERE kind='registration'",
            "DELETE FROM queue WHERE kind='run_start'",
            "UPDATE queue SET body=json_set(body,'$.generation',replace(printf('%064d',0),'0','c')) WHERE kind='registration'",
            "UPDATE queue SET kind='unknown' WHERE kind='file_batch'",
            "UPDATE queue SET kind='run_start' WHERE kind='file_batch'",
            "UPDATE queue SET kind='run_end' WHERE kind='file_batch'",
            "UPDATE queue SET kind='registration' WHERE kind='file_batch'",
            "UPDATE queue SET delivery='pending' WHERE kind='file_batch'",
            "INSERT INTO queue(run,kind,body,observed_at,delivery,reason) "
            "SELECT run,kind,body,observed_at,delivery,reason FROM queue WHERE kind='run_end'",
            "INSERT INTO overflow VALUES ('elsewhere','s','p','t','g',1,0,0)",
        )
        self.fake_history()
        for sql in cases:
            with self.subTest(sql=sql):
                before = self.box.path.read_bytes()
                with self.box.database() as db:
                    db.execute(sql)
                changed = self.box.path.read_bytes()
                self.assertIsNone(self.prove())
                self.assertEqual(self.calls, [])
                self.assertEqual(self.box.path.read_bytes(), changed)
                self.box.path.write_bytes(before)
        self.assertIsNone(self.prove(now=NOW - 2))
        self.assertIsNone(self.prove(scope=(SCOPE[0], "f" * 64, SCOPE[2])))
        self.assertEqual(self.calls, [])

    def test_inconclusive_reads_deny(self):
        self.fake_history()
        root = "/tasks/qualification"
        action_route = next(route for route in self.reads if route.startswith(root + "/actions?"))
        cases = [
            (action_route, lambda r: r["actions"].clear()),
            (action_route, lambda r: r["actions"][0]["binding"].update(reporter="f" * 64)),
            (action_route, lambda r: r["actions"][0]["binding"].update(generation="f" * 64)),
            (action_route, lambda r: r["actions"][0]["binding"].update(worktree_id="f" * 32)),
            (action_route, lambda r: r["actions"][0].update(event_id="f" * 32)),
            (root + "/status", lambda r: r.update(status="held")),
            (root + "/revision/effective", lambda r: r["task"].update(path="/task/other/")),
            (root + "/revision/effective", lambda r: r["completion"].update(owner="f" * 64)),
            (root + "/revision/effective", lambda r: r["completion"].update(generation="f" * 64)),
            (root + "/revision/effective", lambda r: r["completion"].update(completed_at=NOW + 1)),
        ]
        before = self.box.path.read_bytes()
        for route, change in cases:
            with self.subTest(route=route, change=change):
                old = self.reads[route]
                self.reads[route] = json.loads(json.dumps(old))
                change(self.reads[route])
                self.assertIsNone(self.prove())
                self.reads[route] = old
        self.assertIsNone(self.prove(read=lambda route: None))
        self.assertEqual(self.box.path.read_bytes(), before)

    def test_local_activity_changed_during_signed_read(self):
        self.fake_history()
        changed = None

        def read(route):
            nonlocal changed
            if changed is None:
                with self.box.database() as db:
                    db.execute("UPDATE queue SET delivery='pending' WHERE sequence=(SELECT max(sequence) FROM queue)")
                changed = self.box.path.read_bytes()
            return self.read(route)

        self.assertIsNone(self.prove(read=read))
        self.assertIsNotNone(changed)
        self.assertEqual(self.box.path.read_bytes(), changed)

    def test_historical_journals_use_ordinary_settlement(self):
        slot = self.root / "slot-3"
        ticket = "historical"
        bound = dict(ticket=ticket, claim="a" * 64, generation="c" * 64,
                     signer=ACTOR, origin=SCOPE[0], project=SCOPE[2])
        paths = [slot / "loop" / f"claim-reference-{i}" / "binding.json" for i in range(3)]
        for path in paths:
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps(bound))
        status = dict(id=ticket, path="/task/history/historical/", status="completed")

        def settled():
            return self.expiry.settled(self.guardian.common, slot, lambda _: status,
                                       self.read, ACTOR, NOW)

        before = [path.read_bytes() for path in paths]
        self.assertTrue(settled())
        self.assertEqual(self.calls, [])
        self.assertEqual([path.read_bytes() for path in paths], before)
        status["status"] = "accepted"
        self.assertFalse(settled())
        status["status"] = "completed"
        journal = paths[0].with_suffix(".json.sqlite3")
        with closing(sqlite3.connect(journal)) as db, db:
            db.executescript("CREATE TABLE updates (state TEXT, delivery TEXT); "
                             "CREATE TABLE completion_request (state TEXT); "
                             "INSERT INTO updates VALUES (NULL, 'pending');")
        self.assertFalse(settled())

    def test_source_upgrade_and_rollback_leave_the_guardian_gate_closed(self):
        self.fake_history()
        module = self.root / "expired_reassignment.py"
        guardian_path = self.root / "guardian.py"
        launch_path = self.root / "launch.py"
        operator = self.root / "detached_reassignment.py"
        sources = (module, guardian_path, launch_path, operator)
        before = self.box.path.read_bytes()
        installer = SOURCE.parents[1] / "deploy/native-pool/install-detached-reassignment.py"

        def install(*args, check=True):
            return subprocess.run([sys.executable, "-B", str(installer), str(self.root), *args],
                                  check=check, capture_output=True, timeout=10)

        def strict_gate():
            self.assertFalse(load(module).activity_settled(self.git_dir, self.state))
            self.assertEqual(self.box.path.read_bytes(), before)

        def snapshot():
            return {path: (path.read_bytes(), stat.S_IMODE(path.stat().st_mode))
                    for path in sources if path.exists()}

        module.write_bytes((options.runtime / module.name).read_bytes())
        baseline = snapshot()
        strict_gate()
        install()
        installed = snapshot()
        self.assertEqual([proof["task"] for proof in load(operator).retained_terminal_activity(
            self.expiry.activity_database, self.old, self.state, SCOPE, self.read, NOW,
        )], ["earlier", "qualification"])
        installed_guardian = load(guardian_path)
        self.assertNotIn("TIXOLOGY_DETACHED_LAUNCH_TOKEN", installed_guardian.runtime({})[1])
        self.assertEqual(
            installed_guardian.runtime({"detached_launch_token": "fixture"})[1]["TIXOLOGY_DETACHED_LAUNCH_TOKEN"],
            "fixture",
        )
        install()
        self.assertEqual(snapshot(), installed)
        strict_gate()
        operator.write_bytes(installed[operator][0] + b"\n# local change\n")
        drifted = snapshot()
        self.assertNotEqual(install("--rollback", check=False).returncode, 0)
        self.assertEqual(snapshot(), drifted)
        operator.write_bytes(installed[operator][0])
        install("--rollback")
        self.assertEqual(snapshot(), baseline)
        strict_gate()
        install()
        self.assertEqual(snapshot(), installed)
        strict_gate()

    def test_native_signed_history(self):
        if not options.native:
            self.skipTest("select a disposable native binary and CLI")
        env = {"PATH": os.defpath}
        env.update(HOME=str(self.root), XDG_CONFIG_HOME=str(self.root / "config"),
                   XDG_STATE_HOME=str(self.root / "cli-state"))
        origin = self.enterContext(native(self.root / "server", executable=options.native, environment=env))
        project = "tixology"

        def call(actor, *args, body=None):
            return subprocess.check_output(
                [options.cli, "--origin", origin, "--project", project, *args,
                 *(("--json", "-") if body is not None else ())],
                env={**env, "TIXOLOGY_SECRET_KEY": f"{actor:064x}"}, cwd=self.root,
                input=json.dumps(body) if body is not None else "", text=True, timeout=12,
            )

        def post(actor, route, body):
            return json.loads(call(actor, "request", "POST", route, body=body))

        owner = call(2, "pubkey").strip()
        operator = call(1, "pubkey").strip()
        post(1, "/bootstrap", {"recipient": operator})
        post(1, "/grants", dict(id="fixture", parent_id="root-task", recipient=owner,
                                branch="/task/", actions=["read", "claim", "suggest"]))

        def send(route, body):
            return send_action(options.cli, origin, project, {**env, "TIXOLOGY_SECRET_KEY": f"{2:064x}"},
                               time.monotonic() + 5, route, body)

        scope = origin, owner, project
        def claim(ticket):
            post(1, "/nodes", dict(id=ticket, path=f"/task/history/{ticket}/", title=ticket))
            lease = post(2, f"/tasks/{ticket}/claim", {"lease_seconds": 300})
            run = self.box.begin(*scope, ticket, lease["generation"], "codex")
            return lease, run

        def complete(ticket, lease):
            post(2, f"/tasks/{ticket}/complete", dict(token=lease["token"], revision=lease["revision"]))

        for i, ticket in enumerate(("earlier", "qualification")):
            lease, run = claim(ticket)
            self.assertTrue(record_history(self.box, run, int(time.time()), extended=bool(i)))
            self.assertTrue(self.box.flush(*scope, send))
            complete(ticket, lease)
            self.box.end(run, "success")
            self.assertTrue(self.box.flush(*scope, send))
            self.assertEqual(self.box.deliveries(run)[-1], ("run_end", "undelivered", "action_stale_claim"))
            page = json.loads(call(2, "request", "GET", f"/tasks/{ticket}/actions?run_id={run}&limit=100"))
            self.assertEqual(len(page["actions"]), (27, 37)[i])
            self.assertIs(page["has_more"], False)
            self.assertEqual(page["next_cursor"], page["actions"][-1]["cursor"])

        def read(route):
            return json.loads(call(2, "request", "GET", route))

        before = self.box.path.read_bytes()
        now = int(time.time())
        retired = {**self.old, "owner": owner, "expires_at": now - 1}
        evidence = self.prove(scope=scope, old=retired, now=now, read=read)
        self.assertEqual([row["task"] for row in evidence], ["earlier", "qualification"])
        self.assertEqual(self.counts, {"undelivered": 2})
        self.assertEqual(self.box.path.read_bytes(), before)

        lease, run = claim("lost-response")
        self.assertTrue(self.box.flush(*scope, send))
        self.box.end(run, "success")

        def lose_response(route, body):
            self.assertEqual(send(route, body), ("accepted", None))
            return "pending", "transport_unavailable"

        self.assertFalse(self.box.flush(*scope, lose_response))
        complete("lost-response", lease)
        # Model the stale local terminal row without retrying the committed event.
        with self.box.database() as db:
            db.execute("""
                UPDATE queue SET delivery='undelivered', reason='action_stale_claim'
                 WHERE run=? AND kind='run_end' AND delivery='pending'
            """, (run,))
        self.assertEqual(self.box.deliveries(run)[-1], ("run_end", "undelivered", "action_stale_claim"))
        page = read(f"/tasks/lost-response/actions?run_id={run}&limit=100")
        self.assertEqual([action["type"] for action in page["actions"]], ["run_start", "run_end"])
        before = self.box.path.read_bytes()
        self.assertIsNone(self.prove(scope=scope, old=retired, now=int(time.time()), read=read))
        self.assertEqual(self.box.path.read_bytes(), before)

    def test_installed_launcher_consumes_held_authorization_once(self):
        installer = SOURCE.parents[1] / "deploy/native-pool/install-detached-reassignment.py"
        subprocess.run([sys.executable, "-B", str(installer), str(self.root)],
                       check=True, capture_output=True, timeout=10)
        staged = load(self.root / "detached_reassignment.py")
        (self.root / "plugin_runtime.py").write_text(
            "def resolve(root, slot): return root, root, False\n"
            "def detached_archive(root, slot, installed): return None\n"
        )
        scripts = self.root / "scripts"
        scripts.mkdir()
        (scripts / "agent-launch.py").write_text(
            "import fcntl, os, sys\n"
            "from pathlib import Path\n"
            "assert 'TIXOLOGY_DETACHED_LAUNCH_TOKEN' not in os.environ\n"
            "with (Path(sys.argv[2]).parent / 'launch.lock').open('a') as lock:\n"
            "    try:\n"
            "        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
            "    except BlockingIOError:\n"
            "        print('launch lock held across exec')\n"
            "    else:\n"
            "        raise RuntimeError('missing inherited launch lock')\n"
        )
        token = "f" * 64
        evidence = dict(original_slot=3, destination="slot-6", generation="a" * 64,
                        operation="b" * 64, signer=ACTOR,
                        held_launch_sha256=sha256(token.encode()).hexdigest())
        for number in (3, 6):
            slot = self.root / f"slot-{number}"
            slot.mkdir()
            (slot / staged.RESERVATION).write_text(json.dumps(evidence))

        def launch(**authorization):
            return subprocess.run(
                [sys.executable, "-B", str(self.root / "launch.py"), "6"],
                env={"TIXOLOGY_SESSION_SOCKET": str(self.root / "unused.sock"), **authorization},
                capture_output=True, text=True, timeout=10,
            )

        denied = launch()
        self.assertNotEqual(denied.returncode, 0)
        self.assertIn("launch authorization is missing or invalid", denied.stderr)
        self.assertFalse((slot / staged.ADMISSION).exists())
        accepted = launch(TIXOLOGY_DETACHED_LAUNCH_TOKEN=token)
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        self.assertEqual(accepted.stdout.strip(), "launch lock held across exec")
        self.assertEqual(json.loads((slot / staged.ADMISSION).read_text()), evidence)
        replay = launch(TIXOLOGY_DETACHED_LAUNCH_TOKEN=token)
        self.assertNotEqual(replay.returncode, 0)
        self.assertIn("FileExistsError", replay.stderr)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runtime", type=Path)
    parser.add_argument("--source", type=Path, nargs="?", const=SOURCE / "expired_reassignment.py")
    parser.add_argument("--cli")
    parser.add_argument("--native")
    options, arguments = parser.parse_known_args()
    if bool(options.cli) != bool(options.native):
        parser.error("--cli and --native must be supplied together")
    unittest.main(argv=[sys.argv[0], *arguments])
