"""Exercise guardian restart and the actual rollover in a disposable pool."""
import argparse
from contextlib import closing
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import agent_turn
from run import native, worker


def write(path, value):
    path.write_text(json.dumps(value))


class Recovery(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory(prefix="pool-expiry-"))
        self.root = root = Path(temp).resolve()
        for name in ("guardian.py", "rollover.py", "recovery-common.py", "detached_release.py",
                     "builder_roster.py", "provider_capacity.py"):
            if (runtime / name).exists():
                shutil.copyfile(runtime / name, root / name)
        shutil.copyfile(recovery_source, root / "expired_reassignment.py")
        self.addCleanup(sys.path.remove, str(root))
        sys.path.insert(0, str(root))
        self.addCleanup(sys.modules.pop, "expired_reassignment", None)
        spec = importlib.util.spec_from_file_location("guardian", root / "guardian.py")
        self.guardian = g = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(g)
        self.slot = slot = root / "slot-1"
        self.work = work = slot / "work"
        slot.mkdir()
        repository = root / "repository"
        repository.mkdir()
        self.git("init", "-q", "-b", "main", cwd=repository)
        self.git("remote", "add", "origin", str(repository), cwd=repository)
        self.git("commit", "--allow-empty", "-qm", "Reviewed main", cwd=repository)
        self.main = self.git("rev-parse", "HEAD", cwd=repository)
        self.git("worktree", "add", "--detach", str(work), self.main, cwd=repository)
        (work / "previous.txt").write_text("previous work\n")
        self.git("add", "previous.txt")
        self.git("commit", "-qm", "Prior work")
        self.head = self.git("rev-parse", "HEAD")
        self.now = int(time.time())
        self.prior = self.binding("previous", "1", "2")
        self.old = self.bound(self.prior)
        write(slot / "active.json", {**self.old, "initial_head": self.main})
        self.db = self.prior.with_suffix(".json.sqlite3")
        with closing(sqlite3.connect(self.db)) as db, db:
            db.executescript("""
                CREATE TABLE completion_request (comment TEXT);
                CREATE TABLE updates (state TEXT, delivery TEXT);
                CREATE TABLE handoff (payload TEXT, armed INTEGER);
                INSERT INTO updates VALUES (NULL, 'accepted');
            """)
        self.pid = 12121
        birth = "Wed Dec  9 01:00:00 2026"
        self.bin = root / "bin"
        self.bin.mkdir()
        ps = self.bin / "ps"
        ps.write_text("#!/bin/sh\ncase \"$1\" in -p) exit 1;; -axo) exit 0;; *) exit 2;; esac\n")
        ps.chmod(0o700)
        self.enterContext(patch.dict(os.environ, {
            "PATH": f"{self.bin}:{os.environ['PATH']}",
        }))
        (slot / "supervisor.pid").write_text(str(self.pid))
        self.exact = dict(ticket="previous", claim=self.old["claim"], owner=self.old["signer"],
                          generation=self.old["generation"], binding=str(self.prior),
                          worktree=g.worktree_signature(slot), supervisor_pid=self.pid,
                          supervisor_birth=birth, expires_at=self.now - 2,
                          path="/task/previous/")
        write(slot / "guardian-slot.json", self.exact)
        self.statuses = {"previous": dict(id="previous", status="claimed", claimant="c" * 64,
                                         generation="3" * 64, path="/task/previous/",
                                         expires_at=self.now + 300)}
        self.started = []
        g.selected = lambda *_: {"public_key": self.old["signer"]}
        g.signed_status = lambda identity, ticket: dict(self.statuses[ticket])
        g.signed_command = lambda identity, *args: identity["public_key"] if args == ("pubkey",) else None
        g.keeper_alive = lambda _: True
        g.start_idle = lambda *_: self.started.append("fresh claim wait") or 123
        self.cli = root / "tix"
        self.cli.write_text(f"#!{sys.executable}\n" + """
import json
from pathlib import Path
import sys
state = json.loads(Path(__file__).with_name('status.json').read_text())
if sys.argv[1] == 'pubkey':
    print('a' * 64)
elif sys.argv[1] == 'status':
    print(json.dumps(state[sys.argv[2]]))
elif sys.argv[1:] == ['request', 'GET', '/tasks/previous/revision/effective']:
    print(json.dumps(state['effective']))
elif sys.argv[1:3] == ['request', 'GET'] and sys.argv[3] in state:
    print(json.dumps(state[sys.argv[3]]))
else:
    sys.exit(2)
""")
        self.cli.chmod(0o700)

    def git(self, *args, cwd=None):
        return subprocess.check_output(
            ["git", "-c", "commit.gpgsign=false", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", *args],
            cwd=cwd or self.work, text=True, stderr=subprocess.PIPE,
        ).strip()

    def binding(self, ticket, claim, generation):
        path = self.slot / "loop" / f"claim-{ticket}" / "binding.json"
        path.parent.mkdir(parents=True)
        write(path, dict(ticket=ticket, claim=claim * 64, generation=generation * 64,
                         signer="a" * 64, origin="https://tix.dev.epiphytic.org", project="tixology"))
        return path

    def bound(self, path):
        return json.loads(path.read_text())

    def rollover(self, *, resumed=False):
        context = self.new.with_name("context.json")
        write(context, {"resumed": resumed, "task": {"id": "display", "path": self.statuses["display"]["path"]}})
        write(self.root / "status.json", self.statuses)
        return subprocess.run(
            [sys.executable, str(self.root / "rollover.py"), str(self.slot)], cwd=self.work,
            env={**os.environ, "TIXOLOGY_TURN_BINDING": str(self.new), "TIXOLOGY_CLAIM_CONTEXT": str(context),
                 "TIXOLOGY_TURN_BINARY": str(self.cli)},
            capture_output=True, text=True, timeout=15,
        )

    def successor(self):
        self.new = self.binding("display", "4", "5")
        self.statuses["display"] = dict(id="display", status="claimed", claimant="a" * 64,
                                        generation="5" * 64, path="/task/display/",
                                        expires_at=self.now + 600)

    def archive(self, *, bound_changes=None, receipt_changes=None, status="accepted",
                kind="acknowledged", armed=0, payload_changes=None, updates=None):
        path = self.binding("archived", "6", "7")
        bound = {**self.bound(path), **(bound_changes or {})}
        write(path, bound)
        payload = dict(protocol="detached-review-v1", action="hold", project=bound["project"],
                       ticket=bound["ticket"], claim=bound["claim"], generation=bound["generation"],
                       revision=1, evidence="Previous update acknowledged")
        payload.update(payload_changes or {})
        payload["operation_id"] = hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        journal = path.with_suffix(".json.sqlite3")
        with closing(sqlite3.connect(journal)) as db, db:
            db.executescript("""
                CREATE TABLE completion_request (comment TEXT);
                CREATE TABLE updates (state TEXT, delivery TEXT);
                CREATE TABLE handoff (payload TEXT, armed INTEGER);
                INSERT INTO updates VALUES (NULL, 'accepted');
            """)
            db.execute("INSERT INTO handoff VALUES (?, ?)", (json.dumps(payload), armed))
            if updates:
                db.executescript(updates)
        archive = path.parent.with_name(f"{kind}-archived")
        path.parent.rename(archive)
        route = f"/tasks/archived/detached-review/receipts/{payload['operation_id']}"
        receipt = dict(task_id="archived", claim_id=bound["claim"], owner=self.old["signer"],
                       generation=bound["generation"], operation_id=payload["operation_id"],
                       revision=1, released=True, state="held")
        receipt.update(receipt_changes or {})
        self.statuses["archived"] = dict(id="archived", status=status, claimant=self.old["signer"],
                                         generation=bound["generation"], expires_at=self.now + 300)
        self.statuses[route] = receipt if receipt["released"] is not None else None
        original = self.guardian.signed_command
        self.guardian.signed_command = lambda identity, *args: (
            self.statuses.get(route) if args == ("request", "GET", route) else original(identity, *args)
        )
        # Do not let the recent-write guard mask a failed receipt check.
        for item in archive.iterdir():
            os.utime(item, (self.now - 1000, self.now - 1000))
        return archive / journal.name

    def test_acknowledged_archive_allows_guardian_and_rollover(self):
        journal = self.archive(status="reviewing")
        before = journal.read_bytes()
        self.guardian.tick(1, self.now)
        self.assertEqual(self.started, ["fresh claim wait"])
        self.statuses["archived"]["status"] = "accepted"
        self.successor()
        result = self.rollover()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.git("rev-parse", "HEAD"), self.main)
        self.assertEqual(journal.read_bytes(), before)

    def test_two_operations_for_one_claim_block_recovery(self):
        first = self.archive()
        earlier = first.parent.with_name("acknowledged-earlier")
        first.parent.rename(earlier)
        second = self.archive(payload_changes={"evidence": "Different release"})
        journals = [earlier / first.name, second]
        before = [path.read_bytes() for path in journals]
        self.guardian.tick(1, self.now)
        self.assertEqual(self.started, [])
        self.assertEqual([path.read_bytes() for path in journals], before)

    def test_acknowledged_archive_fences(self):
        cases = [
            ("ordinary", dict(kind="claim", status="held")),
            ("wrong project", dict(payload_changes={"project": "other"})),
            ("wrong payload claim", dict(payload_changes={"claim": "e" * 64})),
            ("wrong payload generation", dict(payload_changes={"generation": "e" * 64})),
            ("other signer", dict(bound_changes={"signer": "e" * 64})),
            ("different owner", dict(bound_changes={"signer": "e" * 64},
                                     receipt_changes={"owner": "e" * 64})),
            ("ordinary review", dict(kind="claim", armed=1, status="reviewing")),
            ("non-object", dict(updates="UPDATE handoff SET payload='[]';")),
            ("live", dict(status="claimed")),
            ("empty", dict(updates="DELETE FROM updates;")),
            ("state change", dict(updates="UPDATE updates SET state='completed';")),
            ("unknown receipt", dict(receipt_changes={"released": None})),
            ("pending", dict(updates="UPDATE updates SET delivery='pending';")),
            ("completion", dict(updates="INSERT INTO completion_request VALUES ('prepared');")),
            ("multiple rows", dict(updates="INSERT INTO handoff SELECT * FROM handoff;")),
            ("malformed", dict(updates="UPDATE handoff SET payload='{}';")),
        ] + [
            (key, dict(receipt_changes={key: value}))
            for key, value in dict(released=False, state="open", task_id="other", revision=2,
                                   owner="e" * 64, generation="e" * 64, operation_id="e" * 64,
                                   claim_id="e" * 64).items()
        ]
        for name, kwargs in cases:
            with self.subTest(name=name):
                journal = self.archive(**kwargs)
                before = journal.read_bytes()
                self.guardian.tick(1, self.now)
                self.assertEqual(self.started, [])
                self.assertEqual(journal.read_bytes(), before)
                shutil.rmtree(journal.parent)

    def test_acknowledged_archive_rejects_ambiguous_read_and_dirty_checkout(self):
        journal = self.archive()
        before = journal.read_bytes()
        source = self.root / "original.sqlite3"
        journal.rename(source)
        journal.symlink_to(source)
        self.guardian.tick(1, self.now)
        self.assertEqual(self.started, [])
        journal.unlink()
        source.rename(journal)
        (self.work / "dirty.txt").touch()
        self.guardian.tick(1, self.now)
        self.assertEqual(self.started, [])
        self.assertEqual(journal.read_bytes(), before)

    def test_guardian_restarts_after_reassignment(self):
        self.guardian.tick(1, self.now)
        self.assertEqual(self.started, ["fresh claim wait"])
        self.assertEqual(self.old, self.bound(self.prior))
        self.assertEqual(self.git("rev-parse", "HEAD"), self.head)
        self.guardian.tick(1, self.now + 1)
        self.assertEqual(len(self.started), 1)

    def test_guardian_rejects_unsafe_predecessor(self):
        (self.work / "dirty").write_text("keep this")
        self.guardian.tick(1, self.now)
        self.assertFalse(self.started)
        (self.work / "dirty").unlink()
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("UPDATE updates SET delivery='pending'")
        self.guardian.tick(1, self.now)
        self.assertFalse(self.started)
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("UPDATE updates SET delivery='accepted'")
        self.guardian.signed_status = lambda *_: {
            **self.statuses["previous"], "path": "/task/other/",
        }
        self.guardian.tick(1, self.now)
        self.assertFalse(self.started)

    def test_guardian_retains_uncertain_launch_for_operator_reconciliation(self):
        with patch.object(self.guardian, "start_idle", side_effect=OSError("spawn interrupted")):
            with self.assertRaises(OSError):
                self.guardian.tick(1, self.now)
        with self.assertRaisesRegex(RuntimeError, "launch outcome is uncertain"):
            self.guardian.tick(1, self.now)
        self.assertFalse(self.started)
        self.assertEqual(self.bound(self.prior), self.old)
        self.assertEqual(self.git("rev-parse", "HEAD"), self.head)

    def test_guardian_rejects_pending_activity(self):
        git_dir = Path(self.exact["worktree"])
        info = git_dir.stat()
        identity = "e" * 32
        marker = git_dir / "tixology-activity-worktree"
        marker.write_text(f"{identity} {info.st_dev} {info.st_ino}")
        marker.chmod(0o600)
        state = self.root / "state"
        outbox = state / "tixology" / "action-outbox" / f"{identity}.sqlite3"
        outbox.parent.mkdir(parents=True)
        with closing(sqlite3.connect(outbox)) as db, db:
            db.executescript("CREATE TABLE queue (delivery TEXT); CREATE TABLE overflow (count INTEGER);"
                             "INSERT INTO queue VALUES ('pending');")
        outbox.chmod(0o600)
        with patch.object(self.guardian, "runtime", return_value=(self.cli, {"XDG_STATE_HOME": str(state)})):
            self.guardian.tick(1, self.now)
            self.assertFalse(self.started)
            with closing(sqlite3.connect(outbox)) as db, db:
                db.execute("UPDATE queue SET delivery='accepted'")
            self.guardian.tick(1, self.now)
            self.assertEqual(self.started, ["fresh claim wait"])

    def test_signed_claim_next_after_actual_expiry(self):
        self.exercise_signed_rollover(complete_predecessor=False)

    def test_signed_replacement_completion_during_rollover_with_retry(self):
        self.exercise_signed_rollover(complete_predecessor=True)

    def test_signed_pointer_archive_after_actual_expiry(self):
        self.exercise_signed_rollover(complete_predecessor=False, pointer_archive=True)

    def exercise_signed_rollover(self, *, complete_predecessor, pointer_archive=False):
        if not options.host:
            self.skipTest("select a disposable signed host")
        host = native(self.root / "server", executable=options.native) if options.host == "native" else (
            worker(self.root / "server", config=options.worker_config)
        )
        origin = self.enterContext(host)
        env = {k: v for k, v in os.environ.items() if not k.startswith("TIXOLOGY_")}
        env.update(TIXOLOGY_ORIGIN=origin, TIXOLOGY_PROJECT="tixology",
                   XDG_CONFIG_HOME=str(self.root / "config"), XDG_STATE_HOME=str(self.root / "state"))

        def call(actor, *args, body=None, check=True):
            return subprocess.run(
                [str(options.cli), *args], cwd=self.work,
                env={**env, "TIXOLOGY_SECRET_KEY": f"{actor:064x}"},
                input=json.dumps(body) if body is not None else None,
                capture_output=True, text=True, timeout=12, check=check,
            )

        def post(actor, route, body):
            return json.loads(call(actor, "request", "POST", route, "--json", "-", body=body).stdout)

        def status(actor, ticket):
            return json.loads(call(actor, "status", ticket).stdout)

        signers = {actor: call(actor, "pubkey").stdout.strip() for actor in (1, 2, 3)}
        post(1, "/bootstrap", {"recipient": signers[1]})
        for ticket, priority in (("previous", 10), ("display", 0)):
            post(1, "/nodes", {"id": ticket, "path": f"/task/recovery/{ticket}/",
                               "title": ticket, "priority": priority,
                               "document": {"description": f"{ticket} work"}})
        for actor in (2, 3):
            post(1, "/grants", {
                "id": f"builder-{actor}", "parent_id": "root-task",
                "recipient": signers[actor], "branch": "/task/recovery/",
                "actions": ["read", "claim", "suggest"], "delegable": False,
            })
        journal = None
        if pointer_archive:
            post(1, "/nodes", {"id": "ticket-1", "path": "/task/recovery/ticket-1/",
                               "title": "Archive", "priority": 20,
                               "document": {"description": "Prior selector transition"}})
            lease = json.loads(call(2, "claim-next", "--lease-seconds", "120").stdout)
            self.assertEqual(lease["task"]["id"], "ticket-1")
            fixture = agent_turn.AgentTurn()
            self.addCleanup(fixture.doCleanups)
            fixture.setUp()
            fixture.env.update(TEST_BROKER_KEY=signers[2], TEST_HOLD_NEXT_OWNER=signers[1],
                               TEST_ARCHIVE_BINDING=json.dumps(dict(
                                   ticket="ticket-1", project="tixology",
                                   origin="https://tix.dev.epiphytic.org", signer=signers[2],
                                   claim=lease["claim_id"], generation=lease["generation"],
                               )))
            archive, released = fixture.archived_pointer_transition()
            destination = self.slot / "loop" / archive.name
            shutil.copytree(archive, destination)
            journal = destination / "binding.json.sqlite3"
            journal_bytes = journal.read_bytes()
            with closing(sqlite3.connect(journal.as_uri() + "?mode=ro", uri=True)) as db:
                raw, armed = db.execute("SELECT payload, armed FROM handoff").fetchone()
            self.assertEqual(armed, 0)
            self.assertEqual(json.loads(raw), released)
            operation = released["operation_id"]
            route = "/tasks/ticket-1/detached-review"
            post(2, f"{route}/hold", dict(
                token=lease["token"], claim_id=lease["claim_id"], generation=lease["generation"],
                revision=lease["revision"], operation_id=operation, next_owner=signers[1],
                evidence=released["evidence"],
            ))
            receipt = json.loads(call(2, "request", "GET", f"{route}/receipts/{operation}").stdout)
            self.assertIs(receipt["released"], True)
            self.assertEqual(status(2, "ticket-1")["status"], "held")
        old = json.loads(call(2, "claim-next", "--lease-seconds", "3").stdout)
        self.assertEqual(old["task"]["id"], "previous")
        old_status = status(2, "previous")
        self.old.update(claim=old["claim_id"], generation=old["generation"], signer=signers[2])
        write(self.prior, self.old)
        write(self.slot / "active.json", {**self.old, "initial_head": self.main})
        self.exact.update(claim=old["claim_id"], generation=old["generation"], owner=signers[2],
                          expires_at=old_status["expires_at"], path=old_status["path"])
        write(self.slot / "guardian-slot.json", self.exact)
        time.sleep(max(0, old_status["expires_at"] + 1 - time.time()))
        replacement = json.loads(call(3, "claim-next", "--lease-seconds", "300").stdout)
        self.assertEqual(replacement["task"]["id"], "previous")
        self.assertNotEqual(replacement["generation"], old["generation"])
        self.assertEqual(status(2, "previous"), status(3, "previous"))
        self.assertNotEqual(call(2, "request", "POST", "/tasks/previous/heartbeat", "--json", "-",
                                 body={"token": old["token"], "lease_seconds": 60},
                                 check=False).returncode, 0)
        self.guardian.signed_status = lambda identity, ticket: status(2, ticket)
        def guardian_read(_identity, *args):
            output = call(2, *args).stdout.strip()
            return json.loads(output) if args[:2] == ("request", "GET") else output

        self.guardian.signed_command = guardian_read
        self.guardian.tick(1, int(time.time()))
        self.assertEqual(self.started, ["fresh claim wait"])
        new = json.loads(call(2, "claim-next", "--lease-seconds", "300").stdout)
        self.assertEqual(new["task"]["id"], "display")
        resumed = json.loads(call(2, "claim-next", "--lease-seconds", "300").stdout)
        self.assertEqual((resumed["claim_id"], resumed["generation"]),
                         (new["claim_id"], new["generation"]))
        self.new = self.binding("display", "4", "5")
        write(self.new, {**self.bound(self.new), "claim": new["claim_id"],
                         "generation": new["generation"], "signer": signers[2]})
        self.cli = options.cli
        self.statuses["display"] = status(2, "display")
        expected_successor = self.bound(self.new)
        if complete_predecessor:
            post(3, "/tasks/previous/complete",
                 {"token": replacement["token"], "revision": replacement["revision"]})
            receipt = json.loads(call(2, "request", "GET", "/tasks/previous/revision/effective").stdout)
            self.assertEqual(status(2, "previous")["status"], "completed")
            self.assertEqual(receipt["completion"]["generation"], replacement["generation"])
            self.assertEqual(receipt["completion"]["owner"], signers[3])
        with patch.dict(os.environ, {**env, "TIXOLOGY_SECRET_KEY": f"{2:064x}"}, clear=True):
            if complete_predecessor:
                # Fail after Git switches. The next process uses the saved plan.
                git = self.bin / "git"
                real_git = shutil.which("git")
                git.write_text(f"#!{sys.executable}\n"
                               "import subprocess, sys\n"
                               f"code = subprocess.call([{real_git!r}, *sys.argv[1:]])\n"
                               "sys.exit(125 if code == 0 and sys.argv[1:3] == "
                               "['switch', '--detach'] else code)\n")
                git.chmod(0o700)
                interrupted = self.rollover()
                self.assertNotEqual(interrupted.returncode, 0)
                self.assertEqual(self.git("rev-parse", "HEAD"), self.main, interrupted.stderr)
                self.assertEqual(self.bound(self.slot / "active.json")["ticket"], "previous")
                git.unlink()
                result = self.rollover(resumed=True)
            else:
                result = self.rollover()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.git("rev-parse", "HEAD"), self.main)
        self.assertEqual(self.bound(self.prior), self.old)
        self.assertEqual(self.bound(self.new), expected_successor)
        if journal is not None:
            self.assertEqual(journal.read_bytes(), journal_bytes)
        if complete_predecessor:
            self.assertEqual(status(3, "previous")["status"], "completed")
            retained = f"refs/native-pool-reassigned/slot-1/previous/{old['generation']}"
            self.assertEqual(self.git("rev-parse", retained), self.head)
            self.assertEqual(self.bound(self.slot / "active.json")["ticket"], "display")
        else:
            self.assertEqual(status(3, "previous")["generation"], replacement["generation"])
        self.assertEqual(json.loads(call(2, "read", "display").stdout)["document"]["description"],
                         "display work")
        (self.work / "display.txt").write_text("display work\n")
        self.git("add", "display.txt")
        self.git("commit", "-qm", "Display work")
        self.assertNotEqual(self.git("rev-parse", "HEAD"), self.head)

    def test_rollover_replay_after_checkout_switch(self):
        self.guardian.tick(1, self.now)
        self.assertEqual(self.started, ["fresh claim wait"])
        self.successor()
        retained = f"refs/native-pool-reassigned/slot-1/previous/{self.old['generation']}"
        self.git("update-ref", retained, self.head)
        plan = self.slot / f"expired-reassignment-{self.old['generation']}.rollover.json"
        write(plan, {"successor": {key: self.bound(self.new)[key]
                                   for key in ("ticket", "claim", "generation", "signer")},
                     "predecessor_head": self.head, "target": self.main})
        self.git("switch", "--detach", self.main)
        result = self.rollover(resumed=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.git("rev-parse", retained), self.head)
        self.assertEqual(self.bound(self.slot / "active.json")["ticket"], "display")

    def test_rollover_rejects_reclaim_and_live_process(self):
        self.guardian.tick(1, self.now)
        self.assertEqual(self.started, ["fresh claim wait"])
        self.successor()
        self.assertNotEqual(self.rollover(resumed=True).returncode, 0)
        self.statuses["previous"]["generation"] = "8" * 64
        self.assertNotEqual(self.rollover().returncode, 0)
        self.statuses["previous"]["status"] = "open"
        self.assertNotEqual(self.rollover().returncode, 0)
        self.statuses["previous"]["status"] = "claimed"
        self.statuses["previous"]["generation"] = "3" * 64
        (self.bin / "ps").write_text("#!/bin/sh\nprintf 'live PID\\n'\n")
        self.assertNotEqual(self.rollover().returncode, 0)
        self.assertEqual(self.git("rev-parse", "HEAD"), self.head)

    def test_rollover_rejects_completion_outside_recorded_replacement(self):
        self.guardian.tick(1, self.now)
        self.assertEqual(self.started, ["fresh claim wait"])
        self.successor()
        replacement = self.statuses["previous"]
        self.statuses["previous"] = {"id": "previous", "path": replacement["path"], "status": "completed"}
        receipt = {
            "task": {"id": "previous", "path": replacement["path"]},
            "completion": {"owner": replacement["claimant"], "generation": replacement["generation"],
                           "completed_at": self.now},
        }
        for group, field, value in (
            ("task", "id", "different"), ("task", "path", "/task/different/"),
            ("completion", "owner", "e" * 64), ("completion", "generation", "8" * 64),
            ("completion", "completed_at", self.now - 10),
        ):
            with self.subTest(group=group, field=field):
                self.statuses["effective"] = {**receipt, group: {**receipt[group], field: value}}
                self.assertNotEqual(self.rollover().returncode, 0)
                self.assertEqual(self.git("rev-parse", "HEAD"), self.head)
        self.assertEqual(self.bound(self.prior), self.old)
        self.assertEqual(self.bound(self.slot / "active.json")["ticket"], "previous")

    def test_rollover_with_exact_reassignment_checkpoint(self):
        # Supply the checkpoint directly to reproduce the independent rollover gate.
        write(self.slot / f"expired-reassignment-{self.old['generation']}.json", {
            **self.exact, "head": self.head, "replacement": self.statuses["previous"],
        })
        self.successor()
        result = self.rollover()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.git("rev-parse", "HEAD"), self.main)
        self.assertEqual(self.git("rev-parse", f"refs/native-pool-reassigned/slot-1/previous/{self.old['generation']}"),
                         self.head)
        self.assertEqual(self.old, self.bound(self.prior))
        self.assertTrue(self.db.exists())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runtime", type=Path)
    parser.add_argument("--candidate", action="store_true",
                        help="Use the repository expired_reassignment.py in the disposable runtime")
    parser.add_argument("--host", choices=("native", "workerd"))
    parser.add_argument("--cli", type=Path)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    options = parser.parse_args()
    if options.host and not options.cli:
        parser.error("--host requires --cli")
    runtime = options.runtime.resolve()
    source = Path(__file__).resolve().parents[1] / "integrations/native-pool" if options.candidate else runtime
    recovery_source = source / "expired_reassignment.py"
    print(f"Recovery source: {recovery_source} SHA256 {hashlib.sha256(recovery_source.read_bytes()).hexdigest()}",
          flush=True)
    unittest.main(argv=[sys.argv[0]])
