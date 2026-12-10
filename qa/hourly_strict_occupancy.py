"""Acceptance checks for the hourly occupancy and activity gates."""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shlex
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from types import SimpleNamespace
from unittest.mock import Mock, patch

from hourly_build_supervision import BINDING, GEN, HOST, OWNER, complete_queue, current, deployment, hourly, native, snapshot

NOW = 1_796_802_900
SLOTS = ["slot-1", "slot-2", "slot-3"]
WORKTREE = "f" * 32
RUN = "0193c89602da7abc8abc0123456789ab"


def worker(number):
    ticket = f"build-{number}"
    return current(
        now=NOW, slot=f"slot-{number}", binding={**BINDING, "ticket": ticket},
        signed=dict(id=ticket, status="claimed", claimant=OWNER, generation=GEN, expires_at=NOW + 800),
        host={**HOST, "pid": 110 + number, "birth": NOW - 60},
        command_at=NOW - 2, operation="test",
    )


def inspect(*rows, **extra):
    return hourly.assess(snapshot(*rows, now=NOW, configured_slots=SLOTS, **extra))


class StrictOccupancyTests(unittest.TestCase):
    def test_locked_handoff_journal_leaves_slot_unverified(self):
        with tempfile.TemporaryDirectory() as directory:
            pool = object.__new__(native.Pool)
            pool.root = Path(directory)
            slot = pool.root / "slot-1"
            binding = slot / "loop" / "claim-current" / "binding.json"
            binding.parent.mkdir(parents=True)
            binding.write_text(json.dumps(dict(BINDING, origin=native.DEV[0], project=native.DEV[1])))
            (slot / "supervisor.pid").write_text("123")
            pool.guardian = Mock()
            pool.guardian.selected.return_value = {"public_key": OWNER}
            pool.check_signer = Mock()
            status = dict(current()["signed"], path="/task/build/")
            pool.guardian.signed_command.return_value = status

            def read_journal(path, bound):
                with closing(sqlite3.connect(path.with_suffix(".json.sqlite3"), timeout=0)) as reader:
                    reader.execute("SELECT payload FROM handoff").fetchone()

            pool.guardian.armed.side_effect = read_journal
            with closing(sqlite3.connect(binding.with_suffix(".json.sqlite3"))) as writer:
                writer.execute("CREATE TABLE handoff(payload TEXT)")
                writer.execute("BEGIN EXCLUSIVE")
                with patch.object(native, "eligible_queue", return_value=[]):
                    row, settled = pool.observe_slot(1, {}, {}, [])
            self.assertFalse(row["scope_verified"])
            self.assertEqual(row["status_error"], "OperationalError")
            self.assertEqual(settled, [])
            self.assertEqual(inspect(row, worker(2), worker(3))["state"], "unresolved")

    def test_idle_human_block_and_gate_fail_with_other_active_workers(self):
        for fields in ({}, {"human_block": True}, {"role_work": "awaiting_review"}):
            with self.subTest(fields=fields):
                idle = dict(worker(3), binding=None, host=None, host_state="idle", command_at=None, **fields)
                result = inspect(worker(1), worker(2), idle)
                self.assertEqual(result["state"], "unresolved")
                self.assertEqual(result["productivity"], 2)

    def test_missing_slot_cannot_be_filled_by_extra_worker(self):
        result = inspect(worker(1), worker(2), worker(4))
        self.assertEqual(result["state"], "unresolved")
        self.assertEqual(result["slot_states"]["slot-3"], "missing_slot")

    def test_same_process_cannot_fill_two_slots_with_distinct_tickets(self):
        result = inspect(worker(1), dict(worker(2), host=worker(1)["host"]), worker(3))
        self.assertEqual(result["state"], "unresolved")
        self.assertEqual(result["productivity"], 1)

    def test_three_workers_persist_non_secret_final_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            rows = [worker(number) for number in range(1, 4)]
            final = snapshot(*rows, now=NOW, configured_slots=SLOTS)
            views = iter([dict(final, slots=rows[:2]), final])
            result = hourly.cycle(state, lambda: next(views), lambda _: 0, lambda: NOW)
            self.assertEqual(result["state"], "productive")
            saved = hourly.read_json(state / "latest-check.json")
            self.assertIn("evidence", saved)
            self.assertEqual([entry["slot"] for entry in saved["evidence"]], SLOTS)
            for row, entry in zip(rows, saved["evidence"]):
                self.assertEqual(entry["ticket"], row["binding"]["ticket"])
                self.assertEqual(entry["claimant"], OWNER)
                self.assertEqual(entry["generation"], GEN)
                self.assertEqual(entry["lease_expires_at"], NOW + 800)
                self.assertEqual(entry["host"]["pid"], row["host"]["pid"])
                self.assertEqual(entry["host"]["birth"], NOW - 60)
                self.assertEqual(entry["operation"], "test")
                self.assertEqual(entry["command_at"], NOW - 2)
                self.assertNotIn("claim", entry)

    def test_empty_ready_requires_complete_queue_readback(self):
        rows = [dict(worker(n), binding=None, host=None, host_state="idle", command_at=None)
                for n in range(1, 4)]
        self.assertEqual(inspect(*rows)["state"], "unresolved")
        completed = complete_queue(NOW, 10)
        self.assertEqual(inspect(*rows, queue=completed)["state"], "queue_complete")
        with tempfile.TemporaryDirectory() as directory:
            result = hourly.cycle(
                Path(directory), lambda: snapshot(*rows, now=NOW, configured_slots=SLOTS, queue=completed),
                lambda _: self.fail("complete queue dispatched work"), lambda: NOW,
            )
            self.assertEqual(result["state"], "queue_complete")

    def test_signed_successor_completes_old_issues_between_polls(self):
        old = {**BINDING, "origin": native.DEV[0], "project": native.DEV[1]}
        signed = {"id": "build", "path": "/task/build/", "status": "completed"}
        completion = {"owner": "d" * 64, "generation": "e" * 64, "completed_at": NOW}
        revision = {"task": {"id": "build"}, "completion": completion}
        pool = object.__new__(native.Pool)
        pool.guardian = type("Guardian", (), {"signed_release": lambda *_: None})()

        for reason, changes, expected in (
            ("lease_not_fresh", {}, "productive"),
            ("handoff_role_pending", {}, "productive"),
            ("claim_review_pending", {}, "productive"),
            ("lease_not_fresh", {"task": {"id": "unrelated"}}, "unresolved"),
            ("handoff_role_pending", {"completion": dict(completion, generation=GEN)}, "unresolved"),
            ("lease_not_fresh", {"completion": dict(completion, owner="invalid")}, "unresolved"),
            ("lease_not_fresh", {"completion": None}, "unresolved"),
        ):
            with self.subTest(reason=reason, changes=changes), tempfile.TemporaryDirectory() as directory:
                state = Path(directory)
                row = current(binding=old, now=NOW - 3600, host_state="dead",
                              signed=dict(current()["signed"], expires_at=NOW - 3600))
                if reason == "handoff_role_pending":
                    row["role_work"] = "awaiting_review"
                if reason == "claim_review_pending":
                    row["role_work"] = "claim_review_pending"
                hourly.cycle(state, lambda: snapshot(row, now=NOW - 3600), lambda _: 0, lambda: NOW - 3600)

                def read(*args):
                    if args == ("status", "build"):
                        return signed
                    self.assertEqual(args, ("request", "GET", "/tasks/build/revision/effective"))
                    return revision | changes

                def observe():
                    status = pool.signed_status(read, old["ticket"])
                    receipt = pool.signed_settlement(read, status, old)
                    return snapshot(*(worker(n) for n in range(1, 4)), now=NOW, configured_slots=SLOTS,
                                    settled=[receipt] if receipt else [])

                result = hourly.cycle(state, observe, lambda _: 0, lambda: NOW)
                self.assertEqual(result["state"], expected)
                self.assertEqual(hourly.read_json(state / "latest-check.json")["state"], expected)
                self.assertEqual(result["productivity"], 3)
                self.assertEqual([issue["reason"] for issue in result["issues"]],
                                 [] if expected == "productive" else [reason])

    def test_signed_live_claim_takeover_only_settles_claim_issues(self):
        old = {**BINDING, "origin": native.DEV[0], "project": native.DEV[1]}
        pool = object.__new__(native.Pool)
        pool.guardian = type("Guardian", (), {"signed_release": lambda *_: None})()
        signed = {"id": "build", "path": "/task/build/", "status": "claimed",
                  "claimant": "d" * 64, "generation": "e" * 64, "expires_at": NOW + 600}
        for reason, changes, expected in (
            ("claimed_without_host", {}, "productive"),
            ("claim_mismatch", {}, "productive"),
            ("handoff_role_pending", {}, "unresolved"),
            ("claim_review_pending", {}, "unresolved"),
            ("duplicate_claim", {}, "unresolved"),
            ("claimed_without_host", {"id": "other"}, "unresolved"),
            ("claimed_without_host", {"generation": GEN}, "unresolved"),
            ("claimed_without_host", {"claimant": "other"}, "unresolved"),
            ("claimed_without_host", {"expires_at": NOW - 1}, "unresolved"),
        ):
            with self.subTest(reason=reason, changes=changes), tempfile.TemporaryDirectory() as directory:
                state = Path(directory)
                issue = {"slot": "slot-1", "binding": old, "reason": reason, "since": NOW - 3600}
                hourly.write_json(state / "latest-check.json", {"issues": [issue]})
                with patch.object(native.time, "time", return_value=NOW):
                    receipt = pool.signed_settlement(lambda *_: self.fail("unexpected request"), signed | changes, old)
                observed = snapshot(*(worker(n) for n in range(1, 4)), now=NOW, configured_slots=SLOTS,
                                    settled=[receipt] if receipt else [])
                result = hourly.cycle(state, lambda: observed, lambda _: 0, lambda: NOW)
                self.assertEqual(result["state"], expected)

    def test_complete_queue_still_recovers_unsettled_binding(self):
        idle = [dict(worker(n), binding=None, host=None, host_state="idle", command_at=None)
                for n in range(1, 4)]
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            old = dict(worker(1), host_state="dead")
            hourly.cycle(state, lambda: snapshot(old, now=NOW), lambda _: 0, lambda: NOW)
            now = NOW + 3600
            before = snapshot(*idle, now=now, queue=complete_queue(now, 5))
            after = dict(before, settled=[{**old["binding"], "kind": "completed"}])
            views = iter([before, after])
            result = hourly.cycle(state, lambda: next(views), lambda _: 0, lambda: now)
            self.assertEqual(result["state"], "queue_complete")
            self.assertEqual(result["operator_exit"], 0)
            self.assertEqual(hourly.read_json(state / "latest-check.json")["issues"], [])

    def test_busy_cli_has_no_successful_inspection(self):
        with patch.object(deployment, "Pool"), patch.object(deployment, "cycle", return_value={"state": "busy"}), \
             patch.object(sys, "argv", ["observe.py", "--check"]):
            self.assertEqual(deployment.main(), 1)

    def test_configured_capacity_drives_observer_even_before_slot_creation(self):
        with tempfile.TemporaryDirectory() as directory:
            pool = object.__new__(native.Pool)
            pool.state = Path(directory)
            pool.config = {"builder_capacity": 4}
            pool.hosts = lambda: {}
            pool.roles = lambda: ([], [])
            pool.observe_slot = lambda number, *_: (dict(slot=f"slot-{number}"), [])
            observed = pool.observe()
            self.assertEqual([row["slot"] for row in observed["slots"]], [*SLOTS, "slot-4"])
            self.assertEqual(observed["configured_slots"], [*SLOTS, "slot-4"])

    def test_unreadable_ambient_host_preserves_process_group_for_slot_checks(self):
        pool = object.__new__(native.Pool)
        live = {**HOST, "uid": native.os.getuid(), "group": 200}
        with patch.object(native, "process_ids", return_value=[111, 222]), \
             patch.object(native, "process_info", side_effect=[live, OSError("executable unavailable")]), \
             patch.object(native, "command_environment", return_value={"binding": "/slot/binding.json"}), \
             patch.object(native.os, "getpgid", return_value=300):
            hosts = pool.hosts()
        self.assertEqual(hosts["/slot/binding.json"], [live])
        self.assertEqual(hosts[""], [{"pid": 222, "group": 300}])

    def test_timestamp_without_verified_operation_does_not_count(self):
        result = inspect(worker(1), dict(worker(2), operation=None), worker(3))
        self.assertEqual(result["state"], "unresolved")
        self.assertEqual(result["productivity"], 2)

    def test_claimed_worker_waiting_for_review_stays_incomplete(self):
        result = inspect(worker(1), dict(worker(2), role_work="awaiting_review"), worker(3))
        self.assertEqual(result["state"], "unresolved")
        self.assertEqual(result["productivity"], 2)

    def test_bound_readiness_distinguishes_waiting_and_changes_requested(self):
        readiness = {"task_id": "build", "owner": OWNER, "turn_id": "review-ready:" + "a" * 64,
                     "claim_id": BINDING["claim"], "review_ready": {"generation": GEN}}
        for decision, waiting in ((None, True), ("deferred", True), ("accepted", True),
                                  ("changes_requested", False)):
            with self.subTest(decision=decision):
                def read(*args):
                    if args == ("comments", "build", "--after", "0"):
                        return {"updates": [readiness], "next_cursor": None}
                    if args[:3] == ("request", "GET", "/tasks/build/review-readiness/" + readiness["turn_id"]):
                        return {**readiness, "generation": GEN, "current": True,
                                "disposition": {"decision": decision} if decision else None}
                    self.fail(args)
                self.assertTrue(hasattr(native, "waiting_for_review"), "signed readiness reader absent")
                self.assertEqual(native.waiting_for_review(read, BINDING, NOW - 60), waiting)

    def test_pending_readiness_requires_exact_later_milestone_and_fresh_test(self):
        authority = "d" * 64
        digest = "e" * 64
        readiness = {
            "task_id": "build", "owner": OWNER, "turn_id": "review-ready:" + "a" * 64,
            "claim_id": BINDING["claim"], "review_ready": {"generation": GEN},
            "sequence": 1, "recorded_at": NOW - 50,
        }
        assignment = {
            "task_id": "build", "owner": authority, "kind": "comment",
            "sequence": 2, "recorded_at": NOW - 40,
            "comment": f"HOURLY MILESTONE {readiness['turn_id']} workflow-inventory {digest}",
        }
        test = {"test_sha256": digest, "test_started_at": NOW - 30, "command_at": NOW - 2}
        successor = dict(assignment, sequence=3, recorded_at=NOW - 20,
                         comment=f"HOURLY MILESTONE-NEXT {readiness['turn_id']} 2 qualify {'f' * 64}")
        next_test = dict(test, test_sha256="f" * 64, test_started_at=NOW - 10)
        third = dict(successor, sequence=4, recorded_at=NOW - 15,
                     comment=f"HOURLY MILESTONE-NEXT {readiness['turn_id']} 3 release {'b' * 64}")
        cases = [
            ("assigned", [assignment], test, None, False),
            ("successor", [assignment, successor], next_test, None, False),
            ("superseded", [assignment, successor], test, None, True),
            ("third", [assignment, successor, third], dict(next_test, test_sha256="b" * 64), None, False),
            ("fork", [assignment, successor, dict(third, comment=third["comment"].replace(" 3 ", " 2 "))],
             next_test, None, True),
            ("missing predecessor", [assignment, third], next_test, None, True),
            ("missing root", [successor], next_test, None, True),
            ("reversed timestamp", [assignment, dict(successor, recorded_at=NOW - 41)], next_test, None, True),
            ("malformed predecessor", [assignment, dict(successor, comment=successor["comment"].replace(" 2 ", " 02 "))],
             next_test, None, True),
            ("duplicate sequence", [assignment, dict(successor, sequence=2)], next_test, None, True),
            ("duplicate successor", [assignment, successor, successor], next_test, None, True),
            ("bare assignment with successor", [assignment, dict(assignment, sequence=4), successor],
             next_test, None, True),
            ("reused digest", [assignment, successor, dict(third, comment=third["comment"].replace("b" * 64, digest))],
             dict(test, test_started_at=NOW - 10), None, True),
            ("reused milestone", [assignment, successor, dict(third, comment=third["comment"].replace("release", "qualify"))],
             dict(next_test, test_sha256="b" * 64), None, True),
            ("wrong successor signer", [assignment, dict(successor, owner=OWNER)], next_test, None, True),
            ("wrong successor ticket", [assignment, dict(successor, task_id="other")], next_test, None, True),
            ("pre-assignment successor test", [assignment, successor],
             dict(next_test, test_started_at=NOW - 21), None, True),
            ("stale successor test", [assignment, successor], dict(next_test, command_at=NOW - 3000), None, True),
            ("future successor test", [assignment, successor], dict(next_test, command_at=NOW + 1), None, True),
            ("waiting", [], test, None, True),
            ("ambiguous", [assignment, dict(assignment, sequence=3)], test, None, True),
            ("poll only", [assignment], {}, None, True),
            ("legacy marker", [assignment, dict(readiness, kind="comment", review_ready=None,
                                                 comment="READY FOR REVIEW")], test, None, True),
            ("stale", [assignment], dict(test, command_at=NOW - 3000), None, True),
            ("started before assignment", [assignment], dict(test, test_started_at=NOW - 41), None, True),
            ("same timestamp second", [assignment], dict(test, test_started_at=NOW - 39.5), None, True),
            ("unrelated test", [assignment], dict(test, test_sha256="f" * 64), None, True),
            ("unrelated ticket", [dict(assignment, task_id="other")], test, None, True),
            ("wrong authority", [dict(assignment, owner=OWNER)], test, None, True),
            ("deferred", [assignment], test, {"decision": "deferred"}, True),
            ("older assignment", [dict(assignment, sequence=0)], test, None, True),
            ("unrelated readiness", [dict(assignment, comment=assignment["comment"].replace("a" * 64, "b" * 64))],
             test, None, True),
        ]
        for label, assignments, evidence, disposition, waiting in cases:
            with self.subTest(label=label):
                def read(*args):
                    if args == ("comments", "build", "--after", "0"):
                        if label == "successor":
                            return {"updates": [readiness, assignment], "next_cursor": 2}
                        return {"updates": [readiness, *assignments], "next_cursor": None}
                    if label == "successor" and args == ("comments", "build", "--after", "2"):
                        return {"updates": [successor], "next_cursor": None}
                    self.assertEqual(args, ("request", "GET", "/tasks/build/review-readiness/" + readiness["turn_id"]))
                    return {**readiness, "generation": GEN, "current": True, "disposition": disposition}

                self.assertEqual(native.waiting_for_review(
                    read, BINDING, NOW - 60, authority=authority, activity=evidence, now=NOW,
                ), waiting)

        for change in ({"current": False}, {"generation": "9" * 64}, {"claim_id": "other"}, {"owner": authority}):
            with self.subTest(receipt_change=change):
                def read(*args):
                    if args[0] == "comments":
                        return {"updates": [readiness, assignment, successor], "next_cursor": None}
                    return {**readiness, "generation": GEN, "current": True, "disposition": None, **change}

                with self.assertRaises(ValueError):
                    native.waiting_for_review(read, BINDING, NOW - 60, authority=authority,
                                              activity=next_test, now=NOW)

    def test_installer_upgrade_preserves_milestone_authority(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            installer = Path(native.__file__).with_name("install.py")
            command = [sys.executable, "-B", installer, target]
            subprocess.run(command, check=True, capture_output=True)
            config = target / "supervision-config.json"
            config.write_text(json.dumps({"milestone_assignment_author": "d" * 64, "builder_capacity": 3}))
            approved = config.read_bytes()
            installed = target / "native_pool.py"
            previous = b"# Previous verifier revision\n"
            installed.write_bytes(previous)
            backup = Path(subprocess.check_output(command, text=True).strip())
            self.assertEqual(config.read_bytes(), approved)
            self.assertEqual((backup / installed.name).read_bytes(), previous)
            self.assertEqual(installed.read_bytes(), Path(native.__file__).read_bytes())

    def test_upgraded_watchdog_rejects_legacy_success(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            installer = Path(native.__file__).with_name("install.py")
            legacy = {"state": "productive", "productivity": 1, "sampled_at": NOW, "retry_after": NOW + 3600}
            (target / "latest-check.json").write_text(json.dumps(legacy))
            for _ in range(2):
                subprocess.run([sys.executable, "-B", installer, target], check=True, capture_output=True)
            script = (
                "import pathlib,runpy,sys; from unittest.mock import patch; "
                "sys.path.insert(0,sys.argv[1]); "
                "clock=patch('time.time',return_value=int(sys.argv[2])); clock.start(); "
                "launch=patch('subprocess.run'); run=launch.start(); "
                "runpy.run_path(str(pathlib.Path(sys.argv[1])/'cron-check.py'),run_name='__main__'); "
                "print(run.call_count)"
            )
            output = subprocess.check_output([sys.executable, "-B", "-c", script, target, str(NOW)], text=True)
            self.assertEqual(output.strip(), "1")


def action(**changes):
    return dict(
        binding=dict(project="fixture", task="build", generation=GEN, reporter=OWNER,
                     run_id=RUN, worktree_id=WORKTREE, host="codex"),
        event_id="a" * 32, cursor="b" * 32, type="file_batch", version=1,
        observed_at=1_796_802_784, received_at=1_796_802_785, future_clock=False,
        payload={"changes": [{"operation": "modify", "path": "src/lib.rs"}]},
    ) | changes


class ActivityContractTests(unittest.TestCase):
    def test_enrolled_checkout_counts_once_for_the_exact_claim(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            slot = root / "slot-1"
            primary = slot / "work"
            enrolled = root / "enrolled checkout"
            sibling = root / "sibling"
            binding_path = slot / "loop" / "claim-current" / "binding.json"
            binding_path.parent.mkdir(parents=True)
            for checkout in (primary, enrolled, sibling):
                checkout.mkdir()
                subprocess.run(["git", "init", "-q", str(checkout)], check=True)
            binding = dict(worker(1)["binding"], origin=native.DEV[0], project=native.DEV[1])
            git_dir = enrolled / ".git"
            metadata = git_dir.stat()
            registration = dict(slot=slot.name, binding=binding, checkout=str(enrolled),
                                git_dir=str(git_dir), git_device=metadata.st_dev, git_inode=metadata.st_ino)
            state = root / "state"
            state.mkdir()
            (state / "enrolled-checkouts.json").write_text(json.dumps([registration]))
            (state / "enrolled-checkouts.json").chmod(0o600)
            (slot / "enrolled-checkouts.json").write_text(json.dumps([registration]))
            (slot / "enrolled-checkouts.json").chmod(0o600)
            system = root / "system"
            operator = system / "tixology"
            operator.mkdir(parents=True, mode=0o755)
            system.chmod(0o755)
            registrations = operator / "enrolled-checkouts.json"
            real_open, real_fstat = os.open, os.fstat
            operator_owned = {system.stat().st_ino, operator.stat().st_ino}

            def open_fixture(path, flags, *args, **kwargs):
                return real_open(system if path == "/" else path, flags, *args, **kwargs)

            def fixture_ownership(fd):
                info = real_fstat(fd)
                return SimpleNamespace(st_mode=info.st_mode,
                                       st_uid=0 if info.st_ino in operator_owned else 501)

            host = worker(1)["host"]
            actual = {"binding": str(binding_path)}
            trace = root / "rollout.jsonl"
            (enrolled / "fixture_test.py").write_text(
                "import unittest\n\nclass BuildTest(unittest.TestCase):\n"
                "    def test_build(self):\n        self.assertEqual(2 + 2, 4)\n"
            )
            command = ["python3", "-B", "-m", "unittest", "fixture_test"]
            output = subprocess.run(
                command, executable=sys.executable, cwd=enrolled, capture_output=True,
                text=True, check=True,
            ).stderr
            alias = root / "alias"
            alias.symlink_to(enrolled, target_is_directory=True)
            installer = Path(native.__file__).with_name("install.py")

            def install(*args):
                return Path(subprocess.check_output(
                    [sys.executable, "-B", installer, state, *args], text=True
                ).strip())

            baseline = install()
            self.assertFalse((baseline / registrations.name).exists())
            installed = state / "native_pool.py"
            spec = importlib.util.spec_from_file_location("installed_hourly_pool", installed)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            pool = object.__new__(module.Pool)

            authority = "d" * 64
            turn = "review-ready:" + "a" * 64
            digest = hashlib.sha256(shlex.join(command).encode()).hexdigest()
            readiness = dict(task_id=binding["ticket"], owner=binding["signer"], turn_id=turn,
                             claim_id=binding["claim"], review_ready={"generation": GEN},
                             sequence=1, recorded_at=NOW - 20)

            def milestone_pending(activity, assigned_at):
                assignment = dict(task_id=binding["ticket"], owner=authority, kind="comment", sequence=2,
                                  recorded_at=assigned_at, comment=f"HOURLY MILESTONE {turn} verify {digest}")
                def read_milestone(*args):
                    if args == ("comments", binding["ticket"], "--after", "0"):
                        return {"updates": [readiness, assignment], "next_cursor": None}
                    self.assertEqual(args, ("request", "GET", f"/tasks/{binding['ticket']}/review-readiness/{turn}"))
                    return dict(readiness, generation=GEN, current=True, disposition=None)
                return module.waiting_for_review(read_milestone, binding, NOW - 60, authority=authority,
                                                 activity=activity or {}, now=NOW)

            cases = [
                (enrolled, binding, GEN, [registration], "operator", 1),
                (sibling, binding, GEN, [registration], "operator", 0),
                (alias, binding, GEN, [registration], "operator", 0),
                (alias, binding, GEN, [dict(registration, checkout=str(alias))], "operator", 0),
                (enrolled, binding, GEN, [dict(registration, git_inode=metadata.st_ino + 1)], "operator", 0),
                (enrolled, binding, GEN, None, "operator", 0),
                (enrolled, dict(binding, generation="d" * 64), "d" * 64, [registration], "operator", 0),
                (enrolled, binding, "d" * 64, [registration], "operator", 0),
                (enrolled, binding, GEN, [registration], "unprivileged", 0),
                (enrolled, binding, GEN, [registration], "writable-directory", 0),
                (enrolled, binding, GEN, [registration], "writable-file", 0),
                (enrolled, binding, GEN, [registration], "symlink", 0),
                (primary, binding, GEN, None, "operator", 1),
            ]
            if sys.platform == "darwin":
                cases.append((enrolled, binding, GEN, [registration], "acl", 0))

            for cwd, observed_binding, generation, records, trust, expected in cases:
                with self.subTest(cwd=cwd.name, generation=generation, trust=trust, registered=records is not None):
                    if registrations.exists() and not registrations.is_symlink():
                        operator_owned.discard(registrations.stat().st_ino)
                    registrations.unlink(missing_ok=True)
                    operator.chmod(0o775 if trust == "writable-directory" else 0o755)
                    if records is not None:
                        registrations.write_text(json.dumps(records))
                        registrations.chmod(0o666 if trust == "writable-file" else 0o644)
                        if trust != "unprivileged":
                            operator_owned.add(registrations.stat().st_ino)
                        if trust == "symlink":
                            registrations.unlink()
                            registrations.symlink_to(state / registrations.name)
                        if trust == "acl":
                            subprocess.run(["/bin/chmod", "+a", "everyone allow write", registrations],
                                           check=True)
                    item = dict(type="CommandExecution", status="completed", exit_code=0,
                                cwd=cwd.as_uri(), command=command, aggregated_output=output)
                    record = dict(type="event_msg", timestamp=hourly.utc(NOW - 1),
                                  payload=dict(type="item_completed", item=item,
                                               started_at_ms=(NOW - 2) * 1000, completed_at_ms=(NOW - 1) * 1000))
                    trace.write_text((json.dumps(record) + "\n") * 2)
                    read = Mock(side_effect=AssertionError("unexpected signed activity read"))
                    with patch.object(module, "ENROLLMENT_FILE", Path("/tixology") / registrations.name, create=True), \
                         patch.object(module.os, "open", side_effect=open_fixture), \
                         patch.object(module.os, "fstat", side_effect=fixture_ownership), \
                         patch.object(module, "open_transcript", return_value=trace), \
                         patch.object(module, "slot_transcript", return_value=None), \
                         patch.object(module.time, "time", return_value=NOW):
                        activity = pool.activity(read, host, actual, observed_binding, slot)
                    row = current(now=NOW, host=host, binding=observed_binding,
                                  signed=dict(worker(1)["signed"], generation=generation), command_at=None)
                    result = hourly.assess(snapshot(dict(row, **(activity or {})), now=NOW))
                    self.assertEqual(result["productivity"], expected)
                    if observed_binding == binding and generation == GEN:
                        self.assertEqual(milestone_pending(activity, NOW - 10), not expected)
                        self.assertTrue(milestone_pending(activity, NOW - 1))

            registrations.unlink(missing_ok=True)
            registrations.write_text(json.dumps([registration]))
            approved = registrations.read_bytes()
            upgrade = install()
            self.assertFalse((upgrade / registrations.name).exists())
            install("--restore", str(upgrade))
            self.assertEqual(registrations.read_bytes(), approved)
            install("--restore", str(baseline))
            self.assertFalse(installed.exists())
            self.assertEqual(registrations.read_bytes(), approved)
            self.assertTrue((state / registrations.name).is_file())

    def signed(self, events):
        return native.signed_command_activity(events, BINDING, RUN, WORKTREE, NOW - 200, NOW)

    def test_action_response_uses_seconds_and_rejects_malformed_time(self):
        page = {"actions": [action()], "next_cursor": "b" * 32, "has_more": False}
        self.assertEqual(self.signed(page["actions"]),
                         {"command_at": 1_796_802_784, "operation": "edit"})
        for invalid in (True, -1, 1_796_802_784.0, "1796802784", 1_796_802_784_000, 1_796_802_784_000_000):
            with self.subTest(value=invalid):
                self.assertIsNone(self.signed([action(observed_at=invalid)]))
        for change in ({"future_clock": True}, {"received_at": "1796802785"}, {"version": True},
                       {"binding": {**action()["binding"], "worktree_id": "1" * 32}}):
            with self.subTest(change=change):
                self.assertIsNone(self.signed([action(**change)]))

    def test_unrelated_commands_cannot_prove_work(self):
        for command in ("git fetch origin", "git checkout main", "npm --version",
                        "npm run arbitrary", "python3 /tmp/build.py", "tix heartbeat build",
                        "tix status build", "cargo --version"):
            with self.subTest(command=command):
                self.assertFalse(native.work_command(command))
        for operation in ("fetch", "checkout", "status"):
            event = action(type="git_command", payload=dict(operation=operation, outcome="success", elapsed_ms=1))
            self.assertIsNone(self.signed([event]))

    def test_completed_command_needs_real_output_and_checkout(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "trace.jsonl"
            event = dict(
                type="event_msg", timestamp="2026-12-09T07:53:04.114Z",
                payload=dict(type="item_completed", started_at_ms=1_796_802_783_105,
                             completed_at_ms=1_796_802_784_114, item=dict(
                                 type="CommandExecution", status="completed", exit_code=0,
                                 cwd=str(root), command=["cargo", "test", "--test", "builder"],
                                 aggregated_output="running 1 test\ntest task_case ... ok\ntest result: ok.",
                             )),
            )
            wrapped = {"command": ["/bin/bash", "-lc", "cargo  test --test builder"]}
            failed = {"status": "failed", "exit_code": 1}
            for fields in ({}, wrapped, failed, {"cwd": root.as_uri()}, {"aggregated_output": ""},
                           {"cwd": "file://other-host" + root.as_posix()}, {"cwd": "/another/worktree"},
                           {"command": ["cargo", "test", "--manifest-path=/another/worktree/Cargo.toml"]}):
                with self.subTest(fields=fields):
                    item = dict(event["payload"]["item"], **fields)
                    record = dict(event, payload=dict(event["payload"], item=item))
                    path.write_text(json.dumps(record) + "\n")
                    valid = fields in ({}, wrapped, failed, {"cwd": root.as_uri()})
                    expected = {"command_at": 1_796_802_784.114, "operation": "test"} if valid else None
                    if valid and fields != failed:
                        expected.update(
                            test_sha256="eff8a265dc7e2583274d539866a90a19725b6ce686929e4a0d67d0f0b3cc0d41",
                            test_started_at=1_796_802_783.105,
                        )
                    self.assertEqual(native.transcript_activity(path, root.resolve(), NOW - 200, NOW), expected)
            path.write_text(json.dumps(event) + "\n")
            self.assertIsNone(native.transcript_activity(path, root.resolve(), 1_796_802_783.2, NOW))

    def test_diagnosis_requires_checkout_diagnostic_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            path = root / "trace.jsonl"
            for output, expected in (
                ("error: unexpected argument '--probe'", None),
                ("error[E0425]: cannot find value\n  --> src/lib.rs:42:9\n", "diagnostic"),
            ):
                with self.subTest(expected=expected):
                    item = dict(type="CommandExecution", status="failed", exit_code=1, cwd=str(root),
                                command=["cargo", "check", "-p", "tixology-domain"], aggregated_output=output)
                    record = dict(type="event_msg", timestamp=hourly.utc(NOW - 1),
                                  payload=dict(type="item_completed", item=item,
                                               started_at_ms=(NOW - 2) * 1000, completed_at_ms=(NOW - 1) * 1000))
                    path.write_text(json.dumps(record) + "\n")
                    observed = native.transcript_activity(path, root, NOW - 20, NOW)
                    self.assertEqual(observed["operation"] if observed else None, expected)


if __name__ == "__main__":
    unittest.main()
