import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, call, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "integrations/native-pool"), str(ROOT / "deploy/hourly-build-check")]
import native_pool
import slot_capacity
from slot_capacity import observe_slot, observe_slots, queue_alerts


class ReceiptHostTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(callable(getattr(slot_capacity, "host_alive", None)))

    def test_terminal_receipt_does_not_probe_a_reused_pid(self):
        probe = Mock(return_value="501 reused")
        observed = slot_capacity.host_alive({"state": "review_required", "pid": 142}, probe)
        self.assertIs(observed, False)
        probe.assert_not_called()

    def test_running_receipt_requires_a_comparable_identical_process(self):
        start = "501 original"
        running = {"state": "running", "pid": 142, "process_start": start}
        for current, expected in ((start, True), ("501 later", False), ("", False), (None, None)):
            with self.subTest(current=current):
                self.assertIs(slot_capacity.host_alive(running, Mock(return_value=current)), expected)

    def test_legacy_and_missing_receipts_keep_unknown_distinct_from_exit(self):
        legacy = {"state": "running", "pid": 142}
        self.assertIsNone(slot_capacity.host_alive(legacy, Mock(return_value="501 later")))
        self.assertIs(slot_capacity.host_alive(legacy, Mock(return_value="")), False)
        for receipt in (None, {}, {"state": "running", "pid": True}):
            with self.subTest(receipt=receipt):
                probe = Mock()
                self.assertIsNone(slot_capacity.host_alive(receipt, probe))
                probe.assert_not_called()


class ProcessIdentityTests(unittest.TestCase):
    def test_plugin_and_observer_normalize_the_same_process_identity(self):
        scripts = Path(__file__).resolve().parents[1] / "integrations/agent-turn/scripts"
        self.assertTrue((scripts / "process_identity.py").is_file(), "plugin process probe is missing")
        with patch.object(sys, "path", [str(scripts), *sys.path]):
            from process_identity import process_start

        response = subprocess.CompletedProcess([], 0, "S  501 Tue Dec  8 17:16:35 2026\n", "")
        for read in (process_start, slot_capacity.process_start):
            with self.subTest(read=read), patch.dict(os.environ, {"TZ": "America/Vancouver"}), patch(
                "subprocess.run", return_value=response
            ) as run:
                self.assertEqual(read(142), "501 Tue Dec 8 17:16:35 2026")
            args, kwargs = run.call_args
            self.assertEqual(args[0][1:], ["-o", "stat=", "-o", "uid=", "-o", "lstart=", "-p", "142"])
            self.assertEqual(kwargs["env"].get("LC_ALL"), "C")
            self.assertEqual(kwargs["env"].get("TZ"), "UTC")

        for read in (process_start, slot_capacity.process_start):
            with self.subTest(read=read), patch("subprocess.run", return_value=response):
                self.assertEqual(read(1), "501 Tue Dec 8 17:16:35 2026")

        for read in (process_start, slot_capacity.process_start):
            for response, expected in (
                (subprocess.CompletedProcess([], 1, "", ""), ""),
                (subprocess.CompletedProcess([], 1, "", "permission denied"), None),
                (subprocess.CompletedProcess([], 0, "Z  501 Tue Dec  8 17:16:35 2026", ""), ""),
            ):
                with self.subTest(read=read, response=response), patch("subprocess.run", return_value=response):
                    self.assertEqual(read(142), expected)


class ReservedSlotTests(unittest.TestCase):
    def test_reservation_requires_live_unchanged_exact_signed_claim(self):
        with TemporaryDirectory() as directory:
            pool = Path(directory).resolve()
            slot = pool / "slot-2"
            alternate = pool / "alternate"
            slot.mkdir()
            work = alternate / "work"
            work.mkdir(parents=True)
            subprocess.run(["git", "init", "-q", str(work)], check=True, capture_output=True)
            git_dir = work / ".git"
            git_meta = git_dir.stat()
            binding_path = alternate / "loop/claim-test/binding.json"
            binding_path.parent.mkdir(parents=True)
            owner, generation = "a" * 64, "b" * 64
            binding = dict(origin="https://tix.dev.epiphytic.org", project="tixology",
                           ticket="reserved-task", signer=owner, generation=generation, claim="c" * 64)
            binding_path.write_text(json.dumps(binding))
            binding_path.chmod(0o600)
            receipt = binding_path.with_suffix(".json.exit.json")
            running = dict(binding=binding, state="running", pid=142, supervisor_pid=141,
                           last_renewed_at=99)
            marker = slot / "coordinator-reservation.json"
            reservation = dict(slot=slot.name, signer=owner, loop=str(binding_path.parent.parent),
                               work=str(work))
            marker.write_text(json.dumps(reservation))
            marker.chmod(0o600)
            registry = pool / "enrolled-checkouts.json"
            enrollment = dict(slot=slot.name, binding=binding, checkout=str(work), git_dir=str(git_dir),
                              git_device=git_meta.st_dev, git_inode=git_meta.st_ino)
            registry.write_text(json.dumps([enrollment]))
            guardian = Mock()
            guardian.builder_numbers.return_value = range(1, 6)
            guardian.__file__ = str(pool / "guardian.py")
            guardian.selected.return_value = {"public_key": owner}
            signed = dict(id=binding["ticket"], path="/task/reserved-task/", status="claimed",
                          claimant=owner, generation=generation, expires_at=200)
            guardian.signed_status.return_value = signed
            broker = dict(pid=140, parent=1, group=140, uid=os.getuid(), birth=80,
                          executable=str(Path("/bin/tix").resolve()))
            launcher = {**broker, "pid": 141, "parent": 140, "birth": 81}
            host = {**launcher, "pid": 142, "parent": 141, "birth": 82,
                    "executable": "/bin/codex"}
            processes = {row["pid"]: row for row in (broker, launcher, host)}
            guardian.runtime.return_value = ("/bin/tix", {})
            guardian.scoped_selector.return_value = ["--identity-file", "/fixture/identity"]
            args = [broker["executable"], "--origin", native_pool.DEV[0],
                    "--project", native_pool.DEV[1], *guardian.scoped_selector.return_value,
                    "session", "run", "--no-prompt", "--", "fixture"]
            context = dict(binding=str(binding_path), context=True, home=None)
            receipt.write_text(json.dumps(running))
            receipt.chmod(0o600)
            guardian.signed_command.return_value = signed
            with (
                patch.object(native_pool, "ENROLLMENT_FILE", registry),
                # Only root ownership is simulated. Read and validate the
                # registry, real Git paths and directory inode.
                patch.object(native_pool, "operator_owned", return_value=True),
                patch.object(native_pool, "process_info", side_effect=processes.get) as probe,
                patch.object(native_pool, "process_checkout", return_value=work),
                patch.object(native_pool, "process_arguments", return_value=(args, [])),
                patch.object(native_pool, "command_environment", return_value=context),
            ):
                def sample():
                    return observe_slots(pool, guardian, set(), lambda: 100)["slot-2"]

                row = sample()
                self.assertEqual(row, {"state": "occupied", "expires_at": 200,
                                       "reserved_supervisor_pid": 141, "coordinator_reserved": True})
                receipt.write_text(json.dumps({
                    **running, "process_start": f"{host['uid']} Thu Jan 1 00:01:22 1970",
                }))
                self.assertEqual(sample()["state"], "occupied")
                receipt.write_text(json.dumps(running))
                # Normal signed sessions may retain a coordinator wrapper between the
                # original broker and the installed native launcher.
                intermediate = {**broker, "pid": 143, "parent": 140, "birth": 80.5}
                with patch.dict(processes, {143: intermediate, 141: {**launcher, "parent": 143}}):
                    self.assertEqual(sample()["state"], "occupied")
                    for invalid in (None, {**intermediate, "group": 900},
                                    {**intermediate, "uid": broker["uid"] + 1},
                                    {**intermediate, "birth": launcher["birth"] + 1},
                                    {**intermediate, "parent": 141}):
                        with self.subTest(wrapper=invalid), patch.dict(processes, {143: invalid}):
                            self.assertEqual(sample(), {"state": "unknown", "coordinator_reserved": True})

                    def replace_wrapper(*_):
                        processes[143] = {**intermediate, "birth": 80.6}
                        return signed

                    with patch.object(guardian, "signed_status", side_effect=replace_wrapper):
                        self.assertEqual(sample(), {"state": "unknown", "coordinator_reserved": True})
                for count, expected in ((8, "occupied"), (9, "unknown")):
                    chain = {
                        143 + index: {**intermediate, "pid": 143 + index,
                                      "parent": 142 + index if index else broker["pid"]}
                        for index in range(count)
                    }
                    chain[141] = {**launcher, "parent": 142 + count}
                    with self.subTest(count=count), patch.dict(processes, chain):
                        self.assertEqual(sample()["state"], expected)
                with patch.object(native_pool, "ENROLLMENT_FILE", registry.with_name("absent.json")):
                    self.assertEqual(sample(), {"state": "unknown", "coordinator_reserved": True})
                for status in ({**signed, "expires_at": 100},
                               {**signed, "generation": "d" * 64},
                               {**signed, "status": "awaiting_review"}):
                    with self.subTest(status=status):
                        guardian.signed_status.return_value = status
                        self.assertEqual(sample(), {"state": "unknown", "coordinator_reserved": True})
                guardian.signed_status.return_value = signed
                with patch.object(native_pool, "process_info", side_effect=[
                    host, launcher, broker, None, launcher,
                ]):
                    self.assertEqual(sample(), {"state": "unknown", "coordinator_reserved": True})
                registry.write_text(json.dumps([{**enrollment, "git_inode": git_meta.st_ino + 1}]))
                self.assertEqual(sample(), {"state": "unknown", "coordinator_reserved": True})
                registry.write_text(json.dumps([enrollment]))
                receipt.write_text(json.dumps({**running, "process_start": "stale"}))
                self.assertEqual(sample(), {"state": "unknown", "coordinator_reserved": True})
                receipt.write_text(json.dumps({**running, "state": "review_required"}))
                self.assertEqual(sample(), {"state": "unknown", "coordinator_reserved": True})
                receipt.write_text(json.dumps(running))

                with patch.dict(sys.modules, {"guardian": guardian}):
                    hourly = native_pool.Pool(pool, pool, executable="/bin/codex")
                with (
                    patch.object(native_pool, "eligible_queue", return_value=[]),
                    patch.object(native_pool.time, "time", return_value=100),
                    patch.object(hourly, "check_signer"),
                    patch.object(hourly, "activity", return_value={"command_at": 98, "operation": "test"}),
                    patch.object(native_pool, "waiting_for_review", return_value=False),
                ):
                    row, _ = hourly.observe_slot(2, {str(binding_path): [host]}, {}, [])
                    self.assertEqual(row["host_state"], "live", row)
                    self.assertTrue(row["retained_checkout"], row)
                    self.assertEqual(row["operation"], "test", row)
                    for extra in (
                        {str(binding_path.parents[1] / "claim-old/binding.json"): [
                            {**host, "pid": 144, "group": 144},
                        ]},
                        {"": [{**host, "pid": 144}]},
                        {str(pool / "another/loop/claim-stale/binding.json"): [
                            {**host, "pid": 144},
                        ]},
                    ):
                        with self.subTest(extra=extra):
                            row, _ = hourly.observe_slot(2, {str(binding_path): [host], **extra}, {}, [])
                            self.assertEqual(row["host_state"], "unknown", row)
                            self.assertTrue(row["other_active"], row)
                    row, _ = hourly.observe_slot(2, {}, {}, [])
                    self.assertEqual(row["host_state"], "unknown", row)

                    observe = native_pool.observe_coordinator_reservation

                    def remove_before_read(*args):
                        marker.unlink()
                        return observe(*args)

                    with (
                        patch.object(native_pool, "observe_coordinator_reservation",
                                     side_effect=remove_before_read),
                        patch.object(native_pool, "eligible_queue", return_value=["ready-task"]),
                    ):
                        row, _ = hourly.observe_slot(2, {}, {}, [])
                    self.assertEqual(row["host_state"], "unknown", row)
                    self.assertEqual(row["ready"], [])
                    marker.write_text(json.dumps(reservation))
                    marker.chmod(0o600)

                marker.unlink()
                marker.symlink_to(receipt)
                probe.reset_mock()
                self.assertEqual(sample(), {"state": "unknown", "coordinator_reserved": True})
                probe.assert_not_called()


class ManagedCapacityTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.pool = self.root / "native-pool"
        self.slot = self.pool / "slot-1"
        self.work = self.slot / "work"
        self.loop = self.slot / "loop"
        self.work.mkdir(parents=True)
        self.loop.mkdir(mode=0o700)
        self.waiting = self.loop / "claim-waiting"
        self.waiting.mkdir(mode=0o700)
        self.key = "a" * 64
        self.identity = {"public_key": self.key}
        self.guardian = Mock()
        pointer = self.slot / "identity.json"
        owner = {"profile": "fixture", "public_key": self.key}
        self.identity = dict(owner, pointer=str(pointer), detached=True)
        self.receipt = self.slot / "receipt.json"
        pointer.write_text(json.dumps(owner))
        self.receipt.write_text(json.dumps({"identity": owner}))
        for path in (pointer, self.receipt):
            path.chmod(0o600)
        self.guardian.selected.side_effect = AssertionError("legacy selection expects identity-*.json")
        self.guardian.runtime.return_value = ("/bin/tix", {"XDG_STATE_HOME": str(self.root)})
        self.guardian.scoped_selector.return_value = ["--identity-file", str(self.slot / "identity.json")]
        self.guardian.signed_command.side_effect = self.signed
        self.inventory = self.root / "tixology/credentials" / (
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855.json")
        self.inventory.parent.mkdir(parents=True)
        self.stamp = f"{os.getuid()} Wed Jan  1 00:00:00 2025"
        self.worker = dict(public_key=self.key, origin=native_pool.DEV[0], project=native_pool.DEV[1],
                           processes={"142": self.stamp})
        self.save_inventory()
        self.process = dict(pid=142, uid=os.getuid(), parent=141, group=142,
                            executable="/fixture/python3", birth=80.5)
        self.args = ["/fixture/python3", "/fixture/agent-launch.py", "--supervised-loop",
                     "--loop", str(self.loop), "--expected-signer", self.key, "--", "codex"]
        self.env = [f"TIXOLOGY_POOL_LOOP={self.loop}",
                    "TIXOLOGY_POOL_GENERATION=" + "b" * 32 + ":" + "c" * 64,
                    f"TIXOLOGY_ORIGIN={native_pool.DEV[0]}",
                    f"TIXOLOGY_PROJECT={native_pool.DEV[1]}",
                    f"TIXOLOGY_IDENTITY_FILE={self.slot / 'identity.json'}",
                    f"TIXOLOGY_SESSION_INVENTORY={self.inventory.stem}"]
        self.ready = [{"id": "match", "status": "ready", "path": "/task/match/"},
                      {"id": "other", "status": "ready", "path": "/task/other/"}]
        self.on_ready = lambda: None
        self.clock = Mock(return_value=100)
        self.enterContext(patch.object(native_pool, "process_info", side_effect=lambda _: dict(self.process)))
        self.enterContext(patch.object(native_pool, "process_arguments",
                                      side_effect=lambda _: (list(self.args), [os.fsencode(x) for x in self.env])))
        self.enterContext(patch.object(native_pool, "process_checkout", return_value=self.work))
        self.probe = self.enterContext(patch.object(slot_capacity, "process_start", return_value=self.stamp))

    def save_inventory(self):
        self.inventory.write_text(json.dumps({"workers": {"fixture": self.worker}, "leases": {}}))
        self.inventory.chmod(0o600)

    def signed(self, identity, command, *args):
        self.assertEqual(identity, self.identity)
        if command == "pubkey":
            return self.key
        self.assertEqual(command, "ready")
        self.on_ready()
        return [] if args else self.ready

    def sample(self):
        return observe_slots(self.pool, self.guardian, {"match", "excluded"},
                             self.clock, numbers=[1])["slot-1"]

    def test_fresh_managed_wait_requires_scoped_ready_match(self):
        self.assertEqual(self.sample(), {"state": "idle", "sampled_at": 100, "ready": ["match"]})
        self.guardian.signed_status.assert_not_called()

    def test_mismatched_enrollment_or_legacy_override_is_unknown(self):
        for name in ("guardian-identity-selection.json", "guardian-runtime.json", "identity-old.json"):
            marker = self.slot / name
            marker.touch()
            self.assertEqual(self.sample(), {"state": "unknown"})
            marker.unlink()
        self.receipt.write_text(json.dumps({"identity": {"profile": "other", "public_key": self.key}}))
        self.assertEqual(self.sample(), {"state": "unknown"})
        self.guardian.signed_command.assert_not_called()

    def test_managed_lease_or_profile_override_fences_ready(self):
        self.inventory.write_text(json.dumps({"workers": {"fixture": self.worker},
                                              "leases": {"old": {"owner": self.key, "expires": 1}}}))
        self.assertEqual(self.sample(), {"state": "unknown"})
        self.save_inventory()
        self.guardian.scoped_selector.return_value = ["--profile", "fixture"]
        self.assertEqual(self.sample(), {"state": "unknown"})
        self.guardian.signed_command.assert_not_called()

    def test_legacy_json_only_guardian_cannot_confirm_signer(self):
        self.guardian.signed_command.side_effect = json.JSONDecodeError("raw pubkey", "", 0)
        self.assertEqual(self.sample(), {"state": "unknown"})

    def test_fences_and_ambiguous_claims(self):
        for marker in (self.loop / ".pool-taint", self.loop / ".pool-claiming",
                       self.loop / ".pool-admitted", self.loop / ".pool-drained",
                       self.waiting / "binding.json", self.loop / "claim-second",
                       self.slot / "detached-reassignment-reservation.json"):
            with self.subTest(marker=marker):
                marker.symlink_to(self.root / "absent")
                self.assertEqual(self.sample(), {"state": "unknown"})
                marker.unlink()
        self.guardian.signed_command.assert_not_called()

    def test_rejects_wrong_scope_signer_or_process_birth(self):
        original = list(self.env)
        self.env.append("TIXOLOGY_PROJECT=another")
        self.assertEqual(self.sample(), {"state": "unknown"})
        self.env = original
        self.probe.return_value = "different start"
        self.assertEqual(self.sample(), {"state": "unknown"})
        self.probe.return_value = self.stamp
        self.key = "d" * 64
        self.assertEqual(self.sample(), {"state": "unknown"})

    def test_rejects_admission_even_if_the_marker_disappears_during_the_read(self):
        def admit():
            marker = self.loop / ".pool-claiming"
            marker.touch()
            marker.unlink()
        self.on_ready = admit
        self.assertEqual(self.sample(), {"state": "unknown"})

    def test_rejects_missing_or_ambiguous_worker_evidence(self):
        self.inventory.unlink()
        self.assertEqual(self.sample(), {"state": "unknown"})
        self.worker["processes"]["143"] = self.stamp
        self.save_inventory()
        self.assertEqual(self.sample(), {"state": "unknown"})
        self.guardian.signed_command.assert_not_called()

    def test_rejects_reservation_and_signer_changes_during_signed_read(self):
        marker = self.slot / slot_capacity.RESERVATION
        self.on_ready = marker.touch
        self.assertEqual(self.sample(), {"state": "unknown", "coordinator_reserved": True})
        marker.unlink()
        self.on_ready = lambda: setattr(self, "key", "d" * 64)
        self.assertEqual(self.sample(), {"state": "unknown"})

    def test_rejects_process_reuse_during_signed_read(self):
        self.on_ready = lambda: self.process.update(birth=81.5)
        self.assertEqual(self.sample(), {"state": "unknown"})

    def test_rejects_stale_or_failed_ready_read(self):
        self.clock.side_effect = [100, 100, 161, 161]
        self.assertEqual(self.sample(), {"state": "unknown"})
        self.clock.side_effect = None
        self.ready = [{"id": "match", "status": "held"}]
        self.assertEqual(self.sample(), {"state": "unknown"})


class SlotCapacityTests(unittest.TestCase):
    def setUp(self):
        self.identity = {"public_key": "a" * 64}
        self.binding = {"ticket": "task-outside-subtree", "signer": "a" * 64,
                        "generation": "b" * 64}
        self.status = {"id": self.binding["ticket"], "status": "claimed",
                       "claimant": self.identity["public_key"],
                       "generation": self.binding["generation"], "expires_at": 200}
        self.local = Mock(return_value=(self.identity, self.binding, None))
        self.read = Mock(return_value=self.status)
        self.settled = Mock(return_value=True)
        self.states = {"ready": {"status": "open", "age_s": 180},
                       "foreign": {"status": "claimed", "age_s": 190}}

    def sample(self):
        return observe_slot(self.local, self.read, self.settled, lambda: 100)

    def test_roster_controls_slot_samples(self):
        guardian = Mock(spec=["signed_status", "selected"])
        with TemporaryDirectory() as directory:
            pool = Path(directory)
            self.assertEqual(len(observe_slots(pool, guardian, set())), 3)
            self.assertEqual(list(observe_slots(pool, guardian, set(), numbers=range(1, 6))),
                             [f"slot-{index}" for index in range(1, 6)])
            slot = pool / "slot-4"
            slot.mkdir()
            (slot / slot_capacity.RESERVATION).mkdir()
            self.assertEqual(observe_slots(pool, guardian, set(), reservations_only=True, numbers=range(1, 6)),
                             {"slot-4": {"state": "unknown", "coordinator_reserved": True}})

    def test_three_occupied_across_branches(self):
        results = []
        for ticket in ("outside-a", "outside-b", "inside-c"):
            self.binding["ticket"] = ticket
            self.status["id"] = ticket
            results.append(self.sample())
        self.assertEqual([row["state"] for row in results], ["occupied"] * 3)
        self.assertEqual(queue_alerts(self.states, results, 100), [])

    def test_signed_settlement_and_unchanged_live_wait_prove_idle(self):
        self.local.return_value = (self.identity, self.binding, (32, "pending"))
        self.status["status"] = "completed"
        idle = self.sample()
        self.assertEqual(idle["state"], "idle")
        self.assertEqual(queue_alerts(self.states, [idle], 100), [])
        idle["ready"] = ["ready"]
        self.assertEqual(queue_alerts(self.states, [idle], 100),
                         [("ready", "open_for_3min_check_eligibility")])
        self.assertEqual(queue_alerts(self.states, [idle], 161), [])
        self.assertEqual(queue_alerts(self.states, [idle], 99), [])
        self.settled.return_value = False
        self.assertEqual(self.sample()["state"], "unknown")

    def test_signed_detached_release_proves_idle_after_handoff(self):
        self.local.return_value = (self.identity, self.binding, (32, "pending"))
        for state in ("awaiting_review", "reviewing", "held", "accepted"):
            with self.subTest(state=state):
                self.status["status"] = state
                self.settled.return_value = True
                self.assertEqual(self.sample()["state"], "idle")
                self.settled.return_value = False
                self.assertEqual(self.sample()["state"], "unknown")

    def test_quarantined_and_foreign_ready_do_not_wake_idle_slot(self):
        self.local.return_value = (self.identity, self.binding, (32, "pending"))
        self.status["status"] = "completed"
        idle = self.sample() | {"ready": ["different-ticket"]}
        ready_elsewhere = {"state": "occupied", "ready": ["ready"]}
        self.assertEqual(queue_alerts(self.states, [idle, ready_elsewhere], 100), [])

    def test_slot_uses_its_own_signed_ready_pages(self):
        with TemporaryDirectory() as tmp:
            pool = Path(tmp)
            slot = pool / "slot-3"
            binding = slot / "loop/claim-sample/binding.json"
            binding.parent.mkdir(parents=True)
            binding.write_text(json.dumps(self.binding))
            (slot / "supervisor.pid").write_text("32")
            guardian = Mock()
            guardian.builder_numbers.return_value = range(1, 4)
            guardian.selected.return_value = self.identity
            guardian.native_idle_path.return_value = "pending"
            guardian.active_native.return_value = True
            guardian.signed_status.return_value = self.status | {"status": "completed"}
            guardian.signed_command.side_effect = [
                [{"id": "different-ticket", "path": "/task/other/", "status": "ready"}],
                [{"id": "ready", "path": "/task/eligible/", "status": "ready"}],
            ]
            rows = observe_slots(pool, guardian, {"ready"}, lambda: 100)
            guardian.signed_command.assert_has_calls([
                call(self.identity, "ready"),
                call(self.identity, "ready", "--after", "/task/other/"),
            ])
            now = rows["slot-3"]["sampled_at"]
            self.assertEqual(queue_alerts(self.states, rows.values(), now),
                             [("ready", "open_for_3min_check_eligibility")])
            self.assertEqual(queue_alerts(self.states, rows.values(), now + 61), [])

            other = [{"id": "different-ticket", "path": "/task/other/", "status": "ready"}]
            for pages in ([other, []], [other, other], [RuntimeError()],
                          [[{"id": "ready", "status": "open"}]]):
                with self.subTest(pages=pages):
                    guardian.signed_command.side_effect = pages
                    rows = observe_slots(pool, guardian, {"ready"}, lambda: 100)
                    self.assertEqual(rows["slot-3"]["state"], "idle")
                    self.assertEqual(queue_alerts(self.states, rows.values(), 100), [])

    def test_slot_turnover_during_ready_read_discards_membership(self):
        self.status["status"] = "completed"
        self.local.return_value = (self.identity, self.binding, (32, "pending"))

        def read_ready(identity, deadline):
            self.local.return_value = (self.identity, self.binding, (33, "replacement"))
            return {"ready"}

        row = observe_slot(self.local, self.read, self.settled, lambda: 100,
                           read_ready=read_ready)
        self.assertEqual(row["state"], "unknown")
        self.assertEqual(queue_alerts(self.states, [row], 100), [])

    def test_unknown_when_status_unavailable_or_wrong(self):
        for change in ({"expires_at": 100}, {"expires_at": True},
                       {"id": "foreign"}, {"claimant": "wrong"},
                       {"generation": "stale"}, {"status": "open"}):
            with self.subTest(change=change):
                self.read.return_value = self.status | change
                self.assertEqual(self.sample()["state"], "unknown")
        self.read.side_effect = TimeoutError
        unknown = self.sample()
        self.assertEqual(unknown["state"], "unknown")
        self.assertEqual(queue_alerts(self.states, [unknown], 100), [])

    def test_signed_read_during_slot_turnover_is_unknown(self):
        self.local.side_effect = [
            (self.identity, self.binding, None),
            (self.identity, self.binding | {"ticket": "next"}, None),
        ]
        self.assertEqual(self.sample()["state"], "unknown")

    def test_unbound_wait_without_a_settled_predecessor_is_unknown(self):
        self.local.return_value = (self.identity, None, (32, "pending"))
        self.assertEqual(self.sample()["state"], "unknown")
        self.read.assert_not_called()


if __name__ == "__main__":
    unittest.main()
