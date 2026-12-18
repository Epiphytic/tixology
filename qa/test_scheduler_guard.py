"""Prove old-scheduler admission and inventory without touching enrolled slots."""
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import sqlite3
import subprocess
from unittest.mock import patch
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integrations/native-pool"))
import scheduler_guard as guard


class Guard(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.slot = self.root / "slot-4"
        self.slot.mkdir(mode=0o700)
        self.anchor = self.root / "scheduler-anchors/slot-4.json"
        self.anchor.parent.mkdir(mode=0o700)

    def record(self, path, data):
        with path.open("x") as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump(data, stream)

    def test_missing_and_corrupt_state_holds_legacy_dispatch(self):
        self.assertFalse(guard.guardian_owns(self.slot))
        self.record(self.anchor, {})
        with self.assertRaises(PermissionError):
            guard.lock_guardian_launch(self.slot)
        self.anchor.unlink()
        self.anchor.symlink_to(self.root / "missing")
        self.assertFalse(guard.guardian_owns(self.slot))

    def test_guardian_launch_excludes_competing_pickup(self):
        self.record(self.anchor, guard.GENESIS)
        with guard.lock_guardian_launch(self.slot):
            with (self.slot / "launch.lock").open("a") as lock:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        (self.slot / "managed-owner.json").symlink_to("missing")
        with self.assertRaises(PermissionError):
            guard.lock_guardian_launch(self.slot)

    def test_rollback_needs_exact_authority_and_rust_deletion_cannot_revert(self):
        owner = {"epoch": 1, "digest": "1"*64, "owner": "rust"}
        self.record(self.anchor, owner)
        self.assertFalse(guard.guardian_owns(self.slot))
        self.anchor.unlink()
        current = {"value": {"target": "guardian", "epoch": 2}, "authorization": "x"*1200}
        encoded = json.dumps(current, separators=(",", ":")).encode()
        digest = sha256(b"tixology/agent-pool/scheduler-anchor/v1\0" + encoded).hexdigest()
        saved = dict(owner, epoch=2, owner="guardian", digest=digest)
        self.record(self.anchor, saved)
        state = self.slot / "scheduler-owner.json"
        self.record(state, {"current": current, "staged": None})
        rollback = self.slot / "guardian-owner.json"
        self.record(rollback, dict(saved, epoch=0))
        self.assertFalse(guard.guardian_owns(self.slot))
        rollback.unlink()
        self.record(rollback, saved)
        self.assertTrue(guard.guardian_owns(self.slot))
        for unsafe in ({"current": current, "staged": {"next": "rust"}},
                       {"current": dict(current, authorization="edited"), "staged": None}, {}, None):
            state.unlink()
            self.record(state, unsafe)
            with self.assertRaises(PermissionError):
                guard.lock_guardian_launch(self.slot)
        state.unlink()
        self.record(state, {"current": current, "staged": None})
        self.anchor.chmod(0o644)
        self.assertFalse(guard.guardian_owns(self.slot))

    def test_inventory_refuses_unverified_and_duplicate_signers(self):
        from migration_inventory import classify
        baseline = dict(slot=4, roster=True, signer="1"*64, grants=5, bindings=0,
                        claims=False, archives=0, checkpoint=False, pending=0, overflow=0,
                        pid=False, reserved=False, configured=True)
        for bad in (dict(claims=True), dict(grants=0), dict(pending=2), dict(reserved=True),
                    dict(pid=True), dict(archives=None), dict(configured=False)):
            self.assertTrue(classify([{**baseline, **bad}])[0]["blockers"])
        rows = classify([baseline, dict(baseline, slot=5)])
        self.assertTrue(all(row["blockers"] for row in rows))
        self.assertEqual(classify([baseline])[0]["blockers"], [])

    def test_stage_legacy_sources_and_reject_drift(self):
        from migration_stage import transform
        guardian = "def tick(n,now):\n    slot=root/f'slot-{n}'\n    dispatch()\n"
        launch = ("if number>LEGACY_COUNT:\n    lock=lock_launch(slot)\n"
                  "    os.set_inheritable(lock.fileno(),True)\nos.execve(sys.executable,command,env)\n")
        scope = dict(root=self.root, dispatch=lambda: self.fail("unowned dispatch"))
        exec(transform("guardian.py", guardian), scope)
        scope["tick"](4, 0)
        for number in (1, 4, 6):
            with self.assertRaises(PermissionError):
                exec(transform("launch.py", launch),
                     dict(slot=self.slot, number=number, LEGACY_COUNT=3))
        self.record(self.anchor, guard.GENESIS)
        hits = []
        scope["dispatch"] = lambda: hits.append("tick")
        scope["tick"](4, 0)
        from unittest.mock import Mock
        for number in (1, 4, 6):
            launcher = Mock(executable="unused")
            launcher.set_inheritable = os.set_inheritable
            launcher.execve.side_effect = lambda *_: hits.append("launch")
            env = dict(slot=self.slot, number=number, LEGACY_COUNT=3, os=launcher,
                       sys=sys, command=[], env={})
            exec(transform("launch.py", launch), env)
            with env["lock"] as lock:
                self.assertTrue(os.get_inheritable(lock.fileno()))
        self.assertEqual(hits, ["tick", "launch", "launch", "launch"])
        for name, text in [("guardian.py", guardian), ("launch.py", launch)]:
            with self.assertRaises(ValueError):
                transform(name, text + text)
            with self.assertRaises(ValueError):
                transform(name, "pass")

    def test_missing_slot_is_reported_and_symlinks_never_create_locks(self):
        from migration_inventory import collect, classify
        missing = self.root / "slot-3"
        self.assertTrue(classify([collect(missing, range(1, 6))])[0]["blockers"])
        missing.symlink_to(self.slot)
        with self.assertRaises(PermissionError):
            guard.lock_guardian_launch(missing)
        self.assertFalse((self.slot / "launch.lock").exists())

    def test_shadow_preserves_held_slots(self):
        from migration_inventory import collect, classify
        archive = self.root / "archives"
        archive.mkdir(mode=0o700)
        outboxes = self.root / "tixology/action-outbox"
        outboxes.mkdir(parents=True)
        for i in range(1, 7):
            slot = self.root / f"slot-{i}"
            slot.mkdir(mode=0o700, exist_ok=True)
            self.record(self.anchor.with_name(f"slot-{i}.json"), guard.GENESIS)
            work = slot / "work"
            subprocess.run(["git", "init", "--quiet", work], check=True)
            tree = work / ".git"
            info = tree.stat()
            name = f"{i:032x}"
            marker = tree / "tixology-activity-worktree"
            marker.write_text(f"{name} {info.st_dev} {info.st_ino}")
            marker.chmod(0o600)
            path = outboxes / (name + ".sqlite3")
            db = sqlite3.connect(path)
            try:
                db.executescript("CREATE TABLE queue(delivery TEXT);CREATE TABLE overflow(id INT);")
                if i == 3:
                    db.execute("INSERT INTO queue VALUES ('pending')")
                    db.commit()
            finally:
                db.close()
            path.chmod(0o600)
            identity = dict(public_key=f"{i:064x}")
            self.record(slot / "guardian-identity-selection.json", {"identity":"identity-test.json"})
            self.record(slot / "identity-test.json", identity)
            grant = dict(recipient=identity["public_key"], delegable=False, revoked_at=None)
            self.record(slot / "provision.json", dict(identity=identity, result=dict(grants=[grant])))
            saved = archive / str(i)
            saved.mkdir(mode=0o700)
            self.record(slot / "detached-review-runtime.json", dict(checkpoint_archive=str(saved)))
            (slot / "loop").mkdir()
            if i == 1:
                self.record(slot / "active.json", {})
            if i == 2:
                self.record(slot / "coordinator-reservation.json", {})
            if i == 5:
                self.record(saved / "checkpoint", {})
            if i == 6:
                (slot / "supervisor.pid").write_text(str(os.getpid()))
        def snapshot():
            return {p: sha256(p.read_bytes()).hexdigest() for p in self.root.rglob("*") if p.is_file()}
        before = snapshot()
        with patch.dict(os.environ, XDG_STATE_HOME=str(self.root)):
            rows = classify([collect(self.root / f"slot-{i}", range(1, 6)) for i in range(1, 7)])
        self.assertEqual(guard.shadow(rows, 4), 4)
        self.assertEqual(rows[2]["pending"], 1)
        for n in (1, 2, 3, 5, 6):
            with self.assertRaises(ValueError):
                guard.shadow(rows, n)
        self.assertEqual(snapshot(), before)
        (self.slot / "provision-copy.json").write_bytes((self.slot / "provision.json").read_bytes())
        self.assertIsNone(collect(self.slot, range(1, 6))["grants"])


if __name__ == "__main__":
    unittest.main()
