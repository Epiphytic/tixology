"""Qualify the offline historical activity review without a service."""
from contextlib import closing
from copy import deepcopy
from hashlib import sha256
import json
import fcntl
import os
from time import perf_counter
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]


def tix_binary():
    for key in ("TIX_BIN", "TIXOLOGY_TEST_BIN"):
        value = os.environ.get(key)
        if value:
            path = Path(value).resolve()
            if path.is_file():
                return str(path)
            raise FileNotFoundError(f"{key} does not exist: {path}")
    target_root = Path(os.environ.get("CARGO_TARGET_DIR") or (ROOT / "target"))
    for profile in ("debug", "release"):
        candidate = target_root / profile / "tix"
        if candidate.is_file():
            return str(candidate.resolve())
    raise FileNotFoundError("tix binary not found; set TIX_BIN or build crates/cli --bin tix")


TIX = tix_binary()
GIT_STATUS = dict(operation="status", outcome="success", elapsed_ms=2)
GIT_DIFF = dict(operation="diff", outcome="success", elapsed_ms=4)


class HistoricalActivityReview(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.pool = self.root / "pool"
        self.slot = self.pool / "slot-1"
        self.slot.mkdir(mode=0o700, parents=True)
        self.box = self.root / "outbox"
        self.box.mkdir(mode=0o700)
        self.branch = "b" * 32
        self.run = "e" * 32
        self.signer = "a" * 64
        self.generation = "1" * 64
        self.db = self.box / (self.branch + ".sqlite3")
        for path in (self.pool / "guardian.lock", self.slot / "launch.lock",
                     self.db.with_suffix(".lock")):
            path.touch(mode=0o600)
        self.evidence = self.root / "evidence.json"
        self.proof = self.root / "proof.json"
        self.binding = dict(project="tixology", task="fixture", generation=self.generation,
                            run_id=self.run, worktree_id=self.branch, host="codex")
        self.scope = dict(origin="https://fixture.invalid", signer=self.signer, slot=1, **self.binding)
        with closing(sqlite3.connect(self.db)) as db, db:
            db.executescript("""
                CREATE TABLE runs (id TEXT, origin TEXT, signer TEXT, project TEXT, task TEXT,
                    last_seen INTEGER, outcome TEXT, registration_error TEXT);
                CREATE TABLE queue (sequence INTEGER PRIMARY KEY, run TEXT, kind TEXT, body TEXT,
                    observed_at INTEGER, delivery TEXT, reason TEXT);
                CREATE TABLE overflow (count INTEGER);
            """)
            db.execute("INSERT INTO runs VALUES (?, ?, ?, 'tixology', 'fixture', 25, 'success', NULL)",
                       (self.run, self.scope["origin"], self.signer))
            self.row(db, 1, "registration", 10, "accepted", self.binding)
            self.start = self.row(db, 2, "run_start", 11, "accepted", {})
            self.row(db, 3, "git_command", 19, "undelivered", GIT_STATUS)
            self.row(db, 4, "git_command", 21, "undelivered", GIT_DIFF)
            self.row(db, 5, "run_end", 25, "undelivered", {"outcome": "success"})
        self.db.chmod(0o600)
        self.envelope = dict(
            version=1, scope=self.scope, as_of=30, sequences=[3, 4, 5],
            source=dict(pool=str(self.pool), outbox=str(self.db)),
            acquisition=dict(task="fixture", owner=self.signer, generation=self.generation,
                             claim_id="3" * 64, expires_at=18),
            completion=dict(task="fixture", owner="c" * 64, generation="2" * 64, completed_at=24),
            action_page=dict(has_more=False, next_cursor="9" * 32, actions=[
                {**self.start, "binding": {**self.binding, "reporter":self.signer},
                 "cursor":"9" * 32, "received_at":11}
            ]),
        )

    def row(self, db, sequence, kind, observed, delivery, payload):
        event = dict(event_id=f"{sequence:032x}", type=kind, version=1, observed_at=observed, payload=payload)
        body = payload if kind == "registration" else dict(run_id=self.run, events=[event])
        reason = None if delivery == "accepted" else "action_stale_claim"
        db.execute("INSERT INTO queue VALUES (?, ?, ?, ?, ?, ?, ?)",
                   (sequence, self.run, kind, json.dumps(body), observed, delivery, reason))
        return event

    def prepare(self, envelope=None):
        body = deepcopy(self.envelope if envelope is None else envelope)
        body["database_sha256"] = sha256(self.db.read_bytes()).hexdigest()
        self.evidence.write_text(json.dumps(body))
        self.evidence.chmod(0o600)
        return sha256(self.evidence.read_bytes()).hexdigest()

    def invoke(self, expected):
        return subprocess.run(
            [TIX, "pool", "historical-review", "--pool", str(self.pool),
             "--outbox", str(self.db), "--evidence", str(self.evidence),
             "--evidence-sha256", expected, "--output", str(self.proof)],
            capture_output=True, text=True, check=False,
        )

    def test_reviews_mixed_stale_rows_without_changing_source(self):
        expected = self.prepare()
        before = self.db.read_bytes(), self.evidence.read_bytes()
        result = self.invoke(expected)
        self.assertEqual(result.returncode, 0, result.stderr)
        proof = json.loads(self.proof.read_bytes())
        self.assertEqual(proof["disposition"], "historical_non_delivery")
        self.assertEqual([row["sequence"] for row in proof["rows"]], [3, 4, 5])
        self.assertEqual(proof["scope"]["generation"], self.generation)
        self.assertEqual(self.proof.stat().st_mode & 0o777, 0o600)
        self.assertEqual(before, (self.db.read_bytes(), self.evidence.read_bytes()))
        self.assertEqual(result.stdout.strip(), sha256(self.proof.read_bytes()).hexdigest())

    def reject(self, expected):
        before = self.db.read_bytes()
        result = self.invoke(expected)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertFalse(self.proof.exists())
        self.assertEqual(self.db.read_bytes(), before)
        return result.stderr

    def test_reviews_a_stale_end_with_previously_accepted_git_evidence(self):
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("DELETE FROM queue WHERE sequence IN (3, 4)")
            accepted = self.row(db, 3, "git_command", 12, "accepted", GIT_STATUS)
        self.envelope["sequences"] = [5]
        page = self.envelope["action_page"]
        page["actions"].append(dict(accepted, binding=dict(self.binding, reporter=self.signer),
                                    cursor="8" * 32, received_at=13))
        page["next_cursor"] = "8" * 32
        result = self.invoke(self.prepare())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([row["kind"] for row in json.loads(self.proof.read_text())["rows"]], ["run_end"])

    def test_rejects_changed_evidence_and_outbox_bytes(self):
        expected = self.prepare()
        self.reject("0" * 64)
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("UPDATE runs SET last_seen=26")
        self.assertIn("differs from approved snapshot", self.reject(expected))

    def test_rejects_unapproved_rows_even_with_a_recalculated_snapshot_digest(self):
        with closing(sqlite3.connect(self.db)) as db, db:
            self.row(db, 6, "git_command", 26, "pending", {})
        self.assertIn("different nonaccepted rows", self.reject(self.prepare()))
        self.envelope["sequences"].append(6)
        self.assertIn("does not end", self.reject(self.prepare()))

    def test_rejects_newer_accepted_activity_outside_the_historical_run(self):
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("INSERT INTO queue VALUES (6, ?, 'run_start', '{}', 31, 'accepted', NULL)",
                       ("f" * 32,))
        self.assertIn("newer than the approved cutoff", self.reject(self.prepare()))

    def test_rejects_overflow_sidecars_and_symlinks(self):
        sidecar = Path(str(self.db) + "-wal")
        sidecar.symlink_to(self.evidence)
        self.assertIn("SQLite sidecars", self.reject(self.prepare()))
        sidecar.unlink()
        db = self.db.with_suffix(".actual")
        self.db.rename(db)
        self.db.symlink_to(db)
        self.reject(self.prepare())
        self.db.unlink()
        db.rename(self.db)
        with closing(sqlite3.connect(self.db)) as conn, conn:
            conn.execute("INSERT INTO overflow VALUES (1)")
        self.assertIn("overflow record", self.reject(self.prepare()))

    def test_rejects_busy_existing_locks_and_missing_outbox_lock(self):
        expected = self.prepare()
        for path in (self.pool / "guardian.lock", self.slot / "launch.lock", self.db.with_suffix(".lock")):
            with path.open("rb") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.reject(expected)
        lock = self.db.with_suffix(".lock")
        lock.unlink()
        self.reject(expected)
        self.assertFalse(lock.exists())

    def test_rejects_changed_scope_completion_and_signed_action_page(self):
        changes = (("scope", "signer", "d" * 64),
                   ("source", "pool", str(self.root / "other")),
                   ("completion", "generation", self.generation),
                   ("acquisition", "expires_at", 28),
                   ("action_page", "has_more", True))
        for section, name, replacement in changes:
            envelope = deepcopy(self.envelope)
            envelope[section][name] = replacement
            self.reject(self.prepare(envelope))

    def test_never_replaces_an_existing_proof(self):
        expected = self.prepare()
        self.assertEqual(self.invoke(expected).returncode, 0)
        proof = self.proof.read_bytes()
        self.assertEqual(self.invoke(expected).returncode, 1)
        self.assertEqual(self.proof.read_bytes(), proof)

    def test_profile_proof_at_row_limit(self):
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("DELETE FROM queue WHERE delivery != 'accepted'")
            for sequence in range(3, 130):
                self.row(db, sequence, "git_command", 23, "undelivered",
                         dict(GIT_STATUS, head="a" * 40))
            self.row(db, 130, "run_end", 25, "undelivered", {"outcome":"success"})
        self.envelope["sequences"] = list(range(3, 131))
        expected = self.prepare()
        start = perf_counter()
        result = self.invoke(expected)
        elapsed_ms = (perf_counter() - start) * 1000
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(json.loads(self.proof.read_text())["rows"]), 128)
        if os.environ.get("TIXOLOGY_PROFILE_OFFLINE_REVIEW") == "1":
            print(f"128 stale rows, {self.db.stat().st_size} source bytes, "
                  f"{self.proof.stat().st_size} proof bytes, {elapsed_ms:.2f} ms")
        self.proof.unlink()
        with closing(sqlite3.connect(self.db)) as db, db:
            self.row(db, 131, "git_command", 26, "undelivered", {})
        self.envelope["sequences"].append(131)
        self.assertIn("invalid approved stale row sequences", self.reject(self.prepare()))


if __name__ == "__main__":
    unittest.main()
