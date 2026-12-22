"""Exercise the post-shutdown memory scan without launching a host."""

from pathlib import Path
from tempfile import TemporaryDirectory
import sqlite3
import unittest
from unittest.mock import patch

from agent_knowledge_memory import check_persisted_memory


class MemoryScan(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name)
        self.db = self.state / "project.sqlite"
        self.wal = self.state / "project.sqlite-wal"
        self.db.touch()
        self.wal.touch()

    def test_checkpoint_during_scan(self):
        read = Path.read_bytes
        visited = []

        def checkpoint(path):
            visited.append(path)
            if path == self.wal:
                self.wal.unlink()
            return read(path)

        with patch.object(Path, "read_bytes", checkpoint):
            check_persisted_memory(self.state)
        self.assertEqual(visited, [self.wal, self.db])

    def test_checkpointed_sentinel_is_detected_in_database(self):
        self.wal.unlink()
        db = sqlite3.connect(self.db)
        self.addCleanup(db.close)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("CREATE TABLE fixture(value TEXT)")
        db.execute("INSERT INTO fixture VALUES ('fixture-key-sentinel')")
        db.commit()
        self.assertNotIn(b"fixture-key-sentinel", self.db.read_bytes())
        self.assertIn(b"fixture-key-sentinel", self.wal.read_bytes())
        read = Path.read_bytes

        def close_before_open(path):
            if path == self.wal:
                self.assertEqual(db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0], 0)
                db.close()
                # Some SQLite builds retain an empty log on last close.
                self.wal.unlink(missing_ok=True)
            return read(path)

        with patch.object(Path, "read_bytes", close_before_open):
            with self.assertRaisesRegex(AssertionError, "project.sqlite.*key"):
                check_persisted_memory(self.state)
        self.assertFalse(self.wal.exists())

    def test_unmatched_log_removal_fails(self):
        orphan = self.state / "missing.sqlite-wal"
        self.wal.rename(orphan)
        read = Path.read_bytes

        def remove_orphan(path):
            if path == orphan:
                path.unlink()
            return read(path)

        with patch.object(Path, "read_bytes", remove_orphan):
            with self.assertRaises(FileNotFoundError):
                check_persisted_memory(self.state)

    def test_rejects_all_sentinels_in_wal_and_databases(self):
        for path in (self.wal, self.db, self.state / "other.sqlite3"):
            for name in ("header", "key", "link", "token", "raw", "scope"):
                with self.subTest(path=path, name=name):
                    path.write_bytes(f"fixture-{name}-sentinel".encode())
                    with self.assertRaises(AssertionError):
                        check_persisted_memory(self.state)
                    path.write_bytes(b"")

    def test_database_removal_fails(self):
        read = Path.read_bytes

        def remove_database(path):
            if path == self.db:
                path.unlink()
            return read(path)

        with patch.object(Path, "read_bytes", remove_database):
            with self.assertRaises(FileNotFoundError):
                check_persisted_memory(self.state)

    def test_unreadable_wal_fails(self):
        with patch.object(Path, "read_bytes", side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                check_persisted_memory(self.state)

    def test_requires_a_database(self):
        self.db.unlink()
        with self.assertRaises(AssertionError):
            check_persisted_memory(self.state)


if __name__ == "__main__":
    unittest.main()
