"""Shared, private delivery state for authenticated commit and memory feeds."""

from contextlib import closing, contextmanager
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import time

from activity import git, private_directory, private_file


MAX_BYTES = 16 * 1024 * 1024
RETIREMENT_RESERVE_PAGES = 4
MAX_CURSOR = (1 << 63) - 1
MAX_ATTEMPTS = 3
ACCESS_SECONDS = 5
RETRY_SECONDS = 5
PUBLIC_HANDLE = re.compile(r"[0-9a-f]{64}")
RECEIPT_TOKEN = re.compile(r"[0-9a-f]{32}")
OID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
ID = re.compile(r"[a-zA-Z0-9_-]{1,128}")


class LedgerCapacityError(RuntimeError):
    """The caller must stop delivery until an ended audience is retired."""


def key(*parts):
    return sha256(json.dumps(parts, ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()


def integer(value, minimum=0):
    return type(value) is int and minimum <= value <= MAX_CURSOR


@dataclass(frozen=True)
class Audience:
    """Canonical project and stable session from the authenticated delivery adapter."""

    scope: str
    session: str

    def __post_init__(self):
        if (not isinstance(self.scope, str) or not 1 <= len(self.scope) <= 2048
                or any(not "!" <= char <= "~" for char in self.scope)
                or not isinstance(self.session, str) or not PUBLIC_HANDLE.fullmatch(self.session)):
            raise ValueError("invalid authenticated notification audience")

    def ledger_key(self):
        return key("audience", self.scope, self.session)


@dataclass(frozen=True)
class Change:
    """Verified attribution from the producer. Missing evidence uses None."""

    kind: str
    subject: str
    revision: int
    origin: str | None
    editor: str | None = None

    def __post_init__(self):
        valid_commit = (
            self.kind == "commit" and isinstance(self.subject, str) and OID.fullmatch(self.subject)
            and integer(self.revision) and self.revision == 0 and self.editor is None
        )
        valid_memory = (
            self.kind == "memory" and isinstance(self.subject, str) and ID.fullmatch(self.subject)
            and integer(self.revision, 1)
        )
        if not (valid_commit or valid_memory):
            raise ValueError("invalid notification change identity")
        for handle in (self.origin, self.editor):
            if handle is not None and (
                not isinstance(handle, str) or not PUBLIC_HANDLE.fullmatch(handle)
            ):
                raise ValueError("invalid verified notification origin")

    def ledger_key(self, scope):
        return key("change", scope, self.kind, self.subject, self.revision)

    def attribution(self):
        if self.origin is None or (self.kind == "memory" and self.editor is None):
            return None
        return key("origin", self.origin, self.editor)


SCHEMA = """
CREATE TABLE IF NOT EXISTS notification_origins (
    change_id TEXT PRIMARY KEY, attribution TEXT
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS notification_deliveries (
    audience_id TEXT NOT NULL, change_id TEXT NOT NULL, token TEXT NOT NULL UNIQUE,
    state TEXT NOT NULL CHECK (state IN ('checking', 'retry', 'offered', 'delivered')),
    attempts INTEGER NOT NULL, next_at REAL NOT NULL,
    PRIMARY KEY (audience_id, change_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS notification_cursors (
    audience_id TEXT NOT NULL, stream_id TEXT NOT NULL, position INTEGER NOT NULL,
    PRIMARY KEY (audience_id, stream_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS notification_observations (
    audience_id TEXT NOT NULL, change_id TEXT NOT NULL,
    PRIMARY KEY (audience_id, change_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS notification_observation_change
    ON notification_observations(change_id, audience_id);
CREATE TABLE IF NOT EXISTS notification_retired (
    audience_id TEXT PRIMARY KEY
) WITHOUT ROWID;
"""


def outside_git(directory, workspace):
    workspace = Path(workspace).resolve()
    home = Path.home().resolve()
    if any(
        (parent / ".git").exists() and (parent != home or workspace == home)
        for parent in (directory, *directory.parents)
    ):
        raise ValueError("notification state must be outside Git")
    if directory.is_relative_to(home / ".git"):
        raise ValueError("notification state must be outside Git")
    try:
        common = Path(os.fsdecode(
            git(workspace, "rev-parse", "--path-format=absolute", "--git-common-dir").removesuffix(b"\n")
        )).resolve()
    except subprocess.CalledProcessError:
        return
    if directory.is_relative_to(common):
        raise ValueError("notification state must be outside Git")


class DeliveryLedger:
    """One durable offer per change and verified session, across claims and feeds."""

    @classmethod
    def for_workspace(cls, workspace):
        base = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
        return cls(base / "tixology" / "notification-delivery", workspace=workspace)

    def __init__(self, directory, *, workspace=None, clock=time.time):
        directory = Path(directory)
        if not directory.is_absolute() or directory.is_symlink():
            raise ValueError("notification state requires a private absolute directory")
        directory = directory.resolve()
        outside_git(directory, workspace or Path.cwd())
        private_directory(directory)
        self.path = directory / "ledger.sqlite3"
        private_file(self.path)
        self.clock = clock
        with self.database() as db:
            db.executescript(SCHEMA)

    @staticmethod
    def used_pages(db):
        return (
            db.execute("PRAGMA page_count").fetchone()[0]
            - db.execute("PRAGMA freelist_count").fetchone()[0]
        )

    @contextmanager
    def database(self, *, write=False, retirement=False):
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=0.25)) as db:
            db.execute("PRAGMA synchronous = FULL")
            page_size = db.execute("PRAGMA page_size").fetchone()[0]
            limit = MAX_BYTES // page_size
            db.execute(f"PRAGMA max_page_count = {limit}")
            try:
                with db:
                    if write:
                        db.execute("BEGIN IMMEDIATE")
                    before = self.used_pages(db) if write and not retirement else 0
                    yield db
                    if write and not retirement:
                        after = self.used_pages(db)
                        if after > before and after > limit - RETIREMENT_RESERVE_PAGES:
                            raise LedgerCapacityError("notification ledger full; retire an ended audience")
            except sqlite3.OperationalError as error:
                if getattr(error, "sqlite_errorcode", None) != sqlite3.SQLITE_FULL:
                    raise
                raise LedgerCapacityError("notification ledger full; retire an ended audience") from None

    @staticmethod
    def retired(db, audience_id):
        return db.execute(
            "SELECT 1 FROM notification_retired WHERE audience_id = ?", (audience_id,)
        ).fetchone() is not None

    def is_retired(self, audience):
        with self.database() as db:
            return self.retired(db, audience.ledger_key())

    def retire(self, audience):
        """Irreversibly end one verified project audience and release its working state."""
        audience_id = audience.ledger_key()
        with self.database(write=True, retirement=True) as db:
            if self.retired(db, audience_id):
                return False
            db.execute("DELETE FROM notification_deliveries WHERE audience_id = ?", (audience_id,))
            db.execute("DELETE FROM notification_cursors WHERE audience_id = ?", (audience_id,))
            db.execute("""
                DELETE FROM notification_origins
                WHERE attribution IS NOT NULL AND change_id IN (
                    SELECT change_id FROM notification_observations WHERE audience_id = ?
                ) AND NOT EXISTS (
                    SELECT 1 FROM notification_observations
                    WHERE change_id = notification_origins.change_id AND audience_id <> ?
                )
            """, (audience_id, audience_id))
            db.execute("DELETE FROM notification_observations WHERE audience_id = ?", (audience_id,))
            db.execute("INSERT INTO notification_retired VALUES (?)", (audience_id,))
            return True

    def seen_origin(self, db, audience_id, change_id, attribution):
        if self.retired(db, audience_id):
            return False
        db.execute("""
            INSERT INTO notification_origins VALUES (?, ?)
            ON CONFLICT(change_id) DO UPDATE SET attribution = NULL
            WHERE attribution IS NOT excluded.attribution
        """, (change_id, attribution))
        if db.execute(
            "SELECT attribution FROM notification_origins WHERE change_id = ?", (change_id,)
        ).fetchone()[0] != attribution:
            return False
        db.execute(
            "INSERT OR IGNORE INTO notification_observations VALUES (?, ?)", (audience_id, change_id)
        )
        return True

    def screen(self, audience, change):
        """Reject incomplete, contradictory and self-originated work before ranking."""
        attribution = change.attribution()
        if attribution is None:
            return False
        change_id = change.ledger_key(audience.scope)
        with self.database(write=True) as db:
            return self.seen_origin(db, audience.ledger_key(), change_id, attribution) and audience.session not in (
                change.origin, change.editor
            )

    def offer(self, audience, change, authorize):
        """Authorize the exact change, then return a durable private receipt once.

        authorize(audience, change, expires_at) must check current access and honor
        the absolute wall-clock deadline. Return True only for verified access.
        """
        attribution = change.attribution()
        if attribution is None:
            return None
        change_id = change.ledger_key(audience.scope)
        audience_id = audience.ledger_key()
        receipt = secrets.token_hex(16)
        with self.database(write=True) as db:
            if (not self.seen_origin(db, audience_id, change_id, attribution)
                    or audience.session in (change.origin, change.editor)):
                return None
            now = self.clock()
            deadline = now + ACCESS_SECONDS
            reserved = db.execute("""
                INSERT INTO notification_deliveries VALUES (?, ?, ?, 'checking', 1, ?)
                ON CONFLICT(audience_id, change_id) DO UPDATE SET
                    token = excluded.token, state = 'checking', attempts = attempts + 1,
                    next_at = excluded.next_at
                WHERE state IN ('checking', 'retry') AND attempts < ? AND next_at <= ?
                RETURNING token
            """, (audience_id, change_id, receipt, deadline, MAX_ATTEMPTS, now)).fetchone()
        if reserved is None:
            return None

        allowed = authorize(audience, change, deadline) is True
        with self.database(write=True) as db:
            now = self.clock()
            if allowed and now < deadline:
                offered = db.execute("""
                    UPDATE notification_deliveries SET state = 'offered', next_at = 0
                    WHERE token = ? AND state = 'checking' AND EXISTS (
                        SELECT 1 FROM notification_origins WHERE change_id = ? AND attribution = ?
                    )
                    RETURNING token
                """, (receipt, change_id, attribution)).fetchone()
                if offered is not None:
                    return receipt
            db.execute("""
                UPDATE notification_deliveries SET state = 'retry', next_at = ?
                WHERE token = ? AND state = 'checking'
            """, (now + RETRY_SECONDS, receipt))
        return None

    def pending(self, audience, changes):
        """Return candidate object IDs that can still reserve an offer now."""
        now = self.clock()
        audience_id = audience.ledger_key()
        with self.database() as db:
            for change in changes:
                row = db.execute("""
                    SELECT state, attempts, next_at FROM notification_deliveries
                    WHERE audience_id = ? AND change_id = ?
                """, (audience_id, change.ledger_key(audience.scope))).fetchone()
                if row is None or (row[0] in ("checking", "retry") and row[1] < MAX_ATTEMPTS and row[2] <= now):
                    yield change.subject

    def retry_at(self, audience, change):
        """Read the deadline for a retryable access check without advancing the feed."""
        attribution = change.attribution()
        if attribution is None or audience.session in (change.origin, change.editor):
            return None
        with self.database() as db:
            row = db.execute("""
                SELECT next_at FROM notification_deliveries d
                JOIN notification_origins o ON o.change_id = d.change_id
                WHERE d.audience_id = ? AND d.change_id = ? AND o.attribution = ?
                  AND d.state IN ('checking', 'retry') AND d.attempts < ?
            """, (audience.ledger_key(), change.ledger_key(audience.scope), attribution,
                  MAX_ATTEMPTS)).fetchone()
            return None if row is None else row[0]

    def confirm(self, audience, receipt):
        """Mark the once-offered receipt as delivered after the adapter accepts it."""
        if not isinstance(receipt, str) or not RECEIPT_TOKEN.fullmatch(receipt):
            return False
        with self.database(write=True) as db:
            return db.execute("""
                UPDATE notification_deliveries SET state = 'delivered'
                WHERE audience_id = ? AND token = ? AND state IN ('offered', 'delivered')
                RETURNING token
            """, (audience.ledger_key(), receipt)).fetchone() is not None

    def status(self, audience, receipt):
        if not isinstance(receipt, str) or not RECEIPT_TOKEN.fullmatch(receipt):
            return None
        with self.database() as db:
            row = db.execute("""
                SELECT state FROM notification_deliveries
                WHERE audience_id = ? AND token = ? AND state IN ('offered', 'delivered')
            """, (audience.ledger_key(), receipt)).fetchone()
            return None if row is None else row[0]

    @staticmethod
    def stream_key(stream):
        if not isinstance(stream, str) or not ID.fullmatch(stream):
            raise ValueError("invalid notification feed")
        return key("stream", stream)

    def cursor(self, audience, stream):
        with self.database() as db:
            return self.read_cursor(db, audience.ledger_key(), self.stream_key(stream))

    @staticmethod
    def read_cursor(db, audience_id, stream_id):
        row = db.execute("""
            SELECT position FROM notification_cursors WHERE audience_id = ? AND stream_id = ?
        """, (audience_id, stream_id)).fetchone()
        return 0 if row is None else row[0]

    def checkpoint(self, audience, stream, previous, position):
        """Commit verified feed progress only after the adapter resolves its page."""
        if not integer(previous) or not integer(position) or position < previous:
            raise ValueError("invalid notification cursor")
        audience_id = audience.ledger_key()
        stream_id = self.stream_key(stream)
        with self.database(write=True) as db:
            if self.retired(db, audience_id) or self.read_cursor(db, audience_id, stream_id) != previous:
                return False
            if position != previous:
                db.execute("""
                    INSERT INTO notification_cursors VALUES (?, ?, ?)
                    ON CONFLICT(audience_id, stream_id) DO UPDATE SET position = excluded.position
                """, (audience_id, stream_id, position))
            return True
