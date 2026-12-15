"""Review pinned historical outbox evidence offline and write a private proof."""

import argparse
from contextlib import ExitStack, closing
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import time
from urllib.parse import urlsplit

sys.dont_write_bytecode = True

from detached_reassignment import (ACTION_PAGE_LIMIT, HISTORICAL_ACTIONS,
                                   _activity_event, _activity_events, _matches_action_page)
from held_alias_policy import contents, encode, opened, operation_lock, publish, slot_for

MAX_ROWS = 128
MAX_DB_BYTES = 16 * 1024 * 1024
HEX = r"[a-f0-9]"
IDENTIFIER = r"[A-Za-z0-9_-]{1,128}"


class Refusal(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise Refusal(message)


def hex_id(value, width):
    return isinstance(value, str) and re.fullmatch(f"{HEX}{{{width}}}", value) is not None


def unique(items):
    result = dict(items)
    require(len(result) == len(items), "duplicate evidence field")
    return result


def invalid_json(_):
    raise ValueError("nonfinite JSON number")


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid_json)


def load_evidence(path, expected):
    raw = contents(path, 0o600, limit=8 * 1024 * 1024)
    require(hex_id(expected, 64) and sha256(raw).hexdigest() == expected,
            "evidence differs from its approved digest")
    evidence = decode(raw)
    require(isinstance(evidence, dict) and set(evidence) == {
        "version", "scope", "as_of", "sequences", "acquisition", "completion",
        "action_page", "database_sha256", "source",
    } and type(evidence["version"]) is int and evidence["version"] == 1,
            "invalid evidence envelope")
    return evidence


def validate_scope(evidence, path):
    scope = evidence["scope"]
    require(set(scope) == {"origin", "signer", "slot", "project", "task", "generation",
                           "run_id", "worktree_id", "host"}, "invalid evidence scope")
    origin = urlsplit(scope["origin"])
    require(origin.scheme == "https" and origin.hostname and not origin.username
            and not origin.password and not origin.path and not origin.query and not origin.fragment
            and all(re.fullmatch(IDENTIFIER, scope[key]) for key in ("project", "task"))
            and all(hex_id(scope[key], 64) for key in ("signer", "generation"))
            and all(hex_id(scope[key], 32) for key in ("run_id", "worktree_id"))
            and scope["host"] in ("codex", "claude_code")
            and type(scope["slot"]) is int and scope["slot"] > 0
            and path.name == scope["worktree_id"] + ".sqlite3",
            "invalid historical scope or outbox path")
    as_of = evidence["as_of"]
    claim = evidence["acquisition"]
    completion = evidence["completion"]
    require(set(claim) == {"task", "owner", "generation", "claim_id", "expires_at"}
            and set(completion) == {"task", "owner", "generation", "completed_at"}
            and claim["task"] == completion["task"] == scope["task"]
            and claim["owner"] == scope["signer"] and claim["generation"] == scope["generation"]
            and hex_id(claim["claim_id"], 64)
            and hex_id(completion["owner"], 64) and hex_id(completion["generation"], 64)
            and completion["generation"] != scope["generation"]
            and all(type(v) is int for v in (as_of, claim["expires_at"], completion["completed_at"]))
            and 0 < claim["expires_at"] <= completion["completed_at"] <= as_of <= int(time.time()),
            "historical claim or replacement completion differs")
    sequences = evidence["sequences"]
    require(isinstance(sequences, list) and 1 <= len(sequences) <= MAX_ROWS
            and all(type(sequence) is int and sequence > 0 for sequence in sequences)
            and sorted(set(sequences)) == sequences, "invalid approved stale row sequences")
    return scope


def checked_events(raw, run, kind, observed):
    # The shared parser verifies the event envelope and observation timestamp.
    decode(raw)
    return _activity_events(raw, run, kind, observed)


def review_rows(db, evidence, scope):
    db.execute("PRAGMA trusted_schema = OFF")
    db.execute("BEGIN")
    objects = db.execute("""
        SELECT name, type FROM sqlite_schema WHERE name IN ('queue', 'runs', 'overflow')
    """).fetchall()
    require(set(objects) == {("queue", "table"), ("runs", "table"), ("overflow", "table")},
            "outbox source tables are missing")
    require(db.execute("PRAGMA quick_check(1)").fetchone() == ("ok",), "outbox integrity check failed")
    require(db.execute("SELECT 1 FROM overflow LIMIT 1").fetchone() is None,
            "outbox has an overflow record")
    require(db.execute("SELECT 1 FROM queue WHERE observed_at > ? LIMIT 1",
                       (evidence["as_of"],)).fetchone() is None,
            "outbox contains activity newer than the approved cutoff")
    nonaccepted = db.execute("""
        SELECT sequence, run, kind, body, observed_at, delivery, reason
        FROM queue WHERE delivery IS NOT 'accepted' ORDER BY sequence LIMIT ?
    """, (MAX_ROWS + 1,)).fetchall()
    require([row[0] for row in nonaccepted] == evidence["sequences"]
            and all(row[1] == scope["run_id"] for row in nonaccepted),
            "outbox has different nonaccepted rows")
    run = scope["run_id"]
    run_rows = db.execute("""
        SELECT origin, signer, project, task, outcome, last_seen, registration_error
        FROM runs WHERE id = ? LIMIT 2
    """, (run,)).fetchall()
    require(len(run_rows) == 1, "outbox run is missing or ambiguous")
    origin, signer, project, task, outcome, last_seen, registration_error = run_rows[0]
    require((origin, signer, project, task) == tuple(
        scope[key] for key in ("origin", "signer", "project", "task"))
        and outcome in ("success", "failure", "interrupted", "unknown")
        and type(last_seen) is int and registration_error is None, "outbox run differs from scope")
    history = db.execute("""
        SELECT sequence, kind, body, observed_at, delivery, reason
        FROM queue WHERE run = ? ORDER BY sequence LIMIT ?
    """, (run, MAX_ROWS + ACTION_PAGE_LIMIT + 2)).fetchall()
    require(3 <= len(history) <= MAX_ROWS + ACTION_PAGE_LIMIT + 1,
            "outbox run history is incomplete or exceeds limits")
    registration, start, *tail = history
    binding = {key: scope[key] for key in ("project", "task", "generation", "run_id",
                                          "worktree_id", "host")}
    local_binding = decode(registration[2])
    if "parent_run" in local_binding:
        parent = local_binding["parent_run"]
        require(hex_id(parent, 32) and parent != run, "invalid parent run")
        binding["parent_run"] = parent
    require(registration[1] == "registration" and local_binding == binding
            and start[1] == "run_start" and registration[4:] == start[4:] == ("accepted", None)
            and type(registration[3]) is int and 0 < registration[3] <= start[3],
            "accepted registration or run start differs")
    accepted = [_activity_event(start[2], run, "run_start", start[3], {})]
    decode(start[2])
    rows = []
    prior = start[3]
    stale_ids = set()
    require(tail and tail[-1][1] == "run_end" and tail[-1][3] == last_seen
            and tail[-1][4:] == ("undelivered", "action_stale_claim"),
            "outbox does not end at the approved stale run end")
    for sequence, kind, raw, observed, delivery, reason in tail:
        require(kind in HISTORICAL_ACTIONS or (kind == "run_end" and sequence == tail[-1][0]),
                "unexpected activity kind")
        require(type(observed) is int and prior <= observed <= evidence["as_of"],
                "activity timestamps are outside the reviewed window")
        prior = observed
        events = checked_events(raw, run, kind, observed)
        if (delivery, reason) == ("accepted", None):
            require(not rows, "accepted activity follows the stale tail")
            accepted.extend(events)
            continue
        require((delivery, reason) == ("undelivered", "action_stale_claim")
                and kind in ("git_command", "run_end"), "activity is not an approved stale terminal kind")
        if kind == "run_end":
            _activity_event(raw, run, kind, observed, {"outcome": outcome})
        ids = [event["event_id"] for event in events]
        require(len(set(ids)) == len(ids) and not stale_ids.intersection(ids),
                "duplicate stale event ID")
        stale_ids.update(ids)
        rows.append(dict(sequence=sequence, kind=kind, event_ids=ids, observed_at=observed,
                         sha256=sha256(encode((sequence, run, kind, raw, observed, delivery, reason))).hexdigest()))
    accepted_ids = {event["event_id"] for event in accepted}
    require(len(accepted) <= ACTION_PAGE_LIMIT and len(accepted_ids) == len(accepted)
            and not accepted_ids.intersection(stale_ids), "accepted history overlaps the stale tail")
    page = evidence["action_page"]
    require(_matches_action_page(page, dict(binding, reporter=signer), accepted)
            and all(before["received_at"] <= after["received_at"]
                    for before, after in zip(page["actions"], page["actions"][1:]))
            and page["actions"][0]["received_at"] < evidence["acquisition"]["expires_at"]
            and page["actions"][-1]["received_at"] <= evidence["completion"]["completed_at"],
            "authenticated action history differs from the accepted local history")
    return rows


def no_sidecars(path):
    require(not any(os.path.lexists(str(path) + extension)
                    for extension in ("-wal", "-shm", "-journal")), "outbox has SQLite sidecars")


def review(options):
    evidence = load_evidence(options.evidence, options.evidence_sha256)
    require(evidence["source"] == {"pool": str(options.pool), "outbox": str(options.outbox)},
            "source paths differ from the approved snapshot")
    scope = validate_scope(evidence, options.outbox)
    slot = slot_for(options.pool, f"slot-{scope['slot']}")
    require(options.output.parent.is_absolute()
            and options.output.parent.resolve(strict=True) == options.output.parent
            and options.output.parent.stat().st_uid == os.getuid()
            and not options.output.parent.stat().st_mode & 0o077,
            "proof output directory must be canonical and private")
    with ExitStack() as stack:
        stack.enter_context(operation_lock(slot))
        for path in (options.pool / "guardian.lock", slot / "launch.lock",
                     options.outbox.with_suffix(".lock")):
            fd, _ = stack.enter_context(opened(path))
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Verify the source file again before publishing while the locks are held.
        with opened(options.outbox) as (_, info):
            no_sidecars(options.outbox)
            database_hash = sha256(contents(options.outbox, 0o600, limit=MAX_DB_BYTES)).hexdigest()
            require(database_hash == evidence["database_sha256"], "outbox differs from approved snapshot")
            with closing(sqlite3.connect(options.outbox.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
                rows = review_rows(db, evidence, scope)
            no_sidecars(options.outbox)
            require(database_hash == sha256(contents(options.outbox, 0o600, limit=MAX_DB_BYTES)).hexdigest()
                    and os.path.samestat(info, options.outbox.lstat()),
                    "outbox changed during review")
        require(load_evidence(options.evidence, options.evidence_sha256) == evidence,
                "evidence changed during review")
        proof = encode(dict(version=1, disposition="historical_non_delivery",
                            scope=scope, as_of=evidence["as_of"], acquisition=evidence["acquisition"],
                            completion=evidence["completion"], rows=rows,
                            evidence_sha256=options.evidence_sha256, database_sha256=database_hash))
        publish(options.output, proof, 0o600)
    return sha256(proof).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("pool", "outbox", "evidence", "output"):
        parser.add_argument(f"--{key}", type=Path, required=True)
    parser.add_argument("--evidence-sha256", required=True)
    try:
        print(review(parser.parse_args()))
    except (KeyError, IndexError, AttributeError, TypeError, ValueError, RuntimeError, OSError, sqlite3.Error) as error:
        # Parser and SQLite messages can contain evidence data or private paths.
        detail = str(error) if isinstance(error, Refusal) else ""
        parser.exit(1, f"Historical activity review refused{': ' + detail if detail else '.'}\n")


if __name__ == "__main__":
    main()
