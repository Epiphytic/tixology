"""Produce advisory custody counts, without reading keys or changing a slot."""
import argparse
from collections import Counter
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess

from builder_roster import builder_numbers
from scheduler_guard import exists, guardian_owns, shadow, unique


def read(path):
    if path.resolve(strict=True) != path or not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("unsafe inventory input")
    with path.open("rb") as stream:
        body = stream.read(2**20 + 1)
        if len(body) > 2**20:
            raise ValueError("oversized inventory input")
        return json.loads(body, object_pairs_hook=unique)


def activity(work):
    if work.resolve(strict=True) != work:
        raise ValueError("untrusted worktree")
    git = Path(subprocess.check_output(
        ["git", "-C", work, "rev-parse", "--absolute-git-dir"], text=True, timeout=5,
        env={"HOME": str(Path.home()), "PATH": os.environ["PATH"], "GIT_OPTIONAL_LOCKS": "0"},
        stderr=subprocess.DEVNULL).strip())
    marker = git / "tixology-activity-worktree"
    if marker.resolve(strict=True) != marker or not marker.is_file() or marker.stat().st_size > 128:
        raise ValueError("unverified outbox marker")
    name, device, inode = marker.read_text().split()
    info = git.stat()
    if (not re.fullmatch("[0-9a-f]{32}", name) or device != str(info.st_dev)
            or inode != str(info.st_ino)):
        raise ValueError("foreign outbox")
    state = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
    path = state / "tixology/action-outbox" / (name + ".sqlite3")
    info = path.lstat()
    if (path.resolve(strict=True) != path or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid() or info.st_mode & 0o077
            or any(exists(Path(str(path)+suffix)) for suffix in ("-wal", "-journal", "-shm"))):
        raise ValueError("unsettled or unsafe outbox")
    with closing(sqlite3.connect(path.as_uri()+"?mode=ro&immutable=1", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        return db.execute("""SELECT (SELECT COUNT(*) FROM queue WHERE delivery IS NOT 'accepted'),
                                   (SELECT COUNT(*) FROM overflow)""").fetchone()


def collect(slot, roster):
    number = int(slot.name.split("-")[1])
    try:
        safe = slot.resolve(strict=True) == slot and slot.is_dir()
    except (OSError, RuntimeError):
        safe = False
    if not safe:
        return dict(slot=number, roster=number in roster, configured=False, claims=None,
                    checkpoint=None, pid=None, reserved=None, grants=None, bindings=None,
                    pending=None, overflow=None, archives=None, signer=None)
    row = dict(slot=number, roster=number in roster, configured=guardian_owns(slot),
               claims=exists(slot/"active.json"), checkpoint=exists(slot/"guardian-slot.json"),
               pid=exists(slot/"supervisor.pid"), reserved=exists(slot/"coordinator-reservation.json"),
               grants=0, bindings=None, pending=None, overflow=None, archives=None, signer=None)
    try:
        name = read(slot/"guardian-identity-selection.json")["identity"]
        if not re.fullmatch(r"identity[-\w]*\.json", name):
            raise ValueError("unknown identity")
        signer = read(slot/name)["public_key"]
        if not re.fullmatch("[0-9a-f]{64}", signer):
            raise ValueError("invalid identity")
        row["signer"] = signer
        found = False
        for path in slot.glob("provision*.json"):
            proof = read(path)
            if proof.get("identity", {}).get("public_key") == signer:
                if found:
                    raise ValueError("ambiguous provisioning receipts")
                found = True
                grants = proof["result"]["grants"]
                row["grants"] = sum(g["recipient"] == signer and g["delegable"] is False
                                    and g["revoked_at"] is None for g in grants)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        row["grants"] = None
    try:
        loop = slot/"loop"
        if loop.resolve(strict=True) == loop:
            row["bindings"] = sum(exists(child/"binding.json") for child in loop.iterdir()
                                  if child.name.startswith("claim-"))
        archive = Path(read(slot/"detached-review-runtime.json")["checkpoint_archive"])
        if archive.resolve(strict=True) == archive and archive.is_dir():
            row["archives"] = sum(1 for _ in archive.iterdir())
    except (OSError, ValueError, KeyError, TypeError):
        pass
    try:
        row["pending"], row["overflow"] = activity(slot/"work")
    except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError):
        pass
    return row


def classify(rows):
    signers = Counter(r["signer"] for r in rows)
    result = []
    for row in rows:
        blockers = [key for key in ("claims", "checkpoint", "pid", "reserved") if row[key] is not False]
        blockers += [key for key in ("archives", "bindings", "pending", "overflow") if row[key] != 0]
        blockers += [key for key in ("roster", "configured") if row[key] is not True]
        if not row["signer"] or signers[row["signer"]] != 1:
            blockers.append("signer")
        if not row["grants"]:
            blockers.append("grants")
        digest = sha256(json.dumps(row, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        public = {k: v for k, v in row.items() if k != "signer"}
        result.append(dict(public, evidence=digest, blockers=blockers))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pool", type=Path)
    parser.add_argument("--shadow", type=int)
    args = parser.parse_args()
    root = args.pool.resolve(strict=True)
    roster = builder_numbers(root)
    slots = set(roster) | {int(p.name[5:]) for p in root.iterdir()
                           if re.fullmatch(r"slot-[1-9][0-9]*", p.name)}
    rows = classify([collect(root/f"slot-{number}", roster) for number in sorted(slots)])
    print(json.dumps({"advisory": True, "slots": rows}, sort_keys=True))
    if args.shadow is not None:
        try:
            print(json.dumps({"shadow": shadow(rows, args.shadow), "dispatch": False}))
        except ValueError as error:
            parser.exit(1, str(error)+"\n")
