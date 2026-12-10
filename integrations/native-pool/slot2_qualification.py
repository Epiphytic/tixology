"""Read signed dry evidence for the existing Slot 2 coordinator fence."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import time

from retained_admission import AdmissionError, checked_bytes


NAMESPACE = "tixology-slot2-dry-v1"
ORIGIN = "https://tix.dev.epiphytic.org"
ROLES = {
    "operations": "operations",
    "ready": "scope-reader",
    "authorization": "coordinator",
    "receipt": "scope-reader",
}
EVIDENCE_ERRORS = (AdmissionError, KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError)


def exact(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def digest(value):
    return exact(r"[a-f0-9]{64}", value)


def unique_object(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate evidence key")
    return fields


def signed_evidence(directory, trust, sample, kind):
    path = directory / f"{kind}.json"
    data = checked_bytes(path, private=False)
    signature = path.with_suffix(".json.sig")
    checked_bytes(signature, private=False)
    result = subprocess.run(
        ["/usr/bin/ssh-keygen", "-Y", "verify", "-f", str(trust), "-I", ROLES[kind],
         "-n", NAMESPACE, "-s", str(signature)],
        input=data, capture_output=True, timeout=5, env={},
    )
    if result.returncode:
        raise ValueError("signature verification failed")
    envelope = json.loads(data, object_pairs_hook=unique_object)
    issued, expires = envelope["issued_at"], envelope["expires_at"]
    if (envelope["kind"] != kind or envelope["sample"] != sample
            or type(issued) is not int or type(expires) is not int
            or not issued <= int(time.time()) < expires <= issued + 60
            or not isinstance(envelope["body"], dict)):
        raise ValueError("evidence does not match the current sample")
    return envelope["body"], sha256(data).hexdigest(), issued, expires


def absolute_path(value):
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts or str(path) != value or path.anchor != "/":
        raise ValueError("evidence path is not absolute and normalized")
    return path


def disjoint(left, right):
    return not left.is_relative_to(right) and not right.is_relative_to(left)


def custody_matches(marker, marker_hash, ops):
    signer = marker["signer"]
    old_work, old_loop = (absolute_path(marker[key]) for key in ("work", "loop"))
    retained = [old_work.parent, absolute_path(ops["canonical_work"]).parent,
                absolute_path(ops["retained_xdg"])]
    destination = ops["destination"]
    new_paths = [absolute_path(destination[key]) for key in ("work", "xdg")]
    processes = ops["historical_processes"]
    checkpoint = ops["idle_checkpoint"]
    return (
        marker["slot"] == "slot-2" and digest(signer)
        and old_work.name == "work" and old_loop == old_work.parent / "loop"
        and ops["reservation_sha256"] == marker_hash and digest(ops["guardian_revision"])
        and ops["historical_start_consumed"] is True and ops["historical_tree_quiesced"] is True
        and isinstance(processes, list) and bool(processes)
        and all(type(p["pid"]) is int and p["pid"] > 1 and exact(r".+", p["birth"])
                and p["state"] == "stopped" for p in processes)
        and checkpoint["settled_wait"] is True and digest(checkpoint["sha256"])
        and destination["signer"] == signer
        and all(destination[name] is True for name in ("outside_dispatch", "loop_empty", "activity_empty"))
        and disjoint(*new_paths)
        and all(disjoint(new, old) for new in new_paths for old in retained)
    )


def qualification(directory, trust, sample, ticket_id, *, reconcile):
    windows = []

    def read(kind):
        body, checksum, issued, expires = signed_evidence(directory, trust, sample, kind)
        windows.append((issued, expires))
        return body, checksum

    def fresh():
        now = int(time.time())
        return all(issued <= now < expires for issued, expires in windows)

    def blocked(status):
        return "response_unknown" if reconcile else status

    try:
        data = checked_bytes(directory / "coordinator-reservation.json", private=False)
        marker = json.loads(data, object_pairs_hook=unique_object)
        ops, ops_hash = read("operations")
        if not custody_matches(marker, sha256(data).hexdigest(), ops):
            return blocked("custody_unverified")
    except EVIDENCE_ERRORS:
        return blocked("custody_unverified")

    scope = dict(origin=ORIGIN, project="tixology", signer=marker["signer"])
    try:
        ready, ready_hash = read("ready")
        queue = ready["ready"]
        if (ready["scope"] != scope or ready["destination"] != ops["destination"]
                or not isinstance(queue, list)):
            return blocked("scope_unverified")
        if not queue:
            return blocked("no_eligible_ticket")
        targets = [row for row in queue if row["id"] == ticket_id]
        if (ready["scope_verified"] is not True or len(targets) != 1
                or targets[0]["status"] != "ready"
                or not exact(r"/task/(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*/)+", targets[0]["path"])):
            return blocked("scope_unverified")
        ticket = {key: targets[0][key] for key in ("id", "path", "status")}
    except EVIDENCE_ERRORS:
        return blocked("scope_unverified")

    expected = dict(scope=scope, ticket=ticket, operations_sha256=ops_hash, ready_sha256=ready_hash)
    try:
        authorized, auth_hash = read("authorization")
        if authorized != expected or not fresh():
            return blocked("authorization_unverified")
    except EVIDENCE_ERRORS:
        return blocked("authorization_unverified")

    if not reconcile:
        for name in ("receipt.json", "receipt.json.sig"):
            try:
                (directory / name).lstat()
                break
            except FileNotFoundError:
                continue
            except OSError:
                return "response_unknown"
        else:
            return "fixture_qualified" if fresh() else "authorization_unverified"

    try:
        receipt, _ = read("receipt")
        if (receipt == dict(authorization_sha256=auth_hash, state="fixture_started", scope=scope,
                            ticket=ticket, destination=ops["destination"]) and fresh()):
            return "fixture_start_reconciled" if reconcile else "duplicate_refused"
    except EVIDENCE_ERRORS:
        pass
    return "response_unknown"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("allowed_signers", type=Path)
    parser.add_argument("sample", help="fresh 32-character lowercase hexadecimal challenge")
    parser.add_argument("ticket", help="exact ticket ID to check")
    parser.add_argument("--reconcile", action="store_true", help="check a fixture start receipt")
    args = parser.parse_args()
    if not exact(r"[a-f0-9]{32}", args.sample) or not exact(r"[A-Za-z0-9_-]{1,128}", args.ticket):
        parser.error("invalid sample or ticket ID")
    status = qualification(args.bundle, args.allowed_signers, args.sample, args.ticket,
                           reconcile=args.reconcile)
    print(json.dumps({"mode": "dry", "status": status}))


if __name__ == "__main__":
    main()
