"""Recover a bound claim through a separately approved detached submission."""

import argparse
from contextlib import closing
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile

from detached_handoff import PROTOCOL, checkpoint, command, encoded, settle, terminal_error
from lease_heartbeat import lock_host, require_idle_host
from tix_command import tix_binary
from turn_binding import own_regular_file, read_binding

CAPABILITY = "attended-detached-recovery-v1"
DIFF_FLAGS = ("--binary", "--full-index", "--no-ext-diff", "--no-textconv",
              "--src-prefix=a/", "--dst-prefix=b/")


def full_hex(value, length=64):
    return isinstance(value, str) and re.fullmatch(rf"[0-9a-f]{{{length}}}", value)


def exact_binding(path):
    binding = read_binding(path, activity=True)
    if (not all(full_hex(binding.get(key)) for key in ("claim", "generation", "signer"))
            or not binding.get("origin")
            or not all(re.fullmatch(r"[A-Za-z0-9_-]{1,128}", binding[key])
                       for key in ("ticket", "project"))):
        raise ValueError("attended recovery requires a complete original turn binding")
    return binding


def transformation_proof(args, git):
    def sole_parent(commit):
        parents = git("rev-list", "--parents", "-n", "1", commit).decode().split()
        if len(parents) != 2 or parents[0] != commit:
            raise ValueError("the transformation and landed commits must each have one exact parent")
        return parents[1]

    def ancestor(earlier, later):
        return git("merge-base", "--is-ancestor", earlier, later, allow_no_match=True) is not None

    def tree(commit):
        return git("rev-parse", f"{commit}^{{tree}}").decode().strip()

    if args.preservation == args.head:
        raise ValueError("the original capture and reviewed head must be separate checkpoints")
    if git("rev-parse", "--is-shallow-repository").strip() != b"false":
        raise ValueError("use complete Git history to verify the reviewed transformation")
    product_base = sole_parent(args.transformation)
    landed_base = sole_parent(args.landed)
    if not ancestor(args.transformation, args.head):
        raise ValueError("the transformation commit must be an ancestor of the exact reviewed head")
    reviewed_tree = tree(args.head)
    if tree(args.landed) != reviewed_tree:
        raise ValueError("the exact reviewed head and landed commit must have the same tree")
    if not ancestor(product_base, landed_base):
        raise ValueError("the landing base must descend from the transformation base")

    # Git establishes object identity and history. The signed approval covers
    # the reviewer's judgment about the changes across these exact objects.
    return {
        "original": {"base": args.base, "tree": tree(args.preservation),
                     "saved_diff_sha256": args.saved_diff_sha256},
        "transformation": {
            "base": product_base, "head": args.transformation, "tree": tree(args.transformation),
            "diff_sha256": hashlib.sha256(git("diff", *DIFF_FLAGS, product_base, args.transformation)).hexdigest(),
            "to_reviewed_diff_sha256": hashlib.sha256(git("diff", *DIFF_FLAGS, args.transformation,
                                                        args.head)).hexdigest(),
        },
        "reviewed": {"tree": reviewed_tree, "review_evidence": args.review_evidence.strip()},
        "landed": {"base": landed_base, "head": args.landed, "tree": reviewed_tree},
        "ancestry": {
            "original_to_transformation": ancestor(args.preservation, args.transformation),
            "original_to_reviewed": ancestor(args.preservation, args.head),
            "original_to_landed": ancestor(args.preservation, args.landed),
            "transformation_to_reviewed": True,
            "transformation_to_landed": ancestor(args.transformation, args.landed),
            "reviewed_to_landed": ancestor(args.head, args.landed),
        },
    }


def checkpoint_record(archive, binding, head, line):
    bundle = archive / binding["ticket"] / binding["generation"] / f"{head}.bundle"
    # Use the digest from checkpoint(), which verifies the bundle in isolation.
    digest = line.rsplit("SHA-256 ", 1)[1].removesuffix(").")
    return {"bundle": str(bundle), "head": head, "bytes": bundle.stat().st_size, "sha256": digest}


def evidence_for(args, binding):
    checkout = args.checkout.resolve(strict=True)
    archive = args.archive.resolve(strict=True)
    custody = args.binding.parent.resolve(strict=True)
    if (not args.checkout.is_absolute() or not args.archive.is_absolute()
            or archive == checkout or archive.is_relative_to(checkout)
            or checkout.is_relative_to(custody)):
        raise ValueError("supply a separate absolute artifact checkout and archive")
    if not all(full_hex(value, 40) for value in (args.base, args.preservation, args.head)):
        raise ValueError("supply exact base, preservation and reviewed commit IDs")
    transformed = any(value is not None for value in (args.transformation, args.landed, args.saved_diff_sha256))
    if transformed and (not full_hex(args.transformation, 40) or not full_hex(args.landed, 40)
                        or not full_hex(args.saved_diff_sha256)):
        raise ValueError("supply exact transformation and landed commit IDs and the capture SHA-256 together")
    if transformed and archive.is_relative_to(custody):
        raise ValueError("the checkpoint archive must be outside the original binding directory")
    if (not args.attendee.strip() or not args.review_evidence.strip() or args.revision <= 0
            or len(args.attendee.splitlines()) != 1 or len(args.review_evidence.splitlines()) != 1
            or not args.path.startswith("/task/") or not args.path.endswith("/")
            or "\n" in str(archive)):
        raise ValueError("supply named attendance, independent review evidence, task path and revision")

    # Ignore repository selection, replacement refs, Git config overrides and
    # index selectors inherited from the caller.
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1")
    if transformed:
        env["GIT_GRAFT_FILE"] = os.devnull

    def git(*argv, input=None, allow_no_match=False):
        result = subprocess.run(["git", "--no-optional-locks", "-c", "core.fsmonitor=false", *argv], cwd=checkout, env=env,
                                input=input, capture_output=True, timeout=30)
        if allow_no_match and result.returncode == 1:
            return None
        if result.returncode:
            raise ValueError(f"Git could not verify the attended artifact ({argv[0]})")
        return result.stdout

    if (Path(os.fsdecode(git("rev-parse", "--show-toplevel").rstrip(b"\n"))).resolve() != checkout
            or git("rev-parse", "HEAD").strip().decode() != args.head
            or git("status", "--porcelain", "--untracked-files=all", "--ignored")):
        raise ValueError("the artifact checkout must be clean and at the exact reviewed head")
    parents = git("rev-list", "--parents", "-n", "1", args.preservation).decode().split()
    if parents != [args.preservation, args.base]:
        raise ValueError("the preservation commit must have the exact saved base as its sole parent")
    if not transformed:
        git("merge-base", "--is-ancestor", args.preservation, args.head)

    with args.saved_diff.open("rb") as stream:
        patch = stream.read(16 * 1024 * 1024 + 1)
    if not patch or len(patch) > 16 * 1024 * 1024 or patch != git(
            "diff", *DIFF_FLAGS, args.base, args.preservation):
        raise ValueError("the preservation commit must contain the exact saved authored diff")
    patch_digest = hashlib.sha256(patch).hexdigest()
    if transformed and patch_digest != args.saved_diff_sha256:
        raise ValueError("the saved authored diff does not match the SHA-256 confirmed at capture")
    # Check the saved patch at the original capture for a reviewed transformation.
    # Direct recovery still requires reversal at the reviewed head.
    with tempfile.TemporaryDirectory(prefix="tix-attended-index-") as scratch:
        env["GIT_INDEX_FILE"] = str(Path(scratch) / "index")
        git("read-tree", args.preservation if transformed else args.head)
        git("apply", "--reverse", "--check", "--cached", "-", input=patch)
    del env["GIT_INDEX_FILE"]

    manifest = transformation_proof(args, git) if transformed else None
    bundle = checkpoint(archive, checkout, binding, args.head, git_env=env)
    lines = [
        f"Attended recovery by {args.attendee.strip()}",
        f"Claim origin {binding['origin']}",
        f"Independent review evidence for {args.head}",
        args.review_evidence.strip(),
        f"Saved authored diff SHA-256 {patch_digest}",
        f"Preservation commit {args.preservation} with base {args.base}",
        bundle,
    ]
    if manifest is not None:
        original = checkpoint(archive, checkout, binding, args.preservation, git_env=env)
        manifest["original"].update(checkpoint_record(archive, binding, args.preservation, original))
        manifest["reviewed"].update(checkpoint_record(archive, binding, args.head, bundle))
        serialized = encoded(manifest)
        lines.extend((f"Transformation manifest SHA-256 {hashlib.sha256(serialized.encode()).hexdigest()}",
                      f"Transformation manifest JSON {serialized}"))
    text = "\n".join(lines)
    if len(text.encode()) > 16_384:
        raise ValueError("attended recovery evidence exceeds the handoff limit")
    return text


def request(binary, env, *args):
    result = command(binary, env, *args)
    if result.returncode:
        raise ValueError(f"tix {args[0]} failed during attended recovery")
    return json.loads(result.stdout)


def check_outbox(path, bound):
    if not os.path.lexists(path):
        return
    if not own_regular_file(path.lstat()):
        raise ValueError("the original outbox must be a private regular file")
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True, timeout=8)) as db:
        db.execute("BEGIN")
        rows = db.execute("SELECT value FROM binding LIMIT 2").fetchall()
        if len(rows) != 1 or json.loads(rows[0][0])[1] != {
                key: bound[key] for key in ("project", "ticket", "claim")}:
            raise ValueError("the original outbox belongs to another binding")
        for sql in ("SELECT 1 FROM completion_request", "SELECT 1 FROM handoff",
                    "SELECT 1 FROM updates WHERE state IS NOT NULL OR delivery IS NOT 'accepted'"):
            if db.execute(sql + " LIMIT 1").fetchone():
                raise ValueError("the original outbox has a competing or unresolved delivery")


def retain(path, record):
    # Publish a complete record in one step before the first signed mutation.
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, encoding="utf-8") as draft:
        draft.write(encoded(record) + "\n")
        draft.flush()
        os.fsync(draft.fileno())
        os.link(draft.name, path)
    fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def submit(args, binding, report):
    binary = tix_binary()
    env = {**os.environ, "TIXOLOGY_TURN_BINDING": str(args.binding),
           "TIXOLOGY_ORIGIN": binding["origin"], "TIXOLOGY_PROJECT": binding["project"]}
    for key in ("TIXOLOGY_LEASE_TOKEN", "TIXOLOGY_SITE"):
        env.pop(key, None)
    command_result = command(binary, env, "pubkey")
    if command_result.returncode or command_result.stdout.strip() != binding["signer"]:
        raise ValueError("the active signer must be the original claim owner")
    protocols = request(binary, env, "turn-update", "--capabilities")
    if CAPABILITY not in protocols.get("protocols", []):
        raise ValueError(f"install a tix CLI with {CAPABILITY} support")
    bound_reads = request(binary, env, "claim-next", "--capabilities")
    if "bound-claim-next-v1" not in bound_reads.get("protocols", []):
        raise ValueError("the CLI must support read-only bound claim inspection")
    # A retired local lease is valid only for exact receipt replay. The CLI
    # checks the managed broker again when it loads or retires the lease.
    session_env = {key: value for key, value in env.items() if key != "TIXOLOGY_TURN_BINDING"}
    if command(binary, session_env, "session", "check").returncode:
        raise ValueError("use the original owner's signing session for this project")
    route = f"/tasks/{binding['ticket']}/detached-review"
    approval = request(binary, env, "request", "GET", f"{route}/recovery-approval/{args.approval}")
    expected = {key: value for key, value in report.items() if key not in ("origin", "evidence")}
    expected["operation_id"] = args.approval
    if (any(approval.get(key) != value for key, value in expected.items())
            or not full_hex(approval.get("approver")) or approval["approver"] == binding["signer"]
            or not (approval.get("approval") or "").strip()):
        raise ValueError("signed recovery approval does not match the exact artifact and attendance")

    payload = {key: binding[key] for key in ("project", "ticket", "claim", "generation")}
    payload.update(protocol=PROTOCOL, action="submit", revision=args.revision,
                   artifact_head=args.head, evidence=report["evidence"], recovery_approval=args.approval)
    payload["operation_id"] = hashlib.sha256(encoded(payload).encode()).hexdigest()
    record = {"binding": binding, "payload": payload, "approval": approval}
    journal = args.binding.with_name(args.binding.name + ".attended-recovery")
    with lock_host(args.binding):
        require_idle_host(args.binding, recovery_binding=binding)
        delivery = args.binding.with_name(args.binding.name + ".lock")
        with os.fdopen(os.open(delivery, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600), "a") as lock:
            if not own_regular_file(os.fstat(lock.fileno())):
                raise ValueError("the original delivery lock must be private")
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            check_outbox(args.binding.with_name(args.binding.name + ".sqlite3"), binding)
            if exact_binding(args.binding) != binding:
                raise ValueError("the original binding changed")
            retained = os.path.lexists(journal)
            if retained and (not own_regular_file(journal.lstat()) or json.loads(journal.read_text()) != record):
                raise ValueError("a different attended handoff is already retained")
            lookup = f"{route}/receipts/by-claim?claim={binding['claim']}&generation={binding['generation']}"
            prior = command(binary, env, "request", "GET", lookup)
            if terminal_error(prior, 404, "Not Found", "node not found"):
                check_current(binary, env, route, binding, args)
            elif prior.returncode == 0 and retained:
                receipt = json.loads(prior.stdout)
                if (receipt.get("operation_id") != payload["operation_id"]
                        or receipt.get("recovery_approval") != approval):
                    raise ValueError("a different claim release receipt already exists")
            else:
                raise ValueError("could not confirm the exact claim release receipt")
            if not retained:
                retain(journal, record)
            return settle(binary, binding, payload, env, recovery_approval=approval)


def check_current(binary, env, route, binding, args):
    work = request(binary, env, "claim-next")
    current = request(binary, env, "request", "GET", route)
    task = work.get("task", {})
    if (task.get("id") != binding["ticket"] or task.get("path") != args.path
            or work.get("claim_id") != binding["claim"] or work.get("generation") != binding["generation"]
            or work.get("revision") != args.revision or "pending_revision" not in work
            or work["pending_revision"] is not None or type(work.get("expires_at")) is not int
            or current.get("task_id") != binding["ticket"] or current.get("protocol") != PROTOCOL
            or current.get("supported") is not True or "state" not in current or current["state"] is not None):
        raise ValueError("signed reads do not confirm the exact current recovery claim")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("prepare", "submit"))
    for name in ("binding", "checkout", "archive", "saved-diff"):
        parser.add_argument("--" + name, required=True, type=Path)
    for name in ("head", "base", "preservation", "path", "attendee", "review-evidence"):
        parser.add_argument("--" + name, required=True)
    for name in ("transformation", "landed", "saved-diff-sha256"):
        parser.add_argument("--" + name)
    parser.add_argument("--revision", required=True, type=int)
    parser.add_argument("--approval")
    args = parser.parse_args()
    if args.mode == "submit" and not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", args.approval or ""):
        parser.error("submit requires the exact signed recovery approval operation ID")
    os.umask(0o077)
    binding = exact_binding(args.binding)
    evidence = evidence_for(args, binding)
    report = {"origin": binding["origin"], "project": binding["project"], "task_id": binding["ticket"],
              "owner": binding["signer"], "path": args.path, "claim_id": binding["claim"],
              "generation": binding["generation"], "revision": args.revision, "artifact_head": args.head,
              "evidence_sha256": hashlib.sha256(evidence.encode()).hexdigest(), "evidence": evidence}
    print(json.dumps(report if args.mode == "prepare" else submit(args, binding, report)))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, AttributeError, IndexError, KeyError, subprocess.SubprocessError, sqlite3.Error) as error:
        sys.exit(f"attended recovery: {error}")
