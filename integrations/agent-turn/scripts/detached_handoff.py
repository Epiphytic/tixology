"""Persist explicit release intent, gated by clean supervised exit."""
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import stat
import sqlite3
import subprocess
import tempfile

PROTOCOL = "detached-review-v1"
ENABLED = "TIXOLOGY_SUPERVISED_HANDOFF"
RECOVERY_ATTEMPT = "TIXOLOGY_REVIEW_RECOVERY_ATTEMPT"
LEGACY_REJECTION = "legacy review requires a new artifact head"


def database(path):
    return sqlite3.connect(path.with_suffix(".json.sqlite3"), timeout=8)


def load(path, *, armed=False):
    file = path.with_suffix(".json.sqlite3")
    if not file.exists():
        return None
    with closing(database(path)) as db:
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='handoff'").fetchone() is None:
            return None
        row = db.execute("SELECT payload, armed FROM handoff").fetchone()
    return json.loads(row[0]) if row and (not armed or row[1]) else None


def begin_replacement(path, attempt):
    with closing(database(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS review_replacement (attempt TEXT NOT NULL, payload TEXT, stop_turn TEXT)")
        db.execute("DELETE FROM review_replacement")
        db.execute("INSERT INTO review_replacement (attempt) VALUES (?)", (attempt,))


def arm_replacement(path, binding, original, proof, attempt):
    with closing(database(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT payload, stop_turn FROM review_replacement WHERE attempt=?", (attempt,)).fetchone()
        if row is None or row[0] is None:
            raise ValueError("the recovery host did not prepare the authorized review")
        if (not db.execute("SELECT 1 FROM updates WHERE turn_id=? AND delivery='accepted' AND state IS NULL",
                           (row[1],)).fetchone()
                or db.execute("SELECT 1 FROM updates WHERE delivery IS NOT 'accepted' OR state IS NOT NULL").fetchone()):
            raise ValueError("review recovery requires a new acknowledged informational Stop")
        replacement = json.loads(row[0])
        validate_payload(binding, replacement)
        if (replacement["revision"] != proof["revision"]
                or replacement["artifact_head"] != proof["artifact_head"]
                or replacement["action"] != "submit"):
            raise ValueError("the replacement handoff does not match the recovery proof")
        if db.execute("UPDATE handoff SET payload=? WHERE armed=1 AND payload=?",
                      (row[0], encoded(original))).rowcount != 1:
            raise ValueError("the original armed handoff changed during recovery")
        # Keep the evidence even if a previous launcher version later cleans the outbox.
        target = path.with_name(f"recovery-{replacement['operation_id']}.json")
        audit = encoded({"binding": binding, "original": original, "proof": proof,
                         "replacement": replacement}) + "\n"
        with tempfile.NamedTemporaryFile(mode="w", dir=target.parent, encoding="utf-8") as draft:
            draft.write(audit)
            draft.flush()
            os.fsync(draft.fileno())
            try:
                os.link(draft.name, target)
            except FileExistsError:
                if target.read_text(encoding="utf-8") != audit:
                    raise ValueError("recovery evidence differs from the retained copy")
        fd = os.open(target.parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        db.execute("DELETE FROM review_replacement")
    return replacement



def checkpoint(archive, workspace, binding, head=None, *, limit=256 * 1024 * 1024, git_env=None):
    """Persist only the selected commit and reachable history in a shared private archive."""
    if not archive.is_absolute() or not 1024 <= limit <= 1024 ** 3:
        raise ValueError("invalid shared checkpoint archive or size limit")
    archive = archive.resolve(strict=True)
    def private(directory):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("checkpoint archive must be private and user-owned")

    def git(*args, capped=False, cwd=workspace, env=git_env):
        def limit_file():
            resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
        result = subprocess.run(["git", *args], cwd=cwd, env=env, text=True, capture_output=True,
                                stdin=subprocess.DEVNULL, timeout=30,
                                preexec_fn=limit_file if capped else None)
        if result.returncode:
            raise ValueError("could not create or verify the exact Git checkpoint within its limit")
        return result.stdout.strip()

    private(archive)
    ticket, generation = binding["ticket"], binding["generation"]
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", ticket) or not re.fullmatch(r"[0-9a-f]{64}", generation):
        raise ValueError("invalid claim identity for checkpoint archive")
    if git("--no-optional-locks", "status", "--porcelain"):
        raise ValueError("checkpoint handoff requires a clean worktree")
    head = head or git("rev-parse", "HEAD")
    if not re.fullmatch(r"[0-9a-f]{40}", head) or git("cat-file", "-t", head) != "commit":
        raise ValueError("checkpoint requires an exact Git commit")

    directory = archive
    for segment in (ticket, generation):
        directory = directory / segment
        directory.mkdir(mode=0o700, exist_ok=True)
        private(directory)
    bundle = directory / f"{head}.bundle"
    local_vars = git("rev-parse", "--local-env-vars").splitlines()
    isolated_env = {key: value for key, value in (os.environ if git_env is None else git_env).items() if key not in local_vars}
    init_bare = ("init", "--bare", "--quiet", "--template=", "--object-format=sha1")
    if not bundle.exists():
        objects = Path(git("rev-parse", "--path-format=absolute", "--git-path", "objects"))
        with tempfile.TemporaryDirectory(prefix=".checkpoint-", dir=directory) as temporary:
            repo = Path(temporary) / "git"
            git(*init_bare, str(repo), cwd=temporary, env=isolated_env)
            # Keep the ref and all writes private. Git reads source objects through
            # a fixed relative alternate, even if the source path contains a newline.
            (repo / "source-objects").symlink_to(objects, target_is_directory=True)
            (repo / "objects/info/alternates").write_text("../source-objects\n", encoding="ascii")
            ref = "refs/tixology/handoff/checkpoint"
            git("update-ref", ref, head, cwd=repo, env=isolated_env)
            draft = Path(temporary) / "checkpoint.bundle"
            git("bundle", "create", str(draft), ref, cwd=repo, env=isolated_env, capped=True)
            git("bundle", "verify", str(draft), cwd=repo, env=isolated_env)
            draft.chmod(0o600)
            try:
                os.link(draft, bundle)
            except FileExistsError:
                pass
    info = bundle.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_mode & 0o077 or not 0 < info.st_size <= limit):
        raise ValueError("checkpoint bundle is unsafe or exceeds its limit")
    refs = git("bundle", "list-heads", str(bundle)).splitlines()
    if len(refs) != 1 or refs[0].split()[0] != head:
        raise ValueError("checkpoint bundle does not contain exactly the selected head")
    with tempfile.TemporaryDirectory(prefix=".verify-", dir=directory) as temporary:
        git(*init_bare, cwd=temporary, env=isolated_env)
        git("bundle", "unbundle", str(bundle), cwd=temporary, env=isolated_env)
        if git("cat-file", "-t", head, cwd=temporary, env=isolated_env) != "commit":
            raise ValueError("checkpoint cannot be independently restored")
    digest = hashlib.sha256()
    with bundle.open("rb") as content:
        for chunk in iter(lambda: content.read(128 * 1024), b""):
            digest.update(chunk)
    return f"Verified shared Git checkpoint: {bundle} (head {head}, SHA-256 {digest.hexdigest()})."

def prepare(path, binding, context, mode, selector, evidence, workspace):
    release = "submit" if mode == "prepare-review-handoff" else "hold"
    field = "artifact_head" if release == "submit" else "next_owner"
    size = 40 if release == "submit" else 64
    evidence = (evidence or "").strip()
    if not re.fullmatch(rf"[0-9a-f]{{{size}}}", selector or "") or not evidence:
        raise ValueError("handoff requires an exact selector and non-empty evidence")
    recovery = context.get("review_recovery")
    if recovery is not None:
        original = recovery["operation_id"]
        evidence += f"\nReplacement for rejected detached review operation {original}."
    archive = os.environ.get("TIXOLOGY_HANDOFF_CHECKPOINTS")
    if archive:
        limit = int(os.environ.get("TIXOLOGY_HANDOFF_CHECKPOINT_MAX_BYTES", str(256 * 1024 * 1024)))
        evidence += "\n" + checkpoint(Path(archive), workspace, binding,
                                       selector if release == "submit" else None, limit=limit)
    if len(evidence.encode()) > 16_384:
        raise ValueError("handoff evidence exceeds the comment limit")
    revision = context.get("revision")
    if context["task"]["id"] != binding["ticket"] or type(revision) is not int or revision < 1:
        raise ValueError("handoff context does not match the bound ticket revision")
    payload = {key: binding[key] for key in ("project", "ticket", "claim", "generation")}
    payload.update(protocol=PROTOCOL, action=release, revision=revision, evidence=evidence)
    payload[field] = selector
    payload["operation_id"] = hashlib.sha256(encoded(payload).encode()).hexdigest()
    with closing(database(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        if (db.execute("SELECT 1 FROM completion_request").fetchone()
                or db.execute("SELECT 1 FROM updates WHERE state IS NOT NULL").fetchone()):
            raise ValueError("completion and detached handoff cannot share a claim")
        row = db.execute("SELECT payload, armed FROM handoff").fetchone()
        if recovery is not None:
            if (release != "submit" or selector != recovery["artifact_head"]
                    or not row or row[1] != 1
                    or json.loads(row[0])["operation_id"] != recovery["operation_id"]):
                raise ValueError("prepare the exact authorized replacement review head")
            attempt = os.environ.get(RECOVERY_ATTEMPT)
            staged = db.execute("SELECT payload FROM review_replacement WHERE attempt=?", (attempt,)).fetchone()
            if staged is None:
                raise ValueError("this review recovery attempt has ended")
            if staged[0] is None:
                db.execute("UPDATE review_replacement SET payload=? WHERE attempt=?", (encoded(payload), attempt))
            elif staged[0] != encoded(payload):
                raise ValueError("a different replacement review is already prepared")
        elif row is None:
            db.execute("INSERT INTO handoff VALUES (?, 0)", (encoded(payload),))
        elif row[0] != encoded(payload):
            raise ValueError("a different detached handoff is already prepared")
    return payload["operation_id"]


def encoded(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def arm(path, payload):
    with closing(database(path)) as db, db:
        if db.execute("UPDATE handoff SET armed=1 WHERE payload=?", (encoded(payload),)).rowcount != 1:
            raise ValueError("prepared handoff changed before release")


def command(binary, env, *args, body=None):
    return subprocess.run([binary, *args], env=env, input=body or "", text=True,
                          capture_output=True, timeout=30)


def bridge_supported(binary, env):
    local = command(binary, env, "turn-update", "--capabilities")
    if local.returncode:
        return False
    try:
        capabilities = json.loads(local.stdout)
    except ValueError:
        return False
    protocols = capabilities.get("protocols") if isinstance(capabilities, dict) else None
    return isinstance(protocols, list) and PROTOCOL in protocols


def supported(binary, binding, env):
    if not bridge_supported(binary, env):
        return False
    route = f"/tasks/{binding['ticket']}/detached-review"
    result = command(binary, env, "request", "GET", route)
    if result.returncode:
        if http_error(result, 404):
            return False
        raise ValueError("could not negotiate detached handoff support")
    capability = json.loads(result.stdout)
    return capability.get("protocol") == PROTOCOL and capability.get("supported") is True


class StaleHandoff(ValueError):
    """Definitively inactive claim with no accepted receipt for its handoff."""


def http_error(result, status):
    return (result is not None and result.returncode == 1
            and re.search(rf"^tix(?:ology)?: HTTP {status}(?:\s|$)", result.stderr, re.MULTILINE))


def stale(binary, binding, payload, env, route):
    status = command(binary, env, "status", binding["ticket"])
    current = command(binary, env, "request", "GET", route)
    if status.returncode or current.returncode:
        return False
    task = json.loads(status.stdout)
    effect = json.loads(current.stdout)
    if (task.get("id") != binding["ticket"] or effect.get("task_id") != binding["ticket"]
            or effect.get("protocol") != PROTOCOL or effect.get("supported") is not True
            or "state" not in effect):
        return False
    if task.get("status") == "claimed":
        if not all(re.fullmatch(r"[0-9a-f]{64}", task.get(key) or "") for key in ("claimant", "generation")):
            return False
        if (task["claimant"], task["generation"]) == (binding["signer"], binding["generation"]):
            return False
    elif task.get("status") not in {"open", "completed", "awaiting_review", "reviewing", "held", "accepted"}:
        return False
    if effect["state"] is None:
        return True
    if not all(re.fullmatch(r"[0-9a-f]{64}", effect.get(key) or "")
               for key in ("generation", "owner", "handoff_operation_id")):
        return False
    return (effect["handoff_operation_id"] != payload["operation_id"]
            and effect["generation"] != binding["generation"])


def validate_payload(binding, payload):
    if (payload["protocol"] != PROTOCOL or payload["action"] not in {"submit", "hold"}
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", binding["ticket"])
            or any(payload[key] != binding[key] for key in ("project", "ticket", "claim", "generation"))):
        raise ValueError("prepared handoff belongs to another claim")
    operation = payload["operation_id"]
    contents = {key: value for key, value in payload.items() if key != "operation_id"}
    if operation != hashlib.sha256(encoded(contents).encode()).hexdigest():
        raise ValueError("invalid handoff operation ID")


def validate_intent(binary, binding, payload, env):
    validate_payload(binding, payload)
    owner = command(binary, env, "pubkey")
    if owner.returncode or owner.stdout.strip() != binding["signer"]:
        raise ValueError("handoff signer does not match the retained binding")
    if not bridge_supported(binary, env):
        raise ValueError("Retained handoff requires a CLI with detached-review-v1 support. Reinstall the reviewed CLI before retrying.")


def terminal_error(result, status, reason, message):
    if result.returncode != 1:
        return False
    header = re.search(rf"^tix(?:ology)?: HTTP {status} {reason}\n", result.stderr, re.MULTILINE)
    if header is None:
        return False
    try:
        return json.loads(result.stderr[header.end():]) == {"error": message}
    except ValueError:
        return False


def prove_replacement(binary, binding, original, revision, head, env):
    validate_intent(binary, binding, original, env)
    route = f"/tasks/{binding['ticket']}"
    if original["action"] != "submit" or revision <= original["revision"] or head == original["artifact_head"]:
        raise ValueError("recovery requires a newer revision and a different review head")
    # An effective proposal addressed to this exact generation can only
    # become effective through the existing holder's signed acknowledgment.
    work = command(binary, env, "request", "GET", f"{route}/revision/effective")
    claim = command(binary, env, "claim-next")
    if work.returncode or claim.returncode:
        raise ValueError("could not verify the current holder and acknowledged revision")
    work, claim = json.loads(work.stdout), json.loads(claim.stdout)
    if (claim["task"]["id"] != binding["ticket"] or claim["claim_id"] != binding["claim"]
            or claim["generation"] != binding["generation"] or claim["revision"] != revision
            or "pending_revision" not in claim or claim["pending_revision"] is not None
            or work["task"]["id"] != binding["ticket"] or work["revision"] != revision
            or work.get("proposal_generation") != binding["generation"]
            or not re.fullmatch(r"[0-9a-f]{64}", work.get("author") or "")
            or work["author"] == binding["signer"]):
        raise ValueError("recovery requires the exact current lease and its acknowledged coordinator revision")
    document = work["task"].get("document")
    if not isinstance(document, dict) or document.get("artifact_head") != head:
        raise ValueError("replacement head is missing from the acknowledged revision")

    receipt = f"{route}/detached-review/receipts/{original['operation_id']}"
    if not terminal_error(command(binary, env, "request", "GET", receipt), 404, "Not Found", "node not found"):
        raise ValueError("the original handoff receipt must be definitively absent")
    result = command(binary, env, "turn-update", "--stdin", body=encoded(original))
    if not terminal_error(result, 409, "Conflict", LEGACY_REJECTION):
        raise ValueError("the service did not confirm the original legacy head rejection")
    if not terminal_error(command(binary, env, "request", "GET", receipt), 404, "Not Found", "node not found"):
        raise ValueError("the original handoff receipt must be definitively absent")
    proof = {"revision": revision, "artifact_head": head, "author": work["author"],
             "proposal_generation": work["proposal_generation"],
             "rejection_status": 409, "rejection": LEGACY_REJECTION, "receipt_status": 404}
    return proof, work["task"]


def settle(binary, binding, payload, env, *, recovery_approval=None):
    validate_intent(binary, binding, payload, env)
    operation = payload["operation_id"]
    route = f"/tasks/{binding['ticket']}/detached-review"
    expected = {"task_id": binding["ticket"], "claim_id": binding["claim"],
                "generation": binding["generation"], "revision": payload["revision"],
                "operation_id": operation, "owner": binding["signer"],
                "artifact_head": payload.get("artifact_head"), "next_owner": payload.get("next_owner"),
                "state": "awaiting_review" if payload["action"] == "submit" else "held"}

    if recovery_approval is not None:
        expected["recovery_approval"] = recovery_approval

    def validate(result):
        receipt = json.loads(result.stdout)
        if (receipt.get("released") is not True
                or any(receipt.get(k) != v for k, v in expected.items())):
            raise ValueError("detached handoff receipt does not acknowledge this exact lease release")
        return receipt

    def submit():
        try:
            return command(binary, env, "turn-update", "--stdin", body=encoded(payload))
        except subprocess.TimeoutExpired:
            return None

    result = submit()
    if result is not None and result.returncode == 0:
        return validate(result)
    witness = command(binary, env, "request", "GET", f"{route}/receipts/{operation}")
    if witness.returncode:
        if http_error(result, 409) and http_error(witness, 404) and stale(binary, binding, payload, env, route):
            raise StaleHandoff("signed status confirms this handoff no longer owns a live claim")
        raise ValueError("the service did not acknowledge detached handoff")

    # Readback proves the server effect, but only exact bridge replay retires
    # the old lease in local CLI custody. Do not dispatch before it succeeds.
    validate(witness)
    result = submit()
    if result is None or result.returncode:
        raise ValueError("detached handoff was acknowledged remotely; local lease retirement is still pending")
    return validate(result)
