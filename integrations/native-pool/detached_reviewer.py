"""Dispatch verified detached submissions with their registered reviewer identity."""
from contextlib import contextmanager
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import uuid

PROTOCOL = "detached-review-v1"
KEY = re.compile(r"[a-f0-9]{64}")
HEAD = re.compile(r"[a-f0-9]{40}")
TICKET = re.compile(r"[a-z0-9-]+")
SLOT = re.compile(r"slot-[1-9][0-9]*")
RELEASE_FIELDS = ("task_id", "owner", "claim_id", "generation", "revision",
                  "artifact_head", "handoff_operation_id", "evidence", "next_owner")
CHECKPOINT = re.compile(
    r"Verified shared Git checkpoint: (/.+) \(head ([a-f0-9]{40}), SHA-256 ([a-f0-9]{64})\)\."
)
MAX_BUNDLE_BYTES = 1024 ** 3
MAX_BUILDER_FEEDBACK_BYTES = 16_384
IMAGE = re.compile(r"[a-z0-9][a-z0-9./:_-]*@sha256:[a-f0-9]{64}")
PODMAN = "/opt/homebrew/bin/podman"


def image_ref(value):
    if not isinstance(value, str) or not IMAGE.fullmatch(value):
        raise ValueError("detached review requires a digest-pinned verification image")
    return value


def clean_git_env():
    return {**{key: value for key, value in os.environ.items() if not key.startswith("GIT_")},
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0"}


def history_changed(paths):
    return any(path == "docs/ontology/history.ttl" or
               re.fullmatch(r"docs/ontology/history/[A-Za-z0-9_-][A-Za-z0-9_.-]*\.ttl", path)
               for path in paths)


def ontology_test(tree, image):
    image_ref(image)
    source = tree.resolve(strict=True)
    if "," in str(source):
        raise ValueError("invalid artifact mount path")
    rootless = subprocess.run(
        [PODMAN, "info", "--format", "{{.Host.Security.Rootless}}"],
        cwd=source.parent, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
    )
    if rootless.returncode or rootless.stdout.strip() != "true":
        raise RuntimeError("isolated ontology test requires a rootless Podman connection")
    result = subprocess.run(
        [PODMAN, "run", "--rm", "--pull=never", "--network=none", "--read-only",
         "--cap-drop=all", "--security-opt=no-new-privileges", "--user=65532:65532",
         "--userns=keep-id:uid=65532,gid=65532",
         "--http-proxy=false", "--unsetenv-all", "--image-volume=ignore",
         "--pids-limit=256", "--timeout=600", "--no-healthcheck",
         "--tmpfs=/scratch:rw,exec,nosuid,nodev,notmpcopyup,mode=1777,size=8g",
         "--env=PATH=/usr/local/bin:/usr/bin:/bin", "--env=HOME=/scratch",
         "--env=CARGO_HOME=/scratch/cargo", "--env=CARGO_TARGET_DIR=/scratch/target",
         "--env=TMPDIR=/scratch", f"--mount=type=bind,src={source},target=/artifact,ro=true,bind-nonrecursive",
         "--workdir=/artifact", "--entrypoint=/usr/local/bin/cargo", image,
         "test", "--offline", "--locked", "--manifest-path", "qa/Cargo.toml",
         "--test", "repository_ontology", "--config", "/opt/review-cargo.toml"],
        cwd=source.parent, stdin=subprocess.DEVNULL, timeout=630, capture_output=True, text=True,
        errors="replace",
    )
    if result.returncode in (125, 126, 127):
        raise RuntimeError("isolated ontology test runner unavailable")
    return result


def inspect_diff(run, claude, tree, base, head, prompt):
    diff = run(["git", "diff", "--no-ext-diff", "--no-textconv", base, head, "--"],
               cwd=tree, timeout=60, env=clean_git_env())
    if len(diff) > 500_000:
        raise ValueError("detached review diff exceeds the automated review limit")
    prompt += ("\nWhen decision is changes, include a builder_feedback string with the specific corrections "
               "that the next builder can act on. Use at most 16,384 UTF-8 bytes. Keep private review "
               "details, credentials, and internal context in the private reason, outside builder_feedback.")
    with tempfile.TemporaryDirectory(prefix="native-detached-inspection-") as empty:
        return run([claude, "--safe-mode", "--setting-sources", "", "--strict-mcp-config",
                    "-p", "--permission-mode", "auto", "--no-session-persistence", "--tools", ""],
                   cwd=Path(empty), timeout=900, input=prompt + "\n\nGit diff:\n" + diff)


def read(path):
    return json.loads(path.read_text())


def tickets(project, after=""):
    for file in sorted((project.ROOT / "project-routing/active").glob("*.json"),
                       key=lambda item: (item.stem <= after, item.stem)):
        if TICKET.fullmatch(file.stem) and registered(project, file.stem) is not None:
            yield file.stem


def registered(project, ticket):
    if not TICKET.fullmatch(ticket):
        return None
    try:
        route = project.task(ticket)
        if not route or route.get("dynamic") is not True:
            return None
        generation, owner, claim = (route.get(field) for field in ("generation", "owner", "claim"))
        if not all(isinstance(value, str) and KEY.fullmatch(value) for value in (generation, owner, claim)):
            return None
        directory = project.ROOT / "project-routing/generations" / generation
        saved = read(directory / "detached-submission.json")
        scope, receipt, slot = (saved[field] for field in ("scope", "receipt", "slot"))
        identity = directory / "reviewer/identity.json"
        signer = read(identity)["public_key"]
        grant = read(identity.with_name("grant.json"))
        path = route["path"]
        operation = receipt.get("operation_id")
        if (route != read(directory / "route.json") or (directory / "retired").exists()
                or (identity.parent / "revoked.json").exists() or (identity.parent / "absent").exists()
                or route.get("ticket") != ticket or not SLOT.fullmatch(slot)
                or not re.fullmatch(r"/task/(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*/)+", path)
                or (scope.get("project"), scope.get("mode"), scope.get("protocol"))
                   != ("tixology", "structured", PROTOCOL)
                or scope.get("source") not in project.plugin_sources()
                or tuple(scope.get(field) for field in ("ticket", "path", "generation", "claim"))
                   != (ticket, path, generation, claim)
                or tuple(receipt.get(field) for field in ("task_id", "generation", "owner", "claim_id"))
                   != (ticket, generation, owner, claim)
                or receipt.get("released") is not True or receipt.get("state") != "awaiting_review"
                or receipt.get("next_owner") is not None or receipt.get("handoff_operation_id") != operation
                or not KEY.fullmatch(operation or "") or not HEAD.fullmatch(receipt.get("artifact_head") or "")
                or type(receipt.get("revision")) is not int or receipt["revision"] < 1
                or not isinstance(receipt.get("evidence"), str)
                or not KEY.fullmatch(signer) or signer == owner or grant.get("recipient") != signer
                or grant.get("id") != f"pool-reviewer-{generation}" or grant.get("branch") != path
                or grant.get("delegable") is not False or set(grant.get("actions", [])) != {"read", "approve"}):
            return None
        return {"route": route, "identity": identity, "signer": signer, "receipt": receipt, "slot": slot}
    except (FileNotFoundError, KeyError, TypeError, ValueError, AttributeError):
        return None


def matches(candidate, current):
    return (current.get("protocol") == PROTOCOL and current.get("supported") is True
            and current.get("state") in {"awaiting_review", "reviewing"}
            and all(current.get(field) == candidate["receipt"].get(field) for field in RELEASE_FIELDS))


def signed(project, candidate, args, payload=None):
    ticket = candidate["route"]["ticket"]
    if registered(project, ticket) != candidate:
        raise RuntimeError("detached review route changed")
    identity = candidate["identity"]
    argv = [project.TIX, "session", "run", "--no-prompt", "--origin", "https://tix.dev.epiphytic.org",
            "--project", "tixology", "--identity-file", str(identity), "--", project.TIX, *args]
    env = {key: value for key, value in os.environ.items() if not key.startswith("TIXOLOGY_")}
    proc = subprocess.run(argv, cwd=identity.parent, env=env, timeout=28, text=True,
                          capture_output=True, input=None if payload is None else json.dumps(payload))
    if proc.returncode:
        raise RuntimeError("generation-scoped detached review request failed")
    return json.loads(proc.stdout)


def private(path, predicate):
    info = path.lstat()
    if info.st_uid != os.getuid() or info.st_mode & 0o077 or not predicate(info.st_mode):
        raise ValueError("unsafe detached checkpoint path")
    return info


@contextmanager
def checkout(candidate, archive_parent, repository, run, workspace=None):
    def git(args, **kwargs):
        return run(["git", *args], env=clean_git_env(), **kwargs)

    receipt = candidate["receipt"]
    head = receipt["artifact_head"]
    matches = [match for line in receipt["evidence"].splitlines()
               if (match := CHECKPOINT.fullmatch(line))]
    if len(matches) != 1:
        raise ValueError("missing or ambiguous signed checkpoint")
    filename, signed_head, digest = matches[0].groups()
    root = archive_parent.resolve(strict=True) / candidate["slot"]
    folder = root / receipt["task_id"] / receipt["generation"]
    bundle = folder / f"{head}.bundle"
    if Path(filename) != bundle or signed_head != head:
        raise ValueError("checkpoint does not match the configured archive and signed head")
    for directory in (root, folder.parent, folder):
        private(directory, stat.S_ISDIR)
    info = private(bundle, stat.S_ISREG)
    if not 0 < info.st_size <= MAX_BUNDLE_BYTES:
        raise ValueError("invalid detached checkpoint size")
    if workspace is not None:
        workspace = Path(workspace)
        private(workspace, stat.S_ISDIR)
    with tempfile.TemporaryDirectory(prefix="native-detached-review-", dir=workspace) as tmp:
        copied = Path(tmp) / "checkpoint.bundle"
        with bundle.open("rb") as source, copied.open("xb") as output:
            remaining = info.st_size
            while remaining:
                chunk = source.read(min(remaining, 128 * 1024))
                if not chunk:
                    raise ValueError("detached checkpoint was truncated")
                output.write(chunk)
                remaining -= len(chunk)
            if source.read(1):
                raise ValueError("detached checkpoint changed size")
        with copied.open("rb") as source:
            if file_digest(source, "sha256").hexdigest() != digest:
                raise ValueError("detached checkpoint digest differs from signed evidence")
        refs = git(["bundle", "list-heads", str(copied)], cwd=Path(tmp)).splitlines()
        if len(refs) != 1 or refs[0].split()[0] != head:
            raise ValueError("checkpoint does not advertise the signed head")
        tree = Path(tmp) / "work"
        main = git(["rev-parse", "origin/main^{commit}"], cwd=repository).strip()
        git(["init", "--quiet", "--template=", str(tree)], cwd=Path(tmp))
        git(["fetch", "--quiet", "--no-tags", str(repository),
             "+refs/remotes/origin/main:refs/remotes/origin/main"], cwd=tree, timeout=90)
        if git(["rev-parse", "origin/main^{commit}"], cwd=tree).strip() != main:
            raise ValueError("review base changed during checkpoint restore")
        git(["bundle", "unbundle", str(copied)], cwd=tree, timeout=90)
        if git(["cat-file", "-t", head], cwd=tree).strip() != "commit":
            raise ValueError("detached artifact is not a Git commit")
        git(["checkout", "--quiet", "--detach", head], cwd=tree, timeout=90)
        yield tree


def public_builder_feedback(result):
    verdict = result["verdict"]
    if verdict["decision"] == "approve":
        return "Reconcile both repository ontology graphs for this change and rerun the locked repository ontology tests."
    feedback = verdict.get("builder_feedback")
    if not isinstance(feedback, str) or not feedback.strip() or len(feedback.encode("utf-8")) > MAX_BUILDER_FEEDBACK_BYTES:
        raise ValueError("detached review has no valid public builder feedback")
    return feedback


def review(implementation, project, ticket, archive_parent, workspace=None):
    candidate = registered(project, ticket)
    if candidate is None:
        return
    original = candidate["receipt"]
    route = f"/tasks/{ticket}/detached-review"
    operation = original["handoff_operation_id"]

    def request(action=None, payload=None):
        if action:
            return signed(project, candidate, ("request", "POST", f"{route}/{action}", "--json", "-"),
                          dict(payload, handoff_operation_id=operation))
        return signed(project, candidate, ("request", "GET", route))

    def exact_node():
        node = signed(project, candidate, ("read", ticket))
        return (node.get("id"), node.get("path"), node.get("tree")) == (
            ticket, candidate["route"]["path"], "task")

    def reconcile(action, payload):
        try:
            return request(action, payload)
        except (RuntimeError, subprocess.TimeoutExpired):
            return signed(project, candidate, ("request", "GET",
                          f"{route}/receipts/{payload['operation_id']}"))

    if not exact_node():
        return
    current = request()
    # After interruption the server makes the handoff available again at lease expiry.
    if not matches(candidate, current) or current["state"] != "awaiting_review":
        return
    head, generation = original["artifact_head"], original["generation"]
    supports_feedback = current.get("builder_feedback_supported") is True
    variant = "-feedback-v1" if supports_feedback else ""
    result = implementation.HOME / f"detached-isolated{variant}-{ticket}-{operation}.json"
    if supports_feedback and result.exists():
        try:
            public_builder_feedback(read(result))
        except ValueError:
            implementation.event("detached_review_feedback_invalid", ticket=ticket, head=head)
            return
    with checkout(candidate, archive_parent, implementation.REPO, implementation.run, workspace) as tree:
        if not exact_node():
            return
        acquired = reconcile("acquire", {"operation_id": uuid.uuid4().hex, "lease_seconds": 1800})
        acquired.update(protocol=PROTOCOL, supported=True)
        lease = acquired.get("review_generation")
        if (not matches(candidate, acquired) or acquired["state"] != "reviewing"
                or acquired.get("reviewer") != candidate["signer"] or not KEY.fullmatch(lease or "")):
            raise RuntimeError("detached review acquisition differs from verified submission")

        def git(args, **kwargs):
            return implementation.run(args, cwd=tree, env=clean_git_env(), **kwargs)

        latest = request()
        if (not matches(candidate, latest) or latest["state"] != "reviewing"
                or latest.get("reviewer") != candidate["signer"] or latest.get("review_generation") != lease):
            return
        if not result.exists():
            implementation.review_local_candidate(
                candidate["slot"], ticket, original["owner"], generation, head, "",
                {"comment": original["evidence"]}, None, result, git, hosted_tree=tree,
                detached_operation=operation)
        if not result.exists():
            return
        verdict = read(result)
        if (verdict.get("detached_operation"), verdict.get("ticket"), verdict.get("claimant"),
                verdict.get("generation"), verdict.get("head")) != (
                operation, ticket, original["owner"], generation, head):
            raise ValueError("local detached verdict differs from acquired submission")
        latest = request()
        if (not matches(candidate, latest) or latest["state"] != "reviewing"
                or latest.get("reviewer") != candidate["signer"] or latest.get("review_generation") != lease):
            return
        accepted = (verdict["verdict"]["decision"] == "approve" and verdict["ontology_test_exit"] == 0
                    and not verdict["ontology_pending"])
        decision = "accepted" if accepted else "changes_requested"
        evidence = (f"Reviewed exact artifact {head}. Ontology test exit {verdict['ontology_test_exit']}. "
                    f"Ontology reconciliation pending: {verdict['ontology_pending']}. "
                    + verdict["verdict"]["reason"][:2500])
        decision_id = sha256(f"{operation}:{lease}:decision".encode()).hexdigest()
        if not exact_node():
            return
        payload = dict(operation_id=decision_id, review_generation=lease, decision=decision, evidence=evidence)
        if not accepted:
            if (latest.get("builder_feedback_supported") is True) != supports_feedback:
                return
            if supports_feedback:
                payload["builder_feedback"] = public_builder_feedback(verdict)
        receipt = reconcile("decision", payload)
        if "builder_feedback" in payload:
            if receipt.get("builder_feedback") != payload["builder_feedback"] or receipt.get("decision_evidence") != evidence:
                raise RuntimeError("detached decision receipt differs from the submitted builder feedback")
        elif "builder_feedback" in receipt:
            raise RuntimeError("detached decision receipt contains unexpected builder feedback")
        if (receipt.get("decision") != decision or receipt.get("review_generation") != lease
                or receipt.get("state") != ("accepted" if accepted else "requeued")
                or receipt.get("reviewer") != candidate["signer"]
                or any(receipt.get(key) != original.get(key) for key in RELEASE_FIELDS)):
            raise RuntimeError("detached decision receipt differs from verified submission")
        implementation.event("detached_review_finished", ticket=ticket, head=head, decision=decision)


def save_result(target, value):
    with tempfile.TemporaryDirectory(prefix=".detached-verdict-", dir=target.parent) as tmp:
        draft = Path(tmp) / "verdict.json"
        draft.write_text(json.dumps(value))
        os.link(draft, target)
