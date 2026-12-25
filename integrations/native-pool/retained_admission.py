"""Verify one coordinator-approved retained structured review."""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import time

READY_FIELDS = ("task_id", "owner", "claim_id", "generation", "revision", "artifact_head", "turn_id")

PLUGIN_FILES = {
    "agent-launch.py": "scripts/agent-launch.py",
    "worker_loop.py": "scripts/worker_loop.py",
    "turn-update.py": "scripts/turn-update.py",
    "intake-hook.py": "scripts/intake-hook.py",
    "hooks.json": "hooks/hooks.json",
    "plugin.json": "plugin.json",
}
OWNER_APPROVAL = re.compile(
    r"RETAINED REVIEW ENROLLMENT ([0-9a-f]{64}) ([0-9a-f]{64}) ([1-9][0-9]*) (confirmed|withdrawn)"
)
APPROVAL = re.compile(r"RETAINED REVIEW ADMISSION ([0-9a-f]{64}) (approved|withdrawn)")


class AdmissionError(RuntimeError):
    pass


def matches(record, expected):
    return all(record.get(key) == value for key, value in expected.items())


def checked_file(path, *, private):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    stream = os.fdopen(os.open(path, flags), "rb")
    info = os.fstat(stream.fileno())
    prohibited = 0o077 if private else 0o022
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & prohibited:
        stream.close()
        raise AdmissionError("unsafe admission evidence file")
    return stream


def checked_bytes(path, *, private):
    with checked_file(path, private=private) as stream:
        result = stream.read(1024 * 1024 + 1)
    if len(result) > 1024 * 1024:
        raise AdmissionError("admission evidence exceeds size limit")
    return result


def evidence(record, name):
    path = Path(record[name])
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise AdmissionError("admission evidence path is not canonical")
    data = checked_bytes(path, private=False)
    if hashlib.sha256(data).hexdigest() != record[name + "_sha256"]:
        raise AdmissionError("admission evidence digest changed")
    return json.loads(data)


def runtime_evidence(proof, ready, path, pool):
    def recorded_path(name):
        names = [path for path in proof["files"] if Path(path).name == name]
        if len(names) != 1:
            raise AdmissionError("missing exact managed runtime evidence")
        path = Path(names[0])
        if not path.is_absolute() or path.resolve(strict=True) != path:
            raise AdmissionError("managed runtime evidence path is not canonical")
        return path

    def source_file(name):
        path = recorded_path(name)
        data = checked_bytes(path, private=False)
        if hashlib.sha256(data).hexdigest() != proof["files"][str(path)]:
            raise AdmissionError("managed runtime evidence changed")
        return path, data

    binding_path, data = source_file("binding.json")
    session_path, session_data = source_file("binding.json.session.json")
    context_path, context_data = source_file("context.json")
    context = json.loads(context_data)
    material = json.dumps([context["context"], context["intake"]], sort_keys=True).encode()
    started, _ = source_file("context.started")
    binding = json.loads(data)
    session = json.loads(session_data)
    if (session_path.parent != binding_path.parent or context_path.parent != binding_path.parent
            or started.parent != binding_path.parent or binding_path.parent.stat().st_mode & 0o077
            or not matches(binding, {"ticket": ready["task_id"], "signer": ready["owner"],
                                     "claim": ready["claim_id"], "generation": ready["generation"],
                                     "origin": "https://tix.dev.epiphytic.org", "project": "tixology"})
            or not matches(session, {"host": "codex", "session": proof["session"],
                                     "digest": proof["context_digest"]})
            or not matches(session["binding"], {key: binding[key] for key in ("claim", "ticket", "project")})
            or not matches(context, {"resumed": True, "revision": ready["revision"]})
            or not matches(context["task"], {"id": ready["task_id"], "path": path})
            or hashlib.sha256(material).hexdigest() != proof["context_digest"]):
        raise AdmissionError("managed binding or session did not match admission")
    package = source_file("plugin.json")[0].parent
    for name, relative in PLUGIN_FILES.items():
        if source_file(name)[0] != package / relative:
            raise AdmissionError("managed plugin file does not match its installed path")
    if pool is not None:
        version = proof["version"]
        if not exact_format(r"[0-9]+\.[0-9]+\.[0-9]+", version):
            raise AdmissionError("invalid managed plugin version")
        if not package.is_relative_to(pool):
            raise AdmissionError("plugin evidence is outside the managed installation")
        managed = package.relative_to(pool)
        if (len(managed.parts) != 7 or not exact_format(r"plugin-[0-9]+", managed.parts[0])
                or managed.parts[1:] != ("codex-home", "plugins", "cache", "tixology", "agent-turn", version)):
            raise AdmissionError("plugin evidence is outside the managed installation")
    cli = recorded_path("tix")
    if pool is not None and (not cli.is_relative_to(pool)
            or not exact_format(r"(recovery-[0-9]+|bin)/tix", str(cli.relative_to(pool)))):
        raise AdmissionError("retained signing CLI is outside the managed runtime")
    with checked_file(cli, private=False) as stream:
        if (not os.fstat(stream.fileno()).st_mode & stat.S_IXUSR
                or hashlib.file_digest(stream, "sha256").hexdigest() != proof["files"][str(cli)]):
            raise AdmissionError("reviewed retained signing CLI changed")
    return package


# Use CPython's cache writer in an isolated interpreter. Never unmarshal a cache.
COMPILE_CACHE = """
from importlib import _bootstrap_external as cache, util
import sys

filename, tag, optimization, flags, mtime = sys.argv[1:]
if sys.implementation.cache_tag != tag:
    sys.exit(1)
source = sys.stdin.buffer.read()
code = compile(source, filename, "exec", dont_inherit=True, optimize=int(optimization))
if flags == "0":
    result = cache._code_to_timestamp_pyc(code, int(mtime), len(source))
else:
    result = cache._code_to_hash_pyc(code, util.source_hash(source), checked=flags == "3")
sys.stdout.buffer.write(result)
"""


def verify_cache(path, package, tracked):
    name = re.fullmatch(r"(.+)\.(cpython-[0-9]+)(?:\.opt-([12]))?\.pyc", path.name)
    if path.parent.name != "__pycache__" or name is None:
        raise AdmissionError("managed plugin contains unexpected bytecode")
    stem, tag, optimization = name.groups()
    source = path.parent.parent / (stem + ".py")
    if source.relative_to(package) not in tracked:
        raise AdmissionError("managed plugin bytecode has no reviewed source")
    data, mtime = tracked[source.relative_to(package)]
    bytecode = checked_bytes(path, private=False)
    flags = int.from_bytes(bytecode[4:8], "little")
    interpreter = sys.executable if tag == sys.implementation.cache_tag else os.environ.get(
        "TIXOLOGY_RETAINED_PYTHON_" + tag.removeprefix("cpython-"), "")
    if flags not in (0, 1, 3) or len(bytecode) < 16 or not Path(interpreter).is_absolute():
        raise AdmissionError("unsupported managed plugin bytecode")
    expected = subprocess.run(
        [interpreter, "-I", "-S", "-B", "-c", COMPILE_CACHE, str(source), tag,
         optimization or "0", str(flags), str(mtime)],
        input=data, capture_output=True, timeout=15,
    )
    if expected.returncode or bytecode != expected.stdout:
        raise AdmissionError("managed plugin bytecode does not match reviewed source")


def verify_package(repository, source, package):
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    tree = "integrations/agent-turn"
    original = subprocess.run(["git", "--no-replace-objects", "archive", source, tree],
                              cwd=repository, env=env, capture_output=True, timeout=15)
    if original.returncode:
        raise AdmissionError("reviewed plugin source is unavailable")
    tracked = {}
    with tarfile.open(fileobj=io.BytesIO(original.stdout)) as archive:
        for entry in archive:
            if entry.isdir():
                continue
            relative = Path(entry.name).relative_to(tree)
            path = package / relative
            if not entry.isfile() or path.resolve(strict=True) != path:
                raise AdmissionError("managed plugin file does not match reviewed source")
            data = archive.extractfile(entry).read()
            with checked_file(path, private=False) as stream:
                if stream.read(len(data) + 1) != data:
                    raise AdmissionError("managed plugin file does not match reviewed source")
                tracked[relative] = (data, int(os.fstat(stream.fileno()).st_mtime))
    if not set(map(Path, PLUGIN_FILES.values())).issubset(tracked):
        raise AdmissionError("reviewed source does not contain the required plugin")
    for path in package.rglob("*"):
        relative = path.relative_to(package)
        if path.is_symlink():
            raise AdmissionError("managed plugin contains a symbolic link")
        if path.is_dir() or relative in tracked:
            continue
        if path.suffix != ".pyc":
            raise AdmissionError("managed plugin contains an unexpected file")
        verify_cache(path, package, tracked)


def exact_format(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def load(directory, ticket, *, repository=None, pool=None):
    if not exact_format(r"[a-z0-9-]+", ticket):
        raise AdmissionError("invalid admission task ID")
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise AdmissionError("admission policy directory must be private")
    data = checked_bytes(directory / (ticket + ".json"), private=True)
    record = json.loads(data)
    ready = record["ready"]
    if (set(ready) != set(READY_FIELDS) or ready["task_id"] != ticket
            or not exact_format(r"/task/(?:[A-Za-z0-9_.-]+/)+", record["path"])
            or {".", ".."}.intersection(record["path"].split("/"))
            or any(not exact_format(r"[0-9a-f]{64}", ready[key]) for key in ("owner", "claim_id", "generation"))
            or not exact_format(r"[0-9a-f]{40}", ready["artifact_head"])
            or not exact_format(r"review-ready:[0-9a-f]{64}", ready["turn_id"])
            or not exact_format(r"[0-9a-f]{40}", record["source"])
            or not exact_format(r"[0-9a-f]{64}", record["coordinator"])
            or record["coordinator"] == ready["owner"]
            or not exact_format(r"(feat|fix|docs|test|refactor|chore|repair|recover)/[a-zA-Z0-9._/+-]+", record["branch"])
            or any(type(value) is not int or value < 1 for value in (record["pr"], record["sequence"], ready["revision"]))):
        raise AdmissionError("invalid exact admission")
    proof = evidence(record, "provenance")
    if (proof["runtime_source"] != record["source"] or proof["resumed"] is not True
            or not exact_format(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", proof["session"])
            or type(proof["trusted_hooks"]) is not int or proof["trusted_hooks"] < 1
            or not matches(proof["readiness"], ready)):
        raise AdmissionError("managed runtime provenance did not match admission")
    package = runtime_evidence(proof, ready, record["path"], pool)
    if repository is not None:
        verify_package(repository, record["source"], package)
    grant = evidence(record, "enrollment")["receipt"]
    if (not matches(grant, {"recipient": ready["owner"], "tree": "task",
                            "delegable": False, "revoked_at": None})
            or grant.get("issuer") != record["coordinator"]
            or not exact_format(r"[A-Za-z0-9_.-]+", grant.get("id"))
            or not {"read", "claim"}.issubset(grant["actions"])
            or not exact_format(r"/task/(?:[A-Za-z0-9_.-]+/)*", grant["branch"])
            or not record["path"].startswith(grant["branch"])
            or grant["branch"] != record.get("enrollment_branch", record["path"])
            or (grant["expires_at"] is not None and grant["expires_at"] <= time.time())):
        raise AdmissionError("retained enrollment did not match admission")
    if grant["branch"] != record["path"]:
        policy = json.loads(checked_bytes(directory.parent / "retained-source-ancestors.json", private=True))
        if policy.get(ticket) != {"branch": grant["branch"], "grant": grant["id"], "path": record["path"]}:
            raise AdmissionError("source grant ancestor has no exact task policy")
    record["source_grant"] = grant
    record["approval_sha256"] = hashlib.sha256(data).hexdigest()
    return record


def verify_source_grant(record, signed):
    ready = record["ready"]
    grant = record["source_grant"]
    ticket = ready["task_id"]
    route = (f"/tasks/{ticket}/claim-enrollment?grant={grant['id']}"
             f"&generation={ready['generation']}&claim_id={ready['claim_id']}")
    live = signed("request", "GET", route)
    expected = {"task_id": ticket, "generation": ready["generation"], "claim_id": ready["claim_id"], "grant": grant}
    if not matches(live, expected):
        raise AdmissionError("live source grant differs from the exact approved enrollment")


def signed_turns(signed, ticket, after):
    for _ in range(64):
        page = signed("comments", ticket, "--after", str(after))
        yield from page["updates"]
        next_cursor = page.get("next_cursor")
        if next_cursor is None:
            return
        if type(next_cursor) is not int or next_cursor <= after:
            raise AdmissionError("signed admission comment cursor did not advance")
        after = next_cursor
    raise AdmissionError("signed admission comment scan exceeded its page limit")


def verify_signed(record, signed, resolve_pr, *, settled=False, require_open=True):
    ready = record["ready"]
    ticket = ready["task_id"]
    target = {"id": ticket, "path": record["path"]}
    if not matches(signed("read", ticket), dict(target, tree="task")):
        raise AdmissionError("signed task did not match admission")
    state = signed("status", ticket)
    if not matches(state, target):
        raise AdmissionError("signed status did not match task")
    if not matches(state, {"status": "claimed", "claimant": ready["owner"], "generation": ready["generation"]}):
        if not (settled and state.get("status") == "completed"):
            raise AdmissionError("signed claim did not match admission")
    rows = signed_turns(signed, ticket, record["sequence"] - 1)
    expected = {key: value for key, value in ready.items() if key not in ("artifact_head", "generation")}
    expected.update(sequence=record["sequence"], kind="turn_update", state="in_progress",
                    review_ready={key: ready[key] for key in ("artifact_head", "generation")})
    endorsement = {key: ready[key] for key in ("task_id", "owner", "claim_id")}
    endorsement.update(kind="turn_update", state=None)
    readiness_binding = (ready["generation"], str(record["sequence"]))
    markers = []
    approval = None
    owner_confirmation = None
    for row in rows:
        if matches(row, expected):
            markers.append(row)
        sequence = row.get("sequence")
        if (row.get("task_id") != ticket
                or type(sequence) is not int or sequence <= record["sequence"]):
            continue
        if row.get("kind") == "comment" and row.get("owner") == record["coordinator"]:
            decision = APPROVAL.fullmatch(row.get("comment") or "")
            if decision is not None and (approval is None or sequence > approval[0]):
                approval = (sequence, *decision.groups())
        if matches(row, endorsement) and "review_ready" not in row:
            decision = OWNER_APPROVAL.fullmatch(row.get("comment") or "")
            if decision is not None:
                digest, generation, readiness_sequence, action = decision.groups()
                if ((generation, readiness_sequence) == readiness_binding
                        and (owner_confirmation is None or sequence > owner_confirmation[0])):
                    owner_confirmation = (sequence, digest, action)
    digest = record["approval_sha256"]
    if approval is None or approval[1:] != (digest, "approved"):
        raise AdmissionError("no current signed coordinator approval for exact retained admission")
    if record["source_grant"]["branch"] != record["path"]:
        if owner_confirmation is None or owner_confirmation[1:] != (digest, "confirmed"):
            raise AdmissionError("original owner did not confirm the exact retained ancestor grant")
    if len(markers) != 1:
        raise AdmissionError("signed marker did not match admission")
    pr = resolve_pr(ready["artifact_head"], {record["branch"]})
    if pr is None or pr[:2] != (record["pr"], record["branch"]) or (require_open and not pr[2]):
        raise AdmissionError("same-repository PR did not match admission")
    current = signed("request", "GET", f"/tasks/{ticket}/review-readiness/{ready['turn_id']}")
    if not matches(current, ready):
        raise AdmissionError("signed readiness did not match admission")
    if current.get("current") is not True or current.get("disposition") is not None:
        if not (settled and (current.get("disposition") or {}).get("decision") == "accepted"):
            raise AdmissionError("signed readiness is no longer pending")
    return markers[0]


def active_record(root, route, *, repository=None):
    """Reject a changed or withdrawn coordinator request after route enrollment."""
    record = load(root / "project-routing" / "retained-admissions", route["ticket"], repository=repository, pool=root.parent)
    issuer = checked_bytes(root / "repository-proposer", private=False).decode().strip()
    if record["coordinator"] != issuer:
        raise AdmissionError("retained admission does not name the configured coordinator")
    ready = record["ready"]
    if not matches(route, {"admission": record["approval_sha256"], "path": record["path"],
                           "claim": ready["claim_id"], "generation": ready["generation"],
                           "owner": ready["owner"]}):
        raise AdmissionError("route did not match the exact admission request")
    return record


def verify_role(root, route, role, project, resolve_pr, *, repository, settled=False, require_open=True):
    record = active_record(root, route, repository=repository)
    ticket = route["ticket"]
    if record["source"] not in project.plugin_sources():
        raise AdmissionError("retained runtime source is no longer approved")
    verify_signed(record, lambda *args: project.execute(role, args, ticket=ticket),
                  resolve_pr, settled=settled, require_open=require_open)
    return record


def publication(record):
    ready = record["ready"]
    return dict(ticket=ready["task_id"], claimant=ready["owner"], generation=ready["generation"],
                head=ready["artifact_head"], native_review={key: ready[key] for key in READY_FIELDS if key != "task_id"},
                branch=record["branch"], pr=record["pr"], signed_comment_sequence=record["sequence"],
                admission=record["approval_sha256"])


def route_tickets(root):
    return (path.stem for path in sorted((root / "project-routing" / "active").glob("*.json")))


def check_publication(root, project, role, row, resolve_pr, *, repository, settled=False, require_open=True):
    route = project.task(row["ticket"])
    if route is None or "admission" not in route:
        raise AdmissionError("retained publication has no active admission")
    record = verify_role(root, route, role, project, resolve_pr,
                         repository=repository, settled=settled, require_open=require_open)
    if not matches(row, publication(record)):
        raise AdmissionError("publication differs from retained admission")
    return record
