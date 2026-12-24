"""Authorize registered host hooks for one supervised launch and lease."""

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
import uuid

from intake import CONTEXT, DIGEST, HOST, RESUME, execution_content, require_startup, session_id, session_receipt
from tix_command import identity_selection, recovery_deadline, recovery_options, tix_binary
from turn_binding import read_binding


ACTIVATION = "TIXOLOGY_HOOK_ACTIVATION"
SESSION_CAPABILITY = "TIXOLOGY_MEMORY_SESSION"
ATTEMPT = "TIXOLOGY_AUTHORIZED_ATTEMPT"
FLAG = "--assigned-hook"
HEX = re.compile(r"[0-9a-f]{64}")
ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
LIMIT = 16 * 1024
SIGNER_SELECTORS = ("TIXOLOGY_PROFILE", "TIXOLOGY_IDENTITY_FILE",
                    "TIXOLOGY_TURN_WORKSPACE", "TIXOLOGY_TURN_WORKSPACE_PIN")


def private_json(path, *, limit=LIMIT):
    if not path.is_absolute():
        raise ValueError("assignment receipt path is not absolute")
    parent = path.parent.stat()
    if parent.st_uid != os.getuid() or parent.st_mode & 0o077:
        raise ValueError("assignment receipt path is not private")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("assignment receipt is not private")
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("assignment receipt is too large")
    result = json.loads(raw)
    if not isinstance(result, dict):
        raise ValueError("invalid assignment receipt")
    return result


def require_generation(binding):
    if not all(HEX.fullmatch(binding.get(field, "")) for field in ("claim", "signer", "generation")):
        raise ValueError("managed hook activation requires a generation-bound claim. Upgrade the CLI and start a new launch")


def logical_session_selector(env):
    supplied = env.get(SESSION_CAPABILITY, "")
    if HEX.fullmatch(supplied):
        return sha256(bytes.fromhex(supplied)).hexdigest()
    return None


def prepare(env, binding):
    """Pin the already verified intake before the host can execute."""
    require_generation(binding)
    context = Path(env[CONTEXT])
    raw = context.read_bytes()
    snapshot = json.loads(raw)
    revision = snapshot["revision"]
    if snapshot["task"].get("id") != binding["ticket"] or type(revision) is not int or revision < 1:
        raise ValueError("assignment differs from verified intake")
    role = workflow_authority(snapshot)
    path = Path(env["TIXOLOGY_TURN_BINDING"])
    attempt = uuid.uuid4().hex
    receipt = {
        "attempt": attempt, "binding": binding, "binding_path": str(path),
        "context": str(context), "context_sha256": sha256(raw).hexdigest(),
        "revision": revision, "workflow": role,
        "host": env[HOST], "intake_snapshot": env[DIGEST], "resume": env.get(RESUME) or "",
        "workspace": str(Path.cwd().resolve()), "binary": tix_binary(env),
        "signer_selectors": {key: env.get(key) for key in SIGNER_SELECTORS},
        "selection": identity_selection(binding["project"], env=env),
    }
    if "execution_brief" in snapshot:
        execution_content(snapshot, binding)
        if role is None:
            receipt["brief_startup"] = True
        policy = snapshot["execution_brief"]["payload"]["policy"]
        if policy.get("path_check") == "path-policy-v1":
            if env[HOST] not in {"claude", "codex", "agy"}:
                raise ValueError("this assigned host cannot enforce signed path policy; use Codex, Claude Code, or Antigravity")
            receipt["path_policy"] = True
    if env[HOST] in {"codex", "claude"} and (selector := logical_session_selector(env)):
        receipt["notification_selector"] = selector
    return path.with_name(f"activation-{attempt}.json"), receipt


def workflow_authority(snapshot):
    authority = snapshot.get("assignment")
    if authority is None:
        return None
    if not isinstance(authority, dict):
        raise ValueError("invalid workflow role authority")
    role, digest = authority.get("role"), authority.get("workflow_digest")
    generation, event = authority.get("lease_generation"), authority.get("lease_event_id")
    if (not isinstance(role, str) or not role or not isinstance(digest, str) or not HEX.fullmatch(digest)
            or type(generation) is not int or generation < 1
            or not isinstance(event, str) or not HEX.fullmatch(event)):
        raise ValueError("invalid workflow role authority")
    return {"role": role, "workflow_digest": digest, "lease_generation": generation, "lease_event_id": event}


def verify_workflow(current, expected, revision):
    if (not isinstance(current, dict) or current.get("work_revision") != revision
            or current.get("workflow", {}).get("digest") != expected["workflow_digest"]
            or not any(all(step.get(key) == expected[key] for key in ("role", "lease_generation", "lease_event_id"))
                       and step.get("route") and step.get("unavailable") is None
                       and step.get("lease_expires_at", 0) > time.time_ns() // 1000
                       for step in current.get("steps", ()))):
        raise ValueError("signed workflow role no longer matches assignment")


def publish(path, receipt, pid, process_start):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        json.dump({**receipt, "pid": pid, "process_start": process_start}, stream)


def under_host(pid, identity):
    """Check ancestry and process birth without reading command lines."""
    env = {"PATH": os.defpath, "LC_ALL": "C", "TZ": "UTC"}
    ps = "/bin/ps" if Path("/bin/ps").exists() else "/usr/bin/ps"
    result = subprocess.run(
        [ps, "-axo", "pid=,ppid=,uid=,stat=,lstart="], env=env,
        stdin=subprocess.DEVNULL, capture_output=True, text=True, check=True, timeout=2,
    )
    processes = {}
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) == 9 and all(field.isdigit() for field in fields[:3]):
            key, parent, uid = map(int, fields[:3])
            if not fields[3].startswith("Z"):
                processes[key] = parent, uid, " ".join([fields[2], *fields[4:]])
    child = os.getppid()
    while child in processes and child > 1:
        parent, uid, birth = processes[child]
        if uid != os.getuid():
            return False
        if child == pid:
            return birth == identity
        if parent == child:
            return False
        child = parent
    return False


def event_workspace(event, env):
    if env.get(HOST) != "agy" or not isinstance(event, dict) or "cwd" not in event:
        return None
    cwd = event.get("cwd")
    if not isinstance(cwd, str) or not Path(cwd).is_absolute():
        raise ValueError("Antigravity hook event requires an absolute cwd")
    return Path(cwd)


def load(env, *, current_host=False, workspace=None):
    path = env.get(ACTIVATION)
    if not path:
        return None
    activation = private_json(Path(path))
    selected = {
        "binding_path": env.get("TIXOLOGY_TURN_BINDING"), "context": env.get(CONTEXT),
        "host": env.get(HOST), "intake_snapshot": env.get(DIGEST),
        "resume": env.get(RESUME) or "", "workspace": str((workspace or Path.cwd()).resolve()),
        "binary": tix_binary(env), "signer_selectors": {key: env.get(key) for key in SIGNER_SELECTORS},
    }
    if any(activation.get(key) != value for key, value in selected.items()):
        raise ValueError("assignment selectors or workspace changed")
    if current_host:
        from process_identity import process_start
        if (activation.get("pid") != os.getpid() or not activation.get("process_start")
                or process_start(os.getpid()) != activation["process_start"]):
            raise ValueError("assignment does not belong to this host process")
    elif not under_host(activation.get("pid"), activation.get("process_start")):
        raise ValueError("assignment does not belong to this host process")
    return activation


def session_pin(path):
    return path.with_suffix(".session.json")


def pin_session(path, session):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as temporary:
        source = Path(temporary.name)
        try:
            json.dump({"session": session}, temporary)
            temporary.flush()
            try:
                os.link(source, path)
                return True
            except FileExistsError:
                if private_json(path).get("session") != session:
                    raise ValueError("hook session differs from the authorized assignment")
        finally:
            source.unlink(missing_ok=True)
    return False


def validate_local(activation, event, env, *, allow_open=False, policy_reset=False, allow_subagent=False):
    host = activation["host"]
    event_key = "hookEventName" if host == "agy" else "hook_event_name"
    session = event.get("conversationId" if host == "agy" else "session_id")
    if not session_id(session):
        raise ValueError("invalid assignment session")
    if host == "agy" and "rootConversationId" in event:
        root = event.get("rootConversationId")
        if not session_id(root):
            raise ValueError("invalid assignment session")
        if root != session:
            if not allow_subagent or event.get(event_key) == "SessionStart":
                raise ValueError("hook session differs from the authorized assignment")
            session = root
    cwd = event.get("cwd")
    if cwd is not None and (not isinstance(cwd, str) or not Path(cwd).is_absolute()
                            or str(Path(cwd).resolve()) != activation["workspace"]):
        raise ValueError("hook event differs from the assigned workspace")
    path = Path(activation["binding_path"])
    binding = read_binding(path, activity=True)
    if binding != activation["binding"] or not ID.fullmatch(binding["ticket"]):
        raise ValueError("assignment binding or generation changed")
    raw = Path(activation["context"]).read_bytes()
    if sha256(raw).hexdigest() != activation["context_sha256"]:
        raise ValueError("assignment intake changed")
    snapshot = json.loads(raw)
    if snapshot.get("revision") != activation["revision"] or workflow_authority(snapshot) != activation["workflow"]:
        raise ValueError("assignment revision or role changed")
    opening = allow_open and event.get(event_key) == "SessionStart"
    new = opening and (host == "agy" or event.get("source") == "startup") and not activation["resume"]
    resumed = opening and activation["resume"] == session and (
        host == "agy" or event.get("source") == "resume"
    )
    if opening and not (new or resumed):
        raise ValueError("unsupported assigned session reset. Start a new assigned launch")
    pin = session_pin(Path(env[ACTIVATION]))
    try:
        pinned = private_json(pin).get("session")
    except FileNotFoundError:
        if not (new or resumed):
            raise ValueError("assignment startup has not established a session") from None
    else:
        if pinned != session and not policy_reset:
            raise ValueError("hook session differs from the authorized assignment")
    if resumed:
        previous = private_json(session_receipt(path))
        if (previous.get("host") != host or previous.get("session") != session
                or previous.get("digest") != activation["intake_snapshot"]
                or previous.get("binding") != {key: binding[key] for key in ("project", "ticket", "claim")}):
            raise ValueError("resume receipt differs from this assignment")
    return session, opening


class StaleAssignment(ValueError):
    """A signed read or the local binding identifies a different assignment."""


def delivery_proof(activation):
    return {key: activation[key] for key in ("attempt", "binding", "revision", "workflow")}


def signed_read(proof, env, deadline, *args, body=None):
    binding = proof["binding"]
    source = {"stdin": subprocess.DEVNULL} if body is None else {"input": json.dumps(body).encode()}
    response = subprocess.run(
        [tix_binary(env), "--origin", binding["origin"], "--project", binding["project"], *args],
        check=True, capture_output=True, **source, **recovery_options(deadline, env=env),
    )
    return json.loads(response.stdout)


def verify_current(proof, path, env, deadline, *, brief_startup=False):
    binding = proof["binding"]
    expected = {"id": binding["ticket"], "status": "claimed", "claimant": binding["signer"],
                "generation": binding["generation"]}
    def verify_generation():
        status = signed_read(proof, env, deadline, "status", binding["ticket"])
        if not isinstance(status, dict) or not isinstance(status.get("status"), str):
            raise ValueError("invalid signed assignment status")
        if any(status.get(key) != value for key, value in expected.items()):
            raise StaleAssignment("assignment generation is no longer current")

    verify_generation()
    if not brief_startup:
        context = signed_read(proof, env, deadline, "request", "GET", f"/tasks/{binding['ticket']}/context/linked")
        if (not isinstance(context, dict) or context.get("project") != binding["project"]
                or context.get("revision") != proof["revision"]
                or "pending_revision" not in context or context["pending_revision"] is not None):
            raise StaleAssignment("signed work revision no longer matches assignment")
        if proof["workflow"]:
            try:
                verify_workflow(signed_read(proof, env, deadline, "workflow", "status", binding["ticket"]),
                                proof["workflow"], proof["revision"])
            except ValueError as error:
                raise StaleAssignment(str(error)) from error
        verify_generation()
    if read_binding(path, activity=True) != binding:
        raise StaleAssignment("assignment generation is no longer current")


def correlate(activation, env):
    from trace_context import PREFIX
    env[ATTEMPT] = activation["attempt"]
    env[PREFIX + "RUN_ID"] = activation["attempt"]


def authorize(activation, event, env, *, deadline=None, brief_startup=False, brief_prompt=False):
    session, opening = validate_local(activation, event, env, allow_open=True)
    proof = delivery_proof(activation)
    verified_brief = activation.get("brief_startup") is True
    if brief_prompt and verified_brief:
        require_startup(env)
    else:
        verify_current(proof, Path(activation["binding_path"]), env,
                       min(deadline, recovery_deadline(3000)) if deadline is not None else recovery_deadline(3000),
                       brief_startup=verified_brief and opening and brief_startup)
    correlate(activation, env)
    if opening and pin_session(session_pin(Path(env[ACTIVATION])), session):
        print(json.dumps({"event": "assignment_authorized", "attempt": activation["attempt"]}),
              file=sys.stderr, flush=True)
        from trace_context import event_environment, record
        trace_env = event_environment(event, needs_turn=False)
        if trace_env:
            kind = "resume" if activation["resume"] else "launch"
            record(kind, trace_env, coverage="partial")
    return activation["binding"]
