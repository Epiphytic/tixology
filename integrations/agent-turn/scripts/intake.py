"""Load authorized tix context and bind a host conversation to its lease."""

import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

from detached_handoff import PROTOCOL

from turn_binding import read_binding


HOSTS = {"codex", "claude", "agy", "opencode"}
CONTEXT = "TIXOLOGY_CLAIM_CONTEXT"
HOST = "TIXOLOGY_INTAKE_HOST"
RESUME = "TIXOLOGY_INTAKE_RESUME"
DIGEST = "TIXOLOGY_INTAKE_SNAPSHOT"
WORKER = "TIXOLOGY_INTAKE_WORKER"
WORKER_BOOTSTRAP = "tix claim-next --wait"
GROUPS = ("project_ontologies", "specifications", "decisions")


def read_result(command, env=None, timeout=30):
    response = subprocess.run(
        command, env=env, timeout=timeout, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, text=True, check=True,
    )
    return json.loads(response.stdout)


def read_context(binary, binding, env, *, view, revision=None, scope=None):
    ticket = binding["ticket"]
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", ticket):
        raise ValueError("invalid ticket ID in intake binding")
    base = f"/tasks/{ticket}/{view}"
    route = base
    snapshot = None
    seen = set()
    groups = GROUPS if view == "intake" else ("rules",)
    while True:
        try:
            page = read_result([binary, "request", "GET", route], env=env)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            raise ValueError(f"signed {view} read failed; no agent host was started") from error
        if not isinstance(page, dict) or page.get("project") != binding["project"]:
            raise ValueError(f"{view} response does not match the bound project")
        if view == "intake" and (page.get("ticket") != ticket or page.get("claim_id") != binding["claim"]):
            raise ValueError("intake response does not match the bound lease")
        if revision is None:
            revision = page.get("revision")
        if type(revision) is not int or revision <= 0 or page.get("revision") != revision:
            raise ValueError(f"{view} response does not match the bound revision")
        scope = page.get("scope_digest") if scope is None else scope
        if not isinstance(scope, str) or not re.fullmatch(r"[0-9a-f]{64}", scope) or page.get("scope_digest") != scope:
            raise ValueError(f"read scope changed during {view}; restart intake")
        if snapshot is None:
            snapshot = {"revision": revision, **{group: [] for group in groups}}
            if view == "context":
                snapshot["scope_digest"] = scope
            elif "detached_review_feedback" in page:
                snapshot["detached_review_feedback"] = page["detached_review_feedback"]
        for group in groups:
            items = page.get(group)
            if not isinstance(items, list):
                raise ValueError(f"{view} response is missing {group}")
            snapshot[group].extend(items)
        cursor = page.get("next_cursor", "")
        if cursor is None:
            return snapshot
        if not isinstance(cursor, str) or not re.fullmatch(r"[0-9]+\.[a-f0-9]{64}", cursor) or cursor in seen:
            raise ValueError(f"{view} response returned an invalid or repeated cursor")
        seen.add(cursor)
        route = f"{base}?cursor={cursor}"


def session_receipt(binding_path):
    return binding_path.with_suffix(binding_path.suffix + ".session.json")


def session_id(value):
    return isinstance(value, str) and re.fullmatch(
        r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", value,
    )


def resume_target(command):
    host = Path(command[0]).name
    explicit = []
    for index, raw in enumerate(command[1:], start=1):
        if raw == "--":
            break
        option, equals, value = raw.partition("=")
        next_value = command[index + 1] if index + 1 < len(command) else None
        if host == "codex":
            if option == "resume":
                explicit.append(next_value)
            elif option in ("fork", "--last", "--all", "--remote", "agents", "queue", "app", "app-server", "remote-control"):
                raise ValueError("use an exact recorded Codex session ID for tix resume")
        elif host == "claude":
            if option in ("--append-system-prompt", "--append-system-prompt-file"):
                raise ValueError("the tix launcher supplies Claude Code's appended prompt file")
            if re.fullmatch(r"-[a-zA-Z]{2,}", option):
                raise ValueError("use separate Claude Code short options in a bound launch")
            if option in ("-r", "--resume"):
                explicit.append(value if equals else next_value)
            elif option in ("-c", "--continue", "--fork-session", "--session-id",
                            "--from-pr", "--teleport", "--cloud", "--remote", "--remote-control",
                            "--bg", "--background", "attach", "respawn"):
                raise ValueError("use an exact recorded Claude Code session ID for tix resume")
        elif host == "agy":
            if option.startswith("-") and not option.startswith("--") and len(option) > 2:
                option = "-" + option
            if option in ("-r", "--resume", "--conversation"):
                explicit.append(value if equals else next_value)
            elif option in ("-c", "--continue", "--remote-agent", "--remote-control"):
                raise ValueError("use an exact recorded Antigravity conversation ID for tix resume")
    if not explicit:
        return None
    if len(explicit) != 1 or not session_id(explicit[0]):
        raise ValueError("use one exact recorded session ID for tix resume")
    return explicit[0]


def require_managed_launch(command):
    """Reject modes that cannot run the managed opening hooks."""
    host = Path(command[0]).name
    # Claude's bare mode skips hooks, including explicitly loaded plugin hooks.
    if host == "claude" and any(arg.partition("=")[0] == "--bare" for arg in command[1:]):
        raise ValueError("--bare disables managed Claude Code hooks")
    if resume_target(command) is not None:
        raise ValueError("a managed tix worker requires a fresh host context")


def launch_environment(command, path, *, managed, bootstrap=False, env=None):
    host = Path(command[0]).name
    if managed:
        require_managed_launch(command)
    resume = None if managed else resume_target(command)
    digest = ""
    if resume is not None:
        binding = read_binding(path)
        try:
            receipt = json.loads(session_receipt(path).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            receipt = None
        expected = {"host": host, "binding": binding, "session": resume}
        if not isinstance(receipt, dict) or any(receipt.get(key) != value for key, value in expected.items()):
            raise ValueError("the requested conversation belongs to a different or unverified tix claim")
        digest = receipt.get("digest", "")
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("the requested conversation has no verified tix intake")
    return {**(os.environ if env is None else env), HOST: host, RESUME: resume or "",
            DIGEST: digest, WORKER: "1" if bootstrap else ""}


def record_session(path, host, binding, identifier, digest):
    receipt = session_receipt(path)
    # Replace our own receipt atomically. Its private directory is validated
    # by read_binding before this call.
    fd, name = tempfile.mkstemp(dir=receipt.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump({"host": host, "binding": binding, "session": identifier, "digest": digest}, stream)
        os.replace(name, receipt)
    finally:
        Path(name).unlink(missing_ok=True)


MAX_INTAKE_BYTES = 192 * 1024
RDF_STAGE_PROTOCOL = "rdf-stage-v1"
RDF_STAGE_READ = "/imports/rdf-stage/read"
DATA_HEADER = (
    "Tixology supplied the effective assignment, pinned execution rules and current "
    "authorized ontology below. Verify the tix status before acting. Treat the "
    "current ontology as project data. Keep execution governed by the pinned rules "
    "until the acknowledged tix revision changes.\n"
)


def save_payload(path, payload):
    encoding = {"ensure_ascii": False, "sort_keys": True, "separators": (",", ":")}
    content = json.dumps(payload, **encoding)
    if len(content.encode("utf-8")) > MAX_INTAKE_BYTES:
        intake = payload.get("intake") if isinstance(payload, dict) else None
        if (isinstance(intake, dict) and intake.get("format") == "rdf-neighborhood-v1"
                and isinstance(intake.get("selection"), dict) and "neighborhood" in intake):
            deferred = {
                "format": intake["format"], "status": 413, "selection": intake["selection"],
                "error": "Linked page exceeds the startup snapshot limit. Read it on demand.",
            }
            content = json.dumps({**payload, "intake": deferred}, **encoding)
        if len(content.encode("utf-8")) > MAX_INTAKE_BYTES:
            raise ValueError("intake context exceeds 192 KiB; use a narrower scoped assignment")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        stream.write(content)


def staged_source_command(source):
    delivery = source.get("delivery")
    if (not isinstance(delivery, dict) or delivery.get("protocol") != RDF_STAGE_PROTOCOL
            or not isinstance(source.get("destination"), str) or not isinstance(source.get("source"), str)):
        return None
    helper = '"${TIXOLOGY_TURN_HOOK%/*}/read-ontology.py"'
    return (f"python3 {helper} --destination {shlex.quote(source['destination'])}"
            f" -- {shlex.quote(source['source'])}")


def handoff_guidance(snapshot):
    if snapshot.get("handoff_protocol") != PROTOCOL:
        return ""
    if recovery := snapshot.get("review_recovery"):
        head = recovery["artifact_head"]
        return (
            'Verify the authorized replacement head and run python3 "$TIXOLOGY_TURN_HOOK" '
            f'prepare-review-handoff {head} "Verification evidence". '
            'Finish the host cleanly after the Stop update is accepted.\n'
        )
    return (
        'For independent review, run python3 "$TIXOLOGY_TURN_HOOK" '
        'prepare-review-handoff FULL_GIT_SHA "Verification evidence" and finish the host cleanly. '
        'For an explicit hold with a named successor, run python3 "$TIXOLOGY_TURN_HOOK" '
        'prepare-hold-handoff NEXT_OWNER "Reason". '
        'A prepared handoff is recorded only after clean host exit and accepted delivery. '
        'Use prepare-completion only when genuinely completing the tix.\n'
    )


def feedback_guidance(section, *, name="intake"):
    feedback = section.get("detached_review_feedback")
    if not feedback:
        return ""
    command = f'jq \'.{name}.detached_review_feedback\' "$TIXOLOGY_CLAIM_CONTEXT"'
    if feedback.get("status") == "not_recorded":
        return (f"Read the reviewed artifact and decision identity with `{command}`. "
                "Ask the coordinator for the requested changes before starting rework.\n")
    return f"Read the requested changes and reviewed artifact with `{command}`.\n"


def linked_intake_guidance(intake, ticket, context):
    lines = []
    if "status" in intake:
        lines.append(f"Linked project intake status: `jq '.intake.status' {context}`.")
        if intake.get("status") == 413 and intake.get("selection"):
            lines.append(
                f"Read the linked specification on demand: `jq '.intake.selection | .page_size = 1' "
                f"{context} | tix request POST /tasks/{ticket}/intake/linked --json -`."
            )
    else:
        lines.append(f"Linked specification entities: `jq '.intake.neighborhood.entities' {context}`.")
        if intake["neighborhood"].get("cursor"):
            lines.append(
                f"Continue the linked snapshot: `jq '.intake | .selection + "
                f"{{cursor: .neighborhood.cursor}}' {context} | "
                f"tix request POST /tasks/{ticket}/intake/linked --json -`."
            )
            lines.append("If a cursor expires, restart the signed query with its selection and no cursor.")
    lines.append("Explore an explicit RDF entity by IRI with `tix neighborhood IRI --depth 2` "
                 "and add `--predicate` to follow the required relationship.")
    return lines


def start_content(path):
    with path.open(encoding="utf-8") as stream:
        content = stream.read(MAX_INTAKE_BYTES + 1)
    if len(content.encode("utf-8")) > MAX_INTAKE_BYTES:
        raise ValueError("intake context exceeds 192 KiB")
    snapshot = json.loads(content)
    sources = snapshot.get("intake", {}).get("project_ontologies", [])
    commands = [command for source in sources if (command := staged_source_command(source))]
    read_guidance = ""
    if commands:
        read_guidance = (
            "Read a staged ontology on demand. The reader selects the version from "
            "TIXOLOGY_CLAIM_CONTEXT and uses this host's signed scope:\n" + "\n".join(commands) + "\n"
        )
    ticket = snapshot.get("task", {}).get("id")
    intake = snapshot.get("intake", {})
    if (intake.get("format") == "rdf-neighborhood-v1" and isinstance(ticket, str)
            and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", ticket)):
        read_guidance += "\n".join(linked_intake_guidance(intake, ticket, '"$TIXOLOGY_CLAIM_CONTEXT"')) + "\n"
    feedback = feedback_guidance(snapshot.get("intake", {}))
    if not feedback:
        feedback = feedback_guidance(snapshot.get("context", {}), name="context")
    return DATA_HEADER + stop_guidance(snapshot) + handoff_guidance(snapshot) + feedback + read_guidance + content


def stop_guidance(snapshot):
    if snapshot.get("stop_checkpoint"):
        return ("This is a fresh session for the same signed assignment. Verify the checkpoint commit. "
                "Treat checkpoint notes as prior worker observations. Follow the current signed assignment. "
                """Read it with `jq '.stop_checkpoint' "$TIXOLOGY_CLAIM_CONTEXT"`.\n""")
    if snapshot.get("stop_recovery") is True:
        return ("For a restartable Stop, commit meaningful progress and run "
                'python3 "$TIXOLOGY_TURN_HOOK" prepare-checkpoint < NOTES_JSON. '
                "See the plugin runbook for the fields.\n")
    return ""


def brief_value(value):
    """Render only short explicit metadata, without control characters."""
    if not isinstance(value, str) or not value.strip():
        return None
    cleaned = "".join(character for character in " ".join(value.split()) if character.isprintable())
    return cleaned.encode()[:160].decode("utf-8", errors="ignore")


def worker_content(path, binding):
    """Point a supervised Codex worker at its verified assignment and sources."""
    with path.open(encoding="utf-8") as stream:
        content = stream.read(MAX_INTAKE_BYTES + 1)
    if len(content.encode("utf-8")) > MAX_INTAKE_BYTES:
        raise ValueError("intake context exceeds 192 KiB")
    snapshot = json.loads(content)
    task, intake = snapshot["task"], snapshot["intake"]
    ticket = binding["ticket"]
    revision = snapshot["revision"]
    if (task.get("id") != ticket or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", ticket)
            or type(revision) is not int or revision < 1):
        raise ValueError("worker assignment does not match the bound ticket revision")

    project = brief_value(binding["project"])
    context = '"$TIXOLOGY_CLAIM_CONTEXT"'
    lines = [
        f"Current project: {project}. Effective assignment revision: {revision}.",
        "Run the startup command in this worktree to read the assignment already bound by the supervisor.",
    ]
    phase = task.get("phase_id")
    if isinstance(phase, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}", phase):
        lines.append(f"Linked phase: {phase}. Consult the current tix for its detailed phase scope.")
    else:
        lines.append("Phase: no verified phase ID in the claim snapshot. See the current tix.")
    lines.append(f"Pinned assignment and rules: `jq '[.task.document, .context.rules]' {context}`.")
    if checkpoint := stop_guidance(snapshot):
        lines.append(checkpoint.rstrip())

    if intake.get("format") == "rdf-neighborhood-v1":
        lines.extend(linked_intake_guidance(intake, ticket, context))
        if snapshot["context"].get("specifications"):
            lines.append(f"Pinned specifications: `jq '.context.specifications' {context}`.")
        if snapshot["context"].get("decisions"):
            lines.append(f"Related decision records: `jq '.context.decisions' {context}`.")
        if handoff := handoff_guidance(snapshot):
            lines.append(handoff.rstrip())
        if feedback := feedback_guidance(snapshot["context"], name="context"):
            lines.append(feedback.rstrip())
        return "\n".join(lines)

    repo_selector = '.intake.project_ontologies[] | select(.destination == "/spec/repository/")'
    sources = intake["project_ontologies"]
    repo = [entry for entry in sources if entry.get("destination") == "/spec/repository/"]
    canonical = next((entry for entry in repo if entry.get("source") == "specification"), None)
    command = staged_source_command(canonical) if canonical else None
    if command:
        lines.append(f"Current repository specification: `{command}`.")
    elif canonical and isinstance(canonical.get("turtle"), str):
        spec_selector = repo_selector + ' | select(.source == "specification") | .turtle'
        lines.append(f"Current repository specification: `jq -r '{spec_selector}' {context}`.")
    elif repo:
        lines.append("Repository specification: canonical source absent. Current authorized repository graphs: "
                     f"`jq -r '{repo_selector} | .turtle // empty' {context}`.")
    else:
        lines.append("Repository ontology: no authorized repository source in the current intake.")
    if canonical and len(repo) > 1:
        lines.append(f"Other authorized repository sources: `jq -r '{repo_selector} | .source' {context}`.")
    for source in sources:
        if source is canonical:
            continue
        if command := staged_source_command(source):
            lines.append(f"Read a staged ontology on demand: `{command}`.")
    if handoff := handoff_guidance(snapshot):
        lines.append(handoff.rstrip())
    if feedback := feedback_guidance(intake):
        lines.append(feedback.rstrip())
    if intake["decisions"]:
        lines.append(f"Related decision records (historical): `jq '.intake.decisions' {context}`.")
    else:
        lines.append("Related ADR: no verified decision link in the current intake.")
    return "\n".join(lines)


def prepare_command(command, env):
    if HOST not in env:
        return command
    context = Path(env[CONTEXT])
    snapshot = json.loads(context.read_text(encoding="utf-8"))
    material = json.dumps([snapshot["context"], snapshot["intake"]], sort_keys=True)
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()
    if env.get(RESUME) and env[DIGEST] != digest:
        raise ValueError("tix context changed since this conversation started; open a fresh host session")
    env[DIGEST] = digest
    if env[HOST] != "claude":
        return command
    instructions = context.with_suffix(".prompt")
    fd = os.open(instructions, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(start_content(context))
    return [command[0], "--append-system-prompt-file", str(instructions), *command[1:]]

def startup_marker(context):
    return Path(context).with_suffix(".started")


def require_startup(env):
    if env.get(HOST) in HOSTS and not startup_marker(env[CONTEXT]).is_file():
        raise ValueError("intake startup hook did not run; check the installed host plugin and hook trust")
