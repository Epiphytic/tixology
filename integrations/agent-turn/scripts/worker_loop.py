"""Wait for tickets and give each verified successor a fresh host process."""

import fcntl
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

from detached_handoff import ENABLED, PROTOCOL, StaleHandoff, arm, load as load_handoff, settle, supported
from intake import CONTEXT, HOST, RESUME, DIGEST, read_context, read_result, save_payload, session_receipt, startup_marker
from lease_heartbeat import exit_receipt
from turn_binding import read_binding, remove_status_hint


def serve(binary, directory, max_tickets, preflight, launch):
    if not directory.is_absolute():
        raise ValueError("worker state directory must be absolute")
    metadata = directory.stat()
    if metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
        raise ValueError("worker state directory must be private and user-owned")
    fd = os.open(directory, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return run_worker(binary, directory, max_tickets, preflight, launch)
    finally:
        os.close(fd)


def clean(binding):
    state = binding.parent
    context = state / "context.json"
    remove_status_hint(binding.with_suffix(".json.status-hint"))
    for file in (context, context.with_suffix(".prompt"), startup_marker(context), session_receipt(binding),
                 binding.with_suffix(".json.sqlite3"), binding.with_suffix(".json.trace.sqlite3"),
                 binding.with_suffix(".json.lock"), exit_receipt(binding),
                 binding):
        file.unlink(missing_ok=True)
    if not any(state.iterdir()):
        state.rmdir()



def settle_bound(binary, binding, bound, handoff, env):
    try:
        settle(binary, bound, handoff, env)
    except StaleHandoff as error:
        retained = binding.parent
        archive = retained.with_name(retained.name.replace("claim-", "stale-", 1))
        if archive.exists():
            raise ValueError("stale handoff archive already exists") from error
        retained.rename(archive)
        raise StaleHandoff(f"{error}; quarantined original evidence in {archive}") from error


def confirm_completion(binary, binding, revision, updates, env):
    """Confirm completion and report whether any informational updates need retaining."""
    ticket = binding["ticket"]
    unaccepted = any(update["delivery"] != "accepted" for update in updates)
    terminal_hook = updates and updates[-1]["state"] == "completed" and not unaccepted
    if not terminal_hook:
        if (any(update["state"] is not None for update in updates)
                or not binding.get("generation") or not binding.get("signer")
                or type(revision) is not int or revision < 1):
            raise ValueError("the host did not finish with acknowledged completion")
        work = read_result([binary, "request", "GET", f"/tasks/{ticket}/revision/effective"], env=env)
        completion = work.get("completion")
        effective = work.get("revision")
        if (type(effective) is not int or effective < revision or not isinstance(completion, dict)
                or completion.get("generation") != binding["generation"]
                or completion.get("owner") != binding["signer"]):
            raise ValueError("the host did not finish with acknowledged completion")
    if read_result([binary, "status", ticket], env=env)["status"] != "completed":
        raise ValueError("the service did not confirm completion")
    return unaccepted


def run_worker(binary, directory, max_tickets, preflight, launch):
    os.umask(0o077)
    subprocess.run(
        [binary, "credentials", "attach", "--pid", str(os.getpid())],
        check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
    )

    def terminate(signum, _frame):
        raise SystemExit(128 + signum)

    for signum in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM):
        signal.signal(signum, terminate)

    hook = Path(__file__).with_name("turn-update.py")
    launched = 0
    for key in ("TIXOLOGY_TURN_STATE", "TIXOLOGY_TURN_COMMENT", "TIXOLOGY_TURN_BINDING",
                CONTEXT, HOST, RESUME, DIGEST, "TIXOLOGY_TURN_HOOK", "TIXOLOGY_TRACE_REVISION", ENABLED):
        os.environ.pop(key, None)
    for retained in sorted(directory.glob("claim-*/binding.json")):
        handoff = load_handoff(retained, armed=True)
        if handoff:
            bound = read_binding(retained, activity=True)
            settle_bound(binary, retained, bound, handoff,
                         {**os.environ, "TIXOLOGY_TURN_BINDING": str(retained)})
            clean(retained)
    while max_tickets is None or launched < max_tickets:
        preflight()
        state = Path(tempfile.mkdtemp(prefix="claim-", dir=directory))
        binding = state / "binding.json"
        context = state / "context.json"
        preserve_updates = False
        try:
            claim = read_result(
                [binary, "claim-next", "--wait", "--lease-seconds", "900", "--turn-binding", binding],
                timeout=None,
            )
            if claim is None:
                raise ValueError("claim-next --wait returned without claiming a ticket")
            bound = read_binding(binding, activity=True)
            ticket = bound["ticket"]
            if claim["task"]["id"] != ticket or claim["claim_id"] != bound["claim"]:
                raise ValueError("claimed task does not match its turn binding")
            turn_env = {**os.environ, "TIXOLOGY_TURN_BINDING": str(binding),
                        CONTEXT: str(context), "TIXOLOGY_TURN_HOOK": str(hook)}
            revision = claim.get("revision")
            pinned = read_context(binary, bound, turn_env, view="context", revision=revision)
            intake = read_context(binary, bound, turn_env, view="intake", revision=revision, scope=pinned.pop("scope_digest"))
            context_bundle = {
                "task": claim["task"], "revision": revision, "resumed": claim.get("resumed"),
                "context": pinned, "intake": intake,
            }
            if bound.get("generation") and supported(binary, bound, turn_env):
                turn_env[ENABLED] = "1"
                context_bundle["handoff_protocol"] = PROTOCOL
            save_payload(context, context_bundle)
            if type(revision) is int and revision > 0:
                turn_env["TIXOLOGY_TRACE_REVISION"] = str(revision)
            if launch(turn_env, bound) != 0:
                raise ValueError("agent host failed")
            if read_binding(binding, activity=True) != bound:
                raise ValueError("the worker binding changed before handoff")
            updates = read_result([sys.executable, hook, "status"], env=turn_env)
            handoff = load_handoff(binding)
            if handoff:
                if (not updates or any(update["delivery"] != "accepted" or update["state"] is not None
                                       for update in updates)):
                    raise ValueError("detached handoff requires acknowledged informational Stop delivery")
                if handoff["revision"] != revision:
                    raise ValueError("detached handoff revision changed")
                earlier = []
                for retained in directory.glob("claim-*/binding.json"):
                    if retained == binding:
                        continue
                    previous = read_binding(retained, activity=True)
                    if previous["claim"] != bound["claim"]:
                        continue
                    if previous != bound:
                        raise ValueError("retained binding changed for the current claim")
                    older_env = {**turn_env, "TIXOLOGY_TURN_BINDING": str(retained)}
                    older = read_result([sys.executable, hook, "status"], env=older_env)
                    if any(row["delivery"] != "accepted" or row["state"] is not None for row in older):
                        raise ValueError("detached handoff requires acknowledged prior turn delivery")
                    name = retained.parent.name.replace("claim-", "acknowledged-", 1)
                    archive = retained.parent.with_name(name)
                    if archive.exists():
                        raise ValueError("acknowledged claim archive already exists")
                    earlier.append((retained.parent, archive))
                arm(binding, handoff)
                settle_bound(binary, binding, bound, handoff, turn_env)
                for retained, archive in earlier:
                    retained.rename(archive)
            else:
                preserve_updates = confirm_completion(binary, bound, revision, updates, turn_env)
                if preserve_updates:
                    archive = state.with_name(state.name.replace("claim-", "completed-", 1))
                    if archive.exists():
                        raise ValueError("completed claim archive already exists")
                    state.rename(archive)
                    print(f"Completion confirmed. Retained undelivered turn updates in {archive}.", file=sys.stderr)
        except BaseException:
            if binding.exists():
                print(f"Worker stopped. Retained binding {binding}. Review the exit receipt and signed tix status before resuming with the same signer.", file=sys.stderr)
            elif state.is_dir() and not any(state.iterdir()):
                state.rmdir()
            raise
        if not preserve_updates:
            clean(binding)
        launched += 1
    return 0
