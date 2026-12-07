"""Wait for tickets and give each verified successor a fresh host process."""

import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

from intake import CONTEXT, HOST, RESUME, DIGEST, read_context, read_result, save_payload, session_receipt, startup_marker
from lease_heartbeat import exit_receipt
from turn_binding import read_binding


def serve(binary, directory, max_tickets, preflight, launch):
    if not directory.is_absolute():
        raise ValueError("worker state directory must be absolute")
    metadata = directory.stat()
    if metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
        raise ValueError("worker state directory must be private and user-owned")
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
                CONTEXT, HOST, RESUME, DIGEST, "TIXOLOGY_TURN_HOOK", "TIXOLOGY_TRACE_REVISION"):
        os.environ.pop(key, None)
    while max_tickets is None or launched < max_tickets:
        preflight()
        state = Path(tempfile.mkdtemp(prefix="claim-", dir=directory))
        binding = state / "binding.json"
        context = state / "context.json"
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
            save_payload(context, {
                "task": claim["task"], "revision": revision, "resumed": claim.get("resumed"),
                "context": pinned, "intake": intake,
            })
            if type(revision) is int and revision > 0:
                turn_env["TIXOLOGY_TRACE_REVISION"] = str(revision)
            if launch(turn_env, bound) != 0:
                raise ValueError("agent host failed")
            if read_binding(binding, activity=True) != bound:
                raise ValueError("the worker binding changed before handoff")
            updates = read_result([sys.executable, hook, "status"], env=turn_env)
            if (not updates or updates[-1]["state"] != "completed"
                    or any(update["delivery"] != "accepted" for update in updates)):
                raise ValueError("the host did not finish with acknowledged completion")
            if read_result([binary, "status", ticket])["status"] != "completed":
                raise ValueError("the service did not confirm completion")
        except BaseException:
            if binding.exists():
                print(f"Worker stopped. Retained binding {binding}. Review the exit receipt and signed tix status before resuming with the same signer.", file=sys.stderr)
            elif not any(state.iterdir()):
                state.rmdir()
            raise
        for file in (context, context.with_suffix(".prompt"), startup_marker(context), session_receipt(binding), binding.with_suffix(".json.sqlite3"), binding.with_suffix(".json.trace.sqlite3"),
                     binding.with_suffix(".json.lock"), exit_receipt(binding), binding):
            file.unlink(missing_ok=True)
        if not any(state.iterdir()):
            state.rmdir()
        launched += 1
    return 0
