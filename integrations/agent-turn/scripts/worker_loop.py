"""Wait for tickets and give each verified successor a fresh host process."""

import fcntl
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time

import assignment
import pool_rollout
import stop_supervisor
from opencode_adapter import EXIT_UNCONFIRMED

from codex_preflight import require_bound_claim_read
from codex_release_launch import PendingHookReview
from detached_handoff import (
    ENABLED, PROTOCOL, RECOVERY_ATTEMPT, StaleHandoff, arm, arm_replacement, begin_replacement,
    load as load_handoff, prove_replacement, settle, supported,
)
from execution_brief import FORMAT
from intake import (CONTEXT, HOST, RESUME, DIGEST, claim_protocols, claimed_brief, current_brief, read_context,
                    read_result, save_payload, session_receipt, startup_marker)
from lease_heartbeat import exit_receipt, lock_host, require_idle_host
from path_policy_hook import check_bound_handoff, receipt_path as path_policy_receipt
from tix_command import workspace_directory
from turn_binding import read_binding, remove_status_hint


def serve(binary, directory, max_tickets, preflight, launch, recovery=None, resume_stop=False, reconcile=False,
          protocols=None, *, admission_preflight=None):
    if not directory.is_absolute():
        raise ValueError("worker state directory must be absolute")
    metadata = directory.stat()
    if metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
        raise ValueError("worker state directory must be private and user-owned")
    fd = os.open(directory, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return run_worker(binary, directory, max_tickets, preflight, launch, recovery, resume_stop, reconcile,
                          protocols, admission_preflight=admission_preflight)
    finally:
        os.close(fd)


def clean(binding):
    state = binding.parent
    context = state / "context.json"
    with lock_host(binding) as host_lock:
        require_idle_host(binding)
        remove_status_hint(binding.with_suffix(".json.status-hint"))
        for receipt in state.glob("activation-*.json"):
            if re.fullmatch(r"activation-[0-9a-f]{32}(?:\.session)?\.json", receipt.name):
                remove_status_hint(receipt)
        resumed = state / "resumed-context.json"
        policy_receipt = path_policy_receipt(binding)
        for file in (context, context.with_suffix(".prompt"), startup_marker(context),
                     resumed, resumed.with_suffix(".prompt"), startup_marker(resumed), session_receipt(binding),
                     binding.with_suffix(".json.sqlite3"), binding.with_suffix(".json.trace.sqlite3"),
                     binding.with_suffix(".json.lock"), exit_receipt(binding),
                     policy_receipt, policy_receipt.with_suffix(".lock"),
                     state / stop_supervisor.POLICY, state / stop_supervisor.NOTES, binding):
            file.unlink(missing_ok=True)
        host_lock.unlink()
        if not any(state.iterdir()):
            state.rmdir()



def settle_bound(binary, binding, bound, handoff, env):
    try:
        return settle(binary, bound, handoff, env)
    except StaleHandoff as error:
        retained = binding.parent
        archive = retained.with_name(retained.name.replace("claim-", "stale-", 1))
        if archive.exists():
            raise ValueError("stale handoff archive already exists") from error
        retained.rename(archive)
        raise StaleHandoff(f"{error}; quarantined original evidence in {archive}") from error
    except ValueError:
        print(f"Retained armed handoff {handoff['operation_id']} for {bound['ticket']}, "
              f"revision {handoff['revision']}.", file=sys.stderr)
        raise


class IncompleteClaim(ValueError):
    """The signed effective revision has no matching completion."""


def effective_completion(binary, binding, revision, env):
    if (not binding.get("generation") or not binding.get("signer")
            or type(revision) is not int or revision < 1):
        raise IncompleteClaim("the host did not finish with acknowledged completion")
    ticket = binding["ticket"]
    work = read_result([binary, "request", "GET", f"/tasks/{ticket}/revision/effective"], env=env)
    completion = work.get("completion")
    effective = work.get("revision")
    if (type(effective) is not int or effective < revision or not isinstance(completion, dict)
            or completion.get("generation") != binding["generation"]
            or completion.get("owner") != binding["signer"]):
        raise IncompleteClaim("the host did not finish with acknowledged completion")
    return {"status": "completed", "revision": effective, "completion": completion}


def confirm_completion(binary, binding, revision, updates, env):
    """Confirm completion and report whether any informational updates need retaining."""
    unaccepted = any(update["delivery"] != "accepted" for update in updates)
    terminal_hook = updates and updates[-1]["state"] == "completed" and not unaccepted
    if not terminal_hook:
        if any(update["state"] is not None for update in updates):
            raise IncompleteClaim("the host did not finish with acknowledged completion")
        effective_completion(binary, binding, revision, env)
    if read_result([binary, "status", binding["ticket"]], env=env)["status"] != "completed":
        raise ValueError("the service did not confirm completion")
    return unaccepted


def archive_stop(binding, bound, reason, evidence, preserve_outbox):
    state = binding.parent
    archive = state.with_name(state.name.replace("claim-", f"{reason}-", 1))
    if archive.exists():
        raise ValueError(f"{reason} claim archive already exists")
    with lock_host(binding):
        receipt = exit_receipt(binding)
        require_idle_host(binding, recovery_binding=bound if receipt.exists() else None)
        if read_binding(binding, activity=True) != bound:
            raise ValueError("the worker binding changed before settlement")
        stop_supervisor.save_settlement(binding, bound, evidence)
        # Rename first so an interrupted cleanup cannot reopen a settled claim.
        state.rename(archive)
        stop_supervisor.sync_directory(state.parent)
    if not preserve_outbox:
        clean(archive / binding.name)


def reconcile_stop(binary, binding, bound, context, env):
    """Release a settled local hold using signed readback and without launching."""
    policy = stop_supervisor.read_policy(binding, bound, context)
    revision = policy["revision"]
    ticket = bound["ticket"]
    status = read_result([binary, "status", ticket], env=env)
    if status.get("id") != ticket:
        raise ValueError("signed status differs from the retained ticket")
    evidence = None
    if status.get("status") == "completed":
        try:
            evidence = effective_completion(binary, bound, revision, env)
        except IncompleteClaim:
            pass
    if evidence is None:
        route = f"/tasks/{ticket}/detached-review"
        handoff = load_handoff(binding)
        if handoff:
            operation = handoff["operation_id"]
        else:
            release = read_result([binary, "request", "GET", route], env=env)
            operation = release.get("handoff_operation_id")
        if re.fullmatch(r"[0-9a-f]{64}", operation or ""):
            receipt = read_result([binary, "request", "GET", f"{route}/receipts/{operation}"], env=env)
            expected = {"released": True, "task_id": ticket, "claim_id": bound["claim"],
                        "generation": bound["generation"], "revision": revision,
                        "operation_id": operation, "owner": bound["signer"]}
            if (receipt.get("state") in {"awaiting_review", "held"}
                    and all(receipt.get(key) == value for key, value in expected.items())):
                evidence = receipt
    if evidence is None:
        raise ValueError("retained Stop requires an exact terminal or release receipt")
    # Keep unresolved delivery evidence for a later, explicitly signed review.
    archive_stop(binding, bound, "settled", evidence, preserve_outbox=True)


def recover_review(binary, directory, recovery, preflight, launch, hook, protocols):
    operation, revision, head = recovery
    if (not re.fullmatch(r"[0-9a-f]{64}", operation)
            or not re.fullmatch(r"[1-9][0-9]{0,15}", revision)
            or not re.fullmatch(r"[0-9a-f]{40}", head)):
        raise ValueError("recovery requires an exact operation ID, revision and Git head")
    revision = int(revision)
    matching = []
    for path in directory.glob("claim-*/binding.json"):
        if (payload := load_handoff(path, armed=True)) and payload["operation_id"] == operation:
            matching.append((path, payload))
    if len(matching) != 1:
        raise ValueError("recovery requires one retained armed review with that operation ID")
    path, original = matching[0]
    bound = read_binding(path, activity=True)
    env = {**os.environ, "TIXOLOGY_TURN_BINDING": str(path)}
    env.pop("TIXOLOGY_LEASE_TOKEN", None)
    preflight()
    require_bound_claim_read(binary, protocols)
    proof, task = prove_replacement(binary, bound, original, revision, head, env)

    with tempfile.TemporaryDirectory(prefix="review-recovery-", dir=path.parent) as temporary:
        attempt = Path(temporary).name
        begin_replacement(path, attempt)
        context = Path(temporary) / "context.json"
        snapshot = current_brief(binary, bound, env) if FORMAT in protocols else None
        if snapshot is None:
            pinned = read_context(binary, bound, env, view="context", revision=revision)
            intake = read_context(binary, bound, env, view="intake", revision=revision,
                                  scope=pinned.pop("scope_digest"))
            snapshot = {"task": task, "revision": revision, "resumed": True, "context": pinned, "intake": intake}
        if snapshot["revision"] != revision:
            raise ValueError("execution brief differs from the verified replacement revision")
        env.update({CONTEXT: str(context), ENABLED: "1", RECOVERY_ATTEMPT: attempt, "TIXOLOGY_TURN_HOOK": str(hook),
                    "TIXOLOGY_TRACE_REVISION": str(revision)})
        snapshot.update(handoff_protocol=PROTOCOL, review_recovery={"operation_id": operation, "artifact_head": head})
        save_payload(context, snapshot)
        if launch(env, bound) != 0:
            raise ValueError("agent host failed during review recovery")

    if read_binding(path, activity=True) != bound:
        raise ValueError("the worker binding changed before handoff")
    final_proof, _ = prove_replacement(binary, bound, original, revision, head, env)
    if proof != final_proof:
        raise ValueError("review recovery proof changed during the host turn")
    replacement = arm_replacement(path, bound, original, proof, attempt)
    settle_bound(binary, path, bound, replacement, env)
    clean(path)
    return 0


def supports_linked_intake(binary):
    result = subprocess.run(
        [binary, "claim-next", "--help"], check=True, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, text=True, timeout=10,
    )
    return any(line.lstrip().startswith("--linked-intake ") or line.strip() == "--linked-intake"
               for line in result.stdout.splitlines())


def claimed_context(binary, claim, binding, env):
    revision = claim.get("revision")
    intake = claim.get("intake")
    if not isinstance(intake, dict) or intake.get("format") != "rdf-neighborhood-v1":
        pinned = read_context(binary, binding, env, view="context", revision=revision)
        intake = read_context(binary, binding, env, view="intake", revision=revision,
                              scope=pinned.pop("scope_digest"))
        return pinned, intake
    pinned = claim.get("context")
    project = binding["project"]
    ticket = binding["ticket"]
    if (not isinstance(pinned, dict) or pinned.get("project") != project
            or type(revision) is not int or revision < 1 or pinned.get("revision") != revision
            or "next_cursor" not in pinned or pinned["next_cursor"] is not None
            or not isinstance(pinned.get("rules"), list)
            or claim.get("generation") != binding.get("generation")
            or claim.get("context_route") != f"/tasks/{ticket}/context/linked"
            or claim.get("intake_route") != f"/tasks/{ticket}/intake/linked"):
        raise ValueError("linked intake has an incomplete or mismatched pinned assignment")
    if ("status" not in intake
            and (intake.get("project") != project or intake.get("ticket") != ticket
                 or intake.get("revision") != revision or intake.get("claim_id") != binding["claim"]
                 or intake.get("generation") != binding.get("generation")
                 or not isinstance(intake.get("neighborhood"), dict))):
        raise ValueError("linked intake does not match the bound assignment")
    if ("status" in intake
            and (intake.get("status") not in (404, 409, 422, 429, 503)
                 or not isinstance(intake.get("error"), str))):
        raise ValueError("invalid linked intake availability response")
    groups = ("revision", "rules", "specifications", "decisions", "detached_review_feedback")
    exposed_context = {key: pinned[key] for key in groups if key in pinned}
    return exposed_context, intake


def finish_claim(binary, directory, binding, bound, revision, turn_env, hook, host_status, updates=None):
    if read_binding(binding, activity=True) != bound:
        raise ValueError("the worker binding changed before handoff")
    state = binding.parent
    preserve_updates = False
    if updates is None:
        updates = read_result([sys.executable, hook, "status"], env=turn_env)
    handoff = load_handoff(binding)
    if host_status:
        raise ValueError("agent host failed")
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
        if handoff["action"] == "submit":
            check_bound_handoff(binding, turn_env, head=handoff["artifact_head"], revision=revision)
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
    return preserve_updates


def resume_retained(binary, binding, bound, context, env, preflight, launch, hook):
    preflight()
    decision = stop_supervisor.reserve(binding, bound, context, env)
    snapshot = json.loads(context.read_bytes())
    if "execution_brief" in snapshot:
        refreshed = current_brief(binary, bound, env)
        if refreshed is None or refreshed["revision"] != snapshot["revision"]:
            raise ValueError("retained Stop has no current brief for its verified revision")
        snapshot.update(refreshed)
    snapshot["resumed"] = True
    snapshot["stop_checkpoint"] = decision
    resumed_context = binding.with_name("resumed-context.json")
    save_payload(resumed_context, snapshot)
    turn_env = {**env, CONTEXT: str(resumed_context)}
    result = launch(turn_env, bound)
    if result in {EXIT_UNCONFIRMED, 129, 130, 143}:
        raise SystemExit(result)
    preserve = finish_claim(binary, binding.parent.parent, binding, bound, snapshot["revision"],
                            turn_env, hook, result)
    if not preserve:
        archive_stop(binding, bound, "resumed", {"status": "verified_closeout"}, preserve_outbox=False)
    return True


def finish_or_resume(binary, binding, bound, context, revision, env, preflight, launch, hook,
                     host_status, resume_stop):
    updates = None
    if host_status == EXIT_UNCONFIRMED:
        raise SystemExit(EXIT_UNCONFIRMED)
    if resume_stop:
        if host_status in {129, 130, 143}:
            raise SystemExit(host_status)
        updates = read_result([sys.executable, hook, "status"], env=env)
        if not load_handoff(binding) and not any(row["state"] is not None for row in updates):
            try:
                preserve = confirm_completion(binary, bound, revision, updates, env)
            except IncompleteClaim:
                pass
            else:
                if preserve:
                    archive_stop(binding, bound, "completed", {"status": "verified_completion"}, preserve_outbox=True)
                return preserve
            return resume_retained(binary, binding, bound, context, env, preflight, launch, hook)
    return finish_claim(binary, binding.parent.parent, binding, bound, revision, env, hook, host_status, updates)


def run_worker(binary, directory, max_tickets, preflight, launch, recovery=None, resume_stop=False, reconcile=False,
               protocols=None, *, admission_preflight=None):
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
                CONTEXT, HOST, RESUME, DIGEST, "TIXOLOGY_TURN_HOOK", "TIXOLOGY_TRACE_REVISION", ENABLED,
                RECOVERY_ATTEMPT):
        os.environ.pop(key, None)
    gate = None
    if os.environ.get("TIXOLOGY_POOL_LOOP") == str(directory) and pool_rollout.GENERATION in os.environ:
        gate = pool_rollout.Gate(directory, binary)
        if max_tickets is not None:
            max_tickets = min(max_tickets, int(os.environ["TIXOLOGY_POOL_REMAINING"]))
    if protocols is None:
        protocols = claim_protocols(binary)
    if recovery:
        return recover_review(binary, directory, recovery, preflight, launch, hook, protocols)
    # Only an explicit supervisor start may resume prior Stop checkpoints
    # or settle armed handoffs. Automatic respawns wait for reconciliation.
    if gate and not gate.allow_recovery and not gate.ready(launched):
        return pool_rollout.RESTART
    for retained in sorted(directory.glob("claim-*/binding.json")):
        if reconcile:
            break
        handoff = load_handoff(retained, armed=True)
        if handoff:
            bound = read_binding(retained, activity=True)
            evidence = settle_bound(binary, retained, bound, handoff,
                                    {**os.environ, "TIXOLOGY_TURN_BINDING": str(retained)})
            if retained.with_name(stop_supervisor.POLICY).is_file():
                archive_stop(retained, bound, "settled", evidence, preserve_outbox=False)
            else:
                clean(retained)
    held = [path for path in sorted(directory.glob("claim-*/binding.json"))
            if path.with_name(stop_supervisor.POLICY).exists()]
    if reconcile and not held:
        raise ValueError("no retained Stop recovery to reconcile")
    if held:
        if not (reconcile or resume_stop) or len(held) != 1:
            raise ValueError("retained Stop recovery requires reconciliation before claiming more work")
        binding = held[0]
        bound = read_binding(binding, activity=True)
        context = binding.with_name("context.json")
        snapshot = json.loads(context.read_bytes())
        env = {**os.environ, "TIXOLOGY_TURN_BINDING": str(binding), CONTEXT: str(context),
               "TIXOLOGY_TURN_HOOK": str(hook), "TIXOLOGY_TRACE_REVISION": str(snapshot["revision"])}
        if snapshot.get("handoff_protocol") == PROTOCOL:
            env[ENABLED] = "1"
        if reconcile:
            reconcile_stop(binary, binding, bound, context, env)
            return 0
        with lock_host(binding):
            require_idle_host(binding, recovery_binding=bound)
            host = assignment.private_json(exit_receipt(binding))
        host_status = host.get("exit_status", 137)
        if not finish_or_resume(binary, binding, bound, context, snapshot["revision"], env, preflight, launch,
                                hook, host_status, resume_stop):
            clean(binding)
        launched += 1
    workspace = Path(workspace_directory() or os.getcwd())
    if max_tickets is not None and launched >= max_tickets:
        return 0
    if FORMAT in protocols:
        intake_option = ["--execution-brief"]
    else:
        intake_option = ["--linked-intake"] if supports_linked_intake(binary) else []
    admission_scope = pool_rollout.admission_scope(binary, protocols) if gate else None
    check = admission_preflight if gate and admission_preflight else preflight
    waiting_for_review = False
    while max_tickets is None or launched < max_tickets:
        if waiting_for_review:
            with pool_rollout.lock(directory):
                if (pool_rollout.retained_binding(directory)
                        or os.path.lexists(directory / ".pool-claiming")
                        or os.path.lexists(directory / ".pool-admission-operation")):
                    raise ValueError("unresolved assignment during native hook review")
                if gate and gate.draining(launched):
                    return pool_rollout.RESTART
        if gate and not gate.ready(launched):
            return pool_rollout.RESTART
        try:
            check()
        except PendingHookReview as error:
            if not waiting_for_review:
                print(f"{error}. Waiting before claiming work.", file=sys.stderr)
            waiting_for_review = True
            time.sleep(5)
            continue
        waiting_for_review = False
        if resume_stop:
            stop_supervisor.checkout(workspace)
        state = Path(tempfile.mkdtemp(prefix="claim-", dir=directory))
        binding = state / "binding.json"
        context = state / "context.json"
        preserve_updates = False
        try:
            def acquire(operation=None):
                wait = [] if gate else ["--wait"]
                operation_option = ["--admission-operation", operation] if operation else []
                return read_result(
                    [binary, "claim-next", *wait, *operation_option, "--lease-seconds", "900", "--turn-binding", binding,
                     *intake_option], timeout=None,
                )

            claim = gate.claim(acquire, launched, admission_scope) if gate else acquire()
            if gate and claim is None:
                state.rmdir()
                return pool_rollout.RESTART
            if claim is None:
                raise ValueError("claim-next --wait returned without claiming a ticket")
            bound = read_binding(binding, activity=True)
            ticket = bound["ticket"]
            if claim["task"]["id"] != ticket or claim["claim_id"] != bound["claim"]:
                raise ValueError("claimed task does not match its turn binding")
            turn_env = {**os.environ, "TIXOLOGY_TURN_BINDING": str(binding),
                        CONTEXT: str(context), "TIXOLOGY_TURN_HOOK": str(hook)}
            revision = claim.get("revision")
            if "execution_brief" in claim:
                context_bundle = claimed_brief(claim, bound)
            else:
                pinned, intake = claimed_context(binary, claim, bound, turn_env)
                context_bundle = {
                    "task": claim["task"], "revision": revision, "resumed": claim.get("resumed"),
                    "context": pinned, "intake": intake,
                }
            if "assignment" in claim:
                context_bundle["assignment"] = claim["assignment"]
            if bound.get("generation") and supported(binary, bound, turn_env):
                turn_env[ENABLED] = "1"
                context_bundle["handoff_protocol"] = PROTOCOL
            if resume_stop:
                context_bundle["stop_recovery"] = True
            save_payload(context, context_bundle)
            if type(revision) is int and revision > 0:
                turn_env["TIXOLOGY_TRACE_REVISION"] = str(revision)
            if resume_stop:
                if claim.get("resumed") is not False:
                    raise ValueError("cannot restart a retained generation without its verified Stop checkpoint")
                stop_supervisor.prepare(binding, bound, context, workspace)
            host_status = launch(turn_env, bound)
            if host_status and host_status != EXIT_UNCONFIRMED and not resume_stop:
                raise ValueError("agent host failed")
            preserve_updates = finish_or_resume(
                binary, binding, bound, context, revision, turn_env, preflight, launch, hook, host_status, resume_stop,
            )
        except pool_rollout.AdmissionInterrupted as error:
            if state.is_dir() and not any(state.iterdir()):
                state.rmdir()
            print(f"{error}. Retained admission evidence in {directory}.", file=sys.stderr)
            return pool_rollout.ADMISSION_INTERRUPTED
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
