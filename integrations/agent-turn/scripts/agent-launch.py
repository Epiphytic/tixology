#!/usr/bin/env python3
"""Attach a Tixology profile to the host process for its credential lifecycle."""

import argparse
import os
import re
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

# A verified release cannot acquire extra files, even during a child re-exec.
if __name__ == "__main__":
    sys.dont_write_bytecode = True

import attempt_telemetry
import assignment
import managed_secrets
import pool_rollout
import stop_supervisor

from activity import begin_host
from codex_preflight import native_launch_fds, require_bound_claim_read, signing_preflight, worker_command
from codex_release_launch import (
    PendingHookReview,
    REFERENCE, apply_worker_selection, codex_home, public_scope, release_registry, select_launch,
)
from command_activity import Capture as CommandCapture, enabled as capture_commands
from detached_handoff import load as load_handoff
from execution_brief import FORMAT
from intake import (
    BRIEF_BOOTSTRAP, CONTEXT, HOST, HOSTS, WORKER_BOOTSTRAP, claim_protocols, current_brief,
    launch_environment, prepare_command, read_context, read_result, read_snapshot, require_managed_launch,
    require_startup, save_payload, session_receipt,
)
from lease_heartbeat import ATTACHED_FD, LeaseHeartbeat, exec_ready, exit_receipt, lock_host, require_idle_host
from opencode_adapter import EXIT_UNCONFIRMED
from tix_command import identity_selection, pin_workspace, tix_binary, workspace_directory
from trace_context import configure, dropped
from turn_binding import read_binding
from worker_loop import serve


START_GATE_FD = "TIXOLOGY_HOST_START_GATE_FD"


def attached_host(binary, command):
    if (gate := os.environ.pop(START_GATE_FD, None)) is not None:
        with os.fdopen(int(gate), "rb") as authorization:
            if authorization.read(1) != b"1":
                return 1
    try:
        path = os.environ.get("TIXOLOGY_TURN_BINDING")
        binding = read_binding(Path(path)) if path else None
    except (OSError, ValueError, AttributeError):
        dropped()
        binding = None
    activation = os.environ.get(assignment.ACTIVATION)
    attempt = assignment.private_json(Path(activation))["attempt"] if activation else None
    env = configure(command, binding, attempt=attempt)
    env.pop(attempt_telemetry.JOURNAL, None)
    env.pop(attempt_telemetry.LOCK, None)

    # exec preserves this PID. Register it before the host can run any hooks.
    registered = subprocess.run(
        [binary, "credentials", "attach", "--pid", str(os.getpid())],
        cwd=workspace_directory(), env=env, check=False,
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
    )
    if registered.returncode:
        return registered.returncode
    exec_ready(env)
    os.execvpe(command[0], command, env)


def launch(binary, runner, command, env=None, *, activity_host=None, binding=None,
           scope_secrets=False, secret_config=None, secret_preflight=None):
    if binding is None:
        return launch_host(binary, runner, command, env, activity_host, binding,
                           secret_config=secret_config)

    path = Path(env["TIXOLOGY_TURN_BINDING"])
    if read_binding(path, activity=True) != binding:
        raise ValueError("the launch binding changed after verified intake")
    with lock_host(path):
        if read_binding(path, activity=True) != binding:
            raise ValueError("the launch binding changed after verified intake")
        require_idle_host(path)
        if CONTEXT in env:
            snapshot, _ = read_snapshot(Path(env[CONTEXT]))
            if not (scope_secrets and binding.get("generation")):
                managed_secrets.require_no_secrets(binary, env, binding, snapshot)
                return launch_host(binary, runner, command, env, activity_host, binding)
            with managed_secrets.start(binary, env, binding, snapshot["revision"], secret_config) as session:
                if session.receipt is not None:
                    command, env = session.configure(command, env, binary, secret_preflight)
                return launch_host(binary, runner, command, env, activity_host, binding,
                                   secret_session=session)
        return launch_host(binary, runner, command, env, activity_host, binding)


def launch_host(binary, runner, command, env, activity_host, binding, *,
                secret_config=None, secret_session=None):
    activity = None
    commands = None
    capture_stdout = False
    heartbeat = None
    read_fd = write_fd = gate_read = gate_write = None
    activation = None
    if binding is not None:
        if HOST in env:
            activation = assignment.prepare(env, binding)
            env = {**env, assignment.ACTIVATION: str(activation[0])}
            attempt_telemetry.record(env, activation, "prepared")
        path = Path(env["TIXOLOGY_TURN_BINDING"])
        try:
            activity = begin_host(binary, activity_host, binding, env)
            capture_stdout = activity is not None and capture_commands(activity_host, env)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            attempt_telemetry.record(env, activation, "finished", outcome="start_failed")
            raise
    rolling = runner == "--supervised-loop" and env is not None and pool_rollout.GENERATION in env
    child = None
    cancelled = None
    reference = (env or {}).get(REFERENCE)
    opencode = (binding is not None and env.get(HOST) == "opencode") or (
        runner == "--supervised-loop" and Path(command[command.index("--") + 1]).name == "opencode"
    )

    def forward(signum, _frame):
        nonlocal cancelled
        if cancelled is not None and opencode:
            return
        cancelled = signum
        if child is not None and child.poll() is None:
            child.send_signal(signum)

    def install_forward():
        return {signum: signal.signal(signum, forward)
                for signum in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM)}

    # Install before opening the native launch gate. A cancellation while
    # spawning must stop the child before it can make a native request.
    handlers = install_forward() if opencode else {}
    try:
        fds = native_launch_fds(command, env) if runner == "--attached-host" else ()
        if runner == "--supervised-loop" and os.environ.get("TIXOLOGY_NATIVE_HELD_LAUNCH_FD"):
            fds = native_launch_fds(command[command.index("--") + 1:])
        if runner == "--supervised-loop" and secret_config is not None:
            fds += (secret_config[1],)
        if binding is not None:
            heartbeat = LeaseHeartbeat(binary, env, binding)
            read_fd, write_fd = os.pipe()
            env = {**env, ATTACHED_FD: str(write_fd)}
            env.pop("TIXOLOGY_LEASE_TOKEN", None)
            fds += (write_fd,)
        if binding is not None or reference:
            gate_read, gate_write = os.pipe()
            env = {**env, START_GATE_FD: str(gate_read)}
            fds += (gate_read,)
        child = subprocess.Popen(
            [sys.executable, str(Path(__file__).resolve()), runner, *command],
            env=env, pass_fds=fds, stdout=subprocess.PIPE if capture_stdout else None,
            **({"process_group": 0} if rolling else {}),
        )
        if reference:
            release_registry().bind(codex_home(env), reference, child.pid)
        if heartbeat is not None:
            if not heartbeat.record("running", child.pid) or not heartbeat.host_identity:
                raise ValueError("could not publish the running bound host receipt")
            if activation:
                receipt_path, receipt = activation
                assignment.publish(receipt_path, receipt, child.pid, heartbeat.host_identity)
            if opencode and cancelled:
                raise SystemExit(128 + cancelled)
        elif opencode and cancelled and child.poll() is None:
            child.send_signal(cancelled)
        if secret_session is not None:
            secret_session.ensure_ready()
        if gate_write is not None:
            os.write(gate_write, b"1")
    except BaseException:
        attempt_telemetry.record(env, activation, "finished", outcome="cancelled" if cancelled else "start_failed")
        if child is not None:
            if child.poll() is None:
                child.kill()
            child.wait()
        if activation:
            activation[0].unlink(missing_ok=True)
        if read_fd is not None:
            os.close(read_fd)
        if activity is not None:
            activity.finish(None)
        for signum, handler in handlers.items():
            signal.signal(signum, handler)
        raise
    finally:
        for descriptor in (write_fd, gate_read, gate_write):
            if descriptor is not None:
                os.close(descriptor)

    if not handlers:
        handlers = install_forward()
    status = None
    activity_flushed = True
    try:
        if capture_stdout:
            commands = CommandCapture(activity.outbox, activity.run, child.stdout, sys.stdout.buffer)
            commands.thread.start()
        if activity is not None:
            activity.start()
        if heartbeat is None:
            if rolling:
                status = pool_rollout.watch(child, Path(env["TIXOLOGY_POOL_LOOP"]))
            else:
                status = child.wait()
        else:
            status = heartbeat.wait(child, read_fd)
    except BaseException:
        if child.poll() is None:
            child.kill()
        child.wait()
        raise
    finally:
        if activation:
            pin = assignment.session_pin(activation[0])
            activation[0].unlink(missing_ok=True)
            pin.unlink(missing_ok=True)
        if heartbeat is not None:
            os.close(read_fd)
            checkpoint_enabled = path.with_name(stop_supervisor.POLICY).exists()
            exit_status = child.poll()
            if checkpoint_enabled and cancelled and exit_status != EXIT_UNCONFIRMED:
                exit_status = -cancelled
            heartbeat.record("review_required", child.pid, exit_status)
        command_coverage_saved = commands is None or commands.close()
        if not command_coverage_saved:
            activity.capture_gaps_enqueued = False
            print("Tixology command activity could not finish collection.", file=sys.stderr)
        if activity is not None:
            activity_flushed = activity.finish(status if command_coverage_saved else None)
        cleanup = "failed"
        try:
            gc = subprocess.run(
                [binary, "credentials", "gc"], check=False, timeout=15, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
            )
            if gc.returncode:
                print("Credential cleanup is pending. Run tix credentials gc.", file=sys.stderr)
            else:
                cleanup = "ok"
        except (OSError, subprocess.TimeoutExpired):
            print("Credential cleanup is pending. Run tix credentials gc.", file=sys.stderr)
        finally:
            if status == EXIT_UNCONFIRMED:
                outcome = "unconfirmed"
            elif cancelled or (status is not None and status < 0):
                outcome = "cancelled"
            else:
                outcome = "exited" if status == 0 else "failed"
            attempt_telemetry.record(env, activation, "finished", outcome=outcome, cleanup=cleanup)
            for signum, handler in handlers.items():
                signal.signal(signum, handler)
    if heartbeat is not None and checkpoint_enabled and cancelled and status != EXIT_UNCONFIRMED:
        return 128 + cancelled
    if status == 0 and env is not None:
        require_startup(env)
        if binding is not None and env.get(HOST) == "agy" and checkpoint_enabled:
            subprocess.run([sys.executable, str(Path(__file__).with_name("turn-update.py")), "confirm-agy-exit"],
                           check=True, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=35)
        if binding is not None and load_handoff(path):
            if not activity_flushed or (activity is None and Path(activity_host[0]).name in {"codex", "claude"}):
                raise ValueError("detached handoff requires acknowledged activity delivery")
    return status if status >= 0 else 128 - status


def verify_enrolled_signer(binary, expected):
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise ValueError("expected signer must be a 64-character lowercase public key")
    # A local profile can also answer pubkey. Require the live session first.
    options = dict(cwd=workspace_directory(), stdin=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=5)
    try:
        subprocess.run([binary, "session", "check"], stdout=subprocess.DEVNULL, check=True, **options)
        actual = subprocess.check_output([binary, "pubkey"], text=True, **options).strip()
        if actual != expected:
            raise ValueError("signing session differs from the enrolled signer")
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError("the session for the enrolled signer is unavailable") from error
    try:
        binding = os.environ.get("TIXOLOGY_TURN_BINDING")
        read = ["read", read_binding(Path(binding))["ticket"]] if binding else ["ready"]
        subprocess.run([binary, *read], stdout=subprocess.DEVNULL, check=True, **options)
    except (OSError, KeyError, subprocess.SubprocessError) as error:
        raise ValueError("signed readiness or assignment read failed for the enrolled signer") from error


def main(arguments):
    if arguments[:1] != ["--attached-host"]:
        os.environ.pop(assignment.ACTIVATION, None)
        os.environ.pop(assignment.ATTEMPT, None)
    pin_workspace(identity_selection())
    binary = tix_binary()
    internal = arguments[:1] in (["--in-session"], ["--attached-host"], ["--supervised-loop"])
    socket = os.environ.get("TIXOLOGY_SESSION_SOCKET")
    capability = os.environ.get("TIXOLOGY_SESSION_CAPABILITY")
    if (internal or socket is not None or capability is not None) and not (socket and capability):
        raise ValueError("a complete Tixology signing session is required")
    if arguments and arguments[0] == "--attached-host":
        return attached_host(binary, arguments[1:])
    in_session = bool(arguments and arguments[0] == "--in-session")
    if in_session:
        arguments = arguments[1:]
    supervised = bool(arguments and arguments[0] == "--supervised-loop")
    if supervised:
        arguments = arguments[1:]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--loop", type=Path, metavar="PRIVATE_STATE_DIRECTORY")
    parser.add_argument("--max-tickets", type=int)
    parser.add_argument("--managed-pool", action="store_true",
                        help="enable update drains for a custom --loop directory")
    parser.add_argument("--secret-consumer-policy", type=Path, metavar="PRIVATE_POLICY_JSON")
    parser.add_argument("--secret-controller-fd", type=int, metavar="INHERITED_FD")
    parser.add_argument("--require-compaction", action="store_true",
                        help="hold assignments when a native in-session reset cannot be acknowledged")
    stop_policy = parser.add_mutually_exclusive_group()
    stop_policy.add_argument("--resume-stop-once", action="store_true",
                             help="permit one fresh launch from a verified, acknowledged Stop checkpoint")
    stop_policy.add_argument("--reconcile-stop", action="store_true",
                             help="verify signed settlement of a retained Stop without launching or claiming")
    parser.add_argument("--recover-review-handoff", nargs=3, metavar=("OPERATION", "REVISION", "HEAD"),
                        help="recover one rejected review on its original lease")
    parser.add_argument("--expected-signer", metavar="PUBLIC_KEY",
                        help="public signer key from this worker’s original enrollment receipt")
    separator = arguments.index("--") if "--" in arguments else len(arguments)
    options = parser.parse_args(arguments[:separator])
    secret_config = managed_secrets.configuration(options.secret_consumer_policy, options.secret_controller_fd)
    host = arguments[separator + 1:]
    if not host:
        parser.error("provide a host command after --")
    native = Path(host[0]).name
    if options.require_compaction and (not options.loop or native != "opencode" or options.resume_stop_once):
        parser.error("required native compaction needs a managed OpenCode follow-up and cannot use fresh restart")
    if native == "opencode" and not options.reconcile_stop and (
            options.loop or os.environ.get("TIXOLOGY_TURN_BINDING")):
        from opencode_adapter import managed_arguments, request_from_environment
        native_args = managed_arguments(host[1:])
        request_from_environment(os.environ)
        if options.require_compaction and native_args.follow_up is None:
            parser.error("required native compaction needs an explicit --follow-up prompt")
    if options.managed_pool and not options.loop:
        parser.error("--managed-pool requires --loop")
    if options.max_tickets is not None and (not options.loop or options.max_tickets < 1):
        parser.error("--max-tickets requires --loop and a positive count")
    if (options.resume_stop_once or options.reconcile_stop) and (not options.loop or options.recover_review_handoff):
        parser.error("Stop recovery requires --loop and cannot recover a detached review")
    if options.reconcile_stop and options.max_tickets is not None:
        parser.error("--reconcile-stop cannot claim tickets")
    if options.recover_review_handoff and (not options.loop or options.max_tickets is not None):
        parser.error("--recover-review-handoff requires --loop and runs for one retained review")
    if options.loop and os.environ.get("TIXOLOGY_IDENTITY_FILE") and options.expected_signer is None:
        raise ValueError("a pointer-based worker loop requires --expected-signer from its enrollment receipt")
    if not supervised and not in_session:
        if options.loop:
            os.environ.pop("TIXOLOGY_TURN_BINDING", None)
        if socket and options.expected_signer is None:
            subprocess.run([binary, "session", "check"], cwd=workspace_directory(), check=True,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        elif not socket:
            session = [binary, "session", "run"]
            if options.loop and sys.platform == "darwin" and Path(host[0]).name == "codex":
                session.append("--no-prompt")
            if secret_config is not None:
                raise ValueError("start the scoped signing session before passing a private secret controller")
            os.execv(binary, [*session, "--", sys.executable,
                              str(Path(__file__).resolve()), "--in-session", *arguments])
    if options.expected_signer is not None:
        verify_enrolled_signer(binary, options.expected_signer)
    host_name = Path(host[0]).name
    if options.loop and host_name != "codex":
        require_managed_launch(host)
    def candidate(command, env, *, fresh=True, pool_admission=False):
        return select_launch(
            command, env, lambda: public_scope(binary, env, options.expected_signer),
            allow_fresh=fresh and not env.get("TIXOLOGY_NATIVE_HELD_LAUNCH_FD"),
            managed_worker=supervised and pool_rollout.GENERATION in env,
            pool_admission=pool_admission,
        )

    if supervised:
        bootstrap = False
        protocols = claim_protocols(binary) if host_name in HOSTS else set()
        if host_name == "codex":
            host = worker_command(host)
            bootstrap = host[-1] == WORKER_BOOTSTRAP
            if bootstrap:
                require_bound_claim_read(binary, protocols)

        pending = None

        def discard_pending():
            nonlocal pending
            if pending is not None and pending.selection is not None:
                release_registry().cancel(pending.home, pending.selection.reference)
            pending = None

        def preflight(*, admission=False):
            nonlocal pending
            discard_pending()
            fresh = not (options.recover_review_handoff or options.resume_stop_once or options.reconcile_stop)
            pool_admission = admission and fresh and (options.managed_pool or pool_rollout.managed(options.loop))
            if pool_admission and options.expected_signer is not None:
                verify_enrolled_signer(binary, options.expected_signer)
            try:
                pending = candidate(host, os.environ, fresh=fresh, pool_admission=pool_admission)
            except PendingHookReview:
                if options.expected_signer is None:
                    raise ValueError("native hook review wait requires an enrolled signer") from None
                raise
            signing_preflight(binary, pending.command, worker_hooks=True,
                              expected_signer=options.expected_signer, release=pending.selection)

        def launch_ticket(env, binding):
            nonlocal pending
            snapshot, _ = read_snapshot(Path(env[CONTEXT]))
            brief = "execution_brief" in snapshot
            invocation = [*host[:-1], BRIEF_BOOTSTRAP] if brief and bootstrap else host
            if snapshot.get("resumed") is not False:
                discard_pending()
                pending = candidate(host, env, fresh=False)
            release = pending.selection if pending is not None else None
            if pending is not None:
                invocation = [invocation[0], *pending.flags, *invocation[1:]]
            if release is not None:
                apply_worker_selection(env, pending)
            signing_preflight(binary, invocation, env, worker_hooks=True, expected_signer=options.expected_signer,
                              verified_brief=brief, release=release)
            if host_name in HOSTS:
                assignment.require_generation(binding)
                env = launch_environment(host, Path(env["TIXOLOGY_TURN_BINDING"]), managed=True, bootstrap=bootstrap, env=env)
            command = prepare_command(invocation, env)
            if host_name == "opencode":
                command = [sys.executable, str(Path(__file__).with_name("opencode_adapter.py")), *host[1:]]
            # The child binds its process identity before exec. Its startup
            # hook can retain the native session reference after this returns.
            selected = pending
            pending = None
            def secret_preflight(binary, command, env, **extra):
                signing_preflight(binary, command, env, worker_hooks=True, expected_signer=options.expected_signer,
                                  verified_brief=brief, release=release, **extra)

            try:
                return launch(binary, "--attached-host", command, env, activity_host=host, binding=binding,
                              scope_secrets=managed_secrets.PROTOCOL in protocols, secret_config=secret_config,
                              secret_preflight=secret_preflight)
            finally:
                if release is not None:
                    release_registry().cancel(selected.home, release.reference)

        try:
            return serve(binary, options.loop, options.max_tickets, preflight, launch_ticket,
                         options.recover_review_handoff, options.resume_stop_once, options.reconcile_stop, protocols,
                         admission_preflight=lambda: preflight(admission=True))
        finally:
            discard_pending()
    if options.loop:
        if (options.managed_pool or pool_rollout.managed(options.loop)) and not (
                options.reconcile_stop or options.recover_review_handoff or
                os.environ.get("TIXOLOGY_NATIVE_HELD_LAUNCH_FD")):
            def restart(env):
                env["TIXOLOGY_POOL_LOOP"] = str(options.loop)
                return launch(binary, "--supervised-loop", arguments, env=env, secret_config=secret_config)
            return pool_rollout.supervise(options.loop, binary, restart, options.max_tickets)
        return launch(binary, "--supervised-loop", arguments, secret_config=secret_config)
    selected = os.environ.get("TIXOLOGY_TURN_BINDING")
    if selected and host_name in HOSTS:
        path = Path(selected)
        binding = read_binding(path, activity=True)
        assignment.require_generation(binding)
        env = launch_environment(host, path, managed=False)
        protocols = claim_protocols(binary)
        snapshot = current_brief(binary, binding, env) if FORMAT in protocols else None
        if snapshot is None:
            pinned = read_context(binary, binding, env, view="context")
            revision = pinned["revision"]
            intake = read_context(binary, binding, env, view="intake", revision=revision, scope=pinned.pop("scope_digest"))
            signed_revision = read_result([
                binary, "request", "GET", f"/tasks/{binding['ticket']}/revision/{revision}",
            ], env=env)
            task = signed_revision.get("task")
            if not isinstance(task, dict) or task.get("id") != binding["ticket"] or signed_revision.get("revision") != revision:
                raise ValueError("intake assignment does not match the acknowledged tix revision")
            snapshot = {"task": task, "revision": revision, "context": pinned, "intake": intake}
        with tempfile.TemporaryDirectory(prefix="intake-", dir=path.parent) as directory:
            context = Path(directory) / "context.json"
            save_payload(context, snapshot)
            env.update({CONTEXT: str(context), "TIXOLOGY_TURN_HOOK": str(Path(__file__).with_name("turn-update.py"))})
            fresh = not (session_receipt(path).exists() or exit_receipt(path).exists())
            release = candidate(host, env, fresh=fresh)
            try:
                if ("execution_brief" in snapshot or release.selection is not None) and host_name in {"codex", "agy"}:
                    signing_preflight(binary, release.command, release.env, worker_hooks=True,
                                      expected_signer=options.expected_signer,
                                      verified_brief="execution_brief" in snapshot, manual=True,
                                      release=release.selection)
                command = prepare_command(release.command, release.env)
                if host_name == "opencode":
                    command = [sys.executable, str(Path(__file__).with_name("opencode_adapter.py")), *host[1:]]
            except BaseException:
                if release.selection is not None:
                    release_registry().cancel(release.home, release.selection.reference)
                raise
            def secret_preflight(binary, scoped, env, **extra):
                signing_preflight(binary, scoped, env, worker_hooks=True, expected_signer=options.expected_signer,
                                  verified_brief="execution_brief" in snapshot, release=release.selection, **extra)

            try:
                return launch(binary, "--attached-host", command, release.env, activity_host=host, binding=binding,
                              scope_secrets=managed_secrets.PROTOCOL in protocols, secret_config=secret_config,
                              secret_preflight=secret_preflight)
            finally:
                if release.selection is not None:
                    release_registry().cancel(release.home, release.selection.reference)
    release = candidate(host, os.environ)
    try:
        return launch(binary, "--attached-host", release.command, release.env)
    finally:
        if release.selection is not None:
            release_registry().cancel(release.home, release.selection.reference)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"tix agent launcher: {error}", file=sys.stderr)
        sys.exit(1)
