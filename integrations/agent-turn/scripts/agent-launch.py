#!/usr/bin/env python3
"""Attach a Tixology profile to the host process for its credential lifecycle."""

import argparse
import os
from pathlib import Path
import signal
import subprocess
import sys

from codex_preflight import signing_preflight
from tix_command import identity_selection, pin_workspace, tix_binary, workspace_directory
from trace_context import configure, dropped
from turn_binding import read_binding
from worker_loop import serve


def attached_host(binary, command):
    try:
        path = os.environ.get("TIXOLOGY_TURN_BINDING")
        binding = read_binding(Path(path)) if path else None
    except (OSError, ValueError, AttributeError):
        dropped()
        binding = None
    env = configure(command, binding)

    # exec preserves this PID. Register it before the host can run any hooks.
    registered = subprocess.run(
        [binary, "credentials", "attach", "--pid", str(os.getpid())],
        cwd=workspace_directory(), env=env, check=False,
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
    )
    if registered.returncode:
        return registered.returncode
    os.execvpe(command[0], command, env)


def launch(binary, runner, command, env=None):
    child = subprocess.Popen(
        [sys.executable, str(Path(__file__).resolve()), runner, *command], env=env,
    )

    def forward(signum, _frame):
        if child.poll() is None:
            child.send_signal(signum)

    handlers = {signum: signal.signal(signum, forward)
                for signum in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM)}
    try:
        status = child.wait()
    finally:
        for signum, handler in handlers.items():
            signal.signal(signum, handler)
        try:
            gc = subprocess.run(
                [binary, "credentials", "gc"], check=False, timeout=15, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
            )
            if gc.returncode:
                print("Credential cleanup is pending. Run tix credentials gc.", file=sys.stderr)
        except (OSError, subprocess.TimeoutExpired):
            print("Credential cleanup is pending. Run tix credentials gc.", file=sys.stderr)
    return status if status >= 0 else 128 - status


def main(arguments):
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
    separator = arguments.index("--") if "--" in arguments else len(arguments)
    options = parser.parse_args(arguments[:separator])
    host = arguments[separator + 1:]
    if not host:
        parser.error("provide a host command after --")
    if options.max_tickets is not None and (not options.loop or options.max_tickets < 1):
        parser.error("--max-tickets requires --loop and a positive count")
    if not supervised and not in_session:
        if options.loop:
            os.environ.pop("TIXOLOGY_TURN_BINDING", None)
        if socket:
            subprocess.run([binary, "session", "check"], cwd=workspace_directory(), check=True,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        else:
            session = [binary, "session", "run"]
            if options.loop and sys.platform == "darwin" and Path(host[0]).name == "codex":
                session.append("--no-prompt")
            os.execv(binary, [*session, "--", sys.executable,
                              str(Path(__file__).resolve()), "--in-session", *arguments])
    if supervised:
        def launch_ticket(env):
            signing_preflight(binary, host, env)
            return launch(binary, "--attached-host", host, env)

        return serve(binary, options.loop, options.max_tickets,
                     lambda: signing_preflight(binary, host), launch_ticket)
    if options.loop:
        return launch(binary, "--supervised-loop", arguments)
    return launch(binary, "--attached-host", host)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"tix agent launcher: {error}", file=sys.stderr)
        sys.exit(1)
