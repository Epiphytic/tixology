"""Recover one reviewed held assignment through its isolated native launcher."""
import argparse
from contextlib import ExitStack
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import time

sys.dont_write_bytecode = True
from held_alias_policy import (
    FIELDS, encode, opened, operation_lock, publish, record, slot_for, use_source_imports, verify_checkout, verify_entry,
    verify_plugin, verify_route,
)

ROOT = Path(__file__).parent


def start_alias(guardian, slot, number, identity, approval):
    from detached_reassignment import ADMISSION, LAUNCH_TOKEN
    from held_alias_provider import SCOPE, SUPERVISOR, authorized, private_text, process_start

    binary, env = guardian.runtime(identity)
    reservation = authorized(guardian.root, slot, binary, alias=approval)
    if identity["public_key"] != reservation["signer"] or not env.get(LAUNCH_TOKEN):
        raise ValueError("held recovery has no exact scoped launch")
    selector = guardian.scoped_selector(identity)
    call = [binary, *SCOPE, *selector, "session", "run", "--no-prompt", "--",
            sys.executable, "-B", str(guardian.root / "launch-held.py"), str(number)]
    env = {**env, "TIXOLOGY_TURN_BINARY": binary, "PYTHONDONTWRITEBYTECODE": "1"}
    with ExitStack() as stack:
        outputs = []
        for name in ("events.jsonl", "worker.err"):
            fd, info = stack.enter_context(opened(
                slot / name, os.O_WRONLY | os.O_CREAT | os.O_APPEND, mutable=True,
            ))
            if info.st_mode & 0o077:
                raise ValueError("held provider logs must be private")
            outputs.append(fd)
        child = subprocess.Popen(call, cwd=slot / "work", env=env, stdin=subprocess.DEVNULL,
                                 stdout=outputs[0], stderr=outputs[1], start_new_session=True)

    # Report a start only after the launcher has read back the exact admission
    # and the actual provider signing preflight has completed.
    deadline = time.monotonic() + 45
    ready = slot / "held-alias-ready.json"
    while child.poll() is None and time.monotonic() < deadline:
        if os.path.lexists(ready):
            marker = record(ready)
            supervisor = record(slot / SUPERVISOR)
            if (record(slot / ADMISSION) != reservation or supervisor["reservation"] != reservation
                    or marker != {"pid": supervisor["pid"], "started": supervisor["started"]}
                    or supervisor["group"] != child.pid
                    or private_text(slot / "supervisor.pid", 16) != f"{child.pid}\n"
                    or not marker["started"] or process_start(marker["pid"]) != marker["started"]
                    or os.getpgid(marker["pid"]) != child.pid or os.getsid(marker["pid"]) != child.pid
                    or child.poll() is not None):
                raise ValueError("held provider launch readback differs")
            publish(slot / "held-alias-confirmed.json", encode(marker), 0o600)
            return child.pid
        time.sleep(0.05)
    raise ValueError("held provider start was not confirmed; reconcile the preserved reservation")


class AliasGuardian:
    def __init__(self, guardian, approval):
        self.guardian = guardian
        self.approval = approval

    def __getattr__(self, name):
        return getattr(self.guardian, name)

    def start_idle(self, slot, number, identity):
        return start_alias(self.guardian, slot, number, identity, self.approval)


def recover_alias(pool, options, now):
    slot = slot_for(pool, f"slot-{options.destination_slot}")
    with operation_lock(slot):
        approval = verify_route(pool, slot)
        use_source_imports(slot)
        if (approval["original_slot"] != options.original_slot
                or approval["generation"] != options.generation
                or approval["operation"] != options.operation
                or approval["checkpoint"] != options.successor_head
                or not options.successor_next_owner):
            raise ValueError("held recovery arguments differ from the exact approval")
        verify_checkout(slot, approval, require_cwd=False)
        verify_plugin(slot, approval)

        # Use the same guardian fence as the ordinary signed recovery operator.
        # Installation and rollback take only the isolated slot's locks.
        import guardian
        from detached_reassignment import RESERVATION, recover

        if guardian.root != pool or guardian.DETACHED_REASSIGNMENT_FENCE != RESERVATION:
            raise ValueError("guardian lacks the reviewed detached reassignment fence")
        with opened(pool / "guardian.lock", os.O_RDWR) as (fd, _):
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            idle = AliasGuardian(guardian, approval)
            # Check the exact signed ticket and signer before creating either
            # reservation. Recover revalidates all fences for the actual start.
            checked = argparse.Namespace(**(vars(options) | {"check": True}))
            evidence = recover(idle, checked, now)
            if any(evidence[name] != approval[name] for name in FIELDS):
                raise ValueError("signed held recovery evidence differs from the approval")
            return evidence if options.check else recover(idle, options, now)


def main():
    verify_entry(__file__, "recover-held.py")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    for name in ("original-slot", "destination-slot", "successor-slot", "revision"):
        parser.add_argument(f"--{name}", type=int, required=True)
    for name in ("generation", "original-head", "successor-generation", "successor-owner",
                 "successor-claim", "operation", "successor-head", "successor-next-owner"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--terminal-row-sha256", action="append", required=True)
    parser.set_defaults(activity_ticket=None, sequence=None, row_sha256=None)
    try:
        print(json.dumps(recover_alias(ROOT, parser.parse_args(), int(time.time())), sort_keys=True))
    except (AssertionError, KeyError, OSError, RuntimeError, sqlite3.Error, subprocess.SubprocessError,
            TypeError, ValueError):
        parser.exit(1, "Held alias recovery refused. Check the exact approval and preserved evidence.\n")


if __name__ == "__main__":
    main()
