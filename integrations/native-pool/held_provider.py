"""Verify the private, one-use authorization for a held provider launch."""
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time

from builder_roster import admitted_slot, builder_numbers
from detached_reassignment import ADMISSION, KEY, ORIGIN, RESERVATION, launch_once

AUTHORIZATION = "held-provider-authorization.json"
SUPERVISOR = "held-provider-supervisor.json"
LOCK_FD = "TIXOLOGY_NATIVE_HELD_LAUNCH_FD"
TRANSPORT = ("agent-launch.py", "codex_preflight.py")
SCOPE = ("--origin", ORIGIN, "--project", "tixology")
FIELDS = ("original_slot", "destination", "ticket", "generation", "signer", "operation")


def private_text(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd) as stream:
        info = os.fstat(fd)
        if info.st_mode != stat.S_IFREG | 0o600 or info.st_uid != os.getuid():
            raise ValueError("held provider record must be private")
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError("held provider record is too large")
        return data


def private_json(path):
    def unique(items):
        result = dict(items)
        if len(result) != len(items):
            raise ValueError("duplicate held provider record field")
        return result

    value = json.loads(private_text(path, 65536), object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise ValueError("invalid held provider record")
    return value


def authorized(pool, slot, binary, *, alias=None):
    if (slot.parent != pool or slot.resolve(strict=True) != slot
            or not re.fullmatch(r"slot-[1-9][0-9]*", slot.name)
            or int(slot.name[5:]) in builder_numbers(pool)):
        raise ValueError("held provider requires an isolated slot")
    approval = private_json(slot / AUTHORIZATION) if alias is None else alias
    number = approval.get("original_slot")
    if ((alias is None and set(approval) != {*FIELDS, "binary", "transport"}) or type(number) is not int
            or number not in builder_numbers(pool) or approval["destination"] != slot.name
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", approval["ticket"])
            or not all(re.fullmatch(KEY, approval[key]) for key in ("generation", "signer", "operation"))
            or binary != approval["binary"] or not Path(binary).is_absolute()
            or Path(binary).resolve(strict=True) != Path(binary)):
        raise ValueError("invalid held provider authorization")
    reservation = private_json(slot / RESERVATION)
    original = pool / f"slot-{number}"
    if (original.resolve(strict=True) != original
            or private_json(original / RESERVATION) != reservation
            or any(type(reservation.get(key)) is not type(approval[key])
                   or reservation[key] != approval[key] for key in FIELDS)
            or not re.fullmatch(KEY, reservation.get("held_launch_sha256", ""))
            or (alias is not None and reservation.get("successor_head") != alias["checkpoint"])):
        raise ValueError("held provider reservations differ from authorization")
    return reservation


def authorize_launch(pool, slot, binary, scripts):
    reservation = authorized(pool, slot, binary)
    transport = private_json(slot / AUTHORIZATION)["transport"]
    if transport != {name: sha256((scripts / name).read_bytes()).hexdigest() for name in TRANSPORT}:
        raise ValueError("held provider transport does not match the reviewed plugin")
    return reservation


def process_start(pid):
    return subprocess.check_output(
        ["/bin/ps", "-o", "lstart=", "-p", str(pid)],
        text=True, stdin=subprocess.DEVNULL, timeout=2,
    ).strip()


def publish_supervisor(slot, reservation, lock):
    if Path.cwd() != slot / "work" or os.getsid(0) != os.getpgrp():
        raise ValueError("held provider requires its dedicated worktree and session")
    record = dict(reservation=reservation, pid=os.getpid(), group=os.getpgrp(),
                  lock=lock.fileno(), started=process_start(os.getpid()))
    launch_once(slot / SUPERVISOR, record, lambda: None)
    return str(lock.fileno())


def parent_in_group(pid, group, ancestor):
    # The session broker leads the group. The native launcher keeps a distinct
    # PID across exec into agent-launch. Walk parents up to that launcher.
    for _ in range(32):
        if pid <= 1 or os.getpgid(pid) != group or os.getsid(pid) != group:
            break
        if pid == ancestor:
            return
        row = subprocess.check_output(
            ["/bin/ps", "-o", "ppid=,uid=", "-p", str(pid)],
            text=True, stdin=subprocess.DEVNULL, timeout=2,
        )
        pid, uid = map(int, row.split())
        if uid != os.getuid():
            break
    raise ValueError("held provider is outside its live supervisor ancestry")


def verify_lock(slot, record):
    value = os.environ.get(LOCK_FD, "")
    if not re.fullmatch(r"[3-9]|[1-9][0-9]{1,8}", value):
        raise ValueError("missing held provider lock descriptor")
    descriptor = int(value)
    if type(record.get("lock")) is not int or record["lock"] != descriptor:
        raise ValueError("held provider lock descriptor differs")
    fd = os.open(slot / "launch.lock", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb"):
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022
                or not os.path.samestat(info, os.fstat(descriptor))):
            raise ValueError("held provider inherited the wrong lock")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            pass
        else:
            raise ValueError("held provider lock was not held")
        # A new open of the same inode conflicts. Only the inherited open
        # file description can already hold the exclusive lock.
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return descriptor


def verify_signer(binary, reservation):
    command = [binary, *SCOPE]
    options = dict(stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
    subprocess.run([*command, "session", "check"], stdout=subprocess.DEVNULL, check=True, **options)
    signer = subprocess.check_output([*command, "pubkey"], text=True, **options).strip()
    if signer != reservation["signer"]:
        raise ValueError("held provider signer differs from admission")


def verify(pool, slot, *, alias=None):
    if Path.cwd() != slot / "work":
        raise ValueError("held provider requires its isolated worktree")
    binary = os.environ["TIXOLOGY_TURN_BINARY"]
    reservation = authorized(pool, slot, binary, alias=alias)
    if private_json(slot / ADMISSION) != reservation:
        raise ValueError("held provider admission differs from the reservation")
    record = private_json(slot / SUPERVISOR)
    group, ancestor = record.get("group"), record.get("pid")
    if (set(record) != {"reservation", "group", "pid", "lock", "started"}
            or record["reservation"] != reservation or type(group) is not int
            or type(ancestor) is not int or group <= 1 or ancestor <= 1
            or group != os.getpgrp() or group != os.getsid(0)
            or private_text(slot / "supervisor.pid", 16) != f"{group}\n"):
        raise ValueError("held provider supervisor differs from admission")
    parent_in_group(os.getppid(), group, ancestor)
    if not record["started"] or record["started"] != process_start(ancestor):
        raise ValueError("held provider supervisor start differs from admission")
    descriptor = verify_lock(slot, record)
    verify_signer(binary, reservation)
    return reservation, descriptor


def check_binding(slot, reservation):
    path = Path(os.environ["TIXOLOGY_TURN_BINDING"])
    if (path.name != "binding.json" or path.parent.parent != slot / "loop"
            or not path.parent.name.startswith("claim-") or path.resolve(strict=True) != path):
        raise ValueError("held provider binding is outside its isolated loop")
    binding = private_json(path)
    if (binding.get("origin") != ORIGIN or binding.get("project") != "tixology"
            or binding.get("signer") != reservation["signer"]
            or binding.get("generation") == reservation["generation"]
            or binding.get("ticket") == reservation["ticket"]
            or not all(re.fullmatch(KEY, binding.get(key, "")) for key in ("claim", "generation"))
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", binding.get("ticket", ""))):
        raise ValueError("held provider binding differs from its authorized signer or scope")
    result = subprocess.check_output(
        [os.environ["TIXOLOGY_TURN_BINARY"], *SCOPE, "status", binding["ticket"]],
        stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True, timeout=5,
    )
    status = json.loads(result)
    if (status.get("id") != binding["ticket"] or status.get("status") != "claimed"
            or status.get("claimant") != binding["signer"]
            or status.get("generation") != binding["generation"]
            or type(status.get("expires_at")) is not int or status["expires_at"] <= time.time()):
        raise ValueError("held provider binding is not the current signed claim")
    return path, binding


def admit_wrapper(pool, slot, arguments, *, alias=None):
    if alias is None and not os.path.lexists(slot / AUTHORIZATION):
        admitted_slot(pool, slot)
        return None
    reservation, descriptor = verify(pool, slot, alias=alias)
    if arguments[:3] == ["app-server", "--listen", "stdio://"]:
        binding = os.environ.get("TIXOLOGY_TURN_BINDING")
        if binding:
            if private_json(slot / "held-provider-probe.json") != reservation:
                raise ValueError("held provider startup probe is missing")
            _, bound = check_binding(slot, reservation)
            launch_once(slot / "held-provider-bound-probe.json", bound, lambda: None)
        else:
            launch_once(slot / "held-provider-probe.json", reservation, lambda: None)
    elif arguments[:3] == ["-a", "never", "exec"]:
        _, bound = check_binding(slot, reservation)
        if private_json(slot / "held-provider-bound-probe.json") != bound:
            raise ValueError("held provider bound probe differs from the current claim")
        launch_once(slot / "held-provider-rollover.json",
                    dict(binding=bound, wrapper=os.getpid()), lambda: None)
    else:
        raise ValueError("unsupported held provider entry point")
    return descriptor


def admit_rollover(pool, slot, *, alias=None):
    if alias is None and not os.path.lexists(slot / AUTHORIZATION):
        admitted_slot(pool, slot)
        return None
    reservation, descriptor = verify(pool, slot, alias=alias)
    path, bound = check_binding(slot, reservation)
    if private_json(slot / "held-provider-rollover.json") != dict(binding=bound, wrapper=os.getppid()):
        raise ValueError("held rollover is outside its provider wrapper")
    # Only the verified wrapper passes the pipe, with its PID in the message.
    # The launch lock alone remains in the supervisor and the wrapper.
    value = os.environ["TIXOLOGY_NATIVE_HELD_ROLLOVER_FD"]
    if not re.fullmatch(r"[3-9]|[1-9][0-9]{1,8}", value):
        raise ValueError("missing held rollover pipe")
    permit = int(value)
    if not stat.S_ISFIFO(os.fstat(permit).st_mode):
        raise ValueError("invalid held rollover pipe")
    os.set_blocking(permit, False)
    with os.fdopen(permit, "rb") as stream:
        if stream.read(32) != f"{os.getppid()}\n".encode():
            raise ValueError("held rollover is outside its provider wrapper")
    os.close(descriptor)
    return path


def run_rollover(command, descriptor):
    if descriptor is None:
        subprocess.run(command, check=True)
        return
    read, write = os.pipe()
    try:
        with os.fdopen(write, "wb") as permit:
            permit.write(f"{os.getpid()}\n".encode())
        environment = {**os.environ, "TIXOLOGY_NATIVE_HELD_ROLLOVER_FD": str(read)}
        subprocess.run(command, check=True, env=environment, pass_fds=(descriptor, read))
    finally:
        os.close(read)
