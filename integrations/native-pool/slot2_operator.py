"""Supervise one exact Slot 2 pilot in a separately enrolled destination."""

from contextlib import contextmanager
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

from detached_reassignment import launch_once
from slot2_qualification import (
    EXACT_STATE, ID, KEY, ORIGIN, PROJECT, READ_ERRORS, absent, digest, directory, dry_proof,
    observe, private_json, signed_turns, unique_fields,
)
from retained_admission import checked_file


PROTOCOL = "slot2-exact-start-v1"
INTENT = "intent.json"
ATTEMPT = "worker-attempt.json"
CONFIRMED = "worker-confirmed.json"


class Refused(ValueError):
    pass


class BrokerSession:
    """Use the destination's existing broker for reads, binding, and one-shot launch."""

    def __init__(self, guardian, destination_number, launcher, host, *, env=None):
        self.guardian = guardian
        self.number = destination_number
        self.broker_pid = os.getppid()
        self.destination = directory(guardian.root / f"slot-{destination_number}")
        self.work = directory(self.destination / "work")
        identity = guardian.selected(self.destination, self.number)
        binary, _ = guardian.runtime(identity)
        self.binary = Path(binary)
        self.launcher = Path(launcher)
        self.host = tuple(map(str, host))
        self.env = dict(os.environ if env is None else env)
        forbidden = (
            "TIXOLOGY_PROFILE", "TIXOLOGY_IDENTITY_FILE", "TIXOLOGY_SITE", "TIXOLOGY_SECRET_KEY",
            "TIXOLOGY_ACCESS_TOKEN", "TIXOLOGY_LEASE_TOKEN", "TIXOLOGY_TURN_BINDING",
            "TIXOLOGY_TURN_WORKSPACE", "TIXOLOGY_TURN_WORKSPACE_PIN", "TIXOLOGY_ATTACHED_FD",
            "TIXOLOGY_HOST_START_GATE_FD",
        )
        if (any(name in self.env for name in forbidden)
                or not self.host or not all(self.env.get(name) for name in (
                    "TIXOLOGY_SESSION_SOCKET", "TIXOLOGY_SESSION_CAPABILITY", "TIXOLOGY_SESSION_INVENTORY"))
                or Path(self.host[0]).name not in ("agy", "claude", "codex")):
            raise Refused("an unbound enrolled broker and supported one-shot host are required")
        self.env.update(TIXOLOGY_ORIGIN=ORIGIN, TIXOLOGY_PROJECT=PROJECT,
                        TIXOLOGY_TURN_BINARY=str(self.binary), PYTHONDONTWRITEBYTECODE="1")

    def run(self, command, *, binding=None, payload=None, timeout=30):
        env = self.env if binding is None else {**self.env, "TIXOLOGY_TURN_BINDING": str(binding)}
        stdin = {"stdin": subprocess.DEVNULL} if payload is None else {"input": payload}
        return subprocess.run(command, cwd=self.work, env=env, text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=timeout, check=True, **stdin).stdout

    def signed(self, *args):
        output = self.run([self.binary, *args])
        return output.strip() if args == ("pubkey",) else json.loads(output)

    def enrollment(self):
        identity = self.guardian.selected(self.destination, self.number)
        binary, env = self.guardian.runtime(identity)
        state = str(self.destination / "activity-state")
        if (Path(binary) != self.binary or self.env.get("XDG_STATE_HOME") != state
                or env.get("XDG_STATE_HOME") != state):
            raise Refused("broker runtime differs from the destination")
        row = self.signed("credentials", "workspace")
        self.run([self.binary, "session", "check"])
        if row["public_key"] != identity["public_key"] or self.signed("pubkey") != row["public_key"]:
            raise Refused("broker key differs from checkout enrollment")
        files = []
        for source in (self.binary, self.launcher, Path(self.host[0])):
            if not source.is_absolute() or source.resolve(strict=True) != source:
                raise Refused("runtime files must use canonical paths")
            with checked_file(source, private=False) as stream:
                fingerprint = sha256()
                for chunk in iter(lambda: stream.read(64 * 1024), b""):
                    fingerprint.update(chunk)
            files.append((str(source), fingerprint.hexdigest()))
        return {**row, "runtime": digest([files, self.host])}

    def claim(self, operation, state):
        # Send the checked operation even on replay. claim-exact independently
        # compares it with its own private journal before it can send a POST.
        return json.loads(self.run(
            [self.binary, "claim-exact", "--operation", "-", "--state-dir", state],
            payload=json.dumps(operation)))

    def confirm_binding(self, path):
        self.run([self.binary, "session", "check"], binding=path)

    def launch(self, path, binding):
        if private_json(path) != binding:
            raise Refused("the private binding changed before launch")
        env = {**self.env, "TIXOLOGY_TURN_BINDING": str(path)}
        # Let the foreground launcher reap the pilot. A caller that loses this
        # response must reconcile the receipts before it can report a result.
        subprocess.run([sys.executable, "-B", self.launcher, "--expected-signer", binding["signer"],
                        "--", *self.host], cwd=self.work, env=env, start_new_session=True,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       check=True)


class DestinationReads:
    """Route destination proof reads through the broker that performs the acquisition."""

    def __init__(self, guardian, session, destination, identity):
        self.guardian, self.session = guardian, session
        self.destination, self.identity = destination, identity
        self.destination_broker_pid = getattr(session, "broker_pid", None)

    def __getattr__(self, name):
        return getattr(self.guardian, name)

    def selected(self, slot, number):
        identity = self.guardian.selected(slot, number)
        if (slot == self.destination) != (identity == self.identity):
            raise Refused("the exact destination enrollment is ambiguous or changed")
        return identity

    def signed_command(self, identity, *args):
        if identity == self.identity:
            return self.session.signed(*args)
        return self.guardian.signed_command(identity, *args)

    def signed_status(self, identity, ticket):
        if identity == self.identity:
            return self.session.signed("status", ticket)
        return self.guardian.signed_status(identity, ticket)


@contextmanager
def destination_lock(destination):
    fd = os.open(directory(destination), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise Refused("unsafe destination directory")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield info
    finally:
        os.close(fd)


def current_request(signed, ticket, sequence, coordinator, proof, owner, task_path):
    last = sequence - 1
    found = None
    for row in signed_turns(signed, ticket, last):
        order = row["sequence"]
        if type(order) is not int or order <= last or row["task_id"] != ticket:
            raise Refused("invalid signed request history")
        last = order
        if row["owner"] == coordinator:
            if order != sequence or row["kind"] != "comment":
                raise Refused("coordinator request is no longer current")
            found = row
    if found is None:
        raise Refused("missing coordinator request")
    request = json.loads(found["comment"], object_pairs_hook=unique_fields)
    if (set(request) != {"protocol", "proof", "operation"} or request["protocol"] != PROTOCOL
            or request["proof"] != proof):
        raise Refused("coordinator request differs from the dry proof")
    operation = request["operation"]
    inputs = operation["request"]
    exact = inputs["exact"]
    prior = exact["previous_generation"]
    if (set(operation) != {"origin", "project", "ticket", "request"}
            or (operation["origin"], operation["project"], operation["ticket"]) != (ORIGIN, PROJECT, ticket)
            or set(inputs) != {"lease_seconds", "exact"} or type(inputs["lease_seconds"]) is not int
            or not 1 <= inputs["lease_seconds"] <= 3600
            or set(exact) != {"operation_id", "path", "signer", "grant", "version", "previous_generation"}
            or (exact["path"], exact["signer"]) != (task_path, owner)
            or not KEY.fullmatch(exact["operation_id"]) or not ID.fullmatch(exact["grant"])
            or type(exact["version"]) is not int or not 1 <= exact["version"] <= 9_007_199_254_740_991
            or (prior is not None and not KEY.fullmatch(prior))):
        raise Refused("invalid exact claim operation")
    return operation, digest(found)


def private_directory(path):
    info = directory(path).stat()
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise Refused("unsafe exact state directory")
    return info


def match_binding(path, operation, reply):
    exact = operation["request"]["exact"]
    binding = private_json(path)
    if (binding != {"origin": ORIGIN, "project": PROJECT, "ticket": operation["ticket"],
                    "signer": exact["signer"], "claim": reply["claim_id"], "generation": reply["generation"]}
            or not all(KEY.fullmatch(binding[key]) for key in ("claim", "generation"))
            or set(reply) != {"task", "claim_id", "generation", "claim_grant_id", "revision", "expires_at"}
            or reply["task"] != {"id": operation["ticket"], "path": exact["path"]}
            or reply["claim_grant_id"] != exact["grant"]
            or type(reply["revision"]) is not int or reply["revision"] < 1
            or type(reply["expires_at"]) is not int or reply["expires_at"] < 1):
        raise Refused("claim-exact result differs from its private binding")
    return binding


def verify_lease(signed, binding, operation, revision, now):
    ticket, owner, generation, claim = (binding[k] for k in ("ticket", "signer", "generation", "claim"))
    exact = operation["request"]["exact"]
    route = f"/tasks/{ticket}/claim-enrollment?grant={exact['grant']}&generation={generation}&claim_id={claim}"
    enrollment = signed("request", "GET", route)
    grant = enrollment["grant"]
    effective = signed("request", "GET", f"/tasks/{ticket}/revision/effective")
    status = signed("status", ticket)
    if ((enrollment["task_id"], enrollment["generation"], enrollment["claim_id"],
         grant["id"], grant["recipient"]) != (ticket, generation, claim, exact["grant"], owner)
            or (status["id"], status["path"], status["status"], status["claimant"], status["generation"])
            != (ticket, exact["path"], "claimed", owner, generation)
            or (effective["task"]["id"], effective["task"]["path"], effective["revision"])
            != (ticket, exact["path"], revision)
            or type(status["expires_at"]) is not int or status["expires_at"] <= now()):
        raise Refused("signed lease differs from the private binding")
    return status


def worker_readback(guardian, state, signed, attempt, operation, now):
    binding_path = state / "binding.json"
    binding = attempt["binding"]
    receipt_path = binding_path.with_suffix(".json.exit.json")
    startup_path = binding_path.with_suffix(".json.session.json")
    receipt = private_json(receipt_path)
    startup = private_json(startup_path)
    pids = (receipt["pid"], receipt["supervisor_pid"])
    if (receipt["binding"] != binding or receipt["state"] != "review_required"
            or type(receipt["exit_status"]) is not int or receipt["exit_status"] != 0
            or not isinstance(receipt["process_start"], str) or not receipt["process_start"]
            or receipt["renewal"] not in ("not_attempted", "confirmed")
            or startup["binding"] != {key: binding[key] for key in ("project", "ticket", "claim")}
            or startup["host"] not in ("agy", "claude", "codex")
            or not re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", startup["session"])
            or not KEY.fullmatch(startup["digest"])
            or len(set(pids)) != 2 or any(type(pid) is not int or pid < 2 for pid in pids)
            or any(guardian.expiry.process_birth(pid) is not None
                   or not guardian.process_group_clear(pid) for pid in pids)):
        raise Refused("one-shot process receipt is unconfirmed")
    verify_lease(signed, binding, operation, attempt["revision"], now)
    if (private_json(receipt_path) != receipt or private_json(binding_path) != binding
            or private_json(startup_path) != startup or private_json(state / ATTEMPT) != attempt
            or digest(private_json(state / INTENT)) != attempt["intent"]
            or private_json(state / "operation.json") != operation):
        raise Refused("operator or host evidence changed during readback")
    confirmation = {"attempt": digest(attempt), "receipt": digest(receipt), "startup": digest(startup)}
    if absent((state / CONFIRMED,)):
        launch_once(state / CONFIRMED, confirmation, lambda: None)
        return {"status": "confirmed", "binding": binding}
    if private_json(state / CONFIRMED) != confirmation:
        raise Refused("confirmed process receipt changed")
    return {"status": "already_attempted"}


def supervise(guardian, session, destination_number, ticket, task_path, turn_sequence,
              historical_generation, *, request_sequence, expected_proof, now=time.time,
              clock=time.monotonic):
    """Run under an already selected, unbound destination signing session."""
    stage = "blocked"
    try:
        if (type(destination_number) is not int or destination_number < 1
                or type(turn_sequence) is not int or type(request_sequence) is not int
                or not 0 < turn_sequence < request_sequence or not KEY.fullmatch(expected_proof)):
            raise Refused("invalid operator inputs")
        destination = directory(guardian.root) / f"slot-{destination_number}"
        if destination_number == 2:
            raise Refused("the reserved slot cannot be the exact destination")
        state = destination / EXACT_STATE
        with destination_lock(destination) as opened:
            identity = guardian.selected(destination, destination_number)
            reads = DestinationReads(guardian, session, destination, identity)
            inputs = (reads, destination_number, ticket, task_path, turn_sequence, historical_generation)
            fresh = absent((state,))
            snapshot = (dry_proof(*inputs, clock=clock) if fresh else
                        observe(*inputs, clock=clock, target_required=False, resuming=True))
            if snapshot["status"] != "qualified" or (fresh and snapshot["digest"] != expected_proof):
                raise Refused("complete dry proof did not match")
            owner, coordinator = snapshot["owner"], snapshot["coordinator"]

            signed = session.signed

            def enrollment():
                row = session.enrollment()
                if ((row["origin"], row["project"], row["public_key"]) != (ORIGIN, PROJECT, owner)
                        or not isinstance(row["profile"], str) or not row["profile"].strip()):
                    raise Refused("destination broker or enrollment differs")
                return digest(row)

            def request():
                return current_request(signed, ticket, request_sequence, coordinator, expected_proof, owner, task_path)

            enrolled = enrollment()
            operation, request_digest = request()
            intent = {"proof": expected_proof, "fence": snapshot["fence"], "request": request_digest,
                      "operation": digest(operation), "enrollment": enrolled}
            journal_path, binding_path = (state / name for name in ("operation.json", "binding.json"))

            def check_fence(*, require_ready):
                started = clock()
                checked = (dry_proof(*inputs, clock=clock, resuming=not absent((state,))) if require_ready else
                           observe(*inputs, clock=clock, target_required=False, resuming=True))
                current = directory(destination).stat()
                if (checked["status"] != "qualified" or checked["fence"] != intent["fence"]
                        or (require_ready and (checked["digest"] != expected_proof
                                               or checked["version"] != operation["request"]["exact"]["version"]))
                        or (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino)
                        or guardian.selected(destination, destination_number) != identity
                        or enrollment() != enrolled or request() != (operation, request_digest)
                        or not 0 <= clock() - started <= 60):
                    raise Refused("current custody, enrollment, dry proof, or request changed")

            if fresh:
                check_fence(require_ready=True)
                state.mkdir(mode=0o700)
                launch_once(state / INTENT, intent, lambda: None)
            state_info = private_directory(state)

            def check_intent():
                current = private_directory(state)
                if ((state_info.st_dev, state_info.st_ino) != (current.st_dev, current.st_ino)
                        or private_json(state / INTENT) != intent):
                    raise Refused("retained acquisition intent differs")

            check_intent()
            journal_exists = not absent((journal_path,))
            if journal_exists and private_json(journal_path) != operation:
                raise Refused("retained exact operation differs")
            if not absent((state / ATTEMPT,)):
                stage = "worker_unconfirmed"
                attempt = private_json(state / ATTEMPT)
                if (not journal_exists or set(attempt) != {"intent", "binding", "revision"}
                        or type(attempt["revision"]) is not int or attempt["revision"] < 1
                        or attempt["intent"] != digest(intent) or attempt["binding"] != private_json(binding_path)):
                    raise Refused("worker attempt differs from exact acquisition")
                return worker_readback(guardian, state, signed, attempt, operation, now)

            target = signed("status", ticket)
            if (target["id"], target["path"]) != (ticket, task_path):
                raise Refused("signed target differs")
            if target["status"] != "open" and not (
                    journal_exists and target["status"] == "claimed" and target.get("claimant") == owner):
                raise Refused("no exact acquisition to resume")
            check_fence(require_ready=target["status"] == "open")
            check_intent()
            if ((journal_exists and private_json(journal_path) != operation)
                    or (not journal_exists and not absent((journal_path, binding_path)))):
                raise Refused("unexpected or changed claim state")
            stage = "acquisition_unconfirmed"
            reply = session.claim(operation, state)
            if private_json(journal_path) != operation:
                raise Refused("claim-exact did not retain the authorized operation")
            binding = match_binding(binding_path, operation, reply)
            revision = reply["revision"]
            lease = verify_lease(signed, binding, operation, revision, now)
            if (lease["expires_at"] != reply["expires_at"]
                    or target["status"] == "claimed" and target["generation"] != binding["generation"]):
                raise Refused("signed lease expiry differs from the acquisition")
            session.confirm_binding(binding_path)

            stage = "blocked"
            check_fence(require_ready=False)
            check_intent()
            if (private_json(journal_path) != operation or private_json(binding_path) != binding
                    or not absent(binding_path.with_suffix(suffix) for suffix in (
                        ".json.exit.json", ".json.host.lock", ".json.lock", ".json.session.json"))):
                raise Refused("destination has unexpected worker activity")
            verify_lease(signed, binding, operation, revision, now)
            attempt = {"intent": digest(intent), "binding": binding, "revision": revision}

            def launch():
                if request() != (operation, request_digest):
                    raise Refused("coordinator request changed before launch")
                session.launch(binding_path, binding)

            stage = "worker_unconfirmed"
            try:
                launch_once(state / ATTEMPT, attempt, launch)
            except subprocess.SubprocessError:
                # The one-shot may have finished even when the caller lost its response.
                pass
            return worker_readback(guardian, state, signed, attempt, operation, now)
    except (IndexError, *READ_ERRORS):
        return {"status": stage}
