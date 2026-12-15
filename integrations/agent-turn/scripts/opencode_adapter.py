"""Session-scoped OpenCode V2 adapter for confirmed Stop and reset barriers."""

from contextlib import contextmanager
import json
import re
import signal
from urllib.parse import quote
from time import monotonic, sleep


class RecoveryHold(ValueError):
    """The session cannot prove an authorized continuation."""


class UnconfirmedExit(RecoveryHold):
    """The adapter could not stop the old native session safely."""


EXIT_UNCONFIRMED = 78


class Cancelled(Exception):
    def __init__(self, signum):
        self.signum = signum


class Cancellation:
    signals = (signal.SIGINT, signal.SIGHUP, signal.SIGTERM)

    def __init__(self):
        self.active = True

    def receive(self, signum, _frame):
        if self.active:
            self.active = False
            raise Cancelled(signum)

    def __enter__(self):
        self.handlers = {signum: signal.signal(signum, self.receive) for signum in self.signals}
        return self

    def __exit__(self, *_):
        for signum, handler in self.handlers.items():
            signal.signal(signum, handler)

    @contextmanager
    def defer(self):
        previous = signal.pthread_sigmask(signal.SIG_BLOCK, self.signals)
        try:
            yield
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous)


class OpenCodeSession:
    def __init__(self, session, request, *, timeout=30):
        if not isinstance(session, str) or not re.fullmatch(r"ses_[A-Za-z0-9_]{1,80}", session):
            raise RecoveryHold("invalid OpenCode session identity")
        self.session = session
        self.base = f"/api/session/{session}"
        self.request = request
        self.timeout = timeout
        self.stop = None
        self.held = False
        self.idle = None
        self.reset = None

    def acknowledged_item(self, route, payload, kind):
        reply = self.request(f"{self.base}/{route}", payload, timeout=self.timeout)["data"]
        item = reply.get("id")
        if (reply.get("sessionID") != self.session or reply.get("type") != kind
                or not isinstance(item, str) or not re.fullmatch(r"msg_[A-Za-z0-9_]{1,80}", item)):
            raise RecoveryHold(f"invalid OpenCode {kind} admission receipt")
        return item

    def messages(self, timeout):
        deadline = monotonic() + timeout
        route = f"{self.base}/message?limit=100"
        query = "&order=asc"
        seen = set()
        messages = []
        for _ in range(8):
            remaining = deadline - monotonic()
            if remaining <= 0:
                break
            page = self.request(route + query, timeout=remaining)
            records = page["data"]
            messages.extend(records)
            cursor = (page.get("cursor") or {}).get("next")
            if not records or not cursor:
                return messages
            if not isinstance(cursor, str) or cursor in seen:
                raise RecoveryHold("OpenCode transcript cursor failed to advance")
            seen.add(cursor)
            query = "&cursor=" + quote(cursor, safe="")
        raise RecoveryHold("OpenCode transcript exceeds the acknowledgment window")

    def durable(self, item, completed):
        deadline = monotonic() + self.timeout
        self.request(f"/api/experimental/session/{self.session}/wait", {}, timeout=self.timeout)
        while (remaining := deadline - monotonic()) > 0:
            messages = self.messages(remaining)
            for index, message in enumerate(messages):
                if message["id"] == item:
                    if completed(messages, index):
                        return messages
                    break
            sleep(min(0.05, max(0, deadline - monotonic())))
        raise RecoveryHold("OpenCode did not acknowledge the exact queued operation")

    def compaction_after_stop(self, messages, index):
        if not index or messages[index - 1]["id"] != self.idle:
            raise RecoveryHold("another operation intervened before the OpenCode compaction")
        if any(row["type"] != "idle" for row in messages[index + 1:]):
            raise RecoveryHold("another operation intervened after the OpenCode compaction")
        return completed_compaction(messages[index])

    def verify_empty_inbox(self):
        if self.request(f"{self.base}/inbox", timeout=self.timeout)["data"]:
            raise RecoveryHold("another OpenCode operation is queued")

    def prompt(self, text):
        if self.stop or self.held:
            raise RecoveryHold("OpenCode continuation is held until the exact Stop is compacted")
        self.held = True
        if self.reset:
            messages = self.messages(self.timeout)
            if not any(row["id"] == self.reset and self.compaction_after_stop(messages, index)
                       for index, row in enumerate(messages)):
                raise RecoveryHold("OpenCode compaction acknowledgment disappeared")
            self.verify_empty_inbox()
        item = self.acknowledged_item("prompt", {"text": text}, "user")
        messages = self.durable(item, completed_turn)
        self.idle = messages[-1]["id"]
        self.stop, self.held, self.reset = item, False, None
        return item

    def compact(self, acknowledged_stop):
        if self.held or not self.stop or self.stop != acknowledged_stop:
            raise RecoveryHold("OpenCode compaction requires the exact acknowledged Stop")
        self.held = True
        item = self.acknowledged_item("compact", {}, "compaction")
        self.durable(item, self.compaction_after_stop)
        self.verify_empty_inbox()
        self.stop, self.held, self.reset = None, False, item
        return item

    def interrupt(self):
        result = self.request(f"{self.base}/interrupt", {}, timeout=5)
        if not isinstance(result, dict) or type(result.get("interrupted")) is not bool:
            raise RecoveryHold("OpenCode returned an invalid interruption acknowledgment")
        if self.request(f"/api/experimental/session/{self.session}/wait", {}, timeout=5) is not None:
            raise RecoveryHold("OpenCode returned an invalid idle acknowledgment")



def completed_turn(messages, index):
    message, following = messages[index], messages[index + 1:]
    if message["type"] != "user":
        raise RecoveryHold("OpenCode Stop identity is not a user turn")
    if not following:
        return False
    if any(record["type"] == "user" for record in following):
        raise RecoveryHold("another user turn intervened before OpenCode Stop")
    last = following[-1]
    if last["type"] != "idle":
        return False
    if last.get("outcome") != "succeeded":
        raise RecoveryHold("OpenCode execution ended without an acknowledged Stop")
    assistant = next((part for part in reversed(following) if part["type"] == "assistant"), None)
    if not assistant or assistant.get("finish") != "stop" or not assistant.get("time", {}).get("completed"):
        raise RecoveryHold("OpenCode idle transition has no completed final assistant step")
    return True


def completed_compaction(message):
    if message["type"] != "compaction":
        raise RecoveryHold("OpenCode reset identity is not a compaction")
    if message.get("status") == "failed":
        raise RecoveryHold("OpenCode rejected the exact compaction request")
    return message.get("status") == "completed"


def request_from_environment(env):
    """Use only a configured local controller; never forward Tix credentials."""
    from base64 import b64encode
    from contextlib import closing
    from http.client import HTTPConnection
    from urllib.parse import urlsplit

    target = urlsplit(env.get("TIXOLOGY_OPENCODE_URL", ""))
    password = env.get("OPENCODE_PASSWORD")
    if (target.scheme != "http" or target.hostname != "127.0.0.1" or target.port is None
            or target.path not in {"", "/"} or target.query or target.fragment
            or target.username is not None or not password):
        raise RecoveryHold("OpenCode requires a password-protected 127.0.0.1 V2 server")
    authorization = b64encode(f"opencode:{password}".encode()).decode()
    headers = {"Content-Type": "application/json", "Authorization": f"Basic {authorization}"}

    def request(path, data=None, timeout=5, *, method=None):
        with closing(HTTPConnection(target.hostname, target.port, timeout=timeout)) as connection:
            connection.request(method or ("GET" if data is None else "POST"), path,
                               body=None if data is None else json.dumps(data), headers=headers)
            with closing(connection.getresponse()) as response:
                if response.status not in {200, 204}:
                    raise RecoveryHold(f"OpenCode returned HTTP {response.status} for {path}")
                raw = response.read(2 * 1024 * 1024 + 1)
        if len(raw) > 2 * 1024 * 1024:
            raise RecoveryHold("OpenCode acknowledgment exceeded 2 MiB")
        return json.loads(raw) if raw else None

    return request


def managed_arguments(arguments):
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--managed-http", action="store_true", required=True)
    parser.add_argument("--follow-up")
    parser.add_argument("prompt")
    return parser.parse_args(arguments)


def main():
    import os
    import sys

    import assignment

    if not os.environ.get(assignment.ACTIVATION):
        return 0
    if sys.argv[1:] == ["--verify"]:
        activation = assignment.load(os.environ)
        assignment.authorize(activation, json.load(sys.stdin), os.environ)
        return 0

    args = managed_arguments(sys.argv[1:])
    with Cancellation() as cancellation:
        try:
            return run_managed(args, cancellation)
        except Cancelled as error:
            return 128 + error.signum


def run_managed(args, cancellation):
    from hashlib import sha256
    import os
    from pathlib import Path
    import subprocess
    import sys
    from uuid import NAMESPACE_URL, uuid5

    import assignment
    from detached_handoff import load as load_handoff
    from intake import CONTEXT, read_snapshot, require_startup, start_content
    from tix_command import recovery_deadline

    cwd = Path.cwd().resolve()
    request = request_from_environment(os.environ)
    activation = assignment.load(os.environ, current_host=True)
    if activation["host"] != "opencode":
        raise RecoveryHold("OpenCode adapter received a different host assignment")
    binding = Path(activation["binding_path"])
    intake = Path(os.environ[CONTEXT])
    snapshot, raw = read_snapshot(intake)
    brief = "execution_brief" in snapshot
    if not brief:
        assignment.verify_current(assignment.delivery_proof(activation), binding, os.environ, recovery_deadline(3000))
    if sha256(raw).hexdigest() != activation["context_sha256"]:
        raise RecoveryHold("OpenCode intake differs from the authorized assignment")
    intake_prompt = start_content(intake, activation["binding"])

    native = None
    started = False
    try:
        # Resolve the exact ID first so a signal while the admission response
        # is in flight cannot strand an untracked native session.
        with cancellation.defer():
            created = request("/api/session", {"title": "Tixology worker"})["data"]
            native = OpenCodeSession(created["id"], request)
        if Path(created["location"]["directory"]).resolve() != cwd:
            raise RecoveryHold("OpenCode assigned a different workspace")
        session = str(uuid5(NAMESPACE_URL, f"opencode:{native.session}"))
        common = {"session_id": session, "cwd": str(cwd)}
        scripts = Path(__file__).resolve().parent

        def hook(script, event, *arguments):
            reply = subprocess.run([sys.executable, str(script), *arguments],
                                   input=json.dumps({**common, **event}), text=True,
                                   capture_output=True, check=True, timeout=35)
            return json.loads(reply.stdout) if reply.stdout else None

        hook(scripts / "intake-hook.py", {"hook_event_name": "SessionStart", "source": "startup"}, assignment.FLAG)
        require_startup(os.environ)
        turn_hook = scripts / "turn-update.py"
        prompts = [args.prompt] if args.follow_up is None else [args.prompt, args.follow_up]
        for index, text in enumerate(prompts):
            if index > 0 or not brief:
                hook(Path(__file__), {"hook_event_name": "Verify"}, "--verify")
            prompt = f"{intake_prompt}\n\n{text}" if index == 0 else text
            started = True
            stop = native.prompt(prompt)
            hook(turn_hook, {"hook_event_name": "Stop", "opencode_message_id": stop}, "stop", assignment.FLAG)
            updates = hook(turn_hook, {}, "status")
            if not updates or updates[-1]["turn_id"] != f"opencode:{stop}" or updates[-1]["delivery"] != "accepted":
                raise RecoveryHold("OpenCode Stop delivery is unacknowledged")
            if index == 0 and args.follow_up is not None:
                if updates[-1]["state"] is not None or load_handoff(binding):
                    raise RecoveryHold("OpenCode follow-up cannot proceed after a release decision")
                hook(Path(__file__), {"hook_event_name": "Verify"}, "--verify")
                compacted = native.compact(stop)
                print(json.dumps({"event": "opencode_compaction_acknowledged", "operation": compacted}), flush=True)
    except (Cancelled, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as failure:
        cancellation.active = False
        if native is None:
            raise UnconfirmedExit("OpenCode session creation could not be reconciled") from failure
        try:
            if started or isinstance(failure, Cancelled):
                native.interrupt()
            else:
                request(native.base, timeout=5, method="DELETE")
        except (OSError, ValueError, KeyError, TypeError) as error:
            raise UnconfirmedExit("old OpenCode session did not acknowledge cancellation") from error
        raise
    return 0


if __name__ == "__main__":
    import subprocess
    import sys

    try:
        sys.exit(main())
    except UnconfirmedExit as error:
        print(f"OpenCode assignment held: {error}", file=sys.stderr)
        sys.exit(EXIT_UNCONFIRMED)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f"OpenCode assignment held: {error}", file=sys.stderr)
        sys.exit(1)
