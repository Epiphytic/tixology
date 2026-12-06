"""Run plain CLI approval recovery with separate signers on disposable hosts."""

import argparse
import json
import os
from pathlib import Path
import selectors
import subprocess
import tempfile
import time

from run import native, worker


def check(cli, origin, state):
    base = {key: value for key, value in os.environ.items() if not key.startswith("TIXOLOGY_")}
    base.update(
        TIXOLOGY_ORIGIN=origin,
        TIXOLOGY_PROJECT="review-recovery",
        XDG_CONFIG_HOME=str(state / "config"),
        XDG_STATE_HOME=str(state / "state"),
    )

    def command(key, *args):
        return [cli, *args], {**base, "TIXOLOGY_SECRET_KEY": f"{key:064x}"}

    def call(key, *args, data=None):
        argv, env = command(key, *args)
        result = subprocess.run(
            argv, cwd=state, env=env, text=True, input=data, capture_output=True, check=True, timeout=10,
        ).stdout
        return result.strip() if args == ("pubkey",) else json.loads(result)

    call(1, "bootstrap")
    call(1, "request", "POST", "/nodes", "--json", "-", data=json.dumps({
        "id": "target", "path": "/task/target/", "title": "Original",
    }))
    for name, actions, key in [
        ("worker", ["read", "claim", "suggest"], 2),
        ("reviewer", ["read", "approve"], 3),
    ]:
        call(1, "delegate", "-", data=json.dumps({
            "id": name, "parent_id": "root-task", "recipient": call(key, "pubkey"),
            "branch": "/task/target/", "actions": actions,
        }))
    claim = call(2, "claim", "target", "--lease-seconds", "60")
    proposal = call(2, "suggest", "-", data=json.dumps({
        "kind": "ticket_edit", "target_id": "target", "expected_version": 1, "title": "Reviewed",
    }))["id"]
    argv, env = command(3, "--debug", "approve", proposal)
    opt_out = subprocess.run(
        argv, cwd=state, env={**env, "TIXOLOGY_RECOVERY_BUDGET_MS": "0"},
        capture_output=True, timeout=5,
    )
    assert opt_out.returncode == 1, opt_out.stderr.decode(errors="replace")
    assert b"task has retained work" in opt_out.stderr
    zero_budget_requests = [
        event for event in trace_events(opt_out.stderr) if event.get("kind") == "request"
    ]
    assert [event.get("http_status") for event in zero_budget_requests] == [409]
    assert call(2, "approvals", "show", proposal)["outcome"] == "pending"
    started = time.monotonic()
    reviewer = subprocess.Popen(argv, cwd=state, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        pending_input = b""
        with selectors.DefaultSelector() as selector:
            selector.register(reviewer.stderr, selectors.EVENT_READ)
            while time.monotonic() - started < 5:
                if not selector.select(timeout=0.25):
                    continue
                chunk = os.read(reviewer.stderr.fileno(), 8192)
                if not chunk:
                    raise AssertionError("reviewer exited before emitting the retained-work 409")
                pending_input += chunk
                if any(
                    event.get("kind") == "request" and event.get("http_status") == 409
                    for event in trace_events(pending_input)
                ):
                    break
            else:
                raise AssertionError("reviewer did not observe a retained-work 409")

        state_before = call(2, "approvals", "show", proposal)
        assert state_before["outcome"] == "pending"
        assert call(2, "read", "target")["version"] == 1
        released_at = time.monotonic()
        call(2, "complete", "target", "--revision", "1", "--token-file", "-", data=claim["token"] + "\n")
        stdout, stderr = reviewer.communicate(timeout=15)
        assert reviewer.returncode == 0, stderr.decode(errors="replace")
        receipt = json.loads(stdout)
        assert receipt == call(3, "approvals", "show", proposal)
        assert receipt["id"] == proposal and receipt["outcome"] == "approved"
        assert receipt["reviewer"] == call(3, "pubkey")
        assert receipt["resulting_revisions"] == [{"id": "target", "version": 2}]
        target = call(2, "read", "target")
        assert target["title"] == "Reviewed" and target["version"] == 2
        events = list(trace_events(pending_input + stderr))
        writes = [event for event in events if event.get("kind") == "request"
                  and event.get("request_method") == "POST"]
        assert [event.get("http_status") for event in writes] == [409, 200], writes
        return (time.monotonic() - released_at) * 1000
    finally:
        if reviewer.poll() is None:
            reviewer.terminate()
            reviewer.wait(timeout=5)


def trace_events(data):
    for line in data.splitlines():
        try:
            event = json.loads(line)
        except (ValueError, UnicodeError):
            continue
        if isinstance(event, dict):
            yield event


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    args = parser.parse_args()
    for host in (native, worker):
        with tempfile.TemporaryDirectory(prefix="review-recovery-host-") as storage:
            with tempfile.TemporaryDirectory(prefix="review-recovery-client-") as client, host(storage) as origin:
                elapsed = check(args.cli.resolve(), origin, Path(client))
        print(f"{host.__name__}: 409 pending, one retry after completion, exact approved receipt v2; "
              f"{elapsed:.1f} ms from completion request to verified readback", flush=True)


if __name__ == "__main__":
    main()
