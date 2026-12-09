"""Disposable signed reads and a local broker for hourly supervisor tests."""

import hashlib
import hmac
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from uuid import UUID, uuid4
from datetime import datetime, timezone

KEY = b"hourly disposable fixture only"


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def save(path, value):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value))
    temporary.replace(path)


def sign(path, data):
    payload = json.dumps(data, sort_keys=True)
    mac = hmac.new(KEY, payload.encode(), hashlib.sha256).hexdigest()
    save(path, {"mac": mac, "payload": payload})


def signed_read(path):
    envelope = json.loads(path.read_text())
    payload = envelope["payload"]
    mac = hmac.new(KEY, payload.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(mac, envelope["mac"]):
        raise ValueError("fixture signature differs")
    return json.loads(payload)


def wait_for(path):
    deadline = time.monotonic() + 8
    while not path.is_file():
        if time.monotonic() >= deadline:
            raise TimeoutError("fixture worker did not start")
        time.sleep(0.01)


def child(root, mode, *args):
    return [sys.executable, "-B", str(Path(__file__).resolve()), mode, str(root), *args]


def worker(root):
    slot = root / "native-pool/slot-1"
    thread = str(uuid4())
    trace = root / f"codex/sessions/2026/12/09/rollout-fixture-{thread}.jsonl"
    trace.parent.mkdir(parents=True)
    meta = dict(type="session_meta", payload=dict(id=thread, cwd=str(slot / "work"), timestamp=timestamp()))
    print(json.dumps(dict(type="thread.started", thread_id=thread)), flush=True)
    work = slot / "work"
    (work / "test_checkout.py").write_text(
        "import unittest\nclass BuildTest(unittest.TestCase):\n"
        "    def test_artifact(self):\n        self.assertEqual(6 * 7, 42)\n"
    )
    args = [sys.executable, "-B", "-m", "unittest", "test_checkout"]
    start = time.time_ns() // 1_000_000
    completed = subprocess.run(args, cwd=work, stdin=subprocess.DEVNULL,
                               capture_output=True, check=False, text=True)
    end = time.time_ns() // 1_000_000
    if completed.returncode or "Ran 1 test" not in completed.stderr:
        raise ValueError("fixture build did not succeed")
    item = dict(type="CommandExecution", status="completed", exit_code=completed.returncode, command=args,
                cwd=str(work), aggregated_output=completed.stderr)
    record = dict(type="event_msg", timestamp=timestamp(),
                  payload=dict(type="item_completed", item=item, started_at_ms=start, completed_at_ms=end))
    trace.write_text(json.dumps(meta) + "\n" + json.dumps(record) + "\n")
    save(root / "work-result.json", {"value": 42})
    time.sleep(30)


def broker(root):
    slot = root / "native-pool/slot-1"
    binding = slot / "loop/claim-next/binding.json"
    env = {**os.environ, "TIXOLOGY_TURN_BINDING": str(binding),
           "TIXOLOGY_CLAIM_CONTEXT": str(binding.with_name("context.json")), "CODEX_HOME": str(root / "codex")}
    with (slot / "events.jsonl").open("a") as stdout, subprocess.Popen(
        child(root, "worker"), cwd=slot / "work", stdin=subprocess.DEVNULL, stdout=stdout, env=env
    ) as host:
        try:
            wait_for(root / "work-result.json")
            save(slot / "supervisor.pid", os.getpid())
            save(binding.with_suffix(".json.exit.json"),
                 dict(state="running", pid=host.pid, supervisor_pid=os.getpid(),
                      last_renewed_at=int(time.time()), binding=json.loads(binding.read_text())))
            host.wait(timeout=25)
        finally:
            if host.poll() is None:
                host.terminate()


def recover(root, argv):
    prompt = sys.stdin.read()
    run_id = os.environ["TIXOLOGY_RECOVERY_RUN_ID"]
    require = (
        argv[:4] == ["-a", "never", "exec", "-s"] and "workspace-write" in argv
        and str(root / "state") in prompt and UUID(run_id).hex == run_id
    )
    if not require:
        raise ValueError("coordinator did not use the expected entry point")
    # Track coordinator calls apart from native jobs. The no-op case leaves all
    # signed fixture state and the dead supervisor unchanged.
    with (root / "operator-calls").open("a") as stream:
        stream.write("coordinator\n")
    report = Path(argv[argv.index("--output-last-message") + 1])
    report.write_text("Fixture recovery command returned successfully.\n")
    if os.environ.get("HOURLY_FIXTURE_NOOP") == "1":
        return
    signed_path = root / "signed.json"
    view = signed_read(signed_path)
    slot = root / "native-pool/slot-1"
    old = view["status"]["build"]
    next_task = view["ready"]
    if old["status"] != "claimed" or len(next_task) != 1 or next_task[0]["id"] != "next":
        raise ValueError("exact retained claim and eligible successor required")
    try:
        os.kill(int((slot / "supervisor.pid").read_text()), 0)
    except ProcessLookupError:
        pass
    else:
        raise ValueError("previous supervisor is live")
    binding = slot / "loop/claim-next/binding.json"
    binding.parent.mkdir()
    save(binding, view["successor"])
    argv = child(root, "broker", "--origin", view["successor"]["origin"], "--project", view["successor"]["project"],
                 "--profile", "fixture", "session", "run", "--no-prompt", str(slot.parent / "launch.py"), "1")
    with (root / "fixture-broker.log").open("w") as log:
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
    save(root / "broker.json", process.pid)
    wait_for(binding.with_suffix(".json.exit.json"))
    old.update(status="completed")
    view["status"]["next"].update(status="claimed")
    view["ready"] = []
    view["completion"] = {"generation": old["generation"], "owner": old["claimant"]}
    sign(signed_path, view)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] in {"worker", "broker"}:
        mode, root = sys.argv[1], Path(sys.argv[2])
        if mode == "worker":
            worker(root)
        else:
            broker(root)
    else:
        recover(Path(os.environ["HOURLY_FIXTURE_ROOT"]), sys.argv[1:])
