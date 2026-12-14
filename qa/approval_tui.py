"""Drive the approval terminal with a PTY against a disposable project."""
import json
import os
import pty
import secrets
import select
import subprocess
import time


def respond(command, environment, expected, action):
    """Wait for the displayed request before answering a real terminal prompt."""
    reader, terminal = pty.openpty()
    try:
        child = subprocess.Popen(command, stdin=terminal, stdout=terminal, stderr=terminal,
                                 env=environment)
        try:
            captured = b""
            deadline = time.monotonic() + 10
            while b"[q]uit" not in captured:
                assert select.select([reader], [], [], max(0, deadline - time.monotonic()))[0], captured
                chunk = os.read(reader, 4096)
                assert chunk, captured
                captured += chunk
            assert all(text.encode() in captured for text in expected), captured
            os.write(reader, (action + "\n").encode())
            assert child.wait(timeout=10) == 0
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
    finally:
        os.close(terminal)
        os.close(reader)


def exercise(cli, origin, client_env):
    project = "terminal-" + secrets.token_hex(8)

    def environment(signer):
        env = {k: v for k, v in client_env.items() if not k.startswith("TIXOLOGY_")}
        return {**env, "TIXOLOGY_SECRET_KEY": f"{signer:064x}", "TIXOLOGY_ORIGIN": origin,
                "TIXOLOGY_PROJECT": project}

    def call(signer, *args, data=None):
        result = subprocess.check_output([cli, *args], text=True, env=environment(signer),
                                         input=None if data is None else json.dumps(data), timeout=10)
        return json.loads(result)

    call(1, "bootstrap")
    proposer = subprocess.check_output([cli, "pubkey"], env=environment(2), text=True).strip()
    call(1, "delegate", "-", data={"id": "suggest", "parent_id": "root-task", "recipient": proposer,
                                   "branch": "/task/tree/", "actions": ["read", "suggest"], "delegable": False})
    call(1, "request", "POST", "/nodes", "--json", "-", data={"id": "tree", "path": "/task/tree/", "title": "Tree"})
    for index, (action, outcome) in enumerate([("a", "approved"), ("r", "rejected")]):
        title = f"Review child {index}"
        proposal = call(2, "suggest", "-", data={"kind": "follow_up", "parent_id": "tree", "expected_version": 1,
                                                  "id": f"child{index}", "title": title})
        respond([cli, "approvals"], environment(1), (title, proposal["id"]), action)
        assert call(1, "approvals", "show", proposal["id"])["outcome"] == outcome
