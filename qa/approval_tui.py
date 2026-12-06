"""Drive the approval terminal with a PTY against a disposable project."""
import json
import os
import pty
import secrets
import select
import subprocess
import time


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
        reader, terminal = pty.openpty()
        try:
            child = subprocess.Popen([cli, "approvals"], stdin=terminal, stdout=terminal, stderr=terminal,
                                     env=environment(1))
            try:
                captured = b""
                deadline = time.monotonic() + 10
                while b"[q]uit" not in captured:
                    assert select.select([reader], [], [], max(0, deadline - time.monotonic()))[0], captured
                    captured += os.read(reader, 4096)
                assert title.encode() in captured and proposal["id"].encode() in captured, captured
                os.write(reader, (action + "\n").encode())
                assert child.wait(timeout=5) == 0
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
        finally:
            os.close(terminal)
            os.close(reader)
        assert call(1, "approvals", "show", proposal["id"])["outcome"] == outcome
