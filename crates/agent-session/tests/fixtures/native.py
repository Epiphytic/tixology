#!/usr/bin/python3
import json
import os
from pathlib import Path
import sys

assert not any(key.startswith("TIXOLOGY_") for key in os.environ)
assert not any("private marker" in arg for arg in sys.argv)
assert Path(os.environ["HOME"]) != Path.cwd()
Path("launched").touch()
turn = 0
for line in sys.stdin:
    msg = json.loads(line)
    method = msg["method"]
    if method == "initialized":
        continue
    result = {}
    if method == "initialize":
        result = {"codexHome": os.environ["CODEX_HOME"]}
    elif method == "plugin/installed":
        result = {"marketplaces": [], "marketplaceLoadErrors": []}
    elif method == "thread/start":
        result = {
            "thread": {"id": "session-1"}, "model": msg["params"]["model"],
            "cwd": str(Path.cwd()), "approvalPolicy": "never",
            "sandbox": {"type": "workspaceWrite", "networkAccess": False, "writableRoots": []},
        }
    elif method == "turn/start":
        text = msg["params"]["input"][0]["text"]
        with Path("prompts.jsonl").open("a") as out:
            out.write(json.dumps(text) + "\n")
        turn += 1
        result = {"turn": {"id": f"turn-{turn}", "status": "inProgress"}}
    print(json.dumps({"id": msg["id"], "result": result}), flush=True)
    if method == "turn/start":
        finished = {"method": "turn/completed", "params": {"threadId": "session-1",
                    "turn": {"id": f"turn-{turn}", "status": "completed"}}}
        print(json.dumps(finished), flush=True)
