#!/usr/bin/python3
import json
import os
from pathlib import Path
import sys

assert not any(key.startswith("TIXOLOGY_") for key in os.environ)
assert not any("private marker" in arg for arg in sys.argv)
assert Path(os.environ["HOME"]) != Path.cwd()
Path("launched").touch()
if sys.argv[1:] == ["acp"]:
    config = json.loads(os.environ["OPENCODE_CONFIG_CONTENT"])
    session = "fixture-" + Path(os.environ["HOME"]).parent.name
    for line in sys.stdin:
        message = json.loads(line)
        method = message["method"]
        if method == "initialize":
            result = {"protocolVersion": 1, "agentInfo": {"name": "OpenCode"}}
        elif method == "session/new":
            assert Path(message["params"]["cwd"]) == Path.cwd()
            assert message["params"]["mcpServers"] == []
            result = {"sessionId": session, "configOptions": [
                {"id": "model", "currentValue": config["model"]}]}
        elif method == "session/prompt":
            assert message["params"]["sessionId"] == session
            with Path("prompts.jsonl").open("a") as prompts:
                prompts.write(json.dumps(message["params"]["prompt"]) + "\n")
            result = {"stopReason": "end_turn"}
        else:
            raise AssertionError(method)
        print(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}), flush=True)
    sys.exit(0)

turn = 0
installed = False
for line in sys.stdin:
    msg = json.loads(line)
    if "--input-format" in sys.argv:
        session = sys.argv[sys.argv.index("--session-id") + 1]
        model = sys.argv[sys.argv.index("--model") + 1]
        assert os.environ["CLAUDE_CODE_SUBAGENT_MODEL"] == model
        if msg["type"] == "control_request":
            print(json.dumps({"type": "control_response", "response": {
                "subtype": "success", "request_id": msg["request_id"]}}), flush=True)
            continue
        turn += 1
        plugins = []
        if "--plugin-dir" in sys.argv:
            plugins = [{"source": "fixture@inline", "path": sys.argv[sys.argv.index("--plugin-dir") + 1]}]
        with Path("prompts.jsonl").open("a") as out:
            out.write(json.dumps(msg["message"]["content"]) + "\n")
        for event in [
            {"type":"system","subtype":"init","session_id":session,"permissionMode":"dontAsk",
             "model":model,"plugins":plugins},
            {"type":"user","session_id":session,"isReplay":True,"uuid":msg["uuid"],"message":msg["message"]},
            {"type":"assistant","session_id":session,"message":{"model":model,"content":[
                {"type":"text","text":"CAPTURE_ASSISTANT_CANARY"},
                {"type":"tool_use","id":"CAPTURE_ID_CANARY","name":"CAPTURE_TOOL_NAME",
                 "input":{"argument":"CAPTURE_TOOL_CANARY"}},
            ]}},
            {"type":"system","subtype":"compact_boundary","session_id":session},
            {"type":"future_private","session_id":session,"raw":"CAPTURE_UNKNOWN_CANARY"},
            {"type":"result","session_id":session,"subtype":"success","is_error":False,"uuid":f"result-{turn}"},
        ]:
            print(json.dumps(event), flush=True)
        continue
    method = msg["method"]
    if method == "initialized":
        continue
    result = {}
    if method == "initialize":
        result = {"codexHome": os.environ["CODEX_HOME"]}
    elif method == "marketplace/add":
        result = {"marketplaceName":"local", "installedRoot":msg["params"]["source"]}
    elif method == "plugin/install":
        installed = True
        result = {"appsNeedingAuth":[]}
    elif method == "plugin/installed":
        markets = [{"plugins": [{"id":"fixture@local","enabled":True,"installed":True}]}] if installed else []
        result = {"marketplaces": markets, "marketplaceLoadErrors": []}
    elif method == "thread/start":
        result = {
            "thread": {"id": "session-1"}, "model": msg["params"]["model"],
            "cwd": str(Path.cwd()), "approvalPolicy": "never",
            "sandbox": {
                "type": "workspaceWrite", "networkAccess": False, "writableRoots": [],
                "excludeSlashTmp": "sandbox_workspace_write.exclude_slash_tmp=true" in sys.argv,
                "excludeTmpdirEnvVar": "sandbox_workspace_write.exclude_tmpdir_env_var=true" in sys.argv,
            },
        }
    elif method == "turn/start":
        text = msg["params"]["input"][0]["text"]
        with Path("prompts.jsonl").open("a") as out:
            out.write(json.dumps(text) + "\n")
        turn += 1
        result = {"turn": {"id": f"turn-{turn}", "status": "inProgress"}}
    print(json.dumps({"id": msg["id"], "result": result}), flush=True)
    if method == "turn/start":
        for notice in [
            {"method":"item/agentMessage/delta","params":{"delta":"CAPTURE_ASSISTANT_CANARY"}},
            {"method":"item/started","params":{"item":{"type":"commandExecution","id":"CAPTURE_ID_CANARY",
                                                        "command":"CAPTURE_TOOL_CANARY"}}},
            {"method":"thread/compacted"},
            {"method":"future/private","params":{"raw":"CAPTURE_UNKNOWN_CANARY"}},
        ]:
            print(json.dumps(notice), flush=True)
        finished = {"method": "turn/completed", "params": {"threadId": "session-1",
                    "turn": {"id": f"turn-{turn}", "status": "completed"}}}
        print(json.dumps(finished), flush=True)
