#!/usr/bin/python3
"""Synthetic stdio CLI. No network, installed model or user configuration."""
import json
import os
from pathlib import Path
import sys
import signal
import subprocess
import time

allowed = {
    "PATH", "HOME", "CODEX_HOME", "CLAUDE_CONFIG_DIR", "XDG_CONFIG_HOME",
    "XDG_STATE_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "TMPDIR",
    "LANG", "DISABLE_AUTOUPDATER", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "CLAUDE_CODE_SUBAGENT_MODEL",
    # The macOS system Python launcher generates build-tool variables after exec.
    "CPATH", "LIBRARY_PATH", "MANPATH", "SDKROOT", "__CF_USER_TEXT_ENCODING",
}
assert not (os.environ.keys() - allowed)
home = Path(os.environ["HOME"])
assert home != Path.cwd()
assert Path(os.environ["CODEX_HOME"]).is_relative_to(home)
assert Path(os.environ["CLAUDE_CONFIG_DIR"]).is_relative_to(home)
assert all("private marker" not in arg for arg in sys.argv)
mode = Path("fixture-mode").read_text()
index = 0
model = "gpt-6.2"
installed = False

def publish(path, value=""):
    temp = Path(path + ".tmp")
    temp.write_text(value)
    temp.replace(path)

if mode == "drain-descendant":
    child = subprocess.Popen(["/bin/sleep", "12"])
    def reap_descendant(_signal, _frame):
        child.wait(timeout=2)
        publish("descendant-reaped")
    signal.signal(signal.SIGTERM, reap_descendant)
    signal.alarm(12)
    publish("descendant-pid", str(child.pid))

def send(**value):
    print(json.dumps(value, ensure_ascii=False), flush=True)

def observe(prompt):
    with Path("prompts.jsonl").open("a") as out:
        out.write(json.dumps(prompt) + "\n")

def rejected(prompt):
    return prompt == "private marker\n雪"

def sdk(command):
    global index
    session = sys.argv[sys.argv.index("--session-id") + 1]
    if mode == "verify-subagent-pin":
        assert os.environ["CLAUDE_CODE_SUBAGENT_MODEL"] == sys.argv[sys.argv.index("--model") + 1]
    if command["type"] == "control_request":
        send(type="control_response", response={"subtype": "success", "request_id": command["request_id"]})
        return
    assert command["session_id"] == session
    prompt = command["message"]["content"]
    observe(prompt)
    index += 1
    plugins = [{"source": "fixture@inline", "path": str(Path.cwd().parent / "plugin")}]
    if mode == "extra-plugin":
        plugins.append({"source": "extra@builtin", "path": "builtin"})
    init = dict(type="system", subtype="init", session_id=session,
                permissionMode="dontAsk", model="wrong" if mode == "wrong-model" else "claude-sonnet-4-6")
    if mode != "missing-plugins":
        init["plugins"] = plugins
    send(**init)
    if rejected(prompt):
        if mode == "lost-ack":
            sys.exit(0)
        if mode == "approval":
            send(type="control_request", request_id="unsafe", request={"subtype":"can_use_tool"})
            return
        if mode == "deadline":
            time.sleep(5)
    send(type="user", session_id=session, isReplay=True,
         uuid="stale" if mode == "wrong-ack" and rejected(prompt) else command["uuid"],
         message=command["message"])
    send(type="assistant", session_id=session, message={"model": "claude-sonnet-4-6"})
    if mode == "wrong-child-model" and rejected(prompt) and "--forward-subagent-text" in sys.argv:
        send(type="assistant", session_id=session, parent_tool_use_id="synthetic-tool",
             message={"model": "wrong"})
    send(type="result", session_id="other" if mode == "wrong-completion" and rejected(prompt) else session,
         subtype="success", is_error=False,
         uuid="result-1" if mode == "duplicate-result" else f"result-{index}")

def rpc(command):
    global index, model, installed
    method, params = command["method"], command.get("params", {})
    response = {}
    if method == "initialize":
        response = {"codexHome": os.environ["CODEX_HOME"]}
    if method == "initialized":
        return
    if method == "marketplace/add":
        response = {"marketplaceName": "local", "installedRoot": params["source"]}
    if method == "plugin/installed":
        plugin = dict(id="fixture@local", name="fixture", enabled=installed, installed=installed)
        market = dict(name="local", path=str(Path.cwd().parent / "plugin" / "marketplace.json"), plugins=[plugin])
        if mode == "extra-plugin":
            market["plugins"].append(dict(id="extra@local", name="extra", enabled=True, installed=True))
        response = {"marketplaces": [market], "marketplaceLoadErrors": []}
        if mode == "missing-plugins":
            response = {}
    if method == "plugin/install":
        installed = True
        response = {"appsNeedingAuth": [], "authPolicy": "ON_USE"}
    if method == "thread/start":
        assert params["approvalPolicy"] == "never" and params["sandbox"] == "workspace-write"
        model = params["model"]
        response = {"thread": {"id": "session-1", "model": "wrong" if mode == "wrong-thread-model" else model},
                    "model": "wrong" if mode == "wrong-model" else model,
                    "cwd": str(Path.cwd()), "approvalPolicy": "never",
                    "sandbox": {"type": "workspaceWrite", "networkAccess": False, "writableRoots": []}}
        if mode != "missing-temp-policy":
            response["sandbox"]["excludeSlashTmp"] = (
                "sandbox_workspace_write.exclude_slash_tmp=true" in sys.argv and mode != "allow-slash-tmp")
            response["sandbox"]["excludeTmpdirEnvVar"] = (
                "sandbox_workspace_write.exclude_tmpdir_env_var=true" in sys.argv and mode != "allow-tmpdir")
    if method == "turn/start":
        prompt = params["input"][0]["text"]
        observe(prompt)
        index += 1
        turn = f"turn-{index}"
        if rejected(prompt):
            if mode == "lost-ack":
                sys.exit(0)
            if mode == "approval":
                send(method="item/commandExecution/requestApproval", id="unsafe", params={})
                return
            if mode == "deadline":
                time.sleep(5)
        if mode == "wrong-ack" and rejected(prompt):
            send(id=command["id"]+1, result={"turn": {"id": turn, "status": "inProgress"}})
            sys.exit(0)
        send(id=command["id"], result={"turn": {"id": turn, "status": "inProgress"}})
        send(method="turn/completed", params={"threadId": "session-1", "turn": {
            "id": "other" if mode == "wrong-completion" and rejected(prompt) else turn, "status": "completed"}})
        return
    send(id=command["id"], result=response)

for line in sys.stdin:
    message = json.loads(line)
    if "--input-format" in sys.argv:
        sdk(message)
    else:
        rpc(message)

if mode in ("drain-eof", "drain-descendant", "orphan"):
    publish("received-eof")
if mode == "drain-descendant":
    while True:
        time.sleep(0.03)
if mode == "orphan":
    deadline = time.monotonic() + 8
    while not Path("orphan-exit").is_file() and time.monotonic() < deadline:
        time.sleep(0.01)
