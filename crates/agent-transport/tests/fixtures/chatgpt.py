#!/usr/bin/env python3
import json
import os
from pathlib import Path
import sys

args = sys.argv[1:]
assert args[args.index("app-server")+1:args.index("app-server")+3] == ["--listen", "stdio://"]
expected = [
    'model_provider="openai_chatgpt_plan"',
    'model_providers.openai_chatgpt_plan.base_url="https://api.openai.com/v1"',
    'model_providers.openai_chatgpt_plan.env_key="ACCESS_TOKEN"',
    'model_providers.openai_chatgpt_plan.wire_api="responses"',
    'model_providers.openai_chatgpt_plan.requires_openai_auth=false',
    'model_providers.openai_chatgpt_plan.supports_websockets=false',
    'model_providers.openai_chatgpt_plan.request_max_retries=0',
    'model_providers.openai_chatgpt_plan.stream_max_retries=0',
    'shell_environment_policy.inherit="none"',
    'shell_environment_policy.exclude=["ACCESS_TOKEN"]',
    'features.shell_tool=false',
    'features.view_image=false',
    'features.image_generation=false',
    'features.code_mode=false',
    'features.code_mode_host=false',
    'features.shell_snapshot=false',
    'features.hooks=false',
    'mcp_servers={}',
]
assert all(arg in args for arg in expected)
token = os.environ["ACCESS_TOKEN"]
assert all(token not in arg for arg in args)
assert "OPENAI_API_KEY" not in os.environ and "CODEX_API_KEY" not in os.environ
resume = token == "synthetic-plan-renewed"
assert resume or token == "synthetic-plan-first"
turn_count = 0
for line in sys.stdin:
    request = json.loads(line)
    method = request["method"]
    params = request["params"]
    if method == "initialized":
        continue
    if method == "initialize":
        assert params["clientInfo"]["name"] == "tix"
        assert params["clientInfo"]["title"] == "Tix"
        result = {"codexHome": os.environ["CODEX_HOME"]}
    elif method in ("thread/start", "thread/resume"):
        assert method == ("thread/resume" if resume else "thread/start")
        assert params["threadId"] == "thread-chatgpt" if resume else params["ephemeral"] is False
        result = {"thread": {"id": "thread-chatgpt", "ephemeral": False}, "model": params["model"], "cwd": params["cwd"],
                  "modelProvider": "openai" if Path("fixture-mode").read_text() == "fallback" else "openai_chatgpt_plan", "approvalPolicy":"never",
                  "sandbox":{"type":"readOnly","networkAccess":False}}
    elif method == "turn/start":
        assert params["threadId"] == "thread-chatgpt"
        turn_count += 1
        turn_id = "turn-chatgpt" if turn_count == 1 else f"turn-chatgpt-{turn_count}"
        print(json.dumps({"method":"item/agentMessage/delta","params":{
            "threadId":"thread-chatgpt","turnId":turn_id,"delta":"Synthetic answer."}}), flush=True)
        result = {"turn":{"id":turn_id,"status":"inProgress"}}
    else:
        raise AssertionError(method)
    print(json.dumps({"id":request["id"],"result":result}), flush=True)
    if method == "turn/start":
        if Path("fixture-mode").read_text() == "many-deltas" and turn_count == 1:
            delta = json.dumps({"method":"item/agentMessage/delta","params":{
                "threadId":"thread-chatgpt","turnId":turn_id,"delta":"x"}})
            for _ in range(4200):
                print(delta, flush=True)
        print(json.dumps({"method":"turn/completed","params":{"threadId":"thread-chatgpt","turn":{
            "id":turn_id,"status":"failed" if resume else "completed"}}}), flush=True)
