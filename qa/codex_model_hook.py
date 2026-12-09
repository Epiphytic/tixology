"""Project Codex hook stdin before sending it to the in-memory receiver."""
from hashlib import sha256
import json
import os
import re
import sys
from urllib.request import ProxyHandler, Request, build_opener

HOOK_EVENTS = ("PreModelRequest", "PostModelRequest", "SessionStart", "SubagentStart")
ID_KEYS = {"session_id", "thread_id", "turn_id", "agent_id", "request_id", "response_id"}
SAFE_KEYS = ID_KEYS | {"kind", "attempt_number", "cwd", "transcript_path", "model", "agent_type",
                       "hook_event_name", "status", "error", "token_usage", "source",
                       "parent_thread_id", "parent_turn_id", "parent_agent_id",
                       "last_assistant_message"}
CONTENT_FIELDS = {"input", "instructions", "messages", "system", "prompt", "request_body",
                  "body", "request", "tool_input", "tool_output"}

def digest(value):
    return sha256(value.encode()).hexdigest()


def project(data):
    event = data.get("hook_event_name")
    if event not in HOOK_EVENTS:
        raise ValueError("unrecognized event")
    return {
        "event": event,
        "ids": {key: digest(data[key]) for key in ID_KEYS if isinstance(data.get(key), str) and data[key]},
        "fields": sorted(SAFE_KEYS & data.keys()),
        "other_fields": len(data.keys() - SAFE_KEYS),
        "assembled_fields": sorted(CONTENT_FIELDS & data.keys()),
        "transcript_null": "transcript_path" in data and data["transcript_path"] is None,
        "attempt_number": data.get("attempt_number") if type(data.get("attempt_number")) is int else None,
        "status": data.get("status") if data.get("status") in ("completed", "failed", "cancelled") else None,
        "kind": data.get("kind") if data.get("kind") in ("sampling", "foreground_compaction",
                                                       "background_compaction") else None,
        "error_present": bool(data.get("error")),
    }


if __name__ == "__main__":
    raw = sys.stdin.buffer.read(1_048_577)
    if len(raw) > 1_048_576:
        raise SystemExit(1)
    record = project(json.loads(raw))
    url = os.environ["TIX_QA_MODEL_HOOK_URL"]
    if not re.fullmatch(r"http://127\.0\.0\.1:[0-9]{1,5}/v1/logs", url):
        raise SystemExit(1)
    data = json.dumps(record).encode()
    request = Request(url, data=data, headers={"Authorization": os.environ["TIX_QA_MODEL_HOOK_AUTH"]})
    try:
        with build_opener(ProxyHandler({})).open(request, timeout=4) as response:
            if response.status != 200:
                raise SystemExit(1)
    except OSError:
        raise SystemExit(1)
