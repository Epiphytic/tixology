#!/usr/local/bin/python3 -I
"""Run inside the disposable rootless guest image. Never use live credentials."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import threading

TAGS = ("codex-1", "codex-2", "opencode-1", "opencode-2")


def response(engine, path, body, marker):
    chat = engine == "opencode"
    expected = "/v1/chat/completions" if chat else "/v1/responses"
    text = json.dumps(body["messages" if chat else "input"])
    if path != expected or marker not in text or any(
        f"warm-ticket-{tag}" in text and marker != f"warm-ticket-{tag}" for tag in TAGS
    ):
        raise ValueError("unexpected model request")
    if chat:
        start = {"id": "fixture", "object": "chat.completion.chunk", "created": 1,
                 "model": "synthetic"}
        events = [start | {"choices": [{"index": 0, "delta": {"role": "assistant",
                    "content": "done"}, "finish_reason": None}]},
                  start | {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 4, "completion_tokens": 2, "total_tokens": 6}}]
        return ("".join(f"data: {json.dumps(item)}\n\n" for item in events)
                + "data: [DONE]\n\n").encode()
    item = {"id": "message", "type": "message", "role": "assistant", "status": "completed",
            "content": [{"type": "output_text", "text": "done", "annotations": []}]}
    events = [{"type": "response.created", "response": {"id": "fixture"}},
              {"type": "response.output_item.done", "item": item},
              {"type": "response.completed", "response": {"id": "fixture",
                "status": "completed", "output": [item]}}]
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()


class Provider(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        try:
            size = int(self.headers["Content-Length"])
            if not 0 < size <= 2**20:
                raise ValueError
            wire = response(self.server.engine, self.path,
                            json.loads(self.rfile.read(size)), self.server.marker)
        except (KeyError, ValueError, TypeError):
            self.server.rejected = True
            self.send_error(403)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(wire)))
        self.end_headers()
        self.wfile.write(wire)
        self.server.observed = True


def receipt(request, result):
    for field in ("generation", "digest", "engine", "model", "provider_port"):
        if result[field] != request[field]:
            raise ValueError("unbound receipt")
    session, turn = result["startup"]["session"], result["completion"]["turn"]
    if (not session or not turn or result["pid"] <= 0
            or result["completion"]["session"] != session
            or result["handoff"] != {"session": session, "turn": turn, "status": "completed"}):
        raise ValueError("unsettled handoff")
    return {"engine": request["engine"], "pid": result["pid"], "session": session, "turn": turn}


def main():
    tag = sys.stdin.buffer.read(64).decode().strip()
    if tag not in TAGS or sys.argv[1:] != [f"{TAGS.index(tag) + 1:064x}", "worktree"]:
        raise ValueError("wrong assignment")
    if any(Path.home().iterdir()) or any(Path.cwd().iterdir()):
        raise ValueError("unsettled workspace")
    if any(key.startswith(("TIX", "OPENAI", "OPENCODE", "CODEX", "ANTHROPIC")) for key in os.environ):
        raise ValueError("unexpected inherited state")
    with ThreadingHTTPServer(("127.0.0.1", 41371), Provider) as server:
        server.engine = tag.split("-")[0]
        server.marker = f"warm-ticket-{tag}"
        server.rejected = server.observed = False
        threading.Thread(target=server.serve_forever, daemon=True).start()
        request = {"provider_port": server.server_port, "generation": TAGS.index(tag) + 1, "digest": sys.argv[1],
                   "engine": server.engine, "prompt": server.marker,
                   "model": "synthetic" if server.engine == "opencode" else "gpt-6.2"}
        try:
            result = subprocess.run(
                ["/usr/local/bin/warm_probe", "--assignment", str(server.server_port)],
                check=True, input=json.dumps(request).encode(), stdout=subprocess.PIPE, timeout=60)
        finally:
            server.shutdown()
        if not server.observed or server.rejected:
            raise ValueError("missing or unexpected loopback request")
        print(json.dumps(receipt(request, json.loads(result.stdout))))


if __name__ == "__main__":
    main()
