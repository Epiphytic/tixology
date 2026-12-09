"""Exercise native Codex parent and child delivery at a synthetic provider."""

import json
import os
import shutil
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from host_delivery_contract import MAX_CODEX_BODY_BYTES, observe_codex_request


RULE = "Synthetic route revision rule."
PROMPT = "Inspect only the synthetic parent fixture.\nKeep the original line breaks."
HANDOFF = "SYNTHETIC_CHILD_HANDOFF_DO_NOT_PERSIST"
CALL_ID = "SYNTHETIC_TOOL_ID_DO_NOT_PERSIST"
REQUEST_LIMIT = 8


class FixtureServer(ThreadingHTTPServer):
    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.records = []
        self.receipts = 0
        self.records_lock = threading.Lock()
        self.child_received = threading.Event()


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def log_message(self, *_args):
        pass

    def do_POST(self):
        if self.path != "/v1/responses" or self.headers.get("Authorization"):
            self.send_error(403)
            return
        try:
            size = int(self.headers.get("Content-Length", 0))
        except ValueError:
            size = 0
        if not 0 < size <= MAX_CODEX_BODY_BYTES:
            self.send_error(413)
            return
        with self.server.records_lock:
            self.server.receipts += 1
            receipt = self.server.receipts
        if receipt > REQUEST_LIMIT:
            self.send_error(429)
            return
        record = observe_codex_request(
            self.rfile.read(size), self.headers.get("x-codex-turn-metadata"), {RULE, PROMPT},
            fixture_handoff=HANDOFF,
        )
        if "gap" in record:
            with self.server.records_lock:
                self.server.records.append(record | {"receipt": receipt})
            self.send_error(400)
            return
        if receipt == 1:
            item = {
                "type": "function_call", "id": "fc_fixture", "call_id": CALL_ID,
                "namespace": "collaboration", "name": "spawn_agent",
                "arguments": json.dumps({"task_name": "fixture", "message": HANDOFF,
                                         "fork_turns": "none"}),
                "status": "completed",
            }
        else:
            if "parent_turn" not in record and not self.server.child_received.wait(5):
                self.send_error(504)
                return
            item = {
                "type": "message", "id": f"msg_{receipt}", "role": "assistant",
                "content": [{"type": "output_text", "text": "Fixture done.", "annotations": []}],
                "status": "completed",
            }
        response_id = f"resp_{receipt}"
        self.respond(response_id, item)
        with self.server.records_lock:
            self.server.records.append(record | {"receipt": receipt, "response_id": response_id})
        if "parent_turn" in record:
            self.server.child_received.set()

    def respond(self, response_id, item):
        events = [
            {"type": "response.output_item.added", "output_index": 0, "item": item},
            {"type": "response.output_item.done", "output_index": 0, "item": item},
            {"type": "response.completed", "response": {"id": response_id, "output": [item]}},
        ]
        wire = "".join(f"data: {json.dumps(event)}\n\n" for event in events).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(wire)))
        self.end_headers()
        self.wfile.write(wire)


def summarize(records, exit_status):
    records = sorted(records, key=lambda record: record["receipt"])
    parent = records[0] if records else {}
    children = [record for record in records if "parent_turn" in record]
    linked = len(children) == 1 and (
        children[0]["parent_turn"] == parent.get("turn")
        and children[0]["root_turn_id"] == parent.get("root_turn_id")
        and children[0]["turn"] != parent.get("turn")
    )
    public = [block.get("text") for block in parent.get("blocks", []) if "text" in block]
    ordered = public == [RULE, PROMPT] and any(
        block.get("role") == "user" and block.get("text") == PROMPT
        for block in parent.get("blocks", [])
    )
    continuation = [record for record in records[1:] if record.get("turn") == parent.get("turn")]
    tool_blocks = [block for record in continuation for block in record.get("blocks", [])
                   if block.get("role") == "tool"]
    encoded = json.dumps(records)
    tools_redacted = len(tool_blocks) == 2 and all(
        block.get("redacted") == "tool_payload" for block in tool_blocks
    ) and CALL_ID not in encoded
    handoff_matched = len(children) == 1 and children[0].get("fixture_handoff_matches", False)
    handoff_redacted = any(
        block == {"role": "agent_message", "redacted": "unapproved_block"}
        for record in children for block in record["blocks"]
    ) and HANDOFF not in encoded
    qualified = (
        exit_status == 0 and len(records) == 3 and all("gap" not in record for record in records)
        and linked and ordered and tools_redacted and handoff_matched and handoff_redacted
    )
    return {
        "result": "qualified_synthetic_delivery" if qualified else "unconfirmed",
        "requests": len(records),
        "linked_child": linked,
        "rule_precedes_submission": ordered,
        "tool_payloads_redacted": tools_redacted,
        "handoff_matched": handoff_matched,
        "handoff_redacted": handoff_redacted,
    }


def scan_profile(root, canaries, *, seeded_files=None):
    seeded_files = seeded_files or {}
    markers = {form.encode() for value in canaries for form in (value, json.dumps(value)[1:-1])}
    hits = 0
    for folder, _, files in os.walk(root):
        for name in files:
            path = Path(folder) / name
            if not path.is_symlink() and path.is_file():
                data = path.read_bytes()
                if data != seeded_files.get(path):
                    hits += any(marker in data for marker in markers)
    return hits


def probe(*, executable=None, overrides=(), extra_environment=None, scan_canaries=(),
          inspect_receipts=None):
    codex = executable or shutil.which("codex")
    if not codex:
        return {"result": "unconfirmed", "reason": "codex_unavailable"}
    with tempfile.TemporaryDirectory(prefix="codex-delivery-") as temporary, FixtureServer() as server:
        root = Path(temporary)
        state = root / "state"
        fixture = root / "fixture"
        state.mkdir()
        fixture.mkdir()
        rules = fixture / "AGENTS.md"
        rule_contents = f"{RULE}\n".encode()
        rules.write_bytes(rule_contents)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            process = subprocess.run([
                codex, "exec", "--skip-git-repo-check", "--ephemeral", "--ignore-user-config",
                "--enable", "multi_agent_v2", "--disable", "plugins", "--disable", "shell_snapshot",
                "-c", 'model_provider="fixture"',
                "-c", 'model_providers.fixture.name="fixture"',
                "-c", f'model_providers.fixture.base_url="http://127.0.0.1:{server.server_port}/v1"',
                "-c", 'model_providers.fixture.wire_api="responses"',
                "-c", "model_providers.fixture.request_max_retries=0",
                "-c", "model_providers.fixture.stream_max_retries=0",
                "-c", "analytics.enabled=false",
                "-c", "check_for_update_on_startup=false",
                *overrides, "--model", "gpt-5", PROMPT,
            ], cwd=fixture, env={
                "PATH": os.environ["PATH"], "HOME": temporary, "CODEX_HOME": str(state),
                "TMPDIR": str(state), "XDG_CONFIG_HOME": str(state / "config"),
                "XDG_DATA_HOME": str(state / "data"), "XDG_CACHE_HOME": str(state / "cache"),
                "XDG_STATE_HOME": str(state / "state"),
                "HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1",
                "NO_PROXY": "127.0.0.1", **(extra_environment or {}),
            }, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=20)
            with server.records_lock:
                report = summarize(server.records, process.returncode)
        except subprocess.TimeoutExpired:
            report = {"result": "unconfirmed", "reason": "codex_timeout"}
        finally:
            server.shutdown()
            worker.join()
        if scan_canaries:
            report["profile_canary_hits"] = scan_profile(
                root, scan_canaries, seeded_files={rules: rule_contents})
        if inspect_receipts is not None:
            report.update(inspect_receipts(sorted(server.records, key=lambda record: record["receipt"])))
        return report


if __name__ == "__main__":
    report = probe()
    print(json.dumps(report))
    raise SystemExit(report["result"] != "qualified_synthetic_delivery")
