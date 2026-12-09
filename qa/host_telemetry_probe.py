"""Measure native host telemetry against independent disposable providers."""

import argparse
from collections import Counter
from contextlib import contextmanager
import gzip
from hmac import compare_digest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
from tempfile import TemporaryDirectory
from threading import Lock, Thread
from time import monotonic

from claude_delivery_preflight import attributes
from codex_delivery_probe import CALL_ID, HANDOFF, PROMPT as CODEX_PROMPT, probe as probe_codex, scan_profile
from host_delivery_contract import MAX_FIXTURE_BODY_BYTES, _blocks


RULE = "Fixture rule revision one."
PROMPT = "Inspect the synthetic parent fixture.\nPreserve the two lines."
CHILDREN = ("Fixture child A.\nFirst synthetic input.", "Fixture child B.\nSecond synthetic input.")
CHILD_RULE = "Fixture rule revision two."
TOOL_CANARY = "Synthetic tool data for redaction."
PUBLIC = {RULE, PROMPT, CHILD_RULE, *CHILDREN}
MAX_BATCH = 1024 * 1024
EVENT_NAMES = {
    "user_prompt", "api_request", "api_error", "api_request_body", "api_response_body",
    "tool_decision", "tool_result", "subagent_started", "subagent_completed", "assistant_response",
}
IDS = ("session.id", "event.sequence", "prompt.id", "request_body_id", "request_id",
       "agent_id", "parent_agent_id", "tool_use_id")

CODEX_EVENTS = {
    "codex.agent_communication", "codex.api_request", "codex.conversation_starts",
    "codex.guardian_probe_comparison", "codex.sse_event", "codex.startup_phase",
    "codex.tool_result", "codex.turn_ttft", "codex.user_prompt",
}
CODEX_INPUT_FIELDS = {
    "request_body", "request.body", "input", "instructions", "messages", "system",
}


def project_input(raw):
    if not isinstance(raw, str) or len(raw.encode()) > MAX_FIXTURE_BODY_BYTES:
        return {"gap": "body_limit"}
    try:
        body = json.loads(raw)
        blocks = list(_blocks("system", body.get("system", []), PUBLIC))
        for item in body["messages"]:
            if item["role"] not in ("assistant", "user"):
                raise ValueError("unexpected role")
            blocks.extend(_blocks(item["role"], item["content"], PUBLIC))
        return {"blocks": blocks}
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        return {"gap": "invalid_body"}


def logs(batch):
    for resource in batch.get("resourceLogs", []):
        for scope in resource.get("scopeLogs", []):
            yield from scope.get("logRecords", [])


def project_codex_batch(batch):
    for log in logs(batch):
        attrs = attributes(log)
        event = attrs.get("event.name", {}).get("stringValue")
        body = (log.get("body") or {}).get("stringValue")
        event = event or body
        values = {key: value.get("stringValue") for key, value in attrs.items()}
        encoded = json.dumps(log)
        request = event == "codex.api_request"
        communication = event == "codex.agent_communication"
        yield {
            "event": event if event in CODEX_EVENTS else "other",
            "assembled_input": bool(CODEX_INPUT_FIELDS & attrs.keys()),
            "request_with_thread_and_turn": request and all(
                values.get(key) for key in ("thread_id", "turn_id")),
            "request_with_attempt": request and "attempt" in attrs,
            "request_with_inference_id": request and "inference_call_id" in attrs,
            "communication_with_route": communication and all(
                values.get(key) for key in ("sender_thread_id", "receiver_thread_id", "communication_id")),
            "handoff_canary": HANDOFF in encoded,
            "content_present": event == "codex.user_prompt" and CODEX_PROMPT.splitlines()[0] in encoded,
        }


def project_batch(batch):
    for log in logs(batch):
        attrs = attributes(log)
        values = {key: value.get("stringValue", value.get("intValue"))
                  for key, value in attrs.items()}
        name = values.get("event.name")
        if name not in EVENT_NAMES:
            continue
        record = {"event": name}
        record.update({key: values[key] for key in IDS if isinstance(values.get(key), (str, int))})
        if name == "api_request_body":
            if "body_ref" in values:
                record["gap"] = "raw_persistence"
            elif values.get("body_truncated") == "true":
                record["gap"] = "truncated_body"
            else:
                record.update(project_input(values.get("body")))
        if name == "user_prompt":
            record["content_present"] = any(values.get(key) not in (None, "<REDACTED>")
                                            for key in ("prompt", "prompt_text"))
        yield record


class QuietHandler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(3)
        super().setup()

    def log_message(self, *_args):
        pass

    def read_json(self):
        size = int(self.headers.get("Content-Length", 0))
        if not 0 < size <= MAX_BATCH or self.headers.get("Transfer-Encoding"):
            raise ValueError("invalid request size")
        data = self.rfile.read(size)
        if len(data) != size:
            raise ValueError("incomplete request")
        encoding = self.headers.get("Content-Encoding", "identity")
        if encoding == "gzip":
            with gzip.GzipFile(fileobj=BytesIO(data)) as compressed:
                data = compressed.read(MAX_BATCH + 1)
        if len(data) > MAX_BATCH or encoding not in {"identity", "gzip"}:
            raise ValueError("invalid request encoding")
        return json.loads(data)

    def reply(self, status, data, content_type="application/json", headers=()):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def disconnect(self):
        self.connection.shutdown(socket.SHUT_RDWR)
        self.close_connection = True


class LocalServer(ThreadingHTTPServer):
    def __init__(self, handler):
        super().__init__(("127.0.0.1", 0), handler)

    def handle_error(self, *_args):
        # A client may close the socket after a failed or timed-out export.
        pass

    @contextmanager
    def running(self):
        listener = Thread(target=self.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        listener.start()
        try:
            yield self
        finally:
            self.shutdown()
            listener.join()


class Collector(QuietHandler):
    def do_POST(self):
        receiver = self.server
        if self.path != "/v1/logs":
            with receiver.lock:
                receiver.wrong_path += 1
            self.reply(404, b"{}")
            return
        if not compare_digest(self.headers.get("Authorization", ""), receiver.authorization):
            with receiver.lock:
                receiver.unauthorized += 1
            self.reply(401, b"{}")
            return
        try:
            receiver.ingest(self.read_json())
        except (AttributeError, EOFError, KeyError, OSError, TypeError, ValueError, RecursionError):
            with receiver.lock:
                receiver.invalid += 1
            self.reply(400, b"{}")
            return
        with receiver.lock:
            receiver.exports += 1
            receiver.export_bytes += int(self.headers["Content-Length"])
            drop = receiver.drop_ack and receiver.exports == 1
        if drop:
            self.disconnect()
        else:
            self.reply(200, b"{}")


class Receiver(LocalServer):
    def __init__(self, drop_ack=False, project=project_batch):
        super().__init__(Collector)
        self.authorization = f"Bearer {secrets.token_hex(32)}"
        self.url = f"http://127.0.0.1:{self.server_port}/v1/logs"
        self.lock = Lock()
        self.records = []
        self.by_identity = {}
        self.duplicates = self.conflicts = self.unauthorized = self.exports = self.invalid = 0
        self.wrong_path = 0
        self.drop_ack = drop_ack
        self.export_bytes = 0
        self.project = project

    def __enter__(self):
        self.listener = self.running()
        return self.listener.__enter__()

    def __exit__(self, *exc):
        try:
            return self.listener.__exit__(*exc)
        finally:
            self.server_close()

    def ingest(self, batch):
        records = list(self.project(batch))
        with self.lock:
            for record in records:
                key = (record.get("session.id"), record.get("event.sequence"))
                if None not in key:
                    prior = self.by_identity.get(key)
                    if prior is not None:
                        if prior == record:
                            self.duplicates += 1
                        else:
                            self.conflicts += 1
                        continue
                    self.by_identity[key] = record
                self.records.append(record)

    def summary(self, *, canaries=()):
        with self.lock:
            markers = [json.dumps(value)[1:-1] for value in canaries]
            canary_hits = sum(any(marker in encoded for marker in markers)
                              for encoded in map(json.dumps, self.records)) if markers else 0
            return {
                "events": dict(Counter(record["event"] for record in self.records)),
                "duplicates": self.duplicates, "conflicts": self.conflicts,
                "unauthorized": self.unauthorized, "wrong_path": self.wrong_path,
                "exports": self.exports, "invalid": self.invalid,
                "lost_acknowledgments": int(self.drop_ack and self.exports > 0),
                "accepted_wire_bytes": self.export_bytes,
                "projected_json_bytes": len(json.dumps(self.records).encode()),
                "retained_canary_hits": canary_hits,
                "missing_event_identity": sum(not all(key in record for key in IDS[:2])
                                              for record in self.records),
                "content_in_prompt_event": sum(record.get("content_present", False)
                                               for record in self.records),
            }


class Messages(QuietHandler):
    def do_POST(self):
        provider = self.server
        if self.path.split("?")[0] != "/v1/messages" or not compare_digest(
            self.headers.get("x-api-key", ""), provider.key
        ):
            self.reply(401, b"{}")
            return
        body = self.read_json()
        projected = provider.project_input(json.dumps(body))
        messages = body["messages"]
        tools = {tool["name"] for tool in body.get("tools", [])}
        agent_tool = next((name for name in ("Agent", "Task") if name in tools), None)
        with provider.lock:
            provider.receipts += 1
            number = provider.receipts
            provider.agent_tool_seen |= bool(agent_tool)
        if number > 12:
            self.reply(400, b"{}")
            return
        if number == 1 and provider.drop_first:
            self.disconnect()
            return
        last = messages[-1]["content"]
        first_parent_request = (
            provider.is_parent(projected)
            and not (isinstance(last, list) and any(item["type"] == "tool_result" for item in last))
        )
        if agent_tool and first_parent_request:
            content = [
                {"type": "tool_use", "id": f"toolu_fixture_{index}", "name": agent_tool,
                 "input": {"description": f"Fixture child {index}", "subagent_type": "fixture",
                           "prompt": prompt, "run_in_background": False}}
                for index, prompt in enumerate(provider.children)
            ]
        elif "Bash" in tools and first_parent_request:
            content = [{"type": "tool_use", "id": "toolu_fixture_bash", "name": "Bash",
                        "input": {"command": f"printf '%s' '{TOOL_CANARY}'",
                                  "description": "Print the synthetic canary"}}]
        else:
            content = [{"type": "text", "text": TOOL_CANARY}]
        request_id = f"req_fixture_{number}"
        response = {"id": f"msg_fixture_{number}", "type": "message", "role": "assistant",
                    "model": body["model"], "content": content,
                    "stop_reason": "tool_use" if content[0]["type"] == "tool_use" else "end_turn",
                    "stop_sequence": None, "usage": {"input_tokens": 10, "output_tokens": 10}}
        with provider.lock:
            provider.delivered[request_id] = projected
        if body.get("stream"):
            events = [{"type": "message_start", "message": response | {
                "content": [], "stop_reason": None,
            }}]
            for index, block in enumerate(content):
                if block["type"] == "tool_use":
                    start = block | {"input": {}}
                    delta = {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}
                else:
                    start = block | {"text": ""}
                    delta = {"type": "text_delta", "text": block["text"]}
                events.extend([
                    {"type": "content_block_start", "index": index, "content_block": start},
                    {"type": "content_block_delta", "index": index, "delta": delta},
                    {"type": "content_block_stop", "index": index},
                ])
            events.extend([
                {"type": "message_delta", "delta": {"stop_reason": response["stop_reason"],
                                                   "stop_sequence": None},
                 "usage": {"output_tokens": 10}},
                {"type": "message_stop"},
            ])
            wire = "".join(f"event: {event['type']}\ndata: {json.dumps(event)}\n\n"
                           for event in events).encode()
            self.reply(200, wire, "text/event-stream", [("request-id", request_id)])
        else:
            self.reply(200, json.dumps(response).encode(), headers=[("request-id", request_id)])


class Provider(LocalServer):
    def __init__(self, drop_first, *, handler=Messages, key=None, projector=project_input,
                 children=CHILDREN, is_parent=None):
        super().__init__(handler)
        self.key = key or secrets.token_hex(32)
        self.project_input = projector
        self.children = children
        self.is_parent = is_parent or (lambda record: any(
            block.get("text") == PROMPT for block in record.get("blocks", [])))
        self.lock = Lock()
        self.drop_first = drop_first
        self.receipts = 0
        self.delivered = {}
        self.agent_tool_seen = False


def compare_delivery(records, delivered):
    requests = [record for record in records if record["event"] == "api_request_body"]
    responses = [record for record in records if record["event"] == "api_response_body"]
    attempt_ids = [record.get("request_body_id") for record in requests]
    unique_attempts = None not in attempt_ids and len(set(attempt_ids)) == len(attempt_ids)
    requests_by_id = dict(zip(attempt_ids, requests))
    response_ids = [record.get("request_id") for record in responses]
    response_attempts = {record.get("request_body_id") for record in responses}
    matched = (
        bool(delivered) and unique_attempts and len(response_attempts) == len(responses)
        and Counter(response_ids) == Counter(delivered.keys())
        and all(
            response["request_body_id"] in requests_by_id
            and requests_by_id[response["request_body_id"]].get("blocks")
            == delivered[response["request_id"]].get("blocks")
            and "blocks" in delivered[response["request_id"]]
            for response in responses
        )
    )
    expected = [
        {"role": role, "text": value, "sha256": hashlib.sha256(value.encode()).hexdigest()}
        for role, value in (("system", RULE), ("user", PROMPT))
    ]
    # Verify the approved blocks in order. Other host blocks may occur between them.
    ordered = any([block for block in record.get("blocks", []) if "text" in block] == expected
                  for record in requests)
    redacted_roles = {
        block["role"] for record in requests for block in record.get("blocks", [])
        if block.get("redacted") == "tool_payload"
    }
    return {
        "projected_inputs_match_provider": matched,
        "parent_role_order_and_digests": ordered,
        "native_tool_history_redacted": redacted_roles == {"assistant", "user"},
        "discarded_response_bodies": len(responses),
        "unique_attempt_ids": bool(attempt_ids) and unique_attempts,
        "unanswered_attempts": len(set(attempt_ids) - response_attempts),
        "child_request_events": sum("agent_id" in record for record in requests),
        "request_body_gaps": dict(Counter(record["gap"] for record in requests if "gap" in record)),
    }


def run_claude(mode, executable):
    start = monotonic()
    with (TemporaryDirectory(prefix="tix-host-otel-") as directory,
          Receiver(drop_ack=mode == "lost-ack") as receiver,
          Provider(drop_first=mode == "provider-drop") as provider,
          provider.running()):
        root = Path(directory)
        work = root / "work"
        work.mkdir()
        home = root / "home"
        home.mkdir()
        command = [
            executable, "-p", "--bare", "--no-session-persistence", "--setting-sources", "",
            "--strict-mcp-config", "--model", "claude-sonnet-4-6", "--tools", "Agent,Bash",
            "--allowedTools", "Agent,Bash(printf *)", "--system-prompt", RULE, "--agents",
            json.dumps({"fixture": {"description": "Synthetic child", "prompt": CHILD_RULE, "tools": []}}),
        ]
        proxy = "http://127.0.0.1:1"
        environment = {
            "PATH": os.environ["PATH"], "HOME": str(home), "CLAUDE_CONFIG_DIR": str(home / ".claude"),
            "TMPDIR": directory, "HTTP_PROXY": proxy, "HTTPS_PROXY": proxy, "ALL_PROXY": proxy,
            "NO_PROXY": "127.0.0.1,localhost", "ANTHROPIC_API_KEY": provider.key,
            "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{provider.server_port}",
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "DISABLE_AUTOUPDATER": "1",
            "CLAUDE_CODE_ENABLE_TELEMETRY": "1", "OTEL_LOGS_EXPORTER": "none" if mode == "off" else "otlp",
            "OTEL_METRICS_EXPORTER": "none", "OTEL_TRACES_EXPORTER": "none",
            "OTEL_EXPORTER_OTLP_PROTOCOL": "http/json",
            "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT": receiver.url,
            "OTEL_EXPORTER_OTLP_ENDPOINT": receiver.url.removesuffix("/v1/logs"),
            "OTEL_EXPORTER_OTLP_HEADERS": (
                "Authorization=Bearer invalid" if mode == "auth-failure"
                else f"Authorization={receiver.authorization}"
            ),
            "OTEL_LOGS_EXPORT_INTERVAL": "1000", "OTEL_LOG_USER_PROMPTS": "0",
            "OTEL_LOG_ASSISTANT_RESPONSES": "0", "OTEL_LOG_TOOL_DETAILS": "0",
            "OTEL_LOG_TOOL_CONTENT": "0", "OTEL_LOG_RAW_API_BODIES": "0" if mode in {"off", "metadata", "auth-failure"} else "1",
        }
        failure = {}
        try:
            result = subprocess.run(command, cwd=work, env=environment, input=PROMPT, text=True,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
            exit_status = result.returncode
        except subprocess.TimeoutExpired:
            exit_status, failure = 1, {"reason": "host_timeout"}
        except OSError:
            exit_status, failure = 1, {"reason": "host_launch_failed"}
        with provider.lock:
            provider_report = {
                "receipts": provider.receipts, "completed": len(provider.delivered),
                "agent_tool": provider.agent_tool_seen,
            }
            delivered = dict(provider.delivered)
        with receiver.lock:
            comparison = compare_delivery(receiver.records, delivered)
        return {"exit": exit_status, "provider": provider_report,
                "telemetry": receiver.summary(), "comparison": comparison,
                "profile_canary_hits": scan_profile(root, (
                    RULE, PROMPT.splitlines()[0], TOOL_CANARY, *CHILDREN,
                    provider.key, receiver.authorization,
                )),
                "wall_ms": round((monotonic() - start) * 1000)} | failure


def fixture(mode, executable="claude"):
    if mode in {"inline", "lost-ack", "provider-drop"}:
        preflight = run_claude("metadata", executable)
        telemetry = preflight["telemetry"]
        events = telemetry["events"]
        if (preflight["exit"] or preflight["profile_canary_hits"] or not events.get("user_prompt")
                or "api_request_body" in events or "api_response_body" in events
                or telemetry["content_in_prompt_event"] or telemetry["invalid"]):
            return preflight | {"exit": 1, "reason": "unconfirmed_metadata_route"}
    return run_claude(mode, executable)


def codex_fixture(*, bad_auth=False):
    with Receiver(project=project_codex_batch) as receiver, TemporaryDirectory() as directory:
        helper = Path(directory) / "otel-auth"
        helper.write_text(
            '#!/usr/bin/env python3\nimport json, os\n'
            'print(json.dumps({"Authorization": os.environ["TIX_QA_OTLP_AUTH"]}))\n',
            encoding="utf-8",
        )
        helper.chmod(0o700)
        auth = f"Bearer {secrets.token_hex(32)}" if bad_auth else receiver.authorization
        canaries = (CALL_ID, HANDOFF, CODEX_PROMPT.splitlines()[0], receiver.authorization, auth)
        provider = probe_codex(overrides=(
            "-c", "otel.log_user_prompt=false",
            "-c", f'otel.headers_helper="{helper}"',
            "-c", f'otel.exporter={{otlp-http={{endpoint="{receiver.url}",protocol="json"}}}}',
        ), extra_environment={"TIX_QA_OTLP_AUTH": auth}, scan_canaries=canaries)
        with receiver.lock:
            records = tuple(receiver.records)
        telemetry = receiver.summary(canaries=canaries)
        telemetry.update(
            assembled_inputs=sum(record["assembled_input"] for record in records),
            api_requests_with_thread_and_turn=sum(record["request_with_thread_and_turn"] for record in records),
            api_requests_with_attempt=sum(record["request_with_attempt"] for record in records),
            api_requests_with_inference_id=sum(record["request_with_inference_id"] for record in records),
            communications_with_route=sum(record["communication_with_route"] for record in records),
            present_handoff_canaries_before_projection=sum(record["handoff_canary"] for record in records),
        )
        state_hits = provider.pop("profile_canary_hits", None)
        return {"provider": provider, "telemetry": telemetry, "profile_canary_hits": {
            "codex_home": state_hits,
            "helper": scan_profile(Path(directory), canaries),
        }}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=(
        "off", "metadata", "inline", "auth-failure", "lost-ack", "provider-drop", "codex", "codex-auth-failure",
    ))
    args = parser.parse_args()
    if args.mode in {"codex", "codex-auth-failure"}:
        bad_auth = args.mode == "codex-auth-failure"
        report = codex_fixture(bad_auth=bad_auth)
        print(json.dumps(report, sort_keys=True))
        telemetry = report["telemetry"]
        if (report["provider"]["result"] != "qualified_synthetic_delivery"
                or any(hits != 0 for hits in report["profile_canary_hits"].values())
                or any(telemetry[key] for key in ("wrong_path", "invalid", "retained_canary_hits",
                                                  "content_in_prompt_event"))):
            return 1
        if bad_auth:
            return int(telemetry["unauthorized"] == 0 or telemetry["exports"] != 0)
        return int(telemetry["unauthorized"] != 0 or not telemetry["events"].get("codex.api_request"))
    if not shutil.which("claude"):
        parser.error("installed Claude Code required")
    report = fixture(args.mode)
    print(json.dumps(report, sort_keys=True))
    return report["exit"] or int(report["profile_canary_hits"] > 0)


if __name__ == "__main__":
    raise SystemExit(main())
