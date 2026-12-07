"""Check Claude's OTLP route with a synthetic metadata-only session."""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import subprocess
import tempfile
from threading import Event, Thread
from uuid import uuid4


PROBE_MARKER = "tixology.phase_p_probe"
MAX_BATCH_BYTES = 256 * 1024
PROMPT_METADATA = {
    PROBE_MARKER, "app.entrypoint", "app.version", "command_name", "command_source",
    "event.name", "event.sequence", "event.timestamp", "message.uuid", "organization.id",
    "prompt", "prompt.id", "prompt_length", "prompt_text", "session.id", "terminal.type",
    "user.account_id", "user.account_uuid", "user.email", "user.id",
}


def attributes(record):
    return {item["key"]: item["value"] for item in record.get("attributes", [])}


def observe_metadata_batch(batch, marker):
    """Recognize the probe's event and reject observed content before returning."""
    found = False
    for resource in batch.get("resourceLogs", []):
        marked_resource = attributes(resource.get("resource", {})).get(PROBE_MARKER)
        for scope in resource.get("scopeLogs", []):
            for record in scope.get("logRecords", []):
                attrs = attributes(record)
                if attrs.get(PROBE_MARKER, marked_resource) != {"stringValue": marker}:
                    continue
                event = attrs.get("event.name", {}).get("stringValue")
                if (event in {"api_request_body", "api_response_body"}
                        or {"body", "body_ref", "tool_parameters", "tool_result"} & attrs.keys()
                        or any(attrs[key] != {"stringValue": "<REDACTED>"}
                               for key in ("prompt", "prompt_text", "response") if key in attrs)):
                    raise ValueError("received content in the metadata preflight")
                if event == "user_prompt":
                    if attrs.keys() - PROMPT_METADATA:
                        raise ValueError("received unknown prompt content in the metadata preflight")
                    found = True
    return found


def preflight(executable, timeout):
    marker = uuid4().hex
    confirmed, rejected = Event(), Event()

    class Receiver(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if (self.path != "/v1/logs" or not 0 < size <= MAX_BATCH_BYTES
                        or self.headers.get("Transfer-Encoding")
                        or self.headers.get("Content-Encoding", "identity") != "identity"):
                    raise ValueError("unexpected OTLP request")
                if observe_metadata_batch(json.loads(self.rfile.read(size)), marker):
                    confirmed.set()
            except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
                rejected.set()
            try:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b"{}")
            except OSError:
                rejected.set()

    try:
        server = ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
    except OSError:
        return "could not bind the loopback receiver"
    with server:
        listener = Thread(target=server.serve_forever, daemon=True)
        listener.start()
        try:
            environment = {name: value for name, value in os.environ.items()
                           if not name.startswith(("OTEL_", "BETA_TRACING", "CLAUDECODE"))}
            environment.update(
                CLAUDE_CODE_ENABLE_TELEMETRY="1",
                OTEL_LOGS_EXPORTER="otlp",
                OTEL_METRICS_EXPORTER="none",
                OTEL_TRACES_EXPORTER="none",
                OTEL_EXPORTER_OTLP_PROTOCOL="http/json",
                OTEL_EXPORTER_OTLP_ENDPOINT=f"http://127.0.0.1:{server.server_port}",
                OTEL_EXPORTER_OTLP_LOGS_PROTOCOL="http/json",
                OTEL_EXPORTER_OTLP_LOGS_ENDPOINT=f"http://127.0.0.1:{server.server_port}/v1/logs",
                OTEL_LOGS_EXPORT_INTERVAL="1000",
                OTEL_LOG_RAW_API_BODIES="0",
                OTEL_LOG_USER_PROMPTS="0",
                OTEL_LOG_ASSISTANT_RESPONSES="0",
                OTEL_LOG_TOOL_DETAILS="0",
                OTEL_LOG_TOOL_CONTENT="0",
                OTEL_RESOURCE_ATTRIBUTES=f"{PROBE_MARKER}={marker}",
                NO_PROXY="127.0.0.1,localhost",
            )
            with tempfile.TemporaryDirectory(prefix="tixology-claude-metadata-") as directory:
                process = subprocess.run(
                    [executable, "-p", "--no-session-persistence", "--setting-sources", "",
                     "--strict-mcp-config", "--tools", ""],
                    cwd=directory, env=environment, timeout=timeout,
                    input="Reply only OK to this synthetic routing check.", text=True,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
            confirmed.wait(1)
        except (OSError, subprocess.TimeoutExpired):
            return "Claude did not complete the synthetic launch"
        finally:
            server.shutdown()
            listener.join()

    if rejected.is_set():
        return "loopback received an unexpected export batch"
    if process.returncode != 0:
        return "Claude returned a nonzero status"
    if not confirmed.is_set():
        return "loopback received no matching prompt metadata"
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--claude", default="claude")
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args()
    error = preflight(args.claude, args.timeout)
    if error is None:
        print("Claude delivered synthetic metadata to the loopback receiver.")
        return 0
    print(f"Claude loopback metadata route unconfirmed ({error}).")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
