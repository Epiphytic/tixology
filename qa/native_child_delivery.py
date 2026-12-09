"""Qualify installed native child delivery with synthetic loopback providers."""
import argparse
from collections import Counter, defaultdict
import json
import os
import re
import secrets
import shlex
import shutil
import sys
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import codex_delivery_probe as codex
import host_telemetry_probe as telemetry
from codex_model_hook import HOOK_EVENTS, digest

MARKERS = (telemetry.RULE, telemetry.PROMPT, telemetry.CHILD_RULE, telemetry.CHILDREN[0])
CALL = "toolu_fixture_0"
CONTENT_CANARIES = (*MARKERS, *(s.splitlines()[0] for s in MARKERS), telemetry.TOOL_CANARY)
CANARIES = (*CONTENT_CANARIES, CALL)
EVENT_KEYS = ("query_source", "agent_type", "decision")
KNOWN_VALUES = ("repl_main_thread", "agent:custom", "fixture", "accept", "reject", "cancelled")


def contains_canary(encoded, canaries):
    return any(value in encoded or json.dumps(value)[1:-1] in encoded for value in canaries)


def project_claude_input(raw):
    if not isinstance(raw, str) or len(raw.encode()) > telemetry.MAX_FIXTURE_BODY_BYTES:
        return {"gap": "body_limit"}
    try:
        body = json.loads(raw)
        blocks = []
        for role, content in [("system", body.get("system", []))] + [
            (item["role"], item["content"]) for item in body["messages"]
        ]:
            if role not in ("system", "assistant", "user"):
                raise ValueError("invalid role")
            if isinstance(content, str):
                content = [{"type": "text", "text": content}]
            for block in content:
                kind = block["type"]
                if kind == "text":
                    value = block["text"]
                    markers = sorted((match.start(), number, value == marker)
                                     for number, marker in enumerate(MARKERS)
                                     for match in re.finditer(re.escape(marker), value))
                    blocks.append({"role": role, "markers": [
                        {"fixture": number, "sha256": digest(MARKERS[number]), "exact": exact}
                        for _, number, exact in markers
                    ]} if markers else {"role": role, "redacted": "unapproved_text"})
                else:
                    blocks.append({"role": role, "redacted": (
                        "tool_payload" if kind in {"tool_use", "tool_result"} else "unapproved_block")})
        output_links = []
        for message in body["messages"]:
            if message["role"] == "user" and isinstance(message["content"], list):
                for block in message["content"]:
                    if block.get("type") == "tool_result" and block.get("tool_use_id") == CALL:
                        for match in re.finditer(r"(?i)agentid:\s*([a-f0-9]{6,32})\b", json.dumps(block["content"])):
                            output_links.append(digest(match.group(1)))
        return {"blocks": blocks, "output_links": output_links}
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        return {"gap": "invalid_body"}


def project_claude_events(batch, canaries=CONTENT_CANARIES):
    for log in telemetry.logs(batch):
        attrs = telemetry.attributes(log)
        values = {key: value.get("stringValue", value.get("intValue")) for key, value in attrs.items()}
        name = values.get("event.name")
        if name not in telemetry.EVENT_NAMES:
            continue
        record = {"event": name}
        for key in telemetry.IDS:
            if isinstance(values.get(key), (str, int)):
                record[key] = digest(str(values[key])) if key != "event.sequence" else int(values[key])
        for key in EVENT_KEYS:
            if key in values:
                record[key] = values[key] if values[key] in KNOWN_VALUES else "other"
        if name == "api_request_body":
            if "body_ref" in values or values.get("body_truncated") == "true":
                record["gap"] = "reference_or_truncation"
            else:
                record.update(project_claude_input(values.get("body")))
        if name == "user_prompt":
            record["content_present"] = any(values.get(key) not in (None, "<REDACTED>")
                                            for key in ("prompt", "prompt_text"))
        record["wire_canary"] = contains_canary(json.dumps(log), canaries)
        yield record


class StrictMessages(telemetry.Messages):
    def read_json(self):
        body = super().read_json()
        tools = tuple(t["name"] for t in body.get("tools", []))
        # Never answer a request with a tool call unless the advertised set is the exact allowlist.
        with self.server.lock:
            self.server.advertised.append([name if name == "Agent" else "other" for name in tools])
        if tools not in ((), ("Agent",)):
            raise ValueError("unexpected tool")
        return body

    def do_POST(self):
        if (self.headers.get("Authorization") not in (None, f"Bearer {self.server.token}")
                or self.headers.get("x-api-key") != self.server.key):
            with self.server.lock:
                self.server.rejected_auth += 1
            self.reply(401, b"{}")
            return
        try:
            super().do_POST()
        except (TypeError, ValueError, KeyError):
            self.reply(400, b"{}")


def fixture_order(projected):
    return [(block["role"], marker["fixture"], marker["sha256"])
            for block in projected.get("blocks", []) for marker in block.get("markers", [])]


def compare_claude(records, delivered):
    body_join = telemetry.compare_delivery(records, delivered)
    requests = [record for record in records if record["event"] == "api_request_body"]
    responses = [record for record in records if record["event"] == "api_response_body"]
    by_attempt = {record.get("request_body_id"): record for record in requests}
    by_receipt = {response.get("request_id"): response for response in responses}
    paired = body_join["projected_inputs_match_provider"] and len(requests) == len(responses) == 3
    identities_match = paired and all(
        all(by_attempt[response["request_body_id"]].get(key) == response.get(key)
            for key in ("session.id", "prompt.id", "agent_id"))
        for response in responses
    )

    def request_at(number):
        response = by_receipt.get(digest(f"req_fixture_{number}"), {})
        return by_attempt.get(response.get("request_body_id"), {}) if identities_match else {}

    parent, child, continuation = (request_at(number) for number in (1, 2, 3))
    agent = child.get("agent_id")

    def same_parent(event):
        return all(parent.get(key) and parent[key] == event.get(key)
                   for key in ("session.id", "prompt.id"))

    linked = (
        bool(agent) and not parent.get("agent_id") and not continuation.get("agent_id")
        and same_parent(child) and same_parent(continuation)
        and continuation.get("output_links") == [agent]
        and delivered[digest("req_fixture_3")].get("output_links") == [agent]
        and any(row["event"] == "subagent_completed" and row.get("agent_id") == agent
                and same_parent(row) for row in records)
        and any(row["event"] == "tool_decision" and row.get("tool_use_id") == digest(CALL)
                and row.get("request_id") == digest("req_fixture_1") and same_parent(row)
                for row in records)
    )
    parent_order = [("system", 0, digest(MARKERS[0])), ("user", 1, digest(MARKERS[1]))]
    child_order = [("system", 2, digest(MARKERS[2])), ("user", 3, digest(MARKERS[3]))]

    def exact_markers(record):
        return [marker["exact"] for block in record.get("blocks", [])
                for marker in block.get("markers", [])]

    return {
        "attempt_join": bool(identities_match),
        "parent_order": fixture_order(parent) == fixture_order(continuation) == parent_order
                        and exact_markers(parent) == exact_markers(continuation) == [True, True],
        "child_order": fixture_order(child) == child_order and exact_markers(child) == [False, True],
        "redaction": ([block["role"] for block in continuation.get("blocks", [])
                       if block.get("redacted") == "tool_payload"] == ["assistant", "user"]
                      and not contains_canary(json.dumps([records, delivered]), CANARIES)),
        "child_handoff_join": linked,
    }


def run_claude_once(mode, executable, *, controls=False):
    key, token = (f"synthetic-fixture-{secrets.token_hex(16)}" for _ in range(2))
    wire_canaries = (*CONTENT_CANARIES, key, token)
    retained_canaries = (*wire_canaries, CALL)
    with (TemporaryDirectory(prefix="tix-native-claude-") as directory,
          telemetry.Receiver(project=lambda batch: project_claude_events(batch, wire_canaries)) as receiver,
          telemetry.Provider(
              False, handler=StrictMessages, key=key, projector=project_claude_input,
              children=(telemetry.CHILDREN[0],),
              is_parent=lambda record: any(marker == 1 for _, marker, _ in fixture_order(record)),
          ) as model, model.running()):
        model.token = token
        model.advertised = []
        model.rejected_auth = 0
        auth = f"Bearer {secrets.token_hex(32)}" if mode == "bad-auth" else receiver.authorization
        retained_canaries = (*retained_canaries, receiver.authorization, auth)
        root = Path(directory)
        home, work = root / "home", root / "work"
        home.mkdir()
        work.mkdir()
        (home / ".claude").mkdir()
        for path in (work, home / ".claude", home, root):
            path.chmod(0o500)
        flags = [
            "-p", "--no-session-persistence", "--system-prompt-snapshot", "off",
            "--setting-sources", "", "--strict-mcp-config", "--mcp-config", '{"mcpServers":{}}',
            "--no-chrome", "--disable-slash-commands", "--disallowedTools", "mcp__*",
            "--model", "claude-sonnet-4-6", "--tools", "Agent", "--allowedTools", "Agent(fixture)",
            "--permission-mode", "dontAsk", "--system-prompt", telemetry.RULE,
            "--agents", json.dumps({"fixture": {"description": "Synthetic child", "prompt": telemetry.CHILD_RULE,
                                                "tools": [], "disallowedTools": ["Agent"]}}),
            "--settings", json.dumps({"disableClaudeAiConnectors": True, "syncClaudeAiSkills": False,
                                      "syncClaudeAiPlugins": False, "autoMemoryEnabled": False}),
        ]
        if mode == "bare":
            flags.append("--bare")
        proxy = "http://127.0.0.1:1"
        environment = {
            "PATH": os.environ["PATH"], "HOME": str(home),
            "CLAUDE_CONFIG_DIR": str(home / ".claude"), "TMPDIR": directory, "TERM": "dumb",
            "HTTP_PROXY": proxy, "HTTPS_PROXY": proxy, "ALL_PROXY": proxy,
            "NO_PROXY": "127.0.0.1,localhost", "ANTHROPIC_API_KEY": key,
            "ANTHROPIC_AUTH_TOKEN": token,
            "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{model.server_port}",
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "DISABLE_AUTOUPDATER": "1",
            "DISABLE_ERROR_REPORTING": "1", "ENABLE_TOOL_SEARCH": "false",
            "CLAUDE_CODE_ENABLE_TELEMETRY": "1", "OTEL_LOGS_EXPORTER": "otlp",
            "OTEL_METRICS_EXPORTER": "none", "OTEL_TRACES_EXPORTER": "none",
            "OTEL_EXPORTER_OTLP_PROTOCOL": "http/json",
            "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT": receiver.url,
            "OTEL_EXPORTER_OTLP_ENDPOINT": receiver.url.removesuffix("/v1/logs"),
            "OTEL_EXPORTER_OTLP_HEADERS": f"Authorization={auth}",
            "OTEL_LOGS_EXPORT_INTERVAL": "1000", "OTEL_LOG_USER_PROMPTS": "0",
            "OTEL_LOG_ASSISTANT_RESPONSES": "0", "OTEL_LOG_TOOL_DETAILS": "0",
            "OTEL_LOG_TOOL_CONTENT": "0", "OTEL_LOG_RAW_API_BODIES": "1" if mode == "inline" else "0",
        }
        try:
            result = subprocess.run([executable, *flags], cwd=work, env=environment,
                                    input=telemetry.PROMPT, text=True, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=25)
        finally:
            # Make disposable directories removable even after an interrupted test.
            for path in (root, home, home / ".claude", work):
                path.chmod(0o700)
        with model.lock:
            delivered = {digest(key): value for key, value in model.delivered.items()}
        with receiver.lock:
            records = list(receiver.records)
        comparison = compare_claude(records, delivered)
        if controls:
            missing = [row for row in records
                       if not (row["event"] == "api_request_body" and row.get("agent_id"))]
            mismatch = [row | {"output_links": [digest("different-agent")]}
                        if row.get("output_links") else row for row in records]
            mismatch_receipts = {
                receipt: row | {"output_links": [digest("different-agent")]}
                if row.get("output_links") else row for receipt, row in delivered.items()
            }
            comparison.update(
                missing_child_join=compare_claude(missing, delivered)["child_handoff_join"],
                mismatched_child_join=compare_claude(mismatch, mismatch_receipts)["child_handoff_join"],
            )
        return {"exit": result.returncode, "advertised": model.advertised, "completed": len(delivered),
                "model_auth_rejected": model.rejected_auth,
                "telemetry": receiver.summary(canaries=retained_canaries),
                "profile_hits": telemetry.scan_profile(root, retained_canaries),
                "wire_canary_events": sum(record["wire_canary"] for record in records),
                **comparison}


def run_claude(mode, executable=None):
    executable = executable or shutil.which("claude")
    if executable is None:
        raise RuntimeError("Claude executable is unavailable")
    if mode == "inline":
        preflight = run_claude_once("metadata", executable)
        stats = preflight["telemetry"]
        if (preflight["exit"] != 0 or not stats["events"].get("user_prompt")
                or {"api_request_body", "api_response_body"} & stats["events"].keys()
                or stats["invalid"] or stats["unauthorized"] or preflight["wire_canary_events"]
                or preflight["profile_hits"]):
            raise RuntimeError("Claude metadata preflight failed")
    return run_claude_once(mode, executable, controls=mode == "inline")


CODEX_CANARIES = (codex.CALL_ID, codex.HANDOFF, codex.PROMPT, codex.RULE)
MODES = {
    "claude": ("inline", "metadata", "bad-auth", "bare"),
    "codex": ("enabled", "disabled", "untrusted", "bad-auth"),
}


def compare_codex(hooks, receipts):
    pre, post = "PreModelRequest", "PostModelRequest"
    model_hooks = [row for row in hooks if row["event"] in (pre, post)]
    by_attempt = defaultdict(list)
    for row in model_hooks:
        ids = row["ids"]
        by_attempt[(*[ids.get(key) for key in ("thread_id", "turn_id", "request_id")],
                    row["attempt_number"])].append(row)
    attempts_paired = len(by_attempt) == len(receipts) == 3 and all(
        None not in key and key[-1] == 1 and [row["event"] for row in rows] == [pre, post]
        and rows[0]["ids"].get("agent_id") == rows[1]["ids"].get("agent_id")
        for key, rows in by_attempt.items()
    )
    by_response = {digest(row["response_id"]): row for row in receipts if "response_id" in row}
    posts = [row for row in model_hooks if row["event"] == post]
    joined = {
        row["ids"].get("response_id"): row for row in posts if row["ids"].get("response_id") in by_response
    }
    responses_join = len(joined) == len(posts) == len(receipts) == 3 and all(
        (row["ids"].get("thread_id"), row["ids"].get("turn_id")) == tuple(map(digest, by_response[key]["turn"]))
        and row["status"] == "completed"
        for key, row in joined.items()
    )
    child_receipts = [row for row in receipts if "parent_turn" in row]
    starts = [row for row in hooks if row["event"] == "SubagentStart"]
    native_child = False
    if attempts_paired and responses_join and len(child_receipts) == len(starts) == 1:
        child = child_receipts[0]
        agent = joined[digest(child["response_id"])]["ids"].get("agent_id")
        parent, continuation = [row for row in receipts if "parent_turn" not in row]
        native_child = (
            bool(agent) and agent == starts[0]["ids"].get("agent_id")
            and parent is receipts[0]
            and child["parent_turn"] == parent["turn"] == continuation["turn"]
            and child["turn"] != child["parent_turn"]
        )
    return {
        "all_attempts_paired": attempts_paired,
        "all_post_ids_join": responses_join,
        "native_child": native_child,
        "transcript_null": sum(row["transcript_null"] for row in model_hooks),
        "attempt_numbers": dict(Counter(row["attempt_number"] for row in model_hooks if row["event"] == pre)),
        "assembled_fields": sorted({field for row in model_hooks for field in row["assembled_fields"]}),
        "parent_fields": sorted({field for row in model_hooks for field in row["fields"]
                                 if field in {"parent_thread_id", "parent_turn_id", "parent_agent_id"}}),
        "handoff_sha256": digest(codex.HANDOFF) if len(child_receipts) == 1
                          and child_receipts[0].get("fixture_handoff_matches") else None,
    }


def run_codex(mode, executable=None):
    with telemetry.Receiver(project=lambda record: (record,)) as receiver:
        helper = Path(__file__).resolve().with_name("codex_model_hook.py")
        command = shlex.join([sys.executable, "-B", str(helper)])
        config = tuple(item for event in HOOK_EVENTS for item in (
            "-c", f'hooks.{event}=[{{hooks=[{{type="command",command={json.dumps(command)}}}]}}]',
        ))
        switches = (
            "--ignore-rules", "--disable", "shell_tool", "--disable", "view_image",
            "--disable", "default_mode_request_user_input", "-c", 'web_search="disabled"',
            "-c", 'history.persistence="none"', "--disable" if mode == "disabled" else "--enable", "hooks",
        )
        if mode != "untrusted":
            switches += ("--dangerously-bypass-hook-trust",)
        auth = f"Bearer {secrets.token_hex(32)}" if mode == "bad-auth" else receiver.authorization

        def inspect_receipts(receipts):
            with receiver.lock:
                hooks = list(receiver.records)
            report = compare_codex(hooks, receipts)
            if mode == "enabled":
                mismatch = [row | {"ids": row["ids"] | {"agent_id": digest("different-agent")}}
                            if row["event"] == "SubagentStart" else row for row in hooks]
                report["mismatched_child_join"] = compare_codex(mismatch, receipts)["native_child"]
            return {"hooks": report}

        provider = codex.probe(executable=executable, overrides=(*switches, *config),
                               extra_environment={
                                   "TIX_QA_MODEL_HOOK_URL": receiver.url, "TIX_QA_MODEL_HOOK_AUTH": auth,
                                   "ALL_PROXY": "http://127.0.0.1:1", "RUST_LOG": "off",
                               }, scan_canaries=(*CODEX_CANARIES, receiver.authorization, auth),
                               inspect_receipts=inspect_receipts)
        stats = receiver.summary(canaries=(*CODEX_CANARIES, receiver.authorization, auth))
    return {"hooks": provider.pop("hooks", {}), "provider": provider, "records": stats["events"],
            "exports": stats["exports"], "unauthorized": stats["unauthorized"],
            "invalid": stats["invalid"], "retained_canary_hits": stats["retained_canary_hits"],
            "profile_hits": provider.get("profile_canary_hits")}


def qualified(host, mode, report):
    if report["profile_hits"] != 0:
        return False
    if host == "claude":
        stats = report["telemetry"]
        if (report["exit"] != 0 or report["model_auth_rejected"] or stats["invalid"]
                or stats["retained_canary_hits"] or stats["conflicts"] or stats["wrong_path"]):
            return False
        if mode == "inline":
            return (
                report["advertised"] == [["Agent"], [], ["Agent"]] and report["completed"] == 3
                and stats["exports"] > 0 and stats["unauthorized"] == 0
                and stats["events"].get("api_request_body") == stats["events"].get("api_response_body") == 3
                and all(report[key] for key in ("attempt_join", "child_handoff_join", "parent_order",
                                                "child_order", "redaction"))
                and not report["missing_child_join"] and not report["mismatched_child_join"]
            )
        if report["attempt_join"] or report["child_handoff_join"]:
            return False
        if mode == "bad-auth":
            return report["completed"] == 3 and stats["unauthorized"] > 0 and stats["exports"] == 0
        if mode == "metadata":
            return (
                report["completed"] == 3 and stats["exports"] > 0 and stats["unauthorized"] == 0
                and not report["wire_canary_events"]
                and not {"api_request_body", "api_response_body"} & stats["events"].keys()
            )
        return report["completed"] == 1 and report["advertised"] == [[]] and stats["exports"] > 0

    if (report["provider"]["result"] != "qualified_synthetic_delivery" or report["invalid"]
            or report["retained_canary_hits"]):
        return False
    if mode != "enabled":
        return report["exports"] == 0 and report["unauthorized"] == (8 if mode == "bad-auth" else 0)
    hooks = report["hooks"]
    return (
        report["records"] == {"SessionStart": 1, "SubagentStart": 1,
                              "PreModelRequest": 3, "PostModelRequest": 3}
        and report["exports"] == 8 and report["unauthorized"] == 0
        and all(hooks[key] for key in ("all_attempts_paired", "all_post_ids_join", "native_child"))
        and not hooks["mismatched_child_join"] and not hooks["assembled_fields"]
        and not hooks["parent_fields"] and hooks["transcript_null"] == 6
        and hooks["handoff_sha256"] == digest(codex.HANDOFF)
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=MODES)
    parser.add_argument("mode", help="A host mode or all")
    parser.add_argument("--executable", help="Path to the installed host executable")
    args = parser.parse_args()
    if args.mode != "all" and args.mode not in MODES[args.host]:
        parser.error(f"choose one of: {', '.join(MODES[args.host])}, all")
    modes = MODES[args.host] if args.mode == "all" else (args.mode,)
    run = run_claude if args.host == "claude" else run_codex
    passed = True
    for mode in modes:
        try:
            report = run(mode, args.executable)
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
            report = {"failure": type(error).__name__}
        success = "failure" not in report and qualified(args.host, mode, report)
        print(json.dumps({"host": args.host, "mode": mode, "qualified": success, **report}), flush=True)
        passed &= success
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
