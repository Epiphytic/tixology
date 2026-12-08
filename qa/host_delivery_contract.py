"""Project synthetic host observations without persisting the source event."""

import hashlib
import json
from uuid import UUID


MAX_FIXTURE_BODY_BYTES = 60 * 1024
TOOL_BLOCKS = {"tool_use", "tool_result", "server_tool_use"}


def _blocks(role, content, public_text):
    if isinstance(content, str):
        content = [{"type": "text", "text": content}]
    if not isinstance(content, list):
        raise ValueError("invalid content")
    for block in content:
        if not isinstance(block, dict) or not isinstance(block.get("type"), str):
            raise ValueError("invalid block")
        kind = block["type"]
        if kind == "text":
            value = block.get("text")
            if not isinstance(value, str):
                raise ValueError("invalid text")
            if value in public_text:
                yield {"role": role, "text": value,
                       "sha256": hashlib.sha256(value.encode("utf-8")).hexdigest()}
            else:
                yield {"role": role, "redacted": "unapproved_text"}
        else:
            reason = "tool_payload" if kind in TOOL_BLOCKS else "unapproved_block"
            yield {"role": role, "redacted": reason}


def observe(interface, event, public_text, handoffs):
    """Project decoded synthetic Claude OTLP attributes or return a coverage gap.

    Fixture identifiers and the out-of-band handoff map are test inputs.
    This function does not establish their provenance or open payload references.
    """
    if interface == "codex-preview":
        return {"gap": "preview_only"}
    if interface in {"codex-rollout", "claude-file"}:
        return {"gap": "raw_persistence"}
    if interface != "claude-inline" or event.get("event.name") != "api_request_body":
        return {"gap": "no_assembled_body"}
    if "body_ref" in event:
        return {"gap": "raw_persistence"}
    if event.get("body_truncated") not in (None, "false", False):
        return {"gap": "truncated_body"}

    session = event.get("session.id")
    prompt = event.get("prompt.id")
    attempt = event.get("request_body_id")
    if not all(isinstance(value, str) and value for value in (session, prompt, attempt)):
        return {"gap": "missing_identity"}

    agent = event.get("agent_id")
    turn = (session, prompt, agent)
    record = {"turn": turn, "attempt": attempt}
    if agent is not None or event.get("query_source") != "repl_main_thread":
        if not isinstance(agent, str) or not agent or turn not in handoffs:
            return {"gap": "unlinked_child"}
        record["parent_turn"], record["handoff"] = handoffs[turn]

    try:
        raw_body = event["body"].encode("utf-8")
        if len(raw_body) > MAX_FIXTURE_BODY_BYTES:
            return {"gap": "body_limit"}
        body = json.loads(raw_body)
        if not isinstance(body, dict) or not isinstance(body.get("messages"), list):
            return {"gap": "invalid_body"}
        blocks = list(_blocks("system", body.get("system", []), public_text))
        for message in body["messages"]:
            if not isinstance(message, dict) or message.get("role") not in ("user", "assistant"):
                return {"gap": "invalid_body"}
            blocks.extend(_blocks(message["role"], message["content"], public_text))
    except (AttributeError, KeyError, RecursionError, ValueError):
        return {"gap": "invalid_body"}
    record["blocks"] = blocks
    return record


MAX_CODEX_BODY_BYTES = 1024 * 1024
_MAX_CODEX_METADATA_BYTES = 4096
_CODEX_ROLES = {"assistant", "developer", "system", "user"}


def _codex_id(value):
    try:
        return value == str(UUID(value))
    except (AttributeError, TypeError, ValueError):
        return False


def _codex_text_blocks(role, value, public_text):
    lines = value.splitlines()
    if value in public_text or not any(line in public_text for line in lines):
        yield from _blocks(role, value, public_text)
        return
    previous_redacted = False
    for line in lines:
        projected, = _blocks(role, line, public_text)
        redacted = "redacted" in projected
        if not redacted:
            yield projected | {"extracted": True}
        elif not previous_redacted:
            yield projected
        previous_redacted = redacted


def _codex_blocks(body, public_text):
    if "instructions" in body:
        yield from _blocks("system", body["instructions"], public_text)
    for item in body["input"]:
        kind = item["type"]
        if kind == "message":
            role = item["role"]
            if role not in _CODEX_ROLES:
                raise ValueError("invalid role")
        elif kind == "agent_message":
            role = kind
        else:
            reason = "tool_payload" if kind in {"function_call", "function_call_output"} else "unapproved_block"
            yield {"role": "tool" if reason == "tool_payload" else "opaque", "redacted": reason}
            continue
        for block in item["content"]:
            if block["type"] in {"input_text", "output_text"}:
                yield from _codex_text_blocks(role, block["text"], public_text)
            else:
                yield {"role": role, "redacted": "unapproved_block"}


def observe_codex_request(raw_body, turn_metadata, public_text, *, fixture_handoff=None):
    """Project a disposable Responses request without saving its source."""
    if len(raw_body) > MAX_CODEX_BODY_BYTES:
        return {"gap": "body_limit"}
    if not turn_metadata or len(turn_metadata) > _MAX_CODEX_METADATA_BYTES:
        return {"gap": "missing_identity"}
    try:
        metadata = json.loads(turn_metadata)
        thread = metadata.get("thread_id")
        turn = metadata.get("turn_id")
        root_turn = metadata.get("root_turn_id")
        if not all(map(_codex_id, (thread, turn, root_turn))):
            return {"gap": "missing_identity"}
        record = {"turn": (thread, turn), "root_turn_id": root_turn}
        if metadata.get("thread_source") == "subagent":
            parent = (metadata.get("parent_thread_id"), metadata.get("parent_turn_id"))
            if not all(map(_codex_id, parent)) or parent[0] == thread:
                return {"gap": "unlinked_child"}
            record["parent_turn"] = parent
        elif metadata.get("thread_source") != "user" or root_turn != turn:
            return {"gap": "missing_identity"}
    except (AttributeError, RecursionError, ValueError):
        return {"gap": "missing_identity"}
    try:
        body = json.loads(raw_body)
        if body.get("previous_response_id") or body.get("conversation"):
            return {"gap": "incremental_input"}
        if not isinstance(body.get("input"), list):
            return {"gap": "invalid_body"}
        record["blocks"] = list(_codex_blocks(body, public_text))
        if fixture_handoff is not None and "parent_turn" in record:
            record["fixture_handoff_matches"] = any(
                block["type"] == "encrypted_content"
                and block.get("encrypted_content") == fixture_handoff
                for item in body["input"] if item["type"] == "agent_message"
                for block in item["content"]
            )
    except (AttributeError, KeyError, RecursionError, TypeError, ValueError):
        return {"gap": "invalid_body"}
    return record
