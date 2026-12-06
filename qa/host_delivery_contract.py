"""Project synthetic host observations without persisting the source event."""

import hashlib
import json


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
