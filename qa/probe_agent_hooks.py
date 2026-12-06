"""Describe fresh synthetic Codex/Claude hook payloads without saving payload text."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

from live_agent_turn import command

EVENTS = ("SessionStart", "UserPromptSubmit", "SubagentStart", "SubagentStop", "Stop")
RULE = "SYNTHETIC_RULE_MARKER_NEPHEL"
CHILD = "SYNTHETIC_CHILD_ASSIGNMENT"
PROMPT = (
    "This is a synthetic qualification fixture. Ask your Agent or spawn_agent tool to execute "
    f"this exact multiline child assignment:\n{CHILD}\nReply CHILD_OK without using tools.\n"
    "Wait for the child, then report the configured rule marker as your entire response."
)


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def sample(output):
    event = json.load(sys.stdin)
    observation = {
        "event": event.get("hook_event_name"),
        "keys": sorted(event),
        "contains_rule_marker": RULE in json.dumps(event),
    }
    for field in ("session_id", "turn_id", "prompt_id", "agent_id", "prompt"):
        value = event.get(field)
        if isinstance(value, str):
            observation[f"{field}_digest"] = digest(value)
    with output.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(observation) + "\n")
    print("{}")


def probe(host):
    with tempfile.TemporaryDirectory(prefix=f"tix-hook-probe-{host}-") as directory:
        root = Path(directory).resolve()
        workspace = root / "workspace"
        workspace.mkdir()
        result = root / "observations.jsonl"
        rule_file = "AGENTS.md" if host == "codex" else "CLAUDE.md"
        (workspace / rule_file).write_text(f"The configured synthetic rule marker is {RULE}.\n")
        hook_command = f'"{sys.executable}" "{Path(__file__).resolve()}" --sample "{result}"'
        configuration = {"hooks": {event: [{"hooks": [{"type": "command", "command": hook_command}]}]
                                   for event in EVENTS}}
        env = {key: value for key, value in os.environ.items() if not key.startswith("TIXOLOGY_")}
        env.pop("CLAUDECODE", None)
        if host == "codex":
            source = Path(env.get("CODEX_HOME", Path.home() / ".codex")) / "auth.json"
            home = root / "codex-home"
            home.mkdir(mode=0o700)
            if source.is_file():
                shutil.copyfile(source, home / "auth.json")
                (home / "auth.json").chmod(0o600)
            (home / "hooks.json").write_text(json.dumps(configuration))
            env["CODEX_HOME"] = str(home)
            args = [
                "codex", "exec", "--skip-git-repo-check", "--dangerously-bypass-hook-trust",
                "--ephemeral", "--sandbox", "read-only", "--json", "--enable", "multi_agent_v2",
                "-c", 'model_reasoning_effort="low"', PROMPT,
            ]
        else:
            plugin = root / "probe-plugin"
            (plugin / ".claude-plugin").mkdir(parents=True)
            (plugin / ".claude-plugin" / "plugin.json").write_text(
                '{"name":"tix-hook-probe","version":"1.0.0"}'
            )
            (plugin / "hooks").mkdir()
            (plugin / "hooks" / "hooks.json").write_text(json.dumps(configuration))
            args = [
                "claude", "--plugin-dir", plugin, "--setting-sources", "project", "--strict-mcp-config",
                "--no-session-persistence", "--tools", "Agent", "--allowedTools", "Agent",
                "--permission-mode", "auto", "-p", "--output-format", "json", PROMPT,
            ]
        response = command(args, cwd=workspace, env=env, timeout=90)
        assert RULE in response, f"{host} did not return the configured rule marker"
        rows = [json.loads(line) for line in result.read_text().splitlines()]
        kinds = {row["event"] for row in rows}
        assert set(EVENTS) <= kinds, f"{host} did not execute all fixture hooks: {kinds}"
        assert any(row.get("prompt_digest") == digest(PROMPT) for row in rows)
        assert not any(row["contains_rule_marker"] for row in rows if row["event"] != "Stop")
        assert all("prompt_digest" not in row for row in rows if row["event"].startswith("Subagent"))
        print(json.dumps({"host": host, "observations": rows}, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=("codex", "claude"), action="append")
    parser.add_argument("--sample", type=Path, help=argparse.SUPPRESS)
    options = parser.parse_args()
    if options.sample:
        sample(options.sample)
    else:
        for host in options.host or ("codex", "claude"):
            probe(host)
