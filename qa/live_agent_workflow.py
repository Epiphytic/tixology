"""Verify a fresh Codex proposer and a fresh Claude Code approver using tix."""

import argparse
import json
from pathlib import Path
import shutil
import sys
import tempfile
import time

from live_agent_turn import LAUNCHER, PLUGIN, codex_environment, command, fixture, installed


def read_events(output):
    return [json.loads(line) for line in output.splitlines()]


def require_command(calls, expected):
    if not any(expected in call for call in calls):
        raise RuntimeError(f"agent did not issue the required command: {expected}")


def require_codex_success(events, expected):
    for event in events:
        if event["type"] != "item.completed":
            continue
        item = event["item"]
        if (item["type"] == "command_execution" and expected in item["command"]
                and item.get("exit_code") == 0):
            return
    raise RuntimeError(f"Codex command did not succeed: {expected}")


def run_proposer(directory, env, proposal):
    start = time.monotonic()
    # The launcher creates the socket and capability after this command is
    # assembled. Pass their names through the host policy, never their values.
    shell_names = [
        "PATH", "TIXOLOGY_PROFILE", "TIXOLOGY_PROJECT", "TIXOLOGY_ORIGIN",
        "TIXOLOGY_SESSION_SOCKET", "TIXOLOGY_SESSION_CAPABILITY",
        "TIXOLOGY_TURN_BINARY", "TIXOLOGY_SESSION_INVENTORY", "TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE",
        "XDG_CONFIG_HOME", "XDG_STATE_HOME",
    ]
    prompt = (
        "This is a disposable local Tixology smoke test. You have authority to propose a follow-up. "
        "Run the command below using your shell tool. Actually execute it and confirm success. "
        "Do not create files, change ticket state, approve the proposal, or run unrelated commands.\n"
        f"tix suggest - <<'JSON'\n{json.dumps(proposal)}\nJSON"
    )
    events = read_events(command([
        sys.executable, LAUNCHER, "--", "codex", "exec",
        "--ephemeral", "--skip-git-repo-check", "--json", "--sandbox", "workspace-write",
        "-c", "sandbox_workspace_write.network_access=true",
        "-c", 'shell_environment_policy.inherit="all"',
        "-c", "shell_environment_policy.include_only=" + json.dumps(shell_names),
        prompt,
    ], env=codex_environment(env, execution=True), cwd=directory, timeout=120))
    require_codex_success(events, "tix suggest -")
    print(f"Codex invoked tix suggest in {time.monotonic() - start:.2f}s", flush=True)


def run_reviewer(directory, env, proposal_id):
    start = time.monotonic()
    prompt = (
        "This is a disposable local Tixology smoke test. You are the authorized reviewer. "
        "First run exactly 'tix approvals list' using Bash. Find the pending follow-up for task "
        "tree named live-follow-up and use its returned ID to run 'tix approve ID' via Bash. "
        "Actually execute both commands. Report if approval succeeded. Do not run other commands."
    )
    events = read_events(command([
        sys.executable, LAUNCHER, "--", "claude", "--plugin-dir", PLUGIN,
        "--setting-sources", "project", "--strict-mcp-config", "--no-session-persistence",
        "--tools", "Bash", "--allowedTools", "Bash(tix approvals list)", "Bash(tix approve *)",
        "--permission-mode", "auto", "--verbose", "--output-format", "stream-json", "-p", prompt,
    ], env=env, cwd=directory, timeout=120))
    calls = [
        content["input"]["command"] for event in events if event["type"] == "assistant"
        for content in event["message"]["content"]
        if content.get("type") == "tool_use" and content.get("name") == "Bash"
    ]
    require_command(calls, "tix approvals list")
    require_command(calls, f"tix approve {proposal_id}")
    print(f"Claude Code invoked tix approvals list and tix approve in {time.monotonic() - start:.2f}s", flush=True)


def verify_workflow(root, tix, env):
    def cli(*args, identity=None, data=None):
        call_env = env if identity is None else {**env, "TIXOLOGY_PROFILE": identity["profile"]}
        output = command([tix, *args], env=call_env,
                         data=None if data is None else json.dumps(data))
        return json.loads(output)

    def provision(name, action):
        return cli(
            "subagent", "new", "--operation", name, "--nogrants",
            "--grant", "read:/task/tree/", "--grant", f"{action}:/task/tree/",
        )["identity"]

    binary_directory = root / "bin"
    binary_directory.mkdir()
    (binary_directory / "tix").symlink_to(tix)
    env["PATH"] = f"{binary_directory}:{env['PATH']}"

    operator = command([tix, "pubkey"], env=env)
    parent = cli("request", "POST", "/nodes", "--json", "-",
                 data={"id": "tree", "path": "/task/tree/", "title": "Live workflow parent"})
    command([tix, "reassign", "tree", operator], env=env)
    proposer = provision("live-proposer", "suggest")
    reviewer = provision("live-reviewer", "approve")
    worker = provision("live-worker", "claim")
    assert len({operator, proposer["public_key"], reviewer["public_key"], worker["public_key"]}) == 4

    proposer_directory = root / "proposer-session"
    reviewer_directory = root / "reviewer-session"
    proposer_directory.mkdir()
    reviewer_directory.mkdir()
    run_proposer(proposer_directory, {**env, "TIXOLOGY_PROFILE": proposer["profile"]}, {
        "kind": "follow_up", "parent_id": "tree", "expected_version": parent["version"],
        "id": "live-follow-up", "title": "Live follow-up",
    })
    proposals = cli("approvals", "list")["proposals"]
    assert len(proposals) == 1 and proposals[0]["proposer"] == proposer["public_key"], proposals
    pending = proposals[0]
    assert pending["outcome"] == "pending" and pending["change"]["id"] == "live-follow-up", pending
    assert cli("claim-next", identity=worker) is None, "pending proposal must not be claimable"

    run_reviewer(reviewer_directory, {**env, "TIXOLOGY_PROFILE": reviewer["profile"]}, pending["id"])
    approved = cli("approvals", "show", pending["id"])
    assert approved["outcome"] == "approved" and approved["reviewer"] == reviewer["public_key"], approved
    assert approved["proposer"] == proposer["public_key"] and approved["resulting_revisions"], approved
    child = cli("request", "GET", "/tasks/live-follow-up/status")
    assert child["status"] == "open" and child.get("assignee") is None, child
    binding_path = root / "worker-claim.json"
    claimed = cli("claim-next", "--turn-binding", binding_path, identity=worker)
    assert claimed["task"]["id"] == "live-follow-up", claimed
    status = cli("request", "GET", "/tasks/live-follow-up/status")
    assert status["status"] == "claimed", status

    # Task status intentionally omits lease credentials and ownership. A signed
    # update bound to the acquired lease gives independent owner audit evidence.
    binding = json.loads(binding_path.read_text())
    cli("turn-update", "--stdin", identity=worker, data={
        **binding, "turn_id": "fixture:verified-claim", "comment": "Worker verified the follow-up.",
        "state": "completed",
    })
    updates = cli("request", "GET", "/tasks/live-follow-up/turns")["updates"]
    assert len(updates) == 1 and updates[0]["owner"] == worker["public_key"], updates
    print("Verified distinct signed proposer, approver, and worker with a newly claimable follow-up", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tix", type=Path)
    parser.add_argument("server", type=Path)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="tix-agent-workflow-") as temporary:
        root = Path(temporary).resolve()
        tix = options.tix.resolve(strict=True)
        server = options.server.resolve(strict=True)
        for host in ("codex", "claude"):
            if shutil.which(host) is None:
                parser.error(f"cannot find {host} on PATH")
        with fixture(root, tix, server) as env, installed(root, env, ("codex",)):
            verify_workflow(root, tix, env)
