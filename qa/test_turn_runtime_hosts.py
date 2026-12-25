#!/usr/bin/env python3
"""Exercise Rust `tix turn` hooks end-to-end against live SQLite (native) and local workerd."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from agent_knowledge_brief import REQUEST
from run import ROOT, native, suite_worker
from signing import OPERATOR, build_signer
from slot2_exact_claim import BUILDER, signed

PROJECT = "/projects/rcp05-turn-runtime"
TASK = "/tasks/sample"


def canonical_json(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def write_live_proxy_tix(directory, origin, signer_bin, actor_index, lease_token):
    """Wrap signed requests to the live native/workerd server for the Rust hook binary."""
    script = directory / "live-tix"
    project_name = PROJECT.removeprefix("/projects/")
    script.write_text(
        f"""#!/usr/bin/env python3
import json, os, sys
sys.path.insert(0, {str(ROOT / 'qa')!r})
sys.path.insert(0, {str(ROOT / 'crates/native/scripts')!r})
from slot2_exact_claim import signed

args = sys.argv[1:]
while args and args[0] in ("--origin", "--project"):
    args = args[2:]

ORIGIN = {origin!r}
SIGNER = {str(signer_bin)!r}
ACTOR = {actor_index!r}
TOKEN = {lease_token!r}

if args[:1] == ["status"]:
    res = signed(ORIGIN, SIGNER, "GET", {PROJECT!r} + "/tasks/" + args[1] + "/status", actor=ACTOR)
    print(json.dumps(res))
elif args[:2] == ["request", "GET"]:
    res = signed(ORIGIN, SIGNER, "GET", {PROJECT!r} + args[2], actor=ACTOR)
    print(json.dumps(res))
elif args[:2] == ["request", "POST"]:
    body = json.load(sys.stdin) if args[-1] == "-" else None
    res = signed(ORIGIN, SIGNER, "POST", {PROJECT!r} + args[2], body, actor=ACTOR)
    print(json.dumps(res))
elif args[:1] == ["turn-update"]:
    body = json.load(sys.stdin)
    payload = {{"token": TOKEN, "claim": body["claim"], "turn_id": body["turn_id"], "comment": body["comment"]}}
    if "state" in body:
        payload["state"] = body["state"]
    if "revision" in body:
        payload["revision"] = body["revision"]
    res = signed(ORIGIN, SIGNER, "POST", {PROJECT!r} + "/tasks/" + body["ticket"] + "/turn", payload, actor=ACTOR)
    print(json.dumps(res))
elif args[:2] == ["credentials", "workspace"]:
    print(json.dumps({{"origin": ORIGIN, "project": {project_name!r}, "profile": "dev", "public_key": {BUILDER!r}}}))
else:
    print(json.dumps({{"ok": True}}))
"""
    )
    script.chmod(0o700)
    return str(script)


def exercise(origin, signer, tix_bin):
    def send(method, route, body=None, *, actor=1, expect=200):
        return signed(origin, signer, method, PROJECT + route, body, actor=actor, expect=expect)

    send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
    for id_, parent, branch, actions in (
        ("rcp05-task", "root-task", "/task/sample/", ["claim", "read", "write"]),
        ("rcp05-rule", "root-spec", "/spec/rules/", ["read"]),
    ):
        send("POST", "/grants", {"id": id_, "parent_id": parent, "recipient": BUILDER,
                                "branch": branch, "actions": actions}, expect=201)
    send("POST", "/nodes", {"id": "sample", "title": "Sample", "path": "/task/sample/",
                            "document": {"affected": {"files": ["src/known.rs"]}}}, expect=201)
    lease = send("POST", TASK + "/claim", REQUEST, actor=2)
    restriction = {"kind": "permission", "action": "read", "path": "/task/sample/", "effect": "forbid"}
    send("POST", "/rules/path-restriction/promote",
         {"expected_revision": 0, "selector": {"path_pattern": "private/**/*.rs"}, "requirements": [restriction]},
         expect=201)
    send("POST", "/rules/test-path/promote",
         {"expected_revision": 0, "selector": {"file": "src/extra.rs"}, "requirements": [{"kind": "test", "test": "fixture"}]},
         expect=201)

    with TemporaryDirectory(prefix="rcp05-host-") as tmp_str:
        tmp = Path(tmp_str).resolve()
        ws = tmp / "ws"
        ws.mkdir(mode=0o700)
        (ws / "src").mkdir()
        (ws / "src/known.rs").write_text("pub fn known() {}\n")
        (ws / "src/extra.rs").write_text("pub fn extra() {}\n")
        (ws / "private").mkdir()
        (ws / "private/secret.rs").write_text("pub fn secret() {}\n")
        outside = tmp / "outside.txt"
        outside.write_text("outside")
        (ws / "escape.txt").symlink_to(outside)

        state = tmp / "state"
        state.mkdir(mode=0o700)
        proxy = write_live_proxy_tix(state, origin, signer, 2, lease["token"])

        project_id = PROJECT.removeprefix("/projects/")
        generation = lease["generation"]
        revision = lease["revision"]
        claim = lease["claim_id"]
        session = "11111111-2222-3333-4444-555555555555"
        binding = {
            "project": project_id,
            "ticket": "sample",
            "claim": claim,
            "origin": origin,
            "signer": BUILDER,
            "generation": generation,
        }
        bp = state / "binding.json"
        bp.write_text(json.dumps(binding))
        bp.chmod(0o600)

        payload = {
            "format": "execution-brief-v1",
            "project": project_id,
            "generation": generation,
            "revision": revision,
            "task": {"id": "sample", "document": {"affected": {"files": ["src/known.rs"]}}},
            "progress": {},
            "policy": {
                "ready": True,
                "path_check": "path-policy-v1",
                "requirements": [],
                "conflicts": [],
                "missing_permissions": [],
            },
            "input_revisions": {"pinned": revision},
            "rules": [],
            "references": [],
            "dependencies": [],
            "pending_changes": [],
            "workflow": {},
            "state": None,
            "review": "pending",
            "blockers": None,
            "verification": None,
        }
        sha = hashlib.sha256(canonical_json(payload)).hexdigest()
        snapshot = {"task": {"id": "sample"}, "revision": revision, "execution_brief": {"payload": payload, "sha256": sha}}
        ctx_path = state / "context.json"
        ctx_bytes = json.dumps(snapshot).encode("utf-8")
        ctx_path.write_bytes(ctx_bytes)
        ctx_path.chmod(0o600)
        ctx_sha = hashlib.sha256(ctx_bytes).hexdigest()

        ps_bin = "/bin/ps" if Path("/bin/ps").exists() else "/usr/bin/ps"
        ps_out = subprocess.check_output(
            [ps_bin, "-o", "stat=", "-o", "uid=", "-o", "lstart=", "-p", str(os.getpid())],
            env={"LC_ALL": "C", "TZ": "UTC", "PATH": "/usr/bin:/bin"}, text=True,
        ).split()
        birth = " ".join(ps_out[1:])
        act_path = state / "activation.json"
        act_path.write_text(json.dumps({
            "attempt": "a" * 32,
            "binding": binding,
            "binding_path": str(bp),
            "context": str(ctx_path),
            "context_sha256": ctx_sha,
            "revision": revision,
            "workflow": None,
            "host": "claude",
            "intake_snapshot": ctx_sha,
            "resume": "",
            "workspace": str(ws),
            "binary": proxy,
            "signer_selectors": {
                "TIXOLOGY_PROFILE": None,
                "TIXOLOGY_IDENTITY_FILE": None,
                "TIXOLOGY_TURN_WORKSPACE": None,
                "TIXOLOGY_TURN_WORKSPACE_PIN": None,
            },
            "selection": ["workspace", origin, project_id, "dev", BUILDER],
            "path_policy": True,
            "pid": os.getpid(),
            "process_start": birth,
        }))
        act_path.chmod(0o600)
        pin_path = act_path.with_suffix(".session.json")
        pin_path.write_text(json.dumps({"session": session}))
        pin_path.chmod(0o600)
        lp = bp.with_suffix(".path-policy.json")
        lp.write_text(json.dumps({
            "session": session,
            "base": "b" * 40,
            "tracked": [],
            "announced": [],
            "pending": [],
            "reset": None,
        }))
        lp.chmod(0o600)
        ctx_path.with_suffix(".started").write_text("")
        ctx_path.with_suffix(".started").chmod(0o600)

        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(tmp),
            "TIXOLOGY_TURN_BINDING": str(bp),
            "TIXOLOGY_CLAIM_CONTEXT": str(ctx_path),
            "TIXOLOGY_INTAKE_HOST": "claude",
            "TIXOLOGY_INTAKE_SNAPSHOT": ctx_sha,
            "TIXOLOGY_TURN_BINARY": proxy,
            "TIXOLOGY_HOOK_ACTIVATION": str(act_path),
        }

        def run_pp(event, host="claude"):
            h_env = dict(env, TIXOLOGY_INTAKE_HOST=host)
            return subprocess.run(
                [str(tix_bin), "turn", "hook", "path-policy", "--harness", host],
                input=json.dumps(event).encode(),
                cwd=ws, env=h_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
            )

        # Allowed ordinary read
        r_ok = run_pp({"hook_event_name": "PreToolUse", "session_id": session, "tool_name": "Read", "tool_input": {"file_path": "src/known.rs"}})
        assert r_ok.returncode == 0, r_ok.stderr.decode()
        assert json.loads(r_ok.stdout) == {}

        # Forbidden read blocked
        r_forbid = run_pp({"hook_event_name": "PreToolUse", "session_id": session, "tool_name": "Read", "tool_input": {"file_path": "private/secret.rs"}})
        assert r_forbid.returncode == 0
        assert json.loads(r_forbid.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"

        # Symlink escape blocked
        r_esc = run_pp({"hook_event_name": "PreToolUse", "session_id": session, "tool_name": "Read", "tool_input": {"file_path": "escape.txt"}})
        assert r_esc.returncode == 0
        assert json.loads(r_esc.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"

        # Obligation deny -> ack -> retry allowed
        r_obl = run_pp({"hook_event_name": "PreToolUse", "session_id": session, "tool_name": "Edit", "tool_input": {"file_path": "src/extra.rs"}, "tool_use_id": "tu-1"})
        assert r_obl.returncode == 0
        obl_json = json.loads(r_obl.stdout)
        assert obl_json["hookSpecificOutput"]["permissionDecision"] == "deny"
        ack_cmd = obl_json["hookSpecificOutput"]["permissionDecisionReason"].splitlines()[-1]
        r_ack = run_pp({"hook_event_name": "PreToolUse", "session_id": session, "tool_name": "Bash", "tool_input": {"command": ack_cmd}})
        assert r_ack.returncode == 0 and json.loads(r_ack.stdout) == {}
        r_retry = run_pp({"hook_event_name": "PreToolUse", "session_id": session, "tool_name": "Edit", "tool_input": {"file_path": "src/extra.rs"}, "tool_use_id": "tu-2"})
        assert r_retry.returncode == 0 and json.loads(r_retry.stdout) == {}

        # Fail-closed verification error: claude -> exit 2, agy -> exit 0 deny
        bad_env = dict(env, TIXOLOGY_HOOK_ACTIVATION=str(state / "missing.json"))
        r_fail_claude = subprocess.run(
            [str(tix_bin), "turn", "hook", "path-policy", "--harness", "claude"],
            input=b"{}", cwd=ws, env=bad_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
        )
        assert r_fail_claude.returncode == 2 and r_fail_claude.stdout == b""

        bad_agy_env = dict(bad_env, TIXOLOGY_INTAKE_HOST="agy")
        r_fail_agy = subprocess.run(
            [str(tix_bin), "turn", "hook", "path-policy", "--harness", "agy"],
            input=b"{}", cwd=ws, env=bad_agy_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
        )
        assert r_fail_agy.returncode == 0 and json.loads(r_fail_agy.stdout)["decision"] == "deny"

        # Stop update delivered to live server
        r_stop = subprocess.run(
            [str(tix_bin), "turn", "update", "stop", "--assigned-hook", "--harness", "claude"],
            input=json.dumps({"hook_event_name": "Stop", "session_id": session, "prompt_id": "p-1"}).encode(),
            cwd=ws, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
        )
        assert r_stop.returncode == 0, r_stop.stderr.decode()
        assert json.loads(r_stop.stdout) == {}

    print("RCP-05 live host verification passed.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=("native", "workerd"), required=True)
    parser.add_argument("--tix-bin", type=Path)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--signer", type=Path)
    args = parser.parse_args()

    tix_bin = args.tix_bin
    if tix_bin is None:
        for cand in (ROOT / "crates/cli/target/release/tix", ROOT / "crates/cli/target/debug/tix"):
            if cand.is_file():
                tix_bin = cand
                break
    if tix_bin is None or not tix_bin.is_file():
        raise SystemExit("build crates/cli --bin tix first or pass --tix-bin")

    signer = args.signer or build_signer()
    with TemporaryDirectory(prefix="rcp05-state-", dir=ROOT) as directory:
        state = Path(directory)
        runner = native(state, executable=args.native) if args.host == "native" else suite_worker()(state, config=args.worker_config)
        with runner as origin:
            exercise(origin, signer, tix_bin.resolve())


if __name__ == "__main__":
    main()
