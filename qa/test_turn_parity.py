#!/usr/bin/env python3
"""Differential Python-vs-Rust parity tests for RCP-05 agent-turn hooks.

Runs the exact same representative events and failure scenarios through both
the Python scripts in `integrations/agent-turn/scripts/` and the built Rust
`tix turn` binary, asserting identical decisions, fail-closed exit codes,
interoperability across SQLite outboxes and workspace pins, and byte-for-byte
fingerprint parity.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "integrations/agent-turn/scripts"


def canonical_json(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def make_brief_snapshot(ticket, generation, revision=1):
    payload = {
        "format": "execution-brief-v1",
        "project": "tixology",
        "generation": generation,
        "revision": revision,
        "task": {"id": ticket, "document": {"title": "Parity fixture"}},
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
    return {"task": {"id": ticket}, "revision": revision, "execution_brief": {"payload": payload, "sha256": sha}}


def process_birth(pid):
    ps_bin = "/bin/ps" if Path("/bin/ps").exists() else "/usr/bin/ps"
    ps_out = subprocess.check_output(
        [ps_bin, "-o", "stat=", "-o", "uid=", "-o", "lstart=", "-p", str(pid)],
        env={"LC_ALL": "C", "TZ": "UTC", "PATH": "/usr/bin:/bin"},
        text=True,
    ).split()
    return " ".join(ps_out[1:])


def write_mock_tix(directory, policy_log, policy_response_file, status_file, linked_file, intake_file=None,
                   comments_file=None, sleep_secs=0.0, signer="3" * 64, review_status_file=None):
    script = directory / "mock-tix"
    intake_path = str(intake_file) if intake_file else str(linked_file)
    comments_path = str(comments_file) if comments_file else ""
    rs_path = str(review_status_file) if review_status_file else ""
    script.write_text(
        f"""#!/usr/bin/env python3
import json, sys, time
args = sys.argv[1:]
while args and args[0] in ("--origin", "--project"):
    args = args[2:]
if {sleep_secs!r} > 0:
    time.sleep({sleep_secs!r})
if args[:1] == ["pubkey"]:
    print({signer!r})
elif args[:2] == ["credentials", "workspace"]:
    print(json.dumps({{"origin":"http://127.0.0.1:9","project":"tixology","profile":"dev","public_key":{signer!r}}}))
elif args[:1] == ["status"]:
    print(open({str(status_file)!r}).read(), end="")
elif args[:2] == ["request", "GET"]:
    route = args[2]
    if route.endswith("/intake"):
        print(open({intake_path!r}).read(), end="")
    elif "/review-readiness/" in route and {rs_path!r}:
        print(open({rs_path!r}).read(), end="")
    else:
        print(open({str(linked_file)!r}).read(), end="")
elif args[:2] == ["request", "POST"]:
    body = json.loads(sys.stdin.read() or "{{}}")
    with open({str(policy_log)!r}, "a") as fh:
        fh.write(json.dumps(body) + "\\n")
    reply = json.loads(open({str(policy_response_file)!r}).read())
    reply["paths"] = sorted(set(body.get("paths", [])))
    if body.get("unknown"):
        reply["unresolved_paths"] = True
    print(json.dumps(reply))
elif args[:1] == ["comments"] and {comments_path!r}:
    print(open({comments_path!r}).read(), end="")
elif args[:1] == ["turn-update"]:
    body = json.loads(sys.stdin.read() or "{{}}")
    with open({str(policy_log)!r}, "a") as fh:
        fh.write(json.dumps({{"turn_update": body}}) + "\\n")
    print(json.dumps({{"task_id": body.get("ticket"), "claim_id": body.get("claim"), "turn_id": body.get("turn_id"), "state": body.get("state")}}))
else:
    print(json.dumps({{"ok": True}}))
"""
    )
    script.chmod(0o700)
    return str(script)


def make_fixture(root, host="claude", policy_override=None, sleep_secs=0.0, status_override=None):
    ws = root / "ws"
    ws.mkdir(parents=True, mode=0o700)
    (ws / "src").mkdir()
    (ws / "src/ok.rs").write_text("pub fn ok() {}\n")
    (ws / "src\\ok.rs").write_text("pub fn backslash() {}\n")
    (ws / "a\u00a0ok.rs").write_text("pub fn nbsp() {}\n")
    outside = root / "outside"
    outside.mkdir(mode=0o700)
    (ws / "dangling-escape").symlink_to(outside / "new.txt")
    (ws / "dangling-inside").symlink_to(ws / "src/missing_governed.rs")

    state = root / "state"
    state.mkdir(mode=0o700)
    generation = "1" * 64
    claim = "2" * 64
    signer = "3" * 64
    session = "11111111-2222-3333-4444-555555555555"
    binding = {
        "project": "tixology",
        "ticket": "task-1",
        "claim": claim,
        "origin": "http://127.0.0.1:9",
        "signer": signer,
        "generation": generation,
    }
    bp = state / "binding.json"
    bp.write_text(json.dumps(binding))
    bp.chmod(0o600)

    snapshot = make_brief_snapshot("task-1", generation)
    ctx_path = state / "context.json"
    ctx_bytes = json.dumps(snapshot).encode("utf-8")
    ctx_path.write_bytes(ctx_bytes)
    ctx_path.chmod(0o600)
    ctx_sha = hashlib.sha256(ctx_bytes).hexdigest()

    status_file = state / "status.json"
    status_file.write_text(json.dumps(status_override or {
        "id": "task-1", "status": "claimed", "claimant": signer, "generation": generation,
    }))
    linked_file = state / "linked.json"
    linked_file.write_text(json.dumps({
        "project": "tixology", "revision": 1, "pending_revision": None,
    }))
    intake_file = state / "intake.json"
    intake_file.write_text(json.dumps({
        "project": "tixology", "ticket": "task-1", "claim_id": claim, "revision": 1,
    }))
    policy_file = state / "policy.json"
    policy_file.write_text(json.dumps(policy_override or {
        "format": "path-policy-v1",
        "project": "tixology",
        "ticket": "task-1",
        "revision": 1,
        "ready": True,
        "unresolved_paths": False,
        "paths": [],
        "requirements": [],
        "rules": [],
    }))
    log_file = state / "rpc.log"
    mock_tix = write_mock_tix(state, log_file, policy_file, status_file, linked_file,
                              intake_file=intake_file, sleep_secs=sleep_secs, signer=signer)
    birth = process_birth(os.getpid())
    selection = ["workspace", "http://127.0.0.1:9", "tixology", "dev", signer]
    act_path = state / "activation.json"
    act_path.write_text(json.dumps({
        "attempt": "a" * 32,
        "binding": binding,
        "binding_path": str(bp),
        "context": str(ctx_path),
        "context_sha256": ctx_sha,
        "revision": 1,
        "workflow": None,
        "host": host,
        "intake_snapshot": ctx_sha,
        "resume": "",
        "workspace": str(ws.resolve()),
        "binary": mock_tix,
        "signer_selectors": {
            "TIXOLOGY_PROFILE": None,
            "TIXOLOGY_IDENTITY_FILE": None,
            "TIXOLOGY_TURN_WORKSPACE": None,
            "TIXOLOGY_TURN_WORKSPACE_PIN": None,
        },
        "selection": selection,
        "path_policy": True,
        "pid": os.getpid(),
        "process_start": birth,
    }))
    act_path.chmod(0o600)
    pin_path = act_path.with_suffix(".session.json")
    pin_path.write_text(json.dumps({"session": session}))
    pin_path.chmod(0o600)
    bp_session = Path(str(bp) + ".session.json")
    bp_session.write_text(json.dumps({"session": session}))
    bp_session.chmod(0o600)
    lp = bp.with_suffix(".path-policy.json")
    lp.write_text(json.dumps({
        "session": session, "base": "b" * 40, "tracked": [], "announced": [], "pending": [], "reset": None,
    }))
    lp.chmod(0o600)
    ctx_path.with_suffix(".started").write_text("")
    ctx_path.with_suffix(".started").chmod(0o600)

    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(root),
        "TIXOLOGY_TURN_BINDING": str(bp),
        "TIXOLOGY_CLAIM_CONTEXT": str(ctx_path),
        "TIXOLOGY_INTAKE_HOST": host,
        "TIXOLOGY_INTAKE_SNAPSHOT": ctx_sha,
        "TIXOLOGY_TURN_BINARY": mock_tix,
        "TIXOLOGY_HOOK_ACTIVATION": str(act_path),
        "PYTHONPATH": str(SCRIPTS),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    return {
        "ws": ws.resolve(), "state": state, "session": session, "env": env,
        "bp": bp, "lp": lp, "log": log_file, "binding": binding, "ctx": ctx_path,
        "selection": selection, "policy_file": policy_file, "status_file": status_file,
        "intake_file": intake_file, "linked_file": linked_file, "mock_tix": mock_tix,
        "act_path": act_path,
    }


def run_cmd(cmd, stdin_bytes, cwd, env):
    return subprocess.run(
        cmd, input=stdin_bytes, cwd=cwd, env=env,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )


def last_policy_req(log_file):
    lines = [ln for ln in log_file.read_text().splitlines() if ln.strip()]
    return json.loads(lines[-1]) if lines else None


def decision_of(proc, host="claude"):
    if proc.returncode != 0:
        return f"exit:{proc.returncode}"
    data = json.loads(proc.stdout.decode() or "{}")
    if host == "agy":
        return "deny" if data.get("decision") == "deny" else "allow"
    hso = data.get("hookSpecificOutput", {})
    return "deny" if hso.get("permissionDecision") == "deny" else "allow"


def run_parity_suite(tix_bin):
    py = sys.executable
    with tempfile.TemporaryDirectory(prefix="rcp05-parity-") as tmp_str:
        tmp = Path(tmp_str).resolve()

        # 1. Classification parity: dangling symlinks, git diff main, NBSP, backslash, missing effect
        fix = make_fixture(tmp / "cls")
        cases = [
            ("dangling-escape-write", {"tool_name": "Write", "tool_input": {"file_path": "dangling-escape"}}, "deny"),
            ("dangling-inside-write", {"tool_name": "Write", "tool_input": {"file_path": "dangling-inside"}}, "allow"),
            ("git-diff-main", {"tool_name": "Bash", "tool_input": {"command": "git diff main"}}, "deny"),
            ("git-log-p-main", {"tool_name": "Bash", "tool_input": {"command": "git log -p main"}}, "deny"),
            ("git-diff-explicit", {"tool_name": "Bash", "tool_input": {"command": "git diff main -- src/ok.rs"}}, "allow"),
            ("unicode-nbsp", {"tool_name": "Bash", "tool_input": {"command": "cat a\u00a0ok.rs"}}, "allow"),
            ("backslash-filename", {"tool_name": "Write", "tool_input": {"file_path": "src\\ok.rs"}}, "allow"),
        ]
        for label, extra, expected_decision in cases:
            evt = json.dumps({"hook_event_name": "PreToolUse", "session_id": fix["session"], **extra}).encode()
            fix["log"].unlink(missing_ok=True)
            py_p = run_cmd([py, str(SCRIPTS / "path_policy_hook.py")], evt, fix["ws"], fix["env"])
            py_req = last_policy_req(fix["log"])
            fix["log"].unlink(missing_ok=True)
            rs_p = run_cmd([tix_bin, "turn", "hook", "path-policy", "--harness", "claude"], evt, fix["ws"], fix["env"])
            rs_req = last_policy_req(fix["log"])
            assert decision_of(py_p) == expected_decision, f"{label} py={py_p.stdout} {py_p.stderr}"
            assert decision_of(rs_p) == expected_decision, f"{label} rs={rs_p.stdout} {rs_p.stderr}"
            assert py_req["unknown"] == rs_req["unknown"], f"{label} unknown mismatch: py={py_req} rs={rs_req}"
            assert py_req["paths"] == rs_req["paths"], f"{label} paths mismatch: py={py_req} rs={rs_req}"
        print("PASS: classification parity (dangling symlinks, git diff/log main, NBSP, backslash)")

        # 2. Missing `effect` on permission requirement must deny (#18)
        fix_eff = make_fixture(tmp / "eff", policy_override={
            "format": "path-policy-v1", "project": "tixology", "ticket": "task-1",
            "revision": 1, "ready": True, "unresolved_paths": False, "paths": [],
            "requirements": [{"kind": "permission", "action": "read"}], "rules": [],
        })
        evt = json.dumps({"hook_event_name": "PreToolUse", "session_id": fix_eff["session"],
                          "tool_name": "Read", "tool_input": {"file_path": "src/ok.rs"}}).encode()
        py_e = run_cmd([py, str(SCRIPTS / "path_policy_hook.py")], evt, fix_eff["ws"], fix_eff["env"])
        rs_e = run_cmd([tix_bin, "turn", "hook", "path-policy", "--harness", "claude"], evt, fix_eff["ws"], fix_eff["env"])
        assert decision_of(py_e) in ("deny", "exit:2") and decision_of(rs_e) in ("deny", "exit:2")
        print("PASS: missing effect denied fail-closed")

        # 3. Corrupt ledger missing `pending` fails closed (#7)
        fix_bad = make_fixture(tmp / "corrupt")
        fix_bad["lp"].write_text(json.dumps({"session": fix_bad["session"], "base": "b" * 40, "tracked": [], "announced": []}))
        evt = json.dumps({"hook_event_name": "PreToolUse", "session_id": fix_bad["session"],
                          "tool_name": "Edit", "tool_input": {"file_path": "src/ok.rs"}}).encode()
        py_b = run_cmd([py, str(SCRIPTS / "path_policy_hook.py")], evt, fix_bad["ws"], fix_bad["env"])
        rs_b = run_cmd([tix_bin, "turn", "hook", "path-policy", "--harness", "claude"], evt, fix_bad["ws"], fix_bad["env"])
        assert py_b.returncode == 2 and rs_b.returncode == 2
        print("PASS: corrupt ledger missing pending denied with exit 2")

        # 4. Malformed JSON & oversized stdin through dispatch (#4, #19)
        for host, exp_rc, exp_agy_deny in [("claude", 2, False), ("agy", 0, True)]:
            fh = make_fixture(tmp / f"bad-{host}", host=host)
            r_bad = run_cmd([tix_bin, "turn", "hook", "dispatch", "--harness", host], b"{not-json", fh["ws"], fh["env"])
            assert r_bad.returncode == exp_rc, f"{host} bad json rc={r_bad.returncode} err={r_bad.stderr}"
            if exp_agy_deny:
                assert json.loads(r_bad.stdout)["decision"] == "deny"
            big = b"{" + b"x" * (2 * 1024 * 1024 + 32)
            r_big = run_cmd([tix_bin, "turn", "hook", "dispatch", "--harness", host], big, fh["ws"], fh["env"])
            assert r_big.returncode == exp_rc, f"{host} oversized rc={r_big.returncode}"
            if exp_agy_deny:
                assert json.loads(r_big.stdout)["decision"] == "deny"
        print("PASS: malformed and oversized dispatch fail closed per host")

        # 5. Non-UTF-8 environment variable never panics (#5)
        fix_env = make_fixture(tmp / "nonutf8")
        env_bytes = {k.encode(): v.encode() for k, v in fix_env["env"].items()}
        env_bytes[b"UNRELATED_BAD_UTF8"] = b"\xff\xfe"
        evt = json.dumps({"hook_event_name": "PreToolUse", "session_id": fix_env["session"],
                          "tool_name": "Read", "tool_input": {"file_path": "src/ok.rs"}}).encode()
        rs_u = run_cmd([tix_bin, "turn", "hook", "path-policy", "--harness", "claude"], evt, fix_env["ws"], env_bytes)
        assert rs_u.returncode == 0 and json.loads(rs_u.stdout) == {}, f"non-utf8 env failed: {rs_u.returncode} {rs_u.stderr}"
        print("PASS: non-UTF-8 env var handled cleanly without panic")

        # 6. compact/clear dispatch restores obligations (#8)
        fix_rst = make_fixture(tmp / "reset", policy_override={
            "format": "path-policy-v1", "project": "tixology", "ticket": "task-1",
            "revision": 1, "ready": True, "unresolved_paths": False, "paths": [],
            "requirements": [], "rules": [{"id": "r-rst", "revision": 1, "requirements": [{"kind": "test", "effect": "require", "test": "t1"}]}],
        })
        evt_compact = json.dumps({"hook_event_name": "SessionStart", "source": "compact", "session_id": fix_rst["session"]}).encode()
        rs_c = run_cmd([tix_bin, "turn", "hook", "dispatch", "--assigned-hook", "--harness", "claude"], evt_compact, fix_rst["ws"], fix_rst["env"])
        assert rs_c.returncode == 0, f"compact failed: {rs_c.stderr}"
        assert "r-rst" in rs_c.stdout.decode()
        print("PASS: dispatch SessionStart compact restores obligations")

        # 7. Subprocess timeout kills stalled tix (#3)
        fix_to = make_fixture(tmp / "timeout", sleep_secs=8.0)
        evt = json.dumps({"hook_event_name": "PreToolUse", "session_id": fix_to["session"],
                          "tool_name": "Read", "tool_input": {"file_path": "src/ok.rs"}}).encode()
        t0 = time.monotonic()
        rs_to = run_cmd([tix_bin, "turn", "hook", "path-policy", "--harness", "claude"], evt, fix_to["ws"], fix_to["env"])
        elapsed = time.monotonic() - t0
        assert rs_to.returncode == 2 and elapsed < 6.5, f"timeout failed: rc={rs_to.returncode} elapsed={elapsed:.2f}s"
        print(f"PASS: stalled subprocess timed out and denied in {elapsed:.2f}s")

        # 8. Outbox interoperability both ways + mode 0600 + Python workspace pin (#9, #10, #26)
        fix_ob = make_fixture(tmp / "outbox")
        ws_pin_json = json.dumps(fix_ob["selection"])
        act1 = json.loads(fix_ob["act_path"].read_text())
        act1["signer_selectors"]["TIXOLOGY_TURN_WORKSPACE"] = str(fix_ob["ws"])
        act1["signer_selectors"]["TIXOLOGY_TURN_WORKSPACE_PIN"] = ws_pin_json
        fix_ob["act_path"].write_text(json.dumps(act1))
        pin_env = dict(fix_ob["env"], TIXOLOGY_TURN_WORKSPACE=str(fix_ob["ws"]),
                       TIXOLOGY_TURN_WORKSPACE_PIN=ws_pin_json)
        evt_stop_1 = json.dumps({"hook_event_name": "Stop", "session_id": fix_ob["session"], "prompt_id": "p-py"}).encode()
        py_s = run_cmd([py, str(SCRIPTS / "turn-update.py"), "stop", "--assigned-hook"], evt_stop_1, fix_ob["ws"], pin_env)
        assert py_s.returncode == 0, py_s.stderr.decode()
        rs_st = run_cmd([tix_bin, "turn", "update", "status"], b"", fix_ob["ws"], pin_env)
        assert rs_st.returncode == 0 and "p-py" in rs_st.stdout.decode(), f"rust rejected py outbox/pin: {rs_st.stderr}"

        fix_ob2 = make_fixture(tmp / "outbox-rs")
        ws_pin_json2 = json.dumps(fix_ob2["selection"])
        act2 = json.loads(fix_ob2["act_path"].read_text())
        act2["signer_selectors"]["TIXOLOGY_TURN_WORKSPACE"] = str(fix_ob2["ws"])
        act2["signer_selectors"]["TIXOLOGY_TURN_WORKSPACE_PIN"] = ws_pin_json2
        fix_ob2["act_path"].write_text(json.dumps(act2))
        pin_env2 = dict(fix_ob2["env"], TIXOLOGY_TURN_WORKSPACE=str(fix_ob2["ws"]),
                        TIXOLOGY_TURN_WORKSPACE_PIN=ws_pin_json2)
        evt_stop_2 = json.dumps({"hook_event_name": "Stop", "session_id": fix_ob2["session"], "prompt_id": "p-rs"}).encode()
        rs_s = run_cmd([tix_bin, "turn", "update", "stop", "--assigned-hook", "--harness", "claude"], evt_stop_2, fix_ob2["ws"], pin_env2)
        assert rs_s.returncode == 0, rs_s.stderr.decode()
        db_mode = stat.S_IMODE(Path(str(fix_ob2["bp"]) + ".sqlite3").stat().st_mode)
        assert db_mode == 0o600, f"expected 0600 outbox mode, got {oct(db_mode)}"
        py_st = run_cmd([py, str(SCRIPTS / "turn-update.py"), "status"], b"", fix_ob2["ws"], pin_env2)
        assert py_st.returncode == 0 and "p-rs" in py_st.stdout.decode(), f"py rejected rust outbox: {py_st.stderr}"
        print("PASS: outbox bidirectional interoperability, mode 0600, and workspace pin")

        # 9. Non-ASCII operation_id parity (#14)
        def init_repo_and_base(fx):
            subprocess.run(["git", "init", "-q"], cwd=fx["ws"], check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=fx["ws"], check=True)
            subprocess.run(["git", "config", "user.name", "T"], cwd=fx["ws"], check=True)
            subprocess.run(["git", "add", "src/ok.rs"], cwd=fx["ws"], check=True)
            subprocess.run(["git", "commit", "-q", "-m", "base"], cwd=fx["ws"], check=True)
            head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=fx["ws"], text=True).strip()
            fx["lp"].write_text(json.dumps({
                "session": fx["session"], "base": head, "tracked": [], "announced": [], "pending": [], "reset": None,
            }))
            return head

        fix_op = make_fixture(tmp / "nonascii")
        sha_head = init_repo_and_base(fix_op)
        op_env = dict(fix_op["env"], TIXOLOGY_SUPERVISED_HANDOFF="1")
        ev_text = "Verified café 🚀 checks"
        py_op = run_cmd([py, str(SCRIPTS / "turn-update.py"), "prepare-review-handoff", sha_head, ev_text], b"", fix_op["ws"], op_env)
        assert py_op.returncode == 0, py_op.stderr.decode()
        py_op_id = json.loads(py_op.stdout)["operation_id"]
        Path(str(fix_op["bp"]) + ".sqlite3").unlink(missing_ok=True)
        rs_op = run_cmd([tix_bin, "turn", "update", "prepare-review-handoff", sha_head, ev_text], b"", fix_op["ws"], op_env)
        assert rs_op.returncode == 0, rs_op.stderr.decode()
        rs_op_id = json.loads(rs_op.stdout)["operation_id"]
        assert py_op_id == rs_op_id, f"non-ASCII operation_id mismatch: py={py_op_id} rs={rs_op_id}"
        print("PASS: non-ASCII handoff operation_id matches byte-for-byte")

        # 10. review-ready rejects stale claim (#12)
        fix_rr = make_fixture(tmp / "review-stale", status_override={
            "id": "task-1", "status": "open", "claimant": None, "generation": None,
        })
        py_rr = run_cmd([py, str(SCRIPTS / "turn-update.py"), "review-ready", "d" * 40, "all green"], b"", fix_rr["ws"], fix_rr["env"])
        rs_rr = run_cmd([tix_bin, "turn", "update", "review-ready", "d" * 40, "all green"], b"", fix_rr["ws"], fix_rr["env"])
        assert py_rr.returncode != 0 and rs_rr.returncode != 0
        print("PASS: review-ready refuses stale claim")

        # 11. Stop refuses mismatched stop-recovery.json (#13)
        fix_sr = make_fixture(tmp / "stop-mismatch")
        sr_path = fix_sr["state"] / "stop-recovery.json"
        sr_path.write_text(json.dumps({"binding": {"project": "wrong"}, "revision": 99, "workflow": None}))
        sr_path.chmod(0o600)
        evt_stop_m = json.dumps({"hook_event_name": "Stop", "session_id": fix_sr["session"], "prompt_id": "p-bad"}).encode()
        py_sm = run_cmd([py, str(SCRIPTS / "turn-update.py"), "stop", "--assigned-hook"], evt_stop_m, fix_sr["ws"], fix_sr["env"])
        rs_sm = run_cmd([tix_bin, "turn", "update", "stop", "--assigned-hook", "--harness", "claude"], evt_stop_m, fix_sr["ws"], fix_sr["env"])
        assert py_sm.returncode == 1 and rs_sm.returncode == 1
        print("PASS: Stop refuses mismatched stop-recovery.json")

        # 12. Crash recovery: attempted=1 + stale claim + signed receipt -> accepted (#11)
        fix_cr = make_fixture(tmp / "crash-rec", status_override={
            "id": "task-1", "status": "completed", "claimant": "3" * 64, "generation": "9" * 64,
        })
        comments_file = fix_cr["state"] / "comments.json"
        turn_id = f"claude:{fix_cr['session']}:p-cr"
        comments_file.write_text(json.dumps({
            "cursor": 1, "next_cursor": None,
            "updates": [{
                "kind": "turn_update", "task_id": "task-1", "claim_id": fix_cr["binding"]["claim"],
                "owner": fix_cr["binding"]["signer"], "turn_id": turn_id,
                "comment": "Claude Code turn finished.", "state": None,
            }],
        }))
        mock_cr = write_mock_tix(
            fix_cr["state"], fix_cr["log"], fix_cr["policy_file"], fix_cr["status_file"],
            fix_cr["linked_file"], intake_file=fix_cr["intake_file"], comments_file=comments_file,
        )
        cr_env = dict(fix_cr["env"], TIXOLOGY_TURN_BINARY=mock_cr)
        db_cr = Path(str(fix_cr["bp"]) + ".sqlite3")
        with sqlite3.connect(db_cr) as conn:
            conn.execute("CREATE TABLE binding (value TEXT NOT NULL)")
            conn.execute("INSERT INTO binding VALUES (?)", (json.dumps([fix_cr["selection"], {
                k: fix_cr["binding"][k] for k in ("project", "ticket", "claim")
            }], sort_keys=True),))
            conn.execute("CREATE TABLE updates (turn_id TEXT PRIMARY KEY, payload TEXT NOT NULL, state TEXT, delivery TEXT NOT NULL DEFAULT 'pending')")
            conn.execute("CREATE TABLE completion_request (comment TEXT NOT NULL)")
            conn.execute("CREATE TABLE handoff (payload TEXT NOT NULL, armed INTEGER NOT NULL)")
            conn.execute("CREATE TABLE update_trace (turn_id TEXT PRIMARY KEY, selectors TEXT NOT NULL)")
            conn.execute("CREATE TABLE update_authority (turn_id TEXT PRIMARY KEY, proof TEXT NOT NULL, attempted INTEGER NOT NULL DEFAULT 0)")
            conn.execute("CREATE TABLE delivery_lock_recovery (event TEXT PRIMARY KEY, count INTEGER NOT NULL)")
            payload = {"project": "tixology", "ticket": "task-1", "claim": fix_cr["binding"]["claim"],
                       "turn_id": turn_id, "comment": "Claude Code turn finished."}
            proof = {"attempt": "a" * 32, "binding": fix_cr["binding"], "revision": 1, "workflow": None}
            conn.execute("INSERT INTO updates VALUES (?, ?, NULL, 'pending')", (turn_id, json.dumps(payload)))
            conn.execute("INSERT INTO update_authority VALUES (?, ?, 1)", (turn_id, json.dumps(proof, sort_keys=True)))
        rs_retry = run_cmd([tix_bin, "turn", "update", "retry"], b"", fix_cr["ws"], cr_env)
        assert rs_retry.returncode == 0, f"crash recovery retry failed: {rs_retry.returncode} {rs_retry.stderr}"
        with sqlite3.connect(db_cr) as conn:
            delivery = conn.execute("SELECT delivery FROM updates WHERE turn_id=?", (turn_id,)).fetchone()[0]
        assert delivery == "accepted", f"expected accepted, got {delivery}"
        print("PASS: crash recovery marks already-landed update accepted")

        # 13. Global --profile/--project/--origin before `turn` rejected with exit 2 (#29)
        for flag, val in [("--profile", "dev"), ("--project", "p1"), ("--origin", "http://127.0.0.1:9")]:
            r_flag = run_cmd([tix_bin, flag, val, "turn", "role-guidance", "reviewer", "--task", "t-1"], b"", tmp, {"PATH": "/usr/bin:/bin"})
            assert r_flag.returncode == 2, f"expected exit 2 for {flag}, got {r_flag.returncode}"
        print("PASS: global flags before `tix turn` rejected with exit 2")

        # 14. Unknown host event does not echo raw event name (#30)
        canary = "UNMAPPED_CANARY_XYZ_123"
        evt_canary = json.dumps({"hook_event_name": canary}).encode()
        r_can = run_cmd([tix_bin, "turn", "hook", "dispatch", "--harness", "claude"], evt_canary, tmp, {"PATH": "/usr/bin:/bin"})
        assert r_can.returncode != 0 and canary.encode() not in r_can.stderr
        print("PASS: unknown host event does not echo raw event name")

        # 15. v2 #1: grandchild holding pipe MUST still hit deadline & deny well under 12s
        # (a) shell wrapper running `sleep 20`
        fix_g1 = make_fixture(tmp / "grandchild-wrap")
        wrap_bin = fix_g1["state"] / "wrap-tix"
        wrap_bin.write_text("#!/bin/sh\nsleep 20\n")
        wrap_bin.chmod(0o700)
        g1_env = dict(fix_g1["env"], TIXOLOGY_TURN_BINARY=str(wrap_bin))
        act_g1 = json.loads(fix_g1["act_path"].read_text())
        act_g1["binary"] = str(wrap_bin)
        fix_g1["act_path"].write_text(json.dumps(act_g1))
        evt_read = json.dumps({"hook_event_name": "PreToolUse", "session_id": fix_g1["session"],
                               "tool_name": "Read", "tool_input": {"file_path": "src/ok.rs"}}).encode()
        t0 = time.monotonic()
        r_g1 = run_cmd([tix_bin, "turn", "hook", "path-policy", "--harness", "claude"], evt_read, fix_g1["ws"], g1_env)
        e1 = time.monotonic() - t0
        assert r_g1.returncode == 2 and e1 < 8.0, f"wrapper grandchild missed deadline: rc={r_g1.returncode} elapsed={e1:.2f}s"

        # (b) tix succeeds but leaves a pipe-holding helper running for 14s
        fix_g2 = make_fixture(tmp / "grandchild-helper")
        helper_bin = fix_g2["state"] / "helper-tix"
        helper_bin.write_text(
            "#!/bin/sh\n"
            "cat >/dev/null\n"
            "sleep 14 &\n"
            "printf '%s\\n' '{\"format\":\"path-policy-v1\",\"project\":\"tixology\",\"ticket\":\"task-1\",\"revision\":1,\"ready\":true,\"unresolved_paths\":false,\"paths\":[\"src/ok.rs\"],\"requirements\":[],\"rules\":[]}'\n"
            "exit 0\n"
        )
        helper_bin.chmod(0o700)
        g2_env = dict(fix_g2["env"], TIXOLOGY_TURN_BINARY=str(helper_bin))
        act_g2 = json.loads(fix_g2["act_path"].read_text())
        act_g2["binary"] = str(helper_bin)
        fix_g2["act_path"].write_text(json.dumps(act_g2))
        evt_read2 = json.dumps({"hook_event_name": "PreToolUse", "session_id": fix_g2["session"],
                                "tool_name": "Read", "tool_input": {"file_path": "src/ok.rs"}}).encode()
        t0 = time.monotonic()
        r_g2 = run_cmd([tix_bin, "turn", "hook", "path-policy", "--harness", "claude"], evt_read2, fix_g2["ws"], g2_env)
        e2 = time.monotonic() - t0
        assert r_g2.returncode == 2 and e2 < 8.0, f"pipe-holding helper missed deadline: rc={r_g2.returncode} elapsed={e2:.2f}s"

        # (c) git leaving a background child holding stdout during commit check
        fix_g3 = make_fixture(tmp / "grandchild-git")
        fake_git_dir = fix_g3["state"] / "fake-git-bin"
        fake_git_dir.mkdir()
        fake_git = fake_git_dir / "git"
        fake_git.write_text("#!/bin/sh\nsleep 20 &\nexit 0\n")
        fake_git.chmod(0o700)
        g3_env = dict(fix_g3["env"], PATH=f"{fake_git_dir}:{fix_g3['env']['PATH']}")
        evt_commit = json.dumps({"hook_event_name": "PreToolUse", "session_id": fix_g3["session"],
                                 "tool_name": "Bash", "tool_input": {"command": "git commit -m test"}}).encode()
        t0 = time.monotonic()
        r_g3 = run_cmd([tix_bin, "turn", "hook", "path-policy", "--harness", "claude"], evt_commit, fix_g3["ws"], g3_env)
        e3 = time.monotonic() - t0
        assert e3 < 8.0 and decision_of(r_g3) in ("deny", "exit:2"), f"git grandchild missed deadline: rc={r_g3.returncode} elapsed={e3:.2f}s out={r_g3.stdout}"
        print(f"PASS: process-group deadlines kill grandchildren ({e1:.2f}s, {e2:.2f}s, {e3:.2f}s)")

        # 16. v2 #3: non-UTF-8 TIXOLOGY_HOOK_ACTIVATION fails closed (exit 2)
        fix_nu = make_fixture(tmp / "nonutf8-act")
        nu_env = {k.encode(): v.encode() for k, v in fix_nu["env"].items()}
        nu_env[b"TIXOLOGY_HOOK_ACTIVATION"] = b"/tmp/bad\xffact.json"
        evt_nu = json.dumps({"hook_event_name": "PreToolUse", "session_id": fix_nu["session"],
                             "tool_name": "Write", "tool_input": {"file_path": "src/ok.rs"}}).encode()
        r_nu_pp = run_cmd([tix_bin, "turn", "hook", "path-policy", "--harness", "claude"], evt_nu, fix_nu["ws"], nu_env)
        r_nu_dp = run_cmd([tix_bin, "turn", "hook", "dispatch", "--harness", "claude"], evt_nu, fix_nu["ws"], nu_env)
        assert r_nu_pp.returncode == 2 and r_nu_dp.returncode == 2, f"non-utf8 activation failed open: pp={r_nu_pp.returncode} dp={r_nu_dp.returncode}"
        print("PASS: non-UTF-8 TIXOLOGY_HOOK_ACTIVATION fails closed")

        # 17. v2 #4: --harness agy without TIXOLOGY_INTAKE_HOST emits exit 0 JSON deny
        fix_ah = make_fixture(tmp / "agy-no-env", host="agy")
        ah_env = dict(fix_ah["env"])
        ah_env.pop("TIXOLOGY_INTAKE_HOST", None)
        ah_env["TIXOLOGY_HOOK_ACTIVATION"] = str(fix_ah["state"] / "missing.json")
        r_ah_pp = run_cmd([tix_bin, "turn", "hook", "path-policy", "--harness", "agy"], b"{}", fix_ah["ws"], ah_env)
        r_ah_dp = run_cmd([tix_bin, "turn", "hook", "dispatch", "--harness", "agy"], b'{"hookEventName":"PreToolUse"}', fix_ah["ws"], ah_env)
        assert r_ah_pp.returncode == 0 and json.loads(r_ah_pp.stdout)["decision"] == "deny", f"agy pp failed: {r_ah_pp.returncode} {r_ah_pp.stdout} {r_ah_pp.stderr}"
        assert r_ah_dp.returncode == 0 and json.loads(r_ah_dp.stdout)["decision"] == "deny", f"agy dp failed: {r_ah_dp.returncode} {r_ah_dp.stdout} {r_ah_dp.stderr}"
        print("PASS: --harness agy denies with exit 0 JSON even without TIXOLOGY_INTAKE_HOST")

        # 18. v2 #5: detached review-ready refuses outbox belonging to another claim
        fix_dr = make_fixture(tmp / "detached-mismatch")
        sha_dr = init_repo_and_base(fix_dr)
        dr_db = Path(str(fix_dr["bp"]) + ".sqlite3")
        with sqlite3.connect(dr_db) as conn:
            conn.execute("CREATE TABLE binding (value TEXT NOT NULL)")
            conn.execute("INSERT INTO binding VALUES (?)", (json.dumps([
                fix_dr["selection"], {"claim": "9" * 64, "project": "tixology", "ticket": "task-1"}
            ], sort_keys=True),))
            conn.execute("CREATE TABLE handoff (payload TEXT NOT NULL, armed INTEGER NOT NULL)")
        dr_env = dict(fix_dr["env"], TIXOLOGY_SUPERVISED_HANDOFF="1")
        r_dr = run_cmd([tix_bin, "turn", "update", "review-ready", sha_dr, "ok"], b"", fix_dr["ws"], dr_env)
        assert r_dr.returncode != 0 and b"outbox belongs to a different claim" in r_dr.stderr, f"detached review-ready wrote foreign outbox: {r_dr.returncode} {r_dr.stdout} {r_dr.stderr}"
        print("PASS: detached review-ready refuses foreign outbox")

        # 19. v2 #7: saved update_trace selectors passed during delivery & completion trace recorded
        fix_tr = make_fixture(tmp / "trace-deliv")
        tr_log = fix_tr["state"] / "trace.log"
        tr_bin = fix_tr["state"] / "trace-tix"
        tr_bin.write_text(
            f"""#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
with open({str(tr_log)!r}, "a") as fh:
    fh.write(json.dumps({{"args": args, "sess": os.environ.get("TIXOLOGY_TRACE_SESSION_ID"), "turn": os.environ.get("TIXOLOGY_TRACE_TURN_ID")}}) + "\\n")
while args and args[0] in ("--origin", "--project"):
    args = args[2:]
if args[:1] == ["status"]:
    print(open({str(fix_tr['status_file'])!r}).read(), end="")
elif args[:2] == ["request", "GET"]:
    print(open({str(fix_tr['linked_file'])!r}).read(), end="")
elif args[:1] == ["turn-update"]:
    sys.stdin.read()
    print(json.dumps({{"ok": True}}))
else:
    print(json.dumps({{"ok": True}}))
"""
        )
        tr_bin.chmod(0o700)
        act_tr = json.loads(fix_tr["act_path"].read_text())
        act_tr["binary"] = str(tr_bin)
        fix_tr["act_path"].write_text(json.dumps(act_tr))
        tr_env = dict(
            fix_tr["env"],
            TIXOLOGY_TURN_BINARY=str(tr_bin),
            TIXOLOGY_TURN_TRACE_HOST="claude",
            TIXOLOGY_TURN_TRACE_PROJECT="tixology",
            TIXOLOGY_TRACE_TICKET_ID="task-1",
            TIXOLOGY_TURN_STATE="completed",
            TIXOLOGY_TURN_REVISION="1",
        )
        evt_tr = json.dumps({"hook_event_name": "Stop", "session_id": fix_tr["session"], "prompt_id": "p-tr"}).encode()
        r_tr = run_cmd([tix_bin, "turn", "update", "stop", "--assigned-hook", "--harness", "claude"], evt_tr, fix_tr["ws"], tr_env)
        assert r_tr.returncode == 0, r_tr.stderr.decode()
        tr_lines = [json.loads(l) for l in tr_log.read_text().splitlines() if l.strip()]
        tu_calls = [c for c in tr_lines if "turn-update" in c["args"]]
        rec_calls = [c for c in tr_lines if "trace" in c["args"] and "completion" in c["args"]]
        assert tu_calls and tu_calls[0]["sess"] and tu_calls[0]["turn"], f"missing trace selectors on turn-update: {tr_lines}"
        assert rec_calls and rec_calls[0]["sess"] and rec_calls[0]["turn"], f"missing completion trace record: {tr_lines}"
        print("PASS: saved update_trace selectors forwarded and completion trace recorded")

        # 20. v2 #8: flipped byte in retained checkpoint bundle is rejected
        fix_cp = make_fixture(tmp / "corrupt-bundle")
        subprocess.run(["git", "init", "-q"], cwd=fix_cp["ws"], check=True)
        subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=fix_cp["ws"], check=True)
        subprocess.run(["git", "config", "user.name", "T"], cwd=fix_cp["ws"], check=True)
        subprocess.run(["git", "add", "-A"], cwd=fix_cp["ws"], check=True)
        subprocess.run(["git", "commit", "-q", "-m", "clean"], cwd=fix_cp["ws"], check=True)
        sha_cp = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=fix_cp["ws"], text=True).strip()
        fix_cp["lp"].write_text(json.dumps({
            "session": fix_cp["session"], "base": sha_cp, "tracked": [], "announced": [], "pending": [], "reset": None,
        }))
        archive = fix_cp["state"] / "archive"
        archive.mkdir(mode=0o700)
        cp_env = dict(fix_cp["env"], TIXOLOGY_SUPERVISED_HANDOFF="1", TIXOLOGY_HANDOFF_CHECKPOINTS=str(archive))
        r_cp_ok = run_cmd([tix_bin, "turn", "update", "prepare-review-handoff", sha_cp, "clean"], b"", fix_cp["ws"], cp_env)
        assert r_cp_ok.returncode == 0, r_cp_ok.stderr.decode()
        bundle_file = archive / "task-1" / ("1" * 64) / f"{sha_cp}.bundle"
        raw_b = bytearray(bundle_file.read_bytes())
        raw_b[-10] ^= 0xFF
        bundle_file.write_bytes(bytes(raw_b))
        Path(str(fix_cp["bp"]) + ".sqlite3").unlink(missing_ok=True)
        r_cp_bad = run_cmd([tix_bin, "turn", "update", "prepare-review-handoff", sha_cp, "clean"], b"", fix_cp["ws"], cp_env)
        assert r_cp_bad.returncode != 0, "corrupt checkpoint bundle must be rejected"
        print("PASS: corrupt checkpoint bundle rejected")

        # 21. v2 #10: prepare-checkpoint rejects mismatched workflow
        fix_wf = make_fixture(tmp / "cp-workflow")
        sr_wf = fix_wf["state"] / "stop-recovery.json"
        sr_wf.write_text(json.dumps({
            "binding": fix_wf["binding"],
            "revision": 1,
            "workflow": {"role": "builder", "workflow_digest": "a" * 64, "lease_generation": 1, "lease_event_id": "b" * 64},
            "original": {"workspace": str(fix_wf["ws"]), "head": "c" * 40, "tree": "d" * 40},
        }))
        sr_wf.chmod(0o600)
        notes = json.dumps({
            "accepted_work": "done", "remaining_objectives": "next", "tests": "ok",
            "evidence": "ok", "blockers": "", "ontology": "ok", "next_action": "continue",
        }).encode()
        r_wf = run_cmd([tix_bin, "turn", "update", "prepare-checkpoint"], notes, fix_wf["ws"], fix_wf["env"])
        assert r_wf.returncode != 0, f"prepare-checkpoint accepted mismatched workflow: {r_wf.stdout} {r_wf.stderr}"
        print("PASS: prepare-checkpoint rejects mismatched workflow")

        # 22. v2 #11: comments --assigned-hook surfaces stale-claim authorization error (exit 1)
        fix_cm = make_fixture(tmp / "comments-stale", status_override={
            "id": "task-1", "status": "open", "claimant": None, "generation": None,
        })
        evt_cm = json.dumps({"hook_event_name": "PostToolUse", "session_id": fix_cm["session"]}).encode()
        r_cm = run_cmd([tix_bin, "turn", "update", "comments", "--assigned-hook", "--harness", "claude"], evt_cm, fix_cm["ws"], fix_cm["env"])
        assert r_cm.returncode == 1, f"expected exit 1 on stale-claim comments, got {r_cm.returncode} out={r_cm.stdout} err={r_cm.stderr}"
        print("PASS: comments --assigned-hook surfaces stale-claim error")

        # 23. v3 #2 + v4 #3: comments --assigned-hook exits 0 on tix exit 3, clamps exit 2 -> 1
        fix_c3 = make_fixture(tmp / "comments-exit3")
        exit3_bin = fix_c3["state"] / "exit3-tix"
        exit3_bin.write_text("#!/bin/sh\nexit 3\n")
        exit3_bin.chmod(0o700)
        act_c3 = json.loads(fix_c3["act_path"].read_text())
        act_c3["binary"] = str(exit3_bin)
        fix_c3["act_path"].write_text(json.dumps(act_c3))
        c3_env = dict(fix_c3["env"], TIXOLOGY_TURN_BINARY=str(exit3_bin))
        evt_c3 = json.dumps({"hook_event_name": "PostToolUse", "session_id": fix_c3["session"]}).encode()
        r_c3 = run_cmd([tix_bin, "turn", "update", "comments", "--assigned-hook", "--harness", "claude"], evt_c3, fix_c3["ws"], c3_env)
        assert r_c3.returncode == 0 and json.loads(r_c3.stdout) == {}, f"comments exit 3 failed: rc={r_c3.returncode} out={r_c3.stdout} err={r_c3.stderr}"

        exit2_bin = fix_c3["state"] / "exit2-tix"
        exit2_bin.write_text("#!/bin/sh\nexit 2\n")
        exit2_bin.chmod(0o700)
        act_c2 = json.loads(fix_c3["act_path"].read_text())
        act_c2["binary"] = str(exit2_bin)
        fix_c3["act_path"].write_text(json.dumps(act_c2))
        c2_env = dict(fix_c3["env"], TIXOLOGY_TURN_BINARY=str(exit2_bin))
        r_c2 = run_cmd([tix_bin, "turn", "update", "comments", "--assigned-hook", "--harness", "claude"], evt_c3, fix_c3["ws"], c2_env)
        assert r_c2.returncode == 1, f"comments exit 2 must clamp to 1, got rc={r_c2.returncode} out={r_c2.stdout} err={r_c2.stderr}"
        print("PASS: comments --assigned-hook returns {} on exit 3 and clamps exit 2 to 1")

        # 24. v3 #1: real Python activity.Outbox flush (32-hex worktree/cursor, 409 retry, 2s cap)
        sys.path.insert(0, str(SCRIPTS))
        import activity as py_activity

        fix_ac = make_fixture(tmp / "activity-flush")
        xdg_ac = fix_ac["state"] / "xdg"
        outbox_dir = xdg_ac / "tixology" / "action-outbox"
        outbox_dir.mkdir(parents=True, mode=0o700)
        wt_id = "ab" * 16  # 32 hex chars!
        ob = py_activity.Outbox(outbox_dir, wt_id)
        run_id = ob.begin("http://127.0.0.1:9", "3" * 64, "tixology", "task-1", "1" * 64, "claude_code")
        ob.record(run_id, [("command", {"cmd": "echo hi"})], int(time.time()))

        ac_bin = fix_ac["state"] / "ac-tix"
        ac_mode = fix_ac["state"] / "ac-mode"
        ac_mode.write_text("ok")
        ac_bin.write_text(
            f"""#!/usr/bin/env python3
import json, sys, time
args = sys.argv[1:]
while args and args[0] in ("--origin", "--project"):
    args = args[2:]
mode = open({str(ac_mode)!r}).read().strip()
if args[:1] == ["pubkey"]:
    print("3" * 64)
elif args[:1] == ["status"]:
    print(open({str(fix_ac['status_file'])!r}).read(), end="")
elif args[:2] == ["request", "GET"]:
    print(open({str(fix_ac['linked_file'])!r}).read(), end="")
elif args[:2] == ["request", "POST"] and "/actions/runs" in args[2]:
    body = json.loads(sys.stdin.read())
    print(json.dumps({{"binding": body}}))
elif args[:2] == ["request", "POST"] and "/actions" in args[2]:
    body = json.loads(sys.stdin.read())
    if mode == "consumed":
        sys.stderr.write("tix: HTTP 409 Conflict\\n" + json.dumps({{"code": "action_signed_event_consumed"}}) + "\\n")
        sys.exit(1)
    elif mode == "slow":
        time.sleep(5)
    print(json.dumps({{"receipts": [{{"event_id": e["event_id"], "cursor": "cd" * 16}} for e in body["events"]]}}))
elif args[:1] == ["turn-update"]:
    sys.stdin.read()
    print(json.dumps({{"ok": True}}))
else:
    print(json.dumps({{"ok": True}}))
"""
        )
        ac_bin.chmod(0o700)
        act_ac = json.loads(fix_ac["act_path"].read_text())
        act_ac["binary"] = str(ac_bin)
        fix_ac["act_path"].write_text(json.dumps(act_ac))
        ac_env = dict(
            fix_ac["env"],
            XDG_STATE_HOME=str(xdg_ac),
            TIXOLOGY_TURN_BINARY=str(ac_bin),
            TIXOLOGY_SESSION_SOCKET="/tmp/dummy.sock",
            TIXOLOGY_SESSION_CAPABILITY="c" * 32,
            TIXOLOGY_ACTIVITY_RUN=run_id,
            TIXOLOGY_ACTIVITY_WORKTREE=wt_id,
            TIXOLOGY_TURN_STATE="completed",
            TIXOLOGY_TURN_REVISION="1",
        )
        # (a) 409 action_signed_event_consumed keeps event pending (not undelivered)
        ac_mode.write_text("consumed")
        evt_ac = json.dumps({"hook_event_name": "Stop", "session_id": fix_ac["session"], "prompt_id": "p-ac1"}).encode()
        r_ac1 = run_cmd([tix_bin, "turn", "update", "stop", "--assigned-hook", "--harness", "claude"], evt_ac, fix_ac["ws"], ac_env)
        assert r_ac1.returncode == 0, r_ac1.stderr.decode()
        dels1 = ob.deliveries(run_id)
        assert dels1[0][1] == "accepted" and dels1[1][1] == "pending" and dels1[1][2] == "action_signed_event_consumed", f"unexpected 409 delivery: {dels1}"

        # (b) slow POST hits 2s flush cap without killing turn-update
        fix_ac2 = make_fixture(tmp / "activity-flush-slow")
        act_ac2 = json.loads(fix_ac2["act_path"].read_text())
        act_ac2["binary"] = str(ac_bin)
        fix_ac2["act_path"].write_text(json.dumps(act_ac2))
        ac_env2 = dict(ac_env, **{
            "TIXOLOGY_TURN_BINDING": str(fix_ac2["bp"]),
            "TIXOLOGY_CLAIM_CONTEXT": str(fix_ac2["ctx"]),
            "TIXOLOGY_HOOK_ACTIVATION": str(fix_ac2["act_path"]),
            "TIXOLOGY_INTAKE_SNAPSHOT": json.loads(fix_ac2["act_path"].read_text())["intake_snapshot"],
        })
        ac_mode.write_text("slow")
        t0 = time.monotonic()
        evt_ac2 = json.dumps({"hook_event_name": "Stop", "session_id": fix_ac2["session"], "prompt_id": "p-ac2"}).encode()
        r_ac2 = run_cmd([tix_bin, "turn", "update", "stop", "--assigned-hook", "--harness", "claude"], evt_ac2, fix_ac2["ws"], ac_env2)
        elapsed_ac = time.monotonic() - t0
        assert r_ac2.returncode == 0 and 1.5 <= elapsed_ac < 4.0, f"slow activity flush cap failed: rc={r_ac2.returncode} elapsed={elapsed_ac:.2f}s"

        # (c) normal delivery with 32-hex cursor + live TIXOLOGY_ACTIVITY_FILE_CONTROL socket
        import socket as py_socket
        import threading

        sock_path = str(tmp / "watcher.sock")
        accepted_flag = []
        srv = py_socket.socket(py_socket.AF_UNIX, py_socket.SOCK_STREAM)
        srv.bind(sock_path)
        srv.listen(1)

        def serve_watcher():
            try:
                conn_w, _ = srv.accept()
                accepted_flag.append(True)
                conn_w.sendall(b"1")
                conn_w.close()
            finally:
                srv.close()

        wt_thread = threading.Thread(target=serve_watcher, daemon=True)
        wt_thread.start()
        fix_ac3 = make_fixture(tmp / "activity-flush-ok")
        act_ac3 = json.loads(fix_ac3["act_path"].read_text())
        act_ac3["binary"] = str(ac_bin)
        fix_ac3["act_path"].write_text(json.dumps(act_ac3))
        ac_env3 = dict(ac_env, **{
            "TIXOLOGY_TURN_BINDING": str(fix_ac3["bp"]),
            "TIXOLOGY_CLAIM_CONTEXT": str(fix_ac3["ctx"]),
            "TIXOLOGY_HOOK_ACTIVATION": str(fix_ac3["act_path"]),
            "TIXOLOGY_INTAKE_SNAPSHOT": json.loads(fix_ac3["act_path"].read_text())["intake_snapshot"],
            "TIXOLOGY_ACTIVITY_FILE_CONTROL": sock_path,
        })
        ac_mode.write_text("ok")
        evt_ac3 = json.dumps({"hook_event_name": "Stop", "session_id": fix_ac3["session"], "prompt_id": "p-ac3"}).encode()
        r_ac3 = run_cmd([tix_bin, "turn", "update", "stop", "--assigned-hook", "--harness", "claude"], evt_ac3, fix_ac3["ws"], ac_env3)
        wt_thread.join(timeout=2)
        assert r_ac3.returncode == 0, r_ac3.stderr.decode()
        assert accepted_flag == [True], "live TIXOLOGY_ACTIVITY_FILE_CONTROL socket was not contacted"
        dels3 = ob.deliveries(run_id)
        assert all(d[1] == "accepted" for d in dels3), f"expected all accepted with 32-hex cursor: {dels3}"

        # (d) unavailable TIXOLOGY_ACTIVITY_FILE_CONTROL queues Batch-enveloped coverage_gap
        fix_ac4 = make_fixture(tmp / "activity-flush-gap")
        act_ac4 = json.loads(fix_ac4["act_path"].read_text())
        act_ac4["binary"] = str(ac_bin)
        fix_ac4["act_path"].write_text(json.dumps(act_ac4))
        ac_env4 = dict(ac_env, **{
            "TIXOLOGY_TURN_BINDING": str(fix_ac4["bp"]),
            "TIXOLOGY_CLAIM_CONTEXT": str(fix_ac4["ctx"]),
            "TIXOLOGY_HOOK_ACTIVATION": str(fix_ac4["act_path"]),
            "TIXOLOGY_INTAKE_SNAPSHOT": json.loads(fix_ac4["act_path"].read_text())["intake_snapshot"],
            "TIXOLOGY_ACTIVITY_FILE_CONTROL": str(tmp / "missing-watcher.sock"),
        })
        ac_mode.write_text("consumed")
        evt_ac4 = json.dumps({"hook_event_name": "Stop", "session_id": fix_ac4["session"], "prompt_id": "p-ac4"}).encode()
        r_ac4 = run_cmd([tix_bin, "turn", "update", "stop", "--assigned-hook", "--harness", "claude"], evt_ac4, fix_ac4["ws"], ac_env4)
        assert r_ac4.returncode == 0, r_ac4.stderr.decode()
        with sqlite3.connect(outbox_dir / f"{wt_id}.sqlite3") as ac_conn:
            gap_row = ac_conn.execute(
                "SELECT body FROM queue WHERE run=? AND kind='coverage_gap' ORDER BY sequence DESC LIMIT 1",
                (run_id,),
            ).fetchone()
        assert gap_row is not None, "missing coverage_gap row when watcher socket unavailable"
        gap_body = json.loads(gap_row[0])
        assert gap_body.get("run_id") == run_id and isinstance(gap_body.get("events"), list) and len(gap_body["events"]) == 1
        gap_evt = gap_body["events"][0]
        assert (
            gap_evt["type"] == "coverage_gap"
            and gap_evt["version"] == 1
            and len(gap_evt["event_id"]) == 32
            and gap_evt["payload"]["reason"] == "unavailable"
            and gap_evt["payload"]["count"] == 1
        ), f"unexpected coverage_gap envelope: {gap_body}"
        print(f"PASS: real Python Outbox flush (32-hex IDs/cursors, 409 pending, {elapsed_ac:.2f}s cap, live/gap watcher control)")

    print("ALL 24 RCP-05 differential parity checks passed!")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tix-bin", type=Path, required=True)
    args = parser.parse_args()
    run_parity_suite(str(args.tix_bin.resolve()))


if __name__ == "__main__":
    main()
