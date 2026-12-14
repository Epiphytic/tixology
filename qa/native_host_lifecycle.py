"""Qualify actual Codex and Claude clients with isolated providers and a local CLI double."""

import argparse
from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
from threading import Event, Lock, Timer
from time import monotonic, sleep

from agent_turn import PLUGIN
from codex_startup_receipt import trust_fixture_hooks
import attempt_telemetry
from codex_preflight import exchange
from process_identity import process_start
from stop_supervisor import digest
from host_lifecycle_service import ASSIGNMENT, BINDING, REVIEWER, TICKET, rows
from host_telemetry_probe import LocalServer, QuietHandler


ORDINARY = "ORDINARY_FIXTURE_b9cd"
BUILD = "MANAGED_BUILD_FIXTURE_4ee3"
HISTORY = "OLD_TRANSCRIPT_FIXTURE_15ff"
CHECKPOINT = "CHECKPOINT_NOTES_FIXTURE_d611"
REVIEW = "INDEPENDENT_REVIEW_FIXTURE_ad27"
MAX_REQUESTS = 12
MAX_REQUEST_BYTES = 128 * 1024
SESSION_SECONDS = 45


def marker(role):
    return {"ordinary": ORDINARY, "build": BUILD, "review": REVIEW}[role]


def verify_requests(requests):
    openings = [item for item in requests if not item["tool_result"]]
    if [item["lane"] for item in openings] != ["build", "ordinary", "build", "review"]:
        raise ValueError("provider openings did not prove the ordinary overlap and independent review")
    original, ordinary, fresh, review = openings
    sessions = {item["session"] for item in openings}
    if len(sessions) != 4 or not all(sessions):
        raise ValueError("provider observed a reused or missing session")
    if not original["assignment"] or original["fresh"] or original["checkpoint"]:
        raise ValueError("original host did not start with its signed assignment")
    if (not fresh["assignment"] or not fresh["fresh"] or fresh["history"] or not fresh["checkpoint"]):
        raise ValueError("fresh host received incorrect checkpoint or prior conversation context")
    if any(item["assignment"] or item["history"] or item["checkpoint"] for item in (ordinary, review)):
        raise ValueError("an ordinary or independent review context inherited build material")


class Protocol(QuietHandler):
    def do_POST(self):
        server = self.server
        try:
            if not 0 < int(self.headers["Content-Length"]) <= MAX_REQUEST_BYTES:
                raise ValueError("fixture model request exceeds the body limit")
            self.deliver(server, self.read_json())
        except (AssertionError, KeyError, TypeError, ValueError) as error:
            with server.lock:
                server.errors.append(repr(error))
            self.reply(400, b"{}")

    def deliver(self, server, body):
        if server.host == "codex":
            assert self.path == "/v1/responses" and not self.headers.get("Authorization")
            text = json.dumps(body["input"])
            tool_result = body["input"][-1].get("type") == "function_call_output"
            metadata = json.loads(self.headers.get("x-codex-turn-metadata") or "{}")
            session = metadata.get("thread_id") or self.headers.get("session_id")
        else:
            assert self.path.split("?")[0] == "/v1/messages"
            assert self.headers.get("x-api-key") == server.key
            text = json.dumps([body.get("system", []), body["messages"]])
            last = body["messages"][-1]["content"]
            tool_result = isinstance(last, list) and any(item["type"] == "tool_result" for item in last)
            raw = body.get("metadata", {}).get("user_id", "")
            session = json.loads(raw).get("session_id") if raw.startswith("{") else raw
        lanes = [role for role in ("ordinary", "build", "review") if marker(role) in text]
        assert len(lanes) == 1, f"could not identify one fixture lane: {lanes}"
        lane = lanes[0]
        restarted = "fresh session for the same signed assignment" in text
        with server.lock:
            number = len(server.requests) + 1
            assert number <= MAX_REQUESTS, "provider request limit exceeded"
            server.requests.append(dict(lane=lane, fresh=restarted, tool_result=tool_result,
                                        assignment=ASSIGNMENT in text, history=HISTORY in text,
                                        checkpoint=CHECKPOINT in text, session=session,
                                        bytes=int(self.headers["Content-Length"])))
        command = None
        if lane == "ordinary":
            server.ordinary_arrived.set()
            assert ASSIGNMENT not in text and CHECKPOINT not in text and HISTORY not in text
        elif lane == "review":
            assert ASSIGNMENT not in text and HISTORY not in text and CHECKPOINT not in text
            if not tool_result:
                command = server.review_command()
        else:
            assert ASSIGNMENT in text and ORDINARY not in text
            if not restarted and not tool_result:
                server.build_arrived.set()
                assert server.ordinary_arrived.wait(25), "ordinary provider call did not overlap live build"
            if restarted:
                assert HISTORY not in text and CHECKPOINT in text
            if not tool_result:
                command = server.build_command if not restarted else server.handoff_command
        if server.host == "codex":
            self.respond_responses(number, body, command, lane)
        else:
            self.messages(number, body, command, lane)
        if lane == "build" and not restarted and not command:
            server.old_history_delivered.set()

    def respond_responses(self, number, body, command, lane):
        if command:
            names = {tool.get("name") for tool in body["tools"]}
            assert "exec_command" in names, sorted(str(name) for name in names)
            item = {"type": "function_call", "id": f"fc_fixture_{number}", "call_id": f"fixture-{number}",
                    "name": "exec_command", "arguments": json.dumps({"cmd": command}), "status": "completed"}
        else:
            item = {"type": "message", "id": f"msg_fixture_{number}", "role": "assistant",
                    "content": [{"type": "output_text", "text": HISTORY if lane == "build" else "Fixture done.",
                                 "annotations": []}], "status": "completed"}
        if lane == "build" and "fresh session" in json.dumps(body["input"]) and not command:
            item["content"][0]["text"] = "Recovered fixture done."
        payloads = [{"type": "response.output_item.added", "output_index": 0, "item": item},
                    {"type": "response.output_item.done", "output_index": 0, "item": item},
                    {"type": "response.completed", "response": {"id": f"resp_fixture_{number}", "output": [item]}}]
        wire = "".join(f"data: {json.dumps(event)}\n\n" for event in payloads).encode()
        self.reply(200, wire, "text/event-stream")

    def messages(self, number, body, command, lane):
        text = HISTORY if lane == "build" and "fresh session" not in json.dumps(body) else "Fixture done."
        if command:
            assert "Bash" in {tool["name"] for tool in body["tools"]}
            tool_input = {"command": command, "description": "Run fixture checkpoint or review"}
            block = {"type": "tool_use", "id": f"toolu_fixture_{number}", "name": "Bash", "input": {}}
            delta = {"type": "input_json_delta", "partial_json": json.dumps(tool_input)}
            reason = "tool_use"
        else:
            block = {"type": "text", "text": ""}
            delta = {"type": "text_delta", "text": text}
            reason = "end_turn"
        message = {"id": f"msg_fixture_{number}", "type": "message", "role": "assistant",
                   "model": body["model"], "content": [], "stop_reason": None, "stop_sequence": None,
                   "usage": {"input_tokens": 10, "output_tokens": 10}}
        events = [{"type": "message_start", "message": message},
                  {"type": "content_block_start", "index": 0, "content_block": block},
                  {"type": "content_block_delta", "index": 0, "delta": delta},
                  {"type": "content_block_stop", "index": 0},
                  {"type": "message_delta", "delta": {"stop_reason": reason, "stop_sequence": None},
                   "usage": {"output_tokens": 10}},
                  {"type": "message_stop"}]
        wire = "".join(f"event: {event['type']}\ndata: {json.dumps(event)}\n\n" for event in events).encode()
        self.reply(200, wire, "text/event-stream", [("request-id", f"req_fixture_{number}")])


class Fixture(LocalServer):
    def __init__(self, host, root, work):
        super().__init__(Protocol)
        self.host, self.root, self.work = host, root, work
        self.requests, self.errors = [], []
        self.lock = Lock()
        self.key = "fixture-key-local-only"
        self.build_arrived, self.ordinary_arrived = Event(), Event()
        self.old_history_delivered = Event()
        notes = dict(accepted_work="Committed fixture fix", remaining_objectives="Submit exact committed head",
                     tests="grep -qx ready result", evidence=CHECKPOINT, blockers="", ontology="",
                     next_action="Verify and submit")
        self.build_command = (
            "printf 'ready\\n' > result && grep -qx ready result && git add result && git commit -qm 'fixture fix' "
            f"&& printf '%s' {shlex.quote(json.dumps(notes))} | "
            'python3 "$TIXOLOGY_TURN_HOOK" prepare-checkpoint'
        )
        self.handoff_command = ('grep -qx ready result && python3 "$TIXOLOGY_TURN_HOOK" '
                                'prepare-review-handoff "$(git rev-parse HEAD)" "fixture test passed"')

    def review_command(self):
        handoff = json.loads((self.root / "handoff.json").read_text())
        head = handoff["artifact_head"]
        assert re.fullmatch("[0-9a-f]{40}", head)
        return (f"git show {head}:result | grep -qx ready && "
                f"tix review accept {TICKET} {handoff['operation_id']} {head}")


def fixture_environment(root, binary, fixture):
    proxy = "http://127.0.0.1:1"
    home = root / "home"
    home.mkdir(mode=0o700)
    tmp = root / "tmp"
    tmp.mkdir(mode=0o700)
    env = {"PATH": f"{root}:{os.environ['PATH']}", "HOME": str(home), "TMPDIR": str(tmp),
           "CODEX_HOME": str(home / "codex"), "CLAUDE_CONFIG_DIR": str(home / "claude"),
           "XDG_CONFIG_HOME": str(home / "config"), "XDG_STATE_HOME": str(home / "state"),
           "HTTP_PROXY": proxy, "HTTPS_PROXY": proxy, "ALL_PROXY": proxy,
           "NO_PROXY": "127.0.0.1,localhost", "TIXOLOGY_PROFILE": "fixture",
           "TIXOLOGY_SESSION_SOCKET": str(root / "fixture.sock"), "TIXOLOGY_SESSION_CAPABILITY": "fixture",
           "TIXOLOGY_TURN_BINARY": str(binary), "FIXTURE_ROOT": str(root),
           "PYTHONDONTWRITEBYTECODE": "1", "GIT_AUTHOR_NAME": "Fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
           "GIT_COMMITTER_NAME": "Fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid"}
    if fixture.host == "claude":
        env.update(ANTHROPIC_API_KEY=fixture.key, ANTHROPIC_BASE_URL=f"http://127.0.0.1:{fixture.server_port}",
                   CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1", DISABLE_AUTOUPDATER="1")
    return env


def host_command(host, executable, work, env, fixture):
    if host == "claude":
        return [executable, "-p", "--no-session-persistence", "--setting-sources", "",
                "--strict-mcp-config", "--model", "claude-sonnet-4-6", "--tools", "Bash",
                "--allowedTools", "Bash", "--permission-mode", "dontAsk",
                "--plugin-dir", str(PLUGIN), "--output-format", "json"]
    Path(env["CODEX_HOME"]).mkdir(mode=0o700)
    install = [executable, "plugin"]
    run_lane([*install, "marketplace", "add", str(PLUGIN.parents[1])], work, env, fixture.root,
             "marketplace", timeout=20)
    response = run_lane([*install, "add", "agent-turn@tixology", "--json"], work, env, fixture.root,
                        "plugin-install", timeout=20)
    installed = json.loads(response)["installedPath"]
    subprocess.run(["diff", "-qr", "-x", "__pycache__", str(PLUGIN), installed], check=True)
    config = Path(env["CODEX_HOME"]) / "config.toml"
    with config.open("a", encoding="utf-8") as stream:
        stream.write(f'\n[model_providers.fixture]\nname="fixture"\n'
                     f'base_url="http://127.0.0.1:{fixture.server_port}/v1"\n'
                     'wire_api="responses"\nrequest_max_retries=0\nstream_max_retries=0\n')
    trust_fixture_hooks(executable, work, env, config, app_server=native_app_server)
    return [executable, "-a", "never", "exec", "--ephemeral", "--json", "--disable", "apps",
            "--disable", "shell_snapshot", "-c", 'model_provider="fixture"',
            "-c", 'sandbox_mode="danger-full-access"', "-c", 'approval_policy="never"', "-m", "gpt-5.4"]


@contextmanager
def fixture_child(command, **options):
    """Give every native CLI and its helper processes a disposable process group."""
    child = subprocess.Popen(command, start_new_session=True, **options)
    birth = process_start(child.pid)
    try:
        yield child
    finally:
        owned = child.poll() is None and birth and process_start(child.pid) == birth
        if owned and os.getpgid(child.pid) == child.pid:
            os.killpg(child.pid, signal.SIGTERM)
        try:
            child.wait(timeout=3)
        except subprocess.TimeoutExpired:
            if owned and process_start(child.pid) == birth:
                os.killpg(child.pid, signal.SIGKILL)
            child.wait(timeout=3)
        # A process group ID stays reserved while its members are alive.
        # Signal only members of the private group we started, never a
        # distinct process that has already reused its original leader PID.
        if birth and process_start(child.pid) == "":
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


@contextmanager
def native_app_server(command, cwd, env):
    with fixture_child(command, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                       stderr=subprocess.DEVNULL, encoding="utf-8") as child:
        timer = Timer(8, child.kill)
        timer.start()
        try:
            exchange(child, "initialize", {"clientInfo": {"name": "lifecycle-fixture", "version": "1"}}, 0)
            exchange(child, "initialized")
            yield child
        finally:
            timer.cancel()
            timer.join()


def await_interrupt(root, child):
    marker = root / "interrupted.json"
    until = monotonic() + 12
    while monotonic() < until and child.poll() is None:
        if marker.is_file():
            try:
                receipt = json.loads(marker.read_text())
            except json.JSONDecodeError:
                continue
            if process_start(receipt["pid"]) == "":
                original = Path(json.loads((root / "claim.json").read_text())["path"])
                with closing(sqlite3.connect(original.with_suffix(".json.sqlite3").as_uri() + "?mode=ro",
                                             uri=True)) as database:
                    assert database.execute("SELECT delivery FROM updates").fetchall() == [("pending",)]
                return receipt
        sleep(0.03)
    raise ValueError("real host did not exit after the synthetic remote Stop acknowledgment")


def failed_reset(host, executable, command, work, env, session):
    if not re.fullmatch(r"[0-9a-f-]{36}", session or ""):
        raise ValueError("provider did not identify the interrupted host session")
    if host == "codex":
        with native_app_server([executable, "app-server"], work, env) as client:
            client.stdin.write(json.dumps({"id": 34, "method": "thread/compact/start",
                                           "params": {"threadId": session}}) + "\n")
            client.stdin.flush()
            for line in client.stdout:
                reply = json.loads(line)
                if reply.get("id") == 34:
                    message = reply.get("error", {}).get("message", "").lower()
                    if "thread" in message and any(term in message for term in ("not found", "not loaded", "unknown")):
                        return "old_thread_compaction_rejected"
                    raise ValueError(f"unexpected Codex reset reply: {reply}")
        raise ValueError("Codex reset did not return a negative acknowledgment")
    root = Path(env["FIXTURE_ROOT"])
    output, error = root / "reset.stdout", root / "reset.stderr"
    with output.open("w") as out, error.open("w") as err, fixture_child(
            [*command, "--resume", session, "/compact"], env=env, cwd=work,
            stdin=subprocess.DEVNULL, stdout=out, stderr=err) as resume:
        try:
            status = resume.wait(timeout=6)
        except subprocess.TimeoutExpired:
            return "old_session_compaction_unacknowledged"
        message = output.read_text() + error.read_text()
        if status and re.search(r"no conversation|session .*not found|no session", message, re.I):
            return "old_session_compaction_rejected"
        raise ValueError(f"unexpected Claude reset reply: {message[-500:]}")


def result(child, label, stdout, stderr, timeout=SESSION_SECONDS):
    status = child.wait(timeout=timeout)
    output = stdout.read_text()
    if status:
        raise ValueError(f"{label} exited {status}: {(stderr.read_text() + output)[-3500:]}")
    return output


def run_lane(command, work, env, root, lane, timeout=SESSION_SECONDS):
    output, error = root / f"{lane}.stdout", root / f"{lane}.stderr"
    with output.open("w") as out, error.open("w") as err, fixture_child(
            command, cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=err) as child:
        return result(child, lane, output, error, timeout=timeout)


def run(host, executable, trace_cli=None):
    started = monotonic()
    with tempfile.TemporaryDirectory(prefix=f"tix-{host}-lifecycle-") as temporary:
        root = Path(temporary).resolve()
        work, state = root / "build-worktree", root / "supervisor"
        work.mkdir()
        state.mkdir(mode=0o700)
        binary = root / "tix"
        binary.write_text(f"#!{sys.executable}\n"
                          f"import runpy; runpy.run_path({str(Path(__file__).with_name('host_lifecycle_service.py').resolve())!r}, run_name='__main__')\n")
        binary.chmod(0o700)
        with Fixture(host, root, work) as fixture, fixture.running():
            env = fixture_environment(root, binary, fixture)
            journal = root / "attempt-telemetry"
            journal.mkdir(mode=0o700)
            env[attempt_telemetry.JOURNAL] = str(journal)
            env[attempt_telemetry.LOCK] = "f" * 64
            (root / "inject-cleanup-failure").touch()
            def git(directory, *args):
                return subprocess.check_output(["git", *args], cwd=directory, env=env, text=True).strip()
            git(work, "init", "-qb", "build")
            git(work, "commit", "--allow-empty", "-qm", "fixture base")
            def trace(*args):
                return json.loads(subprocess.check_output(
                    [trace_cli, "--origin", BINDING["origin"], "--project", BINDING["project"], "trace", *args],
                    cwd=work, env=env, text=True, timeout=8,
                ))
            if trace_cli:
                env["FIXTURE_TRACE_CLI"] = str(trace_cli)
                assert trace("enable")["enabled"]
            launcher = PLUGIN / "scripts" / "agent-launch.py"
            managed = [sys.executable, "-B", str(launcher), "--loop", str(state), "--max-tickets", "1",
                       "--resume-stop-once", "--"]
            command = host_command(host, executable, work, env, fixture)
            output, error = root / "managed.stdout", root / "managed.stderr"
            with output.open("w") as out, error.open("w") as err, fixture_child(
                    [*managed, *command, BUILD], cwd=work, env=env, stdin=subprocess.DEVNULL,
                    stdout=out, stderr=err) as builder:
                try:
                    if not fixture.build_arrived.wait(35):
                        raise ValueError("no managed provider request")
                    ordinary_env = {**env, "FIXTURE_LANE": "ordinary",
                                    "TIXOLOGY_TURN_BINDING": json.loads((root / "claim.json").read_text())["path"]}
                    ordinary_out, ordinary_err = root / "ordinary.stdout", root / "ordinary.stderr"
                    with ordinary_out.open("w") as out_ordinary, ordinary_err.open("w") as err_ordinary, fixture_child(
                            [*command, ORDINARY], cwd=work, env=ordinary_env, stdin=subprocess.DEVNULL,
                            stdout=out_ordinary, stderr=err_ordinary) as ordinary:
                        if not fixture.ordinary_arrived.wait(25):
                            raise ValueError("ordinary provider request did not arrive")
                        # The ordinary client's shutdown can lag its provider
                        # request. Release the pending B1 read before waiting
                        # on that unrelated client's teardown.
                        original_host = await_interrupt(root, builder)
                        session = fixture.requests[0]["session"]
                        before = len(fixture.requests)
                        reset = failed_reset(host, executable, command, work, env, session)
                        assert len(fixture.requests) == before, "old-session reset contacted the model"
                        (root / "reset-checked").touch()
                        result(ordinary, "ordinary", ordinary_out, ordinary_err)
                    result(builder, "managed recovery", output, error)
                except (ValueError, subprocess.TimeoutExpired) as exc:
                    calls = rows(root / "calls.jsonl")
                    raise ValueError(f"{exc}; provider={fixture.errors}; requests={fixture.requests}; "
                                     f"managed stderr={error.read_text()[-2600:]}; "
                                     f"non-activity calls={[row for row in calls if '/actions' not in ' '.join(row[1])][-15:]}") from exc
            [handoff] = rows(root / "submissions.jsonl")
            head = git(work, "rev-parse", "HEAD")
            assert handoff["artifact_head"] == head and handoff["state"] == "awaiting_review"
            reviewer = root / "review-worktree"
            git(root, "clone", "-q", "--no-local", str(work), str(reviewer))
            run_lane([*command, REVIEW], reviewer, {**env, "FIXTURE_LANE": "review"}, root, "review")
            [decision] = rows(root / "reviews.jsonl")
            assert decision["reviewer"] == REVIEWER and decision["reviewer"] != BINDING["signer"]
            assert decision["state"] == "accepted" and decision["artifact_head"] == head
            [first, second] = rows(root / "turns.jsonl")
            assert first["turn_id"] != second["turn_id"] and "[checkpoint " in first["comment"]
            assert not any(lane == "ordinary" for lane, _ in rows(root / "calls.jsonl"))
            assert not fixture.errors, fixture.errors
            assert fixture.old_history_delivered.is_set()
            verify_requests(fixture.requests)
            restarted_host = json.loads((root / "restarted.json").read_text())
            assert restarted_host["pid"] != original_host["pid"]
            assert restarted_host["attempt"] != original_host["attempt"]
            assert process_start(original_host["pid"]) == ""
            [settlement] = state.glob("resumed-*/stop-settlement.json")
            decision_receipt = json.loads(settlement.read_text())["decision"]
            assert decision_receipt["turn_id"] == first["turn_id"]
            assert decision_receipt["checkpoint_sha256"] == digest(decision_receipt["checkpoint"])
            assert decision_receipt["checkpoint_sha256"] in first["comment"]
            assert decision_receipt["checkpoint"]["work"]["head"] == head
            assert decision_receipt["checkpoint"]["proof"]["attempt"] == original_host["attempt"]
            attempts = [original_host["attempt"], restarted_host["attempt"]]
            assert {path.stem for path in journal.glob("*.jsonl")} == set(attempts)
            originals, restarts = (rows(journal / f"{attempt}.jsonl") for attempt in attempts)
            assert [row["kind"] for row in originals] == ["prepared", "finished"]
            assert [row["kind"] for row in restarts] == ["prepared", "finished"]
            assert originals[-1]["outcome"] == "cancelled" and restarts[-1]["outcome"] == "exited"
            assert all(row["cleanup"] == "failed" for row in (originals[-1], restarts[-1]))
            assert all(row["generation"] == BINDING["generation"] for row in originals + restarts)
            assert all(row["lock_digest"] == env[attempt_telemetry.LOCK] for row in originals + restarts)
            if trace_cli:
                data = trace("export", "--include-private")
                observed = {row.get("run_id") for row in data["events"]
                            if row.get("host") == host and row.get("claim_generation") == BINDING["claim"]
                            and row.get("outcome") in ("launch", "resume")}
                assert observed == set(attempts), observed
                telemetry = attempt_telemetry.correlate(
                    {"generation": BINDING["generation"], "claim_id": BINDING["claim"], "role": "builder",
                     "project": BINDING["project"], "ticket": TICKET, "root_task": TICKET, "phase": "trial",
                     "revision": 1, "lock_digest": env[attempt_telemetry.LOCK], "workflow_digest": None,
                     "operation_ids": [handoff["operation_id"]]},
                    {"verified": True, "execution_authorized": False, "lock_digest": env[attempt_telemetry.LOCK]},
                    originals + restarts, data, [handoff, handoff], [], {},
                )
                assert telemetry["accepted_operations"] == 1 and telemetry["replayed_receipts"] == 1
                assert all(attempt["host_observed"] for attempt in telemetry["attempts"])
            return {"host": host, "version": subprocess.check_output([executable, "--version"], env=env,
                    text=True).strip(), "requests": len(fixture.requests), "max_body_bytes": max(
                    item["bytes"] for item in fixture.requests), "fresh_session": True, "fixture_stop_receipts": 2, "restart_reservations": 1,
                    "ordinary_calls_to_tix": 0, "reset": reset, "review": decision["state"], "attempt_journals": 2,
                    "wall_ms": round((monotonic() - started) * 1000)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("codex", "claude"))
    parser.add_argument("--executable")
    parser.add_argument("--trace-cli", type=Path)
    args = parser.parse_args()
    command = args.executable or shutil.which(args.host)
    if not command:
        raise SystemExit(f"{args.host} is required")
    print(json.dumps(run(args.host, command, args.trace_cli.resolve(strict=True) if args.trace_cli else None)))
