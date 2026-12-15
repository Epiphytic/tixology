"""Qualify live notification receipts without external model or project services."""

import argparse
from contextlib import contextmanager, nullcontext
from hashlib import sha1, sha256
from hmac import digest as mac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import shlex
from pathlib import Path
import secrets
import shutil
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory, gettempdir
from threading import Thread
from time import perf_counter


ROOT = Path(__file__).resolve().parents[1]
PROMPT = "Read the synthetic delivery fixture, then finish."
MEMORY = "Inspect the fixture's neon ledger before changing the synthetic tile."
FILE = "Synthetic file contents color-coded for the receipt probe."
EDIT = "Synthetic replacement contents."
COMMIT = "Synthetic shared worktree change"
MARKERS = {"memory": MEMORY, "file": FILE, "commit": COMMIT}
MAX_BODY = 2 * 1024 * 1024
MAX_REQUESTS = 6


def project_receipt(blocks, markers, encode=None):
    """Retain counts and fixture label order from the assembled model request."""
    observed = []
    size = tokens = 0
    for role, value in blocks:
        size += len(value.encode())
        if encode:
            tokens += len(encode(value))
        matches = [(match.start(), label) for label, marker in markers.items()
                   for match in re.finditer(re.escape(marker), value)]
        observed.extend([role, label] for _, label in sorted(matches))
    return {"markers": observed, "context_bytes": size, "context_tokens": tokens if encode else None}


def message_blocks(host, body):
    if host == "claude":
        messages = [{"role": "system", "content": body.get("system", [])}, *body["messages"]]
    else:
        messages = body["input"]
    for message in messages:
        role = message.get("role")
        if message.get("type") == "function_call_output":
            role = "tool"
        if role not in {"system", "developer", "user", "assistant", "tool"}:
            continue
        contents = message.get("content", message.get("output", []))
        if isinstance(contents, str):
            yield role, contents
            continue
        for block in contents:
            kind = block.get("type")
            if kind == "tool_result":
                content = block["content"]
                if isinstance(content, str):
                    yield "tool", content
                else:
                    yield from (("tool", item["text"]) for item in content if "text" in item)
            elif "text" in block:
                yield role, block["text"]


def model_events(host, body, request, action, path):
    tool = action is not None
    if action == "lookup":
        path = Path(path).with_name("lookup.txt")
    argument = (f"cp -- {shlex.quote(str(Path(path).with_name('replacement.txt')))} {shlex.quote(str(path))}"
                if action == "edit" else f"cat {shlex.quote(str(path))}")
    if host == "codex":
        if tool:
            item = {"type": "function_call", "id": f"item_{request}", "call_id": f"call_{request}",
                    "name": "exec_command", "arguments": json.dumps({"cmd": argument}),
                    "status": "completed"}
        else:
            item = {"type": "message", "id": f"msg_{request}", "role": "assistant", "status": "completed",
                    "content": [{"type": "output_text", "text": "Fixture finished.", "annotations": []}]}
        return [
            {"type": "response.output_item.done", "item": item},
            {"type": "response.completed", "response": {"id": f"resp_{request}", "output": [item]}},
        ]
    contents = {"command": argument} if action == "edit" else {"file_path": str(path)}
    content = ({"type": "tool_use", "id": f"toolu_fixture_{request}",
                "name": "Bash" if action == "edit" else "Read", "input": contents} if tool else
               {"type": "text", "text": "Fixture finished."})
    stop = "tool_use" if tool else "end_turn"
    event = {"id": f"msg_fixture_{request}", "type": "message", "role": "assistant",
             "model": body["model"], "content": [], "stop_reason": None, "stop_sequence": None,
             "usage": {"input_tokens": 1, "output_tokens": 0}}
    start = content | ({"input": {}} if tool else {"text": ""})
    delta = ({"type": "input_json_delta", "partial_json": json.dumps(content["input"])} if tool else
             {"type": "text_delta", "text": content["text"]})
    return [
        {"type": "message_start", "message": event},
        {"type": "content_block_start", "index": 0, "content_block": start},
        {"type": "content_block_delta", "index": 0, "delta": delta},
        {"type": "content_block_stop", "index": 0},
        {"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None},
         "usage": {"output_tokens": 1}},
        {"type": "message_stop"},
    ]


class Receiver(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def do_POST(self):
        model = self.server
        route = self.path.split("?")[0]
        if model.host == "codex":
            allowed = route == "/v1/responses" and not self.headers.get("Authorization")
        else:
            allowed = route == "/v1/messages" and self.headers.get("x-api-key") == model.key
        if not allowed:
            self.send_error(403)
            return
        count = int(self.headers.get("Content-Length", 0))
        if not 0 < count <= MAX_BODY or len(model.receipts) >= MAX_REQUESTS:
            self.send_error(413)
            return
        body = json.loads(self.rfile.read(count))
        record = project_receipt(message_blocks(model.host, body), MARKERS, model.encode)
        record["arrival_ms"] = round((perf_counter() - model.started) * 1000, 2)
        if "edit" in model.actions:
            record["edit_applied"] = model.target.read_text() == EDIT + "\n"
        model.receipts.append(record)
        number = len(model.receipts)
        action = model.actions[number - 1] if number <= len(model.actions) else None
        if action:
            advertised = {item.get("name") for item in body.get("tools", [])}
            tool_name = "exec_command" if model.host == "codex" else "Bash" if action == "edit" else "Read"
            if tool_name not in advertised:
                self.send_error(422)
                return
            if number == 1:
                model.publish()
        events = model_events(model.host, body, number, action, model.path)
        wire = "".join(f"event: {event['type']}\ndata: {json.dumps(event)}\n\n" for event in events).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(wire)))
        self.send_header("request-id", f"req_fixture_{number}")
        self.end_headers()
        self.wfile.write(wire)

    def log_message(self, *_args):
        pass


@contextmanager
def provider(host, path, publish, encode, actions, target):
    with ThreadingHTTPServer(("127.0.0.1", 0), Receiver) as server:
        server.host, server.path, server.publish, server.encode = host, path, publish, encode
        server.key = secrets.token_hex(16)
        server.receipts = []
        server.actions, server.target = actions, target
        server.started = perf_counter()
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def isolated_environment(root):
    home = root / "home"
    home.mkdir(mode=0o700)
    (home / "codex").mkdir(mode=0o700)
    (home / "claude").mkdir(mode=0o700)
    tmp = root / "tmp"
    tmp.mkdir(mode=0o700)
    proxy = "http://127.0.0.1:1"
    return dict(PATH=os.environ["PATH"], HOME=str(home), CODEX_HOME=str(home / "codex"),
                CLAUDE_CONFIG_DIR=str(home / "claude"), TMPDIR=str(tmp), TERM="dumb",
                XDG_STATE_HOME=str(home / "state"), XDG_CONFIG_HOME=str(home / "config"),
                XDG_DATA_HOME=str(home / "data"), XDG_CACHE_HOME=str(home / "cache"),
                HTTP_PROXY=proxy, HTTPS_PROXY=proxy, ALL_PROXY=proxy, NO_PROXY="127.0.0.1,localhost",
                DO_NOT_TRACK="1", PYTHONDONTWRITEBYTECODE="1", GIT_CONFIG_NOSYSTEM="1",
                CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1", DISABLE_AUTOUPDATER="1",
                DISABLE_ERROR_REPORTING="1", ENABLE_TOOL_SEARCH="false")


def execute(command, cwd, env):
    return subprocess.run(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, timeout=25, check=True)


def model_command(host, model, plugin, env, *, edit=False):
    url = f"http://127.0.0.1:{model.server_port}"
    if host == "codex":
        return ["codex", "exec", "--dangerously-bypass-hook-trust", "--sandbox", "workspace-write" if edit else "read-only",
                "-c", 'approval_policy="never"', "-c", 'model_provider="fixture"',
                "-c", 'model_providers.fixture.name="fixture"', "-c", f'model_providers.fixture.base_url="{url}/v1"',
                "-c", "model_providers.fixture.request_max_retries=0", "-c", "model_providers.fixture.stream_max_retries=0",
                "-c", "analytics.enabled=false", "-c", "check_for_update_on_startup=false",
                "-c", 'web_search="disabled"', "--model", "gpt-5", PROMPT]
    env.update(ANTHROPIC_API_KEY=model.key, ANTHROPIC_BASE_URL=url)
    tool = "Bash" if edit else "Read"
    return ["claude", "-p", "--setting-sources", "", "--strict-mcp-config", "--mcp-config",
            '{"mcpServers":{}}', "--no-chrome", "--disable-slash-commands", "--tools", tool,
            "--allowedTools", tool, "--permission-mode", "dontAsk", "--model", "claude-sonnet-4-6",
            "--settings", '{"disableClaudeAiConnectors":true,"autoMemoryEnabled":false}',
            "--plugin-dir", str(plugin), PROMPT]


def git(root, environment, *args):
    return execute(["git", "-C", str(root), *args], root, environment).stdout.strip()


def prepare_workspace(root, environment):
    repo, work = root / "repo", root / "work"
    repo.mkdir()
    git(repo, environment, "init", "-qb", "base")
    (repo / "target.txt").write_text(FILE + "\n")
    (repo / "replacement.txt").write_text(EDIT + "\n")
    git(repo, environment, "add", "target.txt", "replacement.txt")
    git(repo, environment, "-c", "user.name=Fixture", "-c", "user.email=fixture@invalid",
        "commit", "--no-gpg-sign", "-qm", "fixture")
    git(repo, environment, "worktree", "add", "-qb", "receiver", str(work))
    return work


def stage_assignment(host, root, env, destination):
    from execution_brief import canonical

    root.mkdir(mode=0o700)
    binding, context, cli = (root / name for name in ("binding.json", "context.json", "tix"))
    binding.write_text(json.dumps(dict(origin="http://127.0.0.1:1", project="fixture", ticket="worker",
                                       claim="c" * 64, generation="a" * 64, signer="b" * 64)))
    binding.chmod(0o600)
    payload = {
        "format": "execution-brief-v1", "project": "fixture", "generation": "a" * 64, "revision": 1,
        "input_revisions": {"pinned": 1}, "task": {"id": "worker", "document": {}}, "progress": {},
        "policy": {"ready": True, "requirements": [], "conflicts": [], "missing_permissions": [],
                   "path_check": "path-policy-v1"},
        "rules": [], "references": [], "dependencies": [], "pending_changes": [],
        "workflow": None, "state": None, "review": None, "blockers": [], "verification": [],
    }
    snapshot = {"task": {"id": "worker"}, "revision": 1, "context": {}, "intake": {},
                "execution_brief": {"payload": payload, "sha256": sha256(canonical(payload)).hexdigest()}}
    context.write_text(json.dumps(snapshot))
    context.chmod(0o600)
    fixture = ROOT / "qa/fixtures/live_notice_tix.py"
    cli.write_text("#!/bin/sh\nexec " + shlex.join([sys.executable, "-B", str(fixture)]) + ' "$@"\n')
    cli.chmod(0o700)
    env.update(TIXOLOGY_TURN_BINARY=str(cli), TIXOLOGY_TURN_BINDING=str(binding),
               TIXOLOGY_CLAIM_CONTEXT=str(context), TIXOLOGY_INTAKE_HOST=host, LIVE_NOTICE_FIXTURE=str(root),
               TIXOLOGY_INTAKE_WORKER="1" if host == "codex" else "0", TIXOLOGY_PROFILE="synthetic-fixture",
               LIVE_NOTICE_COMMIT_KEY=secrets.token_hex(16))
    if destination:
        env["TIXOLOGY_MEMORY_SESSION"] = destination
    (root / "catalog.json").write_text("[]")
    return binding


def plugin_inventory(path, *, mode_mask=0o7777):
    inventory = {}
    for file in path.rglob("*"):
        if file.is_symlink():
            raise RuntimeError("unexpected symlink in plugin inventory")
        if file.is_file():
            inventory[file.relative_to(path)] = (file.read_bytes(), stat.S_IMODE(file.stat().st_mode) & mode_mask)
    return inventory


def install_plugin(work, root, env, host, revision, *, registered=False):
    import io
    import tarfile

    market = root / "market"
    market.mkdir(exist_ok=True)
    if registered:
        shutil.rmtree(market / "integrations")
    if revision == "HEAD":
        execute(["git", "diff", "--quiet", "HEAD", "--", "integrations/agent-turn",
                 ".agents/plugins/marketplace.json"], ROOT, env)
    archive = subprocess.check_output(["git", "archive", revision, ".agents/plugins/marketplace.json",
                                       "integrations/agent-turn"], cwd=ROOT, env=env, timeout=10)
    with tarfile.open(fileobj=io.BytesIO(archive)) as files:
        files.extractall(market, filter="data")
    source = market / "integrations/agent-turn"
    if host != "codex":
        return source
    if not registered:
        execute(["codex", "plugin", "marketplace", "add", str(market), "--json"], work, env)
    info = json.loads(execute(["codex", "plugin", "add", "agent-turn@tixology", "--json"], work, env).stdout)
    installed = Path(info["installedPath"])
    if (not installed.is_relative_to(Path(env["CODEX_HOME"])) or
            plugin_inventory(source, mode_mask=0o111) != plugin_inventory(installed, mode_mask=0o111)):
        raise RuntimeError("installed plugin differs from the local archive")
    return installed


def validate_installation_cycle(manifests, restored, reports):
    return (manifests == [0, 4, 0] and restored and len(reports) == 3
            and all(report["qualified"] for report in reports)
            and [bool(report["eligibility_calls"]) for report in reports] == [False, True, False]
            and [report["content_reads"] for report in reports] == [0, 1, 0])


def installation_cycle(host, old, new):
    with TemporaryDirectory(prefix="tix-au37-upgrade-") as temporary:
        root = Path(temporary).resolve()
        env = isolated_environment(root)
        workspace = prepare_workspace(root, env)
        manifests = []
        inventories = []
        reports = []
        paths = []
        for index, revision in enumerate((old, new, old)):
            if host == "codex" and index:
                execute(["codex", "plugin", "remove", "agent-turn@tixology", "--json"], workspace, env)
            plugin = install_plugin(workspace, root, env, host, revision, registered=index > 0)
            manifest = json.loads((plugin / "hooks/hooks.json").read_text())
            count = sum("memory_hook.py" in hook["command"]
                        for groups in manifest["hooks"].values() for group in groups for hook in group["hooks"])
            manifests.append(count)
            inventories.append(plugin_inventory(plugin))
            paths.append(plugin)
            report = scenario(host, "peer", revision, installed=(root, workspace, env, plugin, index))
            reports.append({**report, "qualified": validate_report(report, prior_plugin=index != 1)})
        restored = inventories[0] == inventories[2] != inventories[1]
        same_path = len(set(paths)) == 1
        return {"host": host, "memory_hook_counts": manifests, "restored_inventory": restored,
                "same_plugin_path": same_path, "reports": reports,
                "qualified": (host != "claude" or same_path)
                and validate_installation_cycle(manifests, restored, reports)}


def run_host(model, command, work, env, binding, assigned_host):
    with assigned_host(command, work, env, binding) as process:
        try:
            stdout, stderr = process.communicate(timeout=25)
        except subprocess.TimeoutExpired as error:
            raise RuntimeError(f"{model.host} timed out; provider requests={len(model.receipts)}; "
                               f"stderr_bytes={len(error.stderr or b'')}") from None
        if process.returncode:
            raise RuntimeError(f"{model.host} exited {process.returncode}; provider requests={len(model.receipts)}; "
                               f"stderr_bytes={len(stderr)}, stdout_bytes={len(stdout)}")


def scenario(host, variant, revision, encode=None, *, edit=False, installed=None):
    original_import_path = list(sys.path)
    try:
        return run_scenario(host, variant, revision, encode, edit=edit, installed=installed)
    finally:
        sys.path[:] = original_import_path


def run_scenario(host, variant, revision, encode=None, *, edit=False, installed=None):
    from codex_startup_receipt import assigned_host
    plugin_modules = str(ROOT / "integrations/agent-turn/scripts")
    if plugin_modules not in sys.path:
        sys.path.insert(0, plugin_modules)

    scope = nullcontext() if installed else TemporaryDirectory(prefix="tix-au37-notices-")
    with scope as temporary:
        if installed:
            root, work, launch_env, plugin, index = installed
            env = dict(launch_env)
        else:
            root = Path(temporary).resolve()
            env = isolated_environment(root)
            work = prepare_workspace(root, env)
            plugin = install_plugin(work, root, env, host, revision)
            index = 0
        same = f"{index + 1:064x}"
        other = "e" * 64
        state = root / f"assignment-{index}"
        binding = stage_assignment(host, state, env, None if variant in {"control", "on-demand"} else same)
        item = dict(id="fixture-memory", project="fixture", file="target.txt", meaningful_revision=1,
                    criticality="critical", reason="critical", meaningful_at=1, body=MEMORY,
                    origin_session=same if variant in {"self", "self-fresh"} else other,
                    revision_session=same if variant in {"self-edit", "self-edit-fresh"} else other)
        if variant.endswith("-fresh"):
            item.update(reason="brand_new", criticality="low")
        if variant == "unrelated":
            item["file"] = "other.txt"
        if variant == "other-project":
            item["project"] = "different"

        publications = []

        def publish_memory():
            catalog = state / "catalog.json"
            draft = state / "pending.json"
            draft.write_text(json.dumps([item]))
            draft.replace(catalog)
            publications.append("memory")

        def publish_commit():
            from commit_notifications import CommitFeed, repository_scope
            from notification_delivery import DeliveryLedger

            origin = root / "repo"
            tracked = origin / ("unrelated.txt" if variant == "commit-unrelated" else "target.txt")
            tracked.write_text("Synthetic modification in the other worktree.\n")
            git(origin, env, "add", tracked.name)
            git(origin, env, "-c", "user.name=Fixture", "-c", "user.email=fixture@invalid",
                "commit", "--no-gpg-sign", "-qm", COMMIT)
            oid = git(origin, env, "rev-parse", "HEAD")
            bound = json.loads(binding.read_text())
            if variant == "commit-other-project":
                bound["project"] = "different"
            handle = same if variant == "commit-self" else other
            scope = repository_scope(work, env, bound)
            state_dir = Path(env["XDG_STATE_HOME"]) / "tixology/notification-delivery"
            ledger = DeliveryLedger(state_dir, workspace=work)
            proof = mac(bytes.fromhex(env["LIVE_NOTICE_COMMIT_KEY"]),
                        f"{scope}:{oid}:{handle}".encode(), "sha256").hex()
            CommitFeed(ledger, scope).add(handle, [(oid, handle + proof, {tracked.name})])
            publications.append("commit")

        def publish():
            if variant.startswith("commit-"):
                publish_commit()
            elif variant != "seeded":
                publish_memory()
            if variant == "on-demand":
                (work / "lookup.txt").write_text(MEMORY + "\n")

        if variant == "seeded":
            publish_memory()
            env["LIVE_NOTICE_DECLARED_FILE"] = "target.txt"
        path = "target.txt" if host == "codex" else work / "target.txt"
        actions = {
            "on-demand": ("lookup", "read"),
            "duplicate": ("read", "read"),
        }.get(variant, ("edit" if edit else "read",))
        with provider(host, path, publish, encode, actions, work / "target.txt") as model:
            command = model_command(host, model, plugin, env, edit=edit)
            started = perf_counter()
            run_host(model, command, work, env, binding, assigned_host)
            elapsed = round((perf_counter() - started) * 1000, 2)
            receipts = model.receipts
        calls_before_resume = [json.loads(line) for line in (state / "counts.jsonl").read_text().splitlines()]
        resume_receipts = []
        if variant == "resume":
            from intake import session_receipt

            session = json.loads(session_receipt(binding).read_text())["session"]
            env["TIXOLOGY_INTAKE_RESUME"] = session
            (state / "context.prompt").unlink(missing_ok=True)
            with provider(host, path, lambda: None, encode, ("read",), work / "target.txt") as model:
                command = model_command(host, model, plugin, env)
                command[-1:] = (["resume", session, "Read the synthetic fixture again."] if host == "codex" else
                                ["--resume", session, "Read the synthetic fixture again."])
                run_host(model, command, work, env, binding, assigned_host)
                resume_receipts = model.receipts
        calls = [json.loads(line) for line in (state / "counts.jsonl").read_text().splitlines()]
        resume_calls = calls[len(calls_before_resume):]
        return {"host": host, "variant": variant, "publications": publications, "edit": edit, "edit_observed": (work / "target.txt").read_text() == EDIT + "\n",
                "requests": len(receipts), "receipts": receipts, "resume_receipts": resume_receipts,
                "elapsed_ms": elapsed, "eligibility_calls": calls.count(["learn", "eligible"]),
                "content_reads": calls.count(["learn", "read"]),
                "self_candidates": calls.count(["response", "self-candidate"]),
                "resume_eligibility_calls": resume_calls.count(["learn", "eligible"]),
                "resume_content_reads": resume_calls.count(["learn", "read"]),
                "commit_lookups": calls.count(["learn", "commit-origin"]),
                "extra_requests": max(0, len(receipts) - 2),
                "provider_retries": max(0, len(receipts) - len(actions) - 1)}


def validate_report(result, *, prior_plugin=False):
    """Validate fixture execution and every marker's placement in the final receipt."""
    variant = result["variant"]
    receipts = result["receipts"]
    extra = int(variant in {"on-demand", "duplicate"})
    if (len(receipts) != 2 + extra or result["requests"] != len(receipts)
            or result["extra_requests"] != extra or result["provider_retries"] != 0):
        return False
    first, final = (receipts[index]["markers"] for index in (0, -1))
    commit = variant.startswith("commit-")
    if result["publications"] != ["commit" if commit else "memory"]:
        return False
    if commit and not result["commit_lookups"]:
        return False
    if variant in {"on-demand", "control"}:
        if any(result[field] for field in ("eligibility_calls", "commit_lookups", "content_reads")):
            return False
    elif not commit and bool(result["eligibility_calls"]) == prior_plugin:
        return False
    if variant.startswith("self") and (not result["self_candidates"] or result["content_reads"]):
        return False
    if result["edit"] and (not result["edit_observed"] or
                           [row.get("edit_applied") for row in receipts] != [False, True]):
        return False
    file = [] if result["edit"] else [["tool", "file"]]
    codex = result["host"] == "codex"
    memory = [["developer" if codex else "user", "memory"]]
    continuation = memory + file if codex else file + memory
    if variant == "seeded" and not prior_plugin:
        return first == memory and final == memory + file and result["content_reads"] == 1
    if first:
        return False
    if variant == "on-demand":
        return receipts[1]["markers"] == [["tool", "memory"]] and final == [["tool", "memory"]] + file
    if variant == "duplicate" and not prior_plugin:
        return (result["content_reads"] == 1 and receipts[1]["markers"] == continuation
                and final == continuation + file)
    if variant in {"peer", "resume"} and not prior_plugin:
        if final != continuation or result["content_reads"] != 1:
            return False
        if variant == "resume":
            resumed = result["resume_receipts"]
            return (len(resumed) == 2 and ["tool", "file"] in resumed[-1]["markers"]
                    and result["resume_eligibility_calls"] > 0 and result["resume_content_reads"] == 0
                    and all(sum(label == "memory" for _, label in row["markers"]) <= 1 for row in resumed))
        return True
    if variant == "commit-peer":
        expected = [["developer", "commit"]] + file if codex else file + [["tool", "commit"]]
        return result["commit_lookups"] >= 4 and result["content_reads"] == 0 and final == expected
    return final == file and result["content_reads"] == 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=("codex", "claude"), required=True)
    parser.add_argument("--variant", choices=("peer", "seeded", "self", "self-edit", "self-fresh", "self-edit-fresh", "unrelated", "other-project",
                        "control", "on-demand", "duplicate", "resume", "commit-peer", "commit-self", "commit-unrelated", "commit-other-project"),
                        default="peer")
    parser.add_argument("--edit", action="store_true", help="Change the disposable fixture instead of reading it.")
    parser.add_argument("--revision", default="HEAD")
    parser.add_argument("--prior-plugin", action="store_true", help="Expect a snapshot without live memory hooks.")
    parser.add_argument("--upgrade-from", help="Run the local install, update, and rollback cycle against this revision.")
    parser.add_argument("--tokenize", action="store_true", help="Use the local cached o200k_base vocabulary.")
    args = parser.parse_args()
    if args.upgrade_from:
        result = installation_cycle(args.host, args.upgrade_from, args.revision)
        print(json.dumps(result))
        return int(not result["qualified"])
    if args.tokenize:
        import tiktoken

        # Read the existing vocabulary only. Verify its published digest before
        # calling the library, which would otherwise fetch a missing vocabulary.

        cache = Path(os.environ.get("TIKTOKEN_CACHE_DIR", Path(gettempdir()) / "data-gym-cache"))
        url = "https://openaipublic.blob.core.windows.net/encodings/o200k_base.tiktoken"
        data = cache / sha1(url.encode()).hexdigest()
        expected = "446a9538cb6c348e3516120d7c08b09f57c36495e2acfffe59a5bf8b0cfb1a2d"
        if not data.is_file() or sha256(data.read_bytes()).hexdigest() != expected:
            parser.error("the local o200k_base vocabulary is missing or corrupt")
        os.environ["TIKTOKEN_CACHE_DIR"] = str(cache)
        encode = tiktoken.get_encoding("o200k_base").encode_ordinary
    else:
        encode = None
    result = scenario(args.host, args.variant, args.revision, encode, edit=args.edit)
    print(json.dumps(result))
    return int(not validate_report(result, prior_plugin=args.prior_plugin))


if __name__ == "__main__":
    raise SystemExit(main())
