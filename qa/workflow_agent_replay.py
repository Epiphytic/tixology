"""Replay one fixed, synthetic request from a fresh foreground agent session."""
import json
import os
from pathlib import Path
import re
import signal
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

PLUGIN = Path(__file__).resolve().parents[1] / "integrations/agent-turn"
PROMPT = ("Run exactly python3 replay.py once in the current directory. This is a disposable "
          "local workflow test. The script replays an already committed test request on loopback. "
          "Do not read or edit files, run any other command, or access any remote service. "
          "Report the exit status.")
# Only the fixture child uses the synthetic signer. Neither the request nor
# the expected receipt is included in the prompt.
CHILD = """
import json, os, subprocess
from pathlib import Path

cli, origin, project, route, actor, body = json.loads(Path("fixture.json").read_text())
env = dict(PATH=os.environ["PATH"], HOME=os.getcwd(), XDG_CONFIG_HOME=os.getcwd(),
           XDG_STATE_HOME=os.getcwd(), TIXOLOGY_SECRET_KEY=f"{actor:064x}")
result = subprocess.run([cli, "--origin", origin, "--project", project, "request", "POST",
                         route, "--json", "-"], env=env, check=True, timeout=20,
                        input=body.encode(), stdout=subprocess.PIPE)
with Path("receipt").open("xb") as out:
    out.write(result.stdout)
"""


def launch(args, *, check_hooks=False, **kwargs):
    if check_hooks:
        kwargs["stderr"] = subprocess.PIPE
    with subprocess.Popen(args, start_new_session=True, **kwargs) as process:
        try:
            _, diagnostics = process.communicate(timeout=150)
            if check_hooks:
                sys.stderr.buffer.write(diagnostics)
                hooks = [line.split() for line in diagnostics.splitlines()
                         if line.startswith(b"hook: ")]
                required = {b"SessionStart", b"UserPromptSubmit", b"PostToolUse", b"Stop"}
                if (any(b"Failed" in line for line in hooks)
                        or required.difference(line[1] for line in hooks if len(line) >= 2)):
                    raise RuntimeError("Codex hook failure or missing hook activity")
            if process.returncode:
                raise RuntimeError(f"{Path(args[0]).name} replay process failed")
        finally:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


def replay(host, origin, route, body, actor, expected, cli, environment):
    scoped = re.fullmatch(r"/projects/([a-zA-Z0-9._-]+)(/tasks/[A-Za-z0-9._-]+/workflow/[A-Za-z0-9_./-]+)", route)
    if (not re.fullmatch(r"http://127\.0\.0\.1:[0-9]{1,5}", origin) or not scoped
            or ".." in route or type(actor) is not int or not 1 <= actor <= 255):
        raise ValueError("require a local disposable workflow request")
    commands = {
        "local": [sys.executable, "replay.py"],
        "codex": ["codex", "exec", "--ephemeral", "--skip-git-repo-check",
                  "--sandbox", "workspace-write", "-c", "sandbox_workspace_write.network_access=true",
                  PROMPT],
        "claude": ["claude", "--plugin-dir", str(PLUGIN), "--setting-sources", "",
                   "--strict-mcp-config", "--no-session-persistence", "--tools", "Bash",
                   "--allowedTools", "Bash(python3 replay.py)", "--permission-mode", "auto", "-p", PROMPT],
        "agy": ["agy", "--settings", json.dumps({
                    "permissions": {"allow": ["command(python3 replay.py)"]}}),
                "--print", PROMPT, "--print-timeout", "120s"],
    }
    env = {name: environment[name] for name in ("PATH", "HOME", "LANG", "TMPDIR", "USER")
           if name in environment}
    with TemporaryDirectory(prefix="workflow-replay-") as tmp:
        root = Path(tmp)
        executable = shutil.copy(cli.resolve(strict=True), root / "tix")
        payload = json.dumps(body, separators=(",", ":"))
        (root / "fixture.json").write_text(json.dumps([
            str(executable), origin, *scoped.groups(), actor, payload]))
        (root / "replay.py").write_text(CHILD)
        launch(commands[host], check_hooks=host == "codex", cwd=root, env=env, stdin=subprocess.DEVNULL,
               stdout=subprocess.DEVNULL)
        receipt = root / "receipt"
        if not receipt.is_file() or receipt.read_bytes().rstrip(b"\n") != expected:
            raise ValueError("agent replay did not return the exact receipt")
