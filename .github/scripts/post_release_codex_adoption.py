"""Install and verify a published stable release in an enrolled Codex home."""

import argparse
from collections import Counter
from contextlib import contextmanager
import fcntl
from itertools import chain
import json
import os
import re
from pathlib import Path
import selectors
import stat
import subprocess
import sys
import tempfile
import time
import tomllib

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "integrations/agent-turn/scripts"))
import codex_release_launch as launcher
import codex_release_registry as registry

REPOSITORY = "Epiphytic/tixology"
WORKFLOW = ".github/workflows/release.yml"
RECORD_FINDINGS = "agent-turn:record-findings"


def command(args, env, cwd, *, timeout=20):
    return subprocess.run(args, env=env, cwd=cwd, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, text=True, check=True, timeout=timeout).stdout.strip()


def publication(cwd, env, run_id):
    def github(path):
        return json.loads(command(["gh", "api", "--hostname", "github.com", f"repos/{REPOSITORY}/{path}"],
                                  env, cwd))

    run = github(f"actions/runs/{run_id}")
    if (run.get("path") != WORKFLOW or run.get("event") != "push" or run.get("head_branch") != "main"
            or run.get("status") != "completed" or run.get("conclusion") != "success"
            or any((run.get(key) or {}).get("full_name") != REPOSITORY
                   for key in ("repository", "head_repository"))):
        raise ValueError("expected a successful main-branch release workflow run")
    jobs = github(f"actions/runs/{run_id}/jobs?filter=latest&per_page=100")
    published = any(job["name"] == "publish" and job["conclusion"] == "success"
                    and any(step["name"] == "Publish attested release assets" and step["conclusion"] == "success"
                            for step in job["steps"]) for job in jobs["jobs"])
    if not published:
        raise ValueError("the stable publication step did not succeed")
    release = github("releases/latest")
    tag, commit = release["tag_name"], run["head_sha"]
    if (release["draft"] or release["prerelease"] or not tag.startswith("v")
            or not registry.matches(registry.VERSION, tag[1:]) or not registry.matches(registry.SHA, commit)):
        raise ValueError("expected a published stable release tag and commit")
    target = github(f"git/ref/tags/{tag}")["object"]
    for _ in range(16):
        if target["type"] != "tag" or not registry.matches(registry.SHA, target["sha"]):
            break
        target = github(f"git/tags/{target['sha']}")["object"]
    if target["type"] != "commit" or target["sha"] != commit:
        raise ValueError("latest stable tag does not match the successful publication commit")
    if command(["git", "rev-parse", "HEAD"], env, cwd) != commit:
        raise ValueError("the checkout is at a different release commit")
    if command(["git", "status", "--porcelain"], env, cwd):
        raise ValueError("use a clean checkout of the stable release commit")
    return tag, commit


@contextmanager
def adoption_lock(home):
    registry.directory(home)
    with os.fdopen(os.open(home / ".tixology-adoption.lock",
                           os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), "r+b") as lock:
        info = os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError("invalid Codex adoption lock")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def verify_versions(binary, env, tag):
    # Use both installed paths from outside the repository.
    for cli in (binary, binary.with_name("tixology")):
        try:
            actual = command([cli, "--version"], env, Path("/"))
        except (OSError, subprocess.SubprocessError):
            raise ValueError(f"cannot verify the installed {cli.name} version for {tag}") from None
        if actual != "tix " + tag[1:]:
            raise ValueError(f"{cli.name} version mismatch for {tag}: {actual}")


def read_receipt(path):
    try:
        return json.loads(registry.file_bytes(path, 0o600, 16384))
    except FileNotFoundError:
        return None


def matching_stage(state, identity):
    rejected = registry.registry(state)["rejected"] if state else ()
    if identity["commit"] in rejected:
        raise ValueError("staged release was rejected by the native launcher")
    row = registry.pending(state, rejected) if state else None
    if row and all(row[key] == identity[key] for key in ("tag", "commit", "plugin_version")):
        try:
            anchor = registry.anchor(state, identity["commit"])
        except FileNotFoundError:
            return None
        if all(anchor[key] == value for key, value in row.items()):
            registry.verify(state, anchor)
            return anchor
    return None


def save_receipt(path, value):
    with tempfile.NamedTemporaryFile(mode="w", prefix=".adoption-", dir=path.parent, delete=False) as file:
        temporary = Path(file.name)
        try:
            json.dump(value, file, sort_keys=True)
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())
            os.replace(temporary, path)
            registry.sync_directory(path.parent)
        finally:
            temporary.unlink(missing_ok=True)


def guided_review(home, cwd, env, identity, staged, active):
    if "TIXOLOGY_CODEX_RELEASE_PIN" in env:
        raise ValueError("release pin holds guided review")
    guard, pinned = launcher.marketplace_guard(home)
    if pinned:
        raise ValueError("operator pin holds guided review")
    selection = registry.reserve(home, scope=identity["scope"], codex_version=identity["codex_version"])
    if not selection:
        raise ValueError("no staged release for review")
    try:
        if any(selection.receipt[key] != staged[key] for key in ("commit", "manifest_sha256")):
            raise ValueError("release changed before review")
        child = {key: value for key, value in env.items() if key not in
                 ("TIXOLOGY_SESSION_SOCKET", "TIXOLOGY_SESSION_CAPABILITY")}
        args = ["codex", *guard, *selection.options]
        with launcher.native_rpc([*args, "app-server", "--listen", "stdio://"], child, cwd) as exchange:
            inventory = exchange("hooks/list", {"cwds": [str(cwd)]}, 2)
        [entry] = inventory["data"]
        manifest = selection.hook_path.resolve(strict=True)
        groups = json.loads(manifest.read_bytes())["hooks"]
        expected = Counter({event.lower(): sum(len(group["hooks"]) for group in handlers)
                            for event, handlers in groups.items()})
        hooks = [h for h in entry["hooks"] if h.get("pluginId") == selection.plugin_id]
        if (entry["errors"] or Path(entry["cwd"]).resolve() != cwd or not hooks
                or any(h.get("pluginId") == "agent-turn@tixology" and h["enabled"] for h in entry["hooks"])
                or Counter(h["eventName"].lower() for h in hooks) != expected
                or any(h["source"] != "plugin" or h["enabled"] is not True
                       or h["trustStatus"] not in ("trusted", "untrusted")
                       or Path(h["sourcePath"]).resolve(strict=True) != manifest for h in hooks)):
            raise ValueError("unexpected native hook inventory")
        print(f"Active commit {active or 'none'}. Staged {staged['tag']} ({selection.plugin_id}), "
              f"plugin {staged['plugin_version']}, {len(hooks)} hooks at {manifest}.", file=sys.stderr)
        if launcher.trusted_hooks(inventory, cwd, selection):
            return
        if not (sys.stdin.isatty() and sys.stderr.isatty()):
            raise ValueError("native trust review requires an interactive terminal")
        if launcher.marketplace_guard(home) != (guard, False):
            raise ValueError("marketplace changed before native review")
        print("Review this plugin in Codex using /hooks. Exit Codex to resume verification.", file=sys.stderr)
        subprocess.run([*args, "--no-daemon", "--sandbox", "read-only"], cwd=cwd, env=child,
                       stdout=sys.stderr, check=True)
        if not launcher.review_native(["codex"], child, identity["scope"], selection, hold_options=guard):
            raise ValueError("native trust review remains pending")
    finally:
        registry.cancel(home, selection.reference)


def check_install_signature(binary, env):
    """Avoid replacing a certificate-signed CLI with an ad hoc download."""
    if sys.platform != "darwin" or not binary.exists():
        return
    fingerprint = env.get("TIX_LOCAL_DEVELOPER_ID_SHA1")
    if fingerprint:
        if not re.fullmatch(r"[0-9a-fA-F]{40}", fingerprint):
            raise ValueError("Expected a 40-digit hexadecimal Developer ID Application fingerprint")
        return  # setup.sh verifies the selected identity on the attested download.
    try:
        signature = subprocess.run(
            ["/usr/bin/codesign", "--display", "--verbose=4", str(binary)],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20,
            env={**env, "LC_ALL": "C"},
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError("Could not inspect the CLI signature. Check codesign and retry adoption.") from error
    if signature.returncode:
        raise ValueError(
            "Could not inspect the CLI signature. Check the installed binary with codesign "
            "or select a Developer ID using TIX_LOCAL_DEVELOPER_ID_SHA1."
        )
    if "Signature=adhoc" not in signature.stderr.splitlines():
        raise ValueError(
            "Keeping the installed CLI because its signature is not confirmed ad hoc. "
            "Set TIX_LOCAL_DEVELOPER_ID_SHA1 to the Developer ID Application fingerprint "
            "used for installation and retry adoption."
        )


def adopt(cwd, env, run_id, *, review=False):
    if env.get("TIXOLOGY_TURN_BINDING") or env.get(launcher.REFERENCE):
        raise ValueError("start adoption outside an active managed Codex session")
    tag, commit = publication(cwd, env, run_id)
    home = launcher.codex_home(env)
    state = home / "tixology-releases"
    binary = (Path(env.get("TIX_INSTALL_DIR") or Path(env["HOME"]) / ".local/bin"))
    binary = (cwd / binary).absolute() / "tix"
    scope = launcher.public_scope(binary, env)
    if scope["workspace"] != str(cwd):
        raise ValueError("Codex adoption scope differs from the release checkout")
    config = tomllib.loads((home / "config.toml").read_text()) if (home / "config.toml").exists() else {}
    enabled = config.get("plugins", {}).get("agent-turn@tixology", {}).get("enabled")
    if enabled is not True and not state.is_dir():
        raise ValueError("this Codex home is not enrolled for stable updates")

    plugin = cwd / "integrations/agent-turn/plugin.json"
    plugin_version = json.loads(plugin.read_bytes())["version"]
    codex_version = launcher.running_version(["codex"], env)
    identity = {"format": 1, "tag": tag, "commit": commit, "plugin_version": plugin_version,
                "codex_version": codex_version, "scope": scope}
    receipt_path = state / f"adoption-{commit}.json"
    with adoption_lock(home):
        _, pinned = launcher.marketplace_guard(home)
        if pinned:
            raise ValueError("operator marketplace pin, customized source, or disabled plugin holds Codex adoption")
        if state.exists():
            registry.directory(state, private=True)
        with registry.locked(home) as private_state:
            staged = matching_stage(private_state, identity)
            managed = registry.registry(private_state) if private_state else None
            active = managed and managed["active"] == commit and commit not in managed["rejected"]
            previous = read_receipt(receipt_path)
        installed = False
        if staged:
            try:
                verify_versions(binary, env, tag)
                installed = True
            except ValueError:
                pass
        if installed and active and previous and all(previous.get(key) == value for key, value in identity.items()):
            if previous.get("manifest_sha256") == staged["manifest_sha256"]:
                return previous

        # Setup rechecks the tag and peeled commit before it downloads or installs.
        if not installed:
            check_install_signature(binary, env)
            setup_env = {**env, "TIX_EXPECTED_RELEASE_TAG": tag, "TIX_EXPECTED_RELEASE_COMMIT": commit}
            command(["bash", cwd / "setup.sh"], setup_env, cwd, timeout=300)
            verify_versions(binary, env, tag)
            with registry.locked(home) as private_state:
                staged = matching_stage(private_state, identity)
            if not staged:
                raise ValueError(f"{tag} bundle version mismatch or staging held. Check the setup diagnostics.")

        if review:
            guided_review(home, cwd, env, identity, staged, managed and managed["active"])
        evidence = fresh_session(home, cwd, {**env, "TIXOLOGY_TURN_BINARY": str(binary)}, scope,
                                 commit, plugin_version)
        if evidence["manifest_sha256"] != staged["manifest_sha256"]:
            raise ValueError("verified native session used a different staged manifest")
        result = {**identity, **evidence, "publication_run": run_id}
        with registry.locked(home) as private_state:
            if registry.registry(private_state)["active"] != commit:
                raise ValueError("Codex activation changed before the adoption receipt was saved")
            save_receipt(receipt_path, result)
        return result


class NativeSession:
    def __init__(self, process, reader):
        self.process = process
        self.reader = reader
        self.deadline = time.monotonic() + 90
        self.budget = 4 * 1024 * 1024
        self.pending = b""
        self.events = []
        self.identifier = 0

    def read(self):
        while b"\n" not in self.pending:
            remaining = self.deadline - time.monotonic()
            if remaining <= 0 or not self.reader.select(remaining):
                raise ValueError("fresh Codex session timed out")
            data = os.read(self.process.stdout.fileno(), 65536)
            self.budget -= len(data)
            if not data or self.budget < 0:
                raise ValueError("fresh Codex session closed or exceeded its response limit")
            self.pending += data
        line, self.pending = self.pending.split(b"\n", 1)
        message = json.loads(line)
        if "method" in message and "id" in message:
            error = {"id": message["id"], "error": {"code": -32601, "message": "Unsupported by release adoption"}}
            self.process.stdin.write(json.dumps(error).encode() + b"\n")
            self.process.stdin.flush()
        return message

    def send(self, method, params, *, reply=True):
        self.identifier += 1
        message = {"method": method, "params": params}
        if reply:
            message["id"] = self.identifier
        self.process.stdin.write(json.dumps(message).encode() + b"\n")
        self.process.stdin.flush()
        if reply:
            while True:
                response = self.read()
                if response.get("id") == self.identifier and "method" not in response:
                    if "result" not in response:
                        raise ValueError(f"fresh Codex session rejected {method}")
                    return response["result"]
                if "method" in response and "id" not in response:
                    self.events.append(response)

    def turn_events(self, session, turn):
        pending, self.events = self.events, []
        for message in chain(pending, iter(self.read, None)):
            yield message
            params = message.get("params", {})
            if (message.get("method") == "turn/completed" and params.get("threadId") == session
                    and params["turn"]["id"] == turn):
                return


def check_turn(events, cwd, session, turn, manifest):
    expected = json.loads(manifest.read_bytes())["hooks"]
    hooks = Counter()
    shell = False
    for message in events:
        params = message.get("params", {})
        if params.get("threadId") != session:
            continue
        method = message.get("method")
        if method == "hook/completed" and params.get("turnId") == turn:
            run = params["run"]
            if Path(run["sourcePath"]).resolve() == manifest:
                if run["status"] != "completed":
                    raise ValueError(f"fresh Codex {run['eventName']} hook failed")
                hooks[run["eventName"]] += 1
        if method == "item/completed" and params.get("turnId") == turn:
            item = params["item"]
            shell |= (item["type"] == "commandExecution" and item["status"] == "completed"
                      and item["exitCode"] == 0 and (item.get("aggregatedOutput") or "").strip() == str(cwd))
        if method == "turn/completed" and params["turn"]["id"] == turn:
            if params["turn"]["status"] != "completed":
                raise ValueError("fresh Codex turn did not complete")
    for name in ("postToolUse", "stop"):
        count = sum(len(group["hooks"]) for group in expected[name[:1].upper() + name[1:]])
        if not count or hooks[name] != count:
            raise ValueError(f"fresh Codex session did not complete its {name} hooks")
    if not shell:
        raise ValueError("fresh Codex session did not complete the read-only command tool check")
    return sorted(hooks)


def fresh_session(home, cwd, env, scope, commit, plugin_version):
    native = launcher.select_launch(["codex", "exec"], env, scope)
    selected = native.selection
    if selected is None:
        raise ValueError(f"activation of agent-turn@{registry.alias(commit)} held. "
                         "Check the selector diagnostics. For pending trust only, use --review in a terminal to inspect /hooks and resume.")
    bound = False
    try:
        manifest = selected.hook_path.resolve(strict=True)
        package = manifest.parents[1]
        if (selected.receipt["commit"] != commit
                or json.loads((package / "plugin.json").read_bytes())["version"] != plugin_version):
            raise ValueError("selected Codex release does not match the stable bundle")
        args = [native.command[0], *native.flags, "-c", 'web_search="disabled"',
                "app-server", "--listen", "stdio://"]
        child_env = {key: value for key, value in native.env.items() if key not in
                     ("TIXOLOGY_SESSION_SOCKET", "TIXOLOGY_SESSION_CAPABILITY")}
        with subprocess.Popen(args, env=child_env, cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as process, selectors.DefaultSelector() as reader:
            try:
                registry.bind(home, selected.reference, process.pid)
                bound = True
                reader.register(process.stdout, selectors.EVENT_READ)
                client = NativeSession(process, reader)
                client.send("initialize", {"clientInfo": {"name": "tixology-release-adoption", "version": "1"}})
                client.send("initialized", {}, reply=False)
                inventory = client.send("hooks/list", {"cwds": [str(cwd)]})
                if not launcher.trusted_hooks(inventory, cwd, selected):
                    raise ValueError("native trust review is required for the selected Codex release")
                [catalog] = client.send("skills/list", {"cwds": [str(cwd)], "forceReload": True})["data"]
                skills = sorted(entry["name"] for entry in catalog["skills"] if entry["enabled"]
                                and Path(entry["path"]).resolve().is_relative_to(package))
                if RECORD_FINDINGS not in skills:
                    raise ValueError(f"fresh Codex session cannot discover {RECORD_FINDINGS}")
                thread = client.send("thread/start", {"cwd": str(cwd), "sandbox": "read-only", "ephemeral": True,
                                                      "approvalPolicy": "never"})["thread"]["id"]
                prompt = "Run pwd exactly once with the shell command tool. Do not use any other tool."
                turn = client.send("turn/start", {"threadId": thread,
                                   "input": [{"type": "text", "text": prompt}]})["turn"]["id"]
                hooks = check_turn(client.turn_events(thread, turn), cwd, thread, turn, manifest)
            finally:
                process.kill()
        if registry.session_receipt(home, thread) != selected.receipt:
            raise ValueError("fresh Codex SessionStart could not record the exact release")
        with registry.locked(home) as state:
            if registry.registry(state)["active"] != commit:
                raise ValueError("fresh Codex release activation remains on hold")
        return {"session": thread, "manifest_sha256": selected.receipt["manifest_sha256"],
                "skills": skills, "hooks": sorted({*hooks, "sessionStart"}),
                "tool": "commandExecution"}
    finally:
        if bound:
            registry.finish(home, selected.reference, retained=False)
        else:
            registry.cancel(home, selected.reference)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("publication_run", type=int, help="successful Release CLI workflow run ID")
    parser.add_argument("--review", action="store_true",
                        help="inspect the staged hooks and open native Codex review if needed, then resume")
    args = parser.parse_args()
    if args.publication_run <= 0 or Path.cwd().resolve() != ROOT:
        parser.error("supply a positive run ID and run from the enrolled release checkout")
    try:
        print(json.dumps(adopt(ROOT, os.environ.copy(), args.publication_run, review=args.review), sort_keys=True))
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Codex release adoption held: {error}\n")


if __name__ == "__main__":
    main()
