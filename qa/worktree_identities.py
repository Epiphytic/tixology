"""Exercise scoped Git defaults via SQLite or workerd with a disposable native keystore.

Run in an isolated macOS VM:
    TIX_QA_MACOS_VM=1 python3 qa/worktree_identities.py /absolute/path/to/tix native worker
On Linux qa/secret-service.sh runs the native contract inside its disposable D-Bus session.
"""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from time import perf_counter

from live_agent_turn import HOOK, LAUNCHER, command
from macos_keychain import fixture_keychain
import run


def exercise(root, tix, host, native_server=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "TIXOLOGY_"))}
    env.update(XDG_CONFIG_HOME=str(root / "config"), XDG_STATE_HOME=str(root / "state"),
               GIT_CONFIG_NOSYSTEM="1",
               GIT_CONFIG_GLOBAL=os.devnull)
    repo = root / "repository"
    repo.mkdir()

    def cli(*args, cwd=repo, data=None):
        return command([tix, *args], cwd=cwd, env=env, data=data)

    def git(*args):
        return command(["git", *args], cwd=repo, env=env)

    def denied(*args, cwd):
        result = subprocess.run([tix, *args], cwd=cwd, env=env, capture_output=True, timeout=15)
        assert result.returncode != 0, args

    def node(key, path):
        return cli("request", "POST", "/nodes", "--json", "-",
                   data=json.dumps({"id": key, "path": path, "title": key}))

    git("init", "-q")
    git("-c", "user.name=Fixture", "-c", "user.email=fixture@localhost",
        "commit", "--allow-empty", "-qm", "fixture")
    with ExitStack() as stack:
        if sys.platform == "darwin":
            env.update(stack.enter_context(fixture_keychain(root)))
        elif not (sys.platform.startswith("linux") and env.get("TIX_QA_PRIVATE_SESSION") == "1"):
            raise RuntimeError("run inside the disposable keyring created by qa/secret-service.sh")
        # Each invocation starts a fresh process against the same disposable native store.
        profile = ("--profile", "fixture-human")
        identity = json.loads(cli(*profile, "signup"))
        assert identity["profile"] == "fixture-human"
        assert identity["npub"].startswith("npub1")
        assert cli(*profile, "pubkey") == identity["public_key"]
        assert json.loads(cli(*profile, "whoami")) == identity
        assert json.loads(cli(*profile, "signup", "--public-key", identity["npub"])) == identity
        cold = cli("--profile", "fixture-cold", "key", "generate")
        denied(*profile, "signup", "--public-key", cold, cwd=repo)
        assert json.loads(cli(*profile, "whoami")) == identity
        epoch = cli("--profile", "fixture-epoch", "key", "generate")
        host_options = {"executable": native_server} if host is run.native else {}
        origin = stack.enter_context(host(str(root / "db"), cold_root=cold, **host_options))
        cli("--origin", origin, "--profile", "fixture-cold", "authority", "epoch", "initial", epoch)
        cli("--origin", origin, "--profile", "fixture-epoch", "init", "--global")
        cli("--project", "fixture", "init", "--repo")
        parent = cli("pubkey")
        assert parent not in (cold, epoch)
        assert json.loads(cli("whoami"))["public_key"] == parent
        assert json.loads(cli(*profile, "whoami")) == identity
        cli("--project", "fixture", "init", "--repo")
        assert cli("pubkey") == parent
        node("phase", "/task/phase/")
        node("child", "/task/phase/child/")
        node("outside", "/task/outside/")
        def verify_revoked_retry(tree, flags, key, active):
            # This issuer-scoped operation revokes provisioned grants, leaving the
            # successful response in the server's operation replay cache.
            receipt = json.loads(cli("subagent", "revoke", key))
            assert receipt["revoked"] > 0 and receipt["assignee"] == key
            denied("read", "child", cwd=tree)
            active.rename(active.with_suffix(".pending.json"))
            denied("init", "--worktree", *flags, cwd=tree)
            assert not active.exists(), "a replay published a revoked signer"

        limited = []
        keys = {parent, cold, epoch}
        for scope, flags in [("task", ["--task", "child"]), ("phase", ["--phase", "phase"]),
                             ("full", ["--full"])]:
            worktree = root / scope
            git("worktree", "add", "--detach", str(worktree))
            nested = worktree / "subdir"
            nested.mkdir()
            enrollments = root / "config/tixology/scopes"
            prior_records = set(enrollments.iterdir())
            denied("pubkey", cwd=nested)
            cli("init", "--worktree", *flags, cwd=nested)
            key = cli("pubkey", cwd=worktree)
            assert key not in keys
            keys.add(key)
            # Simulate losing the response after the server committed the grant
            # but before the client promoted the pending record.
            active, = [p for p in set(enrollments.iterdir()) - prior_records if p.suffix == ".json"]
            pending = active.with_suffix(".pending.json")
            active.rename(pending)
            cli("init", "--worktree", *flags, cwd=worktree)
            cli("credentials", "gc", cwd=nested)
            assert cli("pubkey", cwd=nested) == key
            assert json.loads(cli("read", "child", cwd=nested))["id"] == "child"
            if scope == "full":
                assert json.loads(cli("read", "outside", cwd=nested))["id"] == "outside"
            else:
                limited.append((worktree, flags, key, active))
                denied("claim", "outside", cwd=nested)
            if scope == "task":
                denied("init", "--worktree", "--full", cwd=nested)
                denied("claim", "phase", cwd=nested)
                binding = root / "task-binding.json"
                previous = root / "previous-binding.json"
                previous.write_text("unchanged")
                binding.symlink_to(previous)
                # A permissive caller must still produce a binding the hook accepts.
                original_umask = os.umask(0)
                try:
                    claim = json.loads(cli("claim-next", "--turn-binding", binding, cwd=nested))
                finally:
                    os.umask(original_umask)
                assert not binding.is_symlink() and previous.read_text() == "unchanged"
                assert stat.S_IMODE(binding.stat().st_mode) == 0o600
                assert claim["task"]["id"] == "child" and not claim["context"]["can_grant"]
                status_before = json.loads(cli("status", "child", cwd=nested))
                bound = json.loads(command([tix, "claim-next", "--wait"], cwd=nested,
                    env={**env, "TIXOLOGY_TURN_BINDING": str(binding)}))
                assert bound["task"]["id"] == "child" and "token" not in bound
                assert bound["claim_id"] == claim["claim_id"] and bound["generation"] == claim["generation"]
                assert json.loads(cli("status", "child", cwd=nested)) == status_before
                # Model hosts may change cwd between launch and the Stop callback.
                callback = (
                    "import os,sys; os.chdir(sys.argv[1]); "
                    "os.execv(sys.executable,[sys.executable,sys.argv[2],'stop'])"
                )
                comment = "Scoped hook wrote to this task."
                hook_env = {**env, "TIXOLOGY_TURN_BINARY": str(tix),
                            "TIXOLOGY_TURN_BINDING": str(binding), "TIXOLOGY_TURN_COMMENT": comment}
                command([sys.executable, LAUNCHER, "--", sys.executable, "-c", callback, repo, HOOK],
                        env=hook_env, cwd=nested, data=json.dumps(
                            {"hook_event_name": "Stop", "turn_id": "scoped-fixture"}))
                updates = json.loads(cli("comments", "child", cwd=nested))["updates"]
                assert any(row["comment"] == comment and row["owner"] == key for row in updates)
            if scope == "phase":
                assert json.loads(cli("read", "phase", cwd=nested))["id"] == "phase"
                result = json.loads(cli("subagent", "new", "--operation", "phase-reader",
                                        "--grant", "read:/task/phase/child/", cwd=nested))
                assert result["identity"]["public_key"] not in keys
        before = perf_counter()
        for _ in range(10):
            assert cli("pubkey", cwd=nested) == key
        elapsed = perf_counter() - before
        profile = json.loads(cli("credentials", "workspace", cwd=nested))["profile"]
        ambient = subprocess.run([tix, "pubkey"], cwd=root / "task", env={**env, "TIXOLOGY_PROFILE": profile},
                                 text=True, capture_output=True, timeout=15)
        assert ambient.returncode != 0, "inherited full-worktree profile replaced the task signer"
        verify_revoked_retry(worktree, flags, key, active)
        git("worktree", "remove", "--force", str(worktree))
        cli("credentials", "gc")
        assert pending.exists(), "removed worktree lost its recovery binding"
        assert cli("--profile", profile, "pubkey", cwd=root) == key
        cli("credentials", "gc")
        assert pending.exists() and cli("--profile", profile, "pubkey", cwd=root) == key

        # A completed enrollment has no interrupted operation to preserve.
        completed = root / "completed"
        git("worktree", "add", "--detach", str(completed))
        records = set(enrollments.iterdir())
        cli("init", "--worktree", "--full", cwd=completed)
        completed_profile = json.loads(cli("credentials", "workspace", cwd=completed))["profile"]
        assert completed_profile != profile
        assert cli("pubkey", cwd=completed) not in keys
        git("worktree", "remove", "--force", str(completed))
        cli("credentials", "gc")
        denied("--profile", completed_profile, "pubkey", cwd=root)
        assert {p for p in enrollments.iterdir() if p.suffix != ".lock"} == {
            p for p in records if p.suffix != ".lock"}
        assert cli("--profile", profile, "pubkey", cwd=root) == key
        for enrollment in limited:
            verify_revoked_retry(*enrollment)
        assert cli("pubkey") == parent
        print(f"{host.__name__}: verified four distinct scoped identities and two authority keys. "
              f"10 nested Git resolution + Keychain pubkey CLI calls: {elapsed:.3f}s.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("hosts", nargs="+", choices=("native", "worker"))
    parser.add_argument("--native-server", type=Path, help="use an already built native server")
    args = parser.parse_args()
    for name in args.hosts:
        with tempfile.TemporaryDirectory(prefix="tix-worktree-qa-") as directory:
            exercise(Path(directory).resolve(), args.cli.resolve(), getattr(run, name), args.native_server)
