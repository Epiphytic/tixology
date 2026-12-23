"""Exercise conditional merge with a signed disposable host and an offline gh transport."""

import argparse
from contextlib import ExitStack
from functools import partial
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

from run import native, suite_worker
from workflow_integration_preview import (
    INTEGRATOR, MAINTAINER, PROJECT, TARGET, approved_attempt, authorize, bootstrap, claim,
    designate, fixture_provider, git_fixture, signed, DIGEST,
)


PROVIDER = r"""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import time

home = Path(os.environ["HOME"])
def read(name):
    return json.loads((home / (name + ".json")).read_text())
def write(name, value):
    path = home / (name + ".json")
    stage = path.with_suffix(".stage")
    stage.write_text(json.dumps(value))
    stage.replace(path)

args = sys.argv[1:]
assert args[:4] == ["api", "--hostname", "github.com", "--method"]
method = args[4]
assert args[5:9] == ["--header", "Accept: application/vnd.github+json",
                     "--header", "X-GitHub-Api-Version: 2022-11-28"]
assert args[-2] == "--"
root = "repos/integration-fixtures/classic"
assert args[-1] == root or args[-1].startswith(root + "/")
path = args[-1][len(root):]
with (home / "calls").open("a") as calls:
    calls.write(f"{method} {path}\n")

mode = (home / "mode").read_text()
objects = read("objects")
if method == "GET":
    if path == "/branches/main/protection" and mode == "ruleset-only":
        sys.exit(1)
    lookup = {"": "repo", "/pulls/7": "pr", "/git/ref/heads/main": "ref",
              "/branches/main/protection": "protection", "/rules/branches/main": "rules"}
    if path in lookup:
        print(json.dumps(read(lookup[path])))
    elif path == "/git/commits/" + objects["merge_commit"]:
        base = "3" * 40 if mode == "base-race" else objects["first_parent"]
        tree = "4" * 40 if mode == "wrong-tree" else objects["merge_tree"]
        print(json.dumps({"sha": objects["merge_commit"], "tree": {"sha": tree},
                          "parents": [{"sha": base}, {"sha": objects["second_parent"]}]}))
    elif path == f"/compare/{objects['merge_commit']}...{objects['target_tip']}":
        oid = {"sha": objects["merge_commit"]}
        print(json.dumps({"status": "ahead", "ahead_by": 1, "behind_by": 0,
                          "base_commit": oid, "merge_base_commit": oid}))
    else:
        sys.exit(42)
    sys.exit(0)

pr = read("pr")
assert method == "PUT" and path == "/pulls/7/merge" and pr["state"] == "open"
assert args[9:-2] == ["--include", "--raw-field", "sha=" + pr["head"]["sha"],
                     "--raw-field", "merge_method=merge"]
journal, = home.glob("state/tixology/github-merge/*.json")
assert journal.stat().st_mode & 0o777 == 0o600
state = json.loads(journal.read_text())
assert state["intent"]["head"] == pr["head"]["sha"] and state["acknowledged_sha"] is None
assert state["rejection"] is None
if mode in ("conflict", "unavailable"):
    status = "409 Conflict" if mode == "conflict" else "502 Bad Gateway"
    print("HTTP/2.0 " + status + "\n\n" + json.dumps({"message": mode}))
    sys.exit(1)

second = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
pr.update(state="closed", merged=True, merged_at=second, merge_commit_sha=objects["merge_commit"])
ref = read("ref")
ref["object"]["sha"] = objects["target_tip"]
write("pr", pr)
write("ref", ref)
if mode == "kill-after-put":
    (home / "effect").touch()
    parent = os.getppid()
    for _ in range(200):
        if os.getppid() != parent:
            break
        time.sleep(0.01)
    sys.exit(75)

sha = "5" * 40 if mode == "wrong-ack" else objects["merge_commit"]
print("HTTP/2.0 200 OK\n\n" + json.dumps({"sha": sha, "merged": True}))
"""


def write(fixture, name, value):
    (fixture / f"{name}.json").write_text(json.dumps(value))


def run_case(host, signer, cli, scenario, qualify=None):
    task = "conditional-merge"
    with tempfile.TemporaryDirectory(prefix=f"workflow-conditional-{scenario}-") as path, ExitStack() as lifetime:
        state = Path(path)
        repo = state / "git"
        artifact, objects = git_fixture(repo)
        fixture = fixture_provider(state, artifact, {**objects, "target_tip": artifact["base"]})
        (fixture / "gh").write_text(f"#!{sys.executable}\n{PROVIDER}")
        write(fixture, "objects", objects)
        pull = json.loads((fixture / "pr.json").read_text())
        pull.update(draft=False, mergeable=True, mergeable_state="clean")
        write(fixture, "pr", pull)
        protection = {
            "required_status_checks": {"strict": True, "contexts": ["qualified"]},
            "enforce_admins": {"enabled": True},
            "allow_force_pushes": {"enabled": False},
            "required_pull_request_reviews": {"required_approving_review_count": 1},
        }
        write(fixture, "protection", protection)
        write(fixture, "rules", [])
        (fixture / "mode").write_text("open")
        env = {
            "HOME": str(fixture),
            "PATH": str(fixture) + os.pathsep + os.environ["PATH"],
            "XDG_CONFIG_HOME": str(fixture / "config"),
            "XDG_STATE_HOME": str(fixture / "state"),
            "TIXOLOGY_SECRET_KEY": f"{8:064x}",
        }
        origin = lifetime.enter_context(host(state / "host"))

        def send(*parts, **kwargs):
            return signed(origin, signer, *parts, **kwargs)

        bootstrap(send, digest=DIGEST, phase=False)
        route, revision, *events = approved_attempt(send, task, artifact)
        maintainer = designate(send, task, "maintainer", MAINTAINER)
        integrator = designate(send, task, "integrator", INTEGRATOR)
        _, auth = authorize(send, route, revision, events, artifact, maintainer)
        _, lease = claim(send, route, revision, integrator, auth)
        time.sleep(max(0, auth["recorded_at"] // 1_000_000 + 1 - time.time() + 0.025))

        def command(*options, key="recover", generation=lease["generation"]):
            return [str(cli), "--origin", origin, "--project", PROJECT.rsplit("/", 1)[-1],
                    "workflow", "integration", "merge", task, "--attempt", "1", "--grant", integrator,
                    "--operation-key", key, "--pr", "7", "--authorization-event", auth["event_id"],
                    "--lease-generation", str(generation), "--repo", str(repo), *options]

        def run(*options, error=None, **keywords):
            result = subprocess.run(command(*options, **keywords), env=env, cwd=repo,
                                    text=True, capture_output=True, timeout=25)
            if error is not None:
                assert result.returncode != 0 and error in result.stderr, result
                return None
            assert result.returncode == 0, result
            return json.loads(result.stdout)

        def put_count():
            return (fixture / "calls").read_text().count("PUT /pulls/7/merge\n")

        def write_mode(mode):
            (fixture / "mode").write_text(mode)

        if scenario == "kill-after-put":
            write_mode("ruleset-only")
            write(fixture, "rules", [{"type": "pull_request"}])
            run("--check", error="GitHub CLI GET failed")
            write_mode("open")
            run("--check", error="active GitHub rulesets")
            write(fixture, "rules", [])
            write(fixture, "protection", {**protection, "required_status_checks": {"strict": True, "contexts": []}})
            run("--check", error="requires readable strict branch checks")
            reviews = {**protection["required_pull_request_reviews"],
                       "bypass_pull_request_allowances": {"apps": [{"id": 7}]}}
            write(fixture, "protection", {**protection, "required_pull_request_reviews": reviews})
            run("--check", error="review without bypass")
            write(fixture, "protection", protection)
            write(fixture, "pr", {**pull, "head": {**pull["head"], "sha": "1" * 40}})
            run("--check", error="reviewed base and head")
            write(fixture, "pr", pull)
            run("--check", generation=lease["generation"] + 1, error="exact scoped integrator lease")

        observe_start = time.perf_counter()
        preflight = run("--check")
        check_ms = (time.perf_counter() - observe_start) * 1000
        assert preflight["head"] == artifact["head"] and preflight["reviewed_tree"] == objects["merge_tree"]
        assert not (fixture / "state/tixology/github-merge").exists()
        pin = ("--protection-sha256", preflight["protection_sha256"])

        if qualify:
            trust = qualify(send,task,revision,artifact,objects,repo)
            run(*pin,error="CI")
            assert put_count()==0
            approved = trust.read_bytes()
            changed = json.loads(approved)
            for run_trust in changed["runs"].values():
                run_trust["independent_reviewer"] = False
            trust.write_text(json.dumps(changed))
            run(*pin,"--ci-trust",str(trust),error="CI")
            assert put_count()==0
            trust.write_bytes(approved)
            run("--check","--ci-trust",str(trust))
            receipt = run(*pin,"--ci-trust",str(trust))
            assert put_count()==1 and receipt["proof"]["merge_commit"]==objects["merge_commit"]
            print("Exact-head command and review verified. One simulated PUT.")
            return

        if scenario == "ci-after-preflight":
            # A newly required check must fence the previously authorized PUT.
            ci = PROJECT + "/tasks/" + task + "/ci/requests"
            execution = dict(approval="f"*64,image="sha256:"+"e"*64,error_tail_limit=10,
                             devcontainer=dict(repository="example/ci",commit="c"*40,
                                               version="1",platform="linux/arm64"))
            plan = send("POST",PROJECT+"/ci/plans",dict(
                repository=TARGET["owner"]+"/"+TARGET["repository"],head=artifact["head"],
                tree=objects["reviewed_head_tree"],execution=execution,execution_sha256="d"*64,
                policy_sha256="e"*64,checks=[dict(check_id="build",kind="command",
                                                  version="1",argv=["cargo","check"])]))
            request = send("POST",ci,dict(revision=revision,plan_sha256=plan["plan_sha256"],
                                           check_ids=["build"]))
            policy = send("GET",ci+"/merge-policy",actor=8)
            assert policy == dict(profile_required=True,request=request)
            for options in (("--check",),pin):
                run(*options,error="CI")
                assert put_count()==0
                assert not list((fixture / "state/tixology/github-merge").glob("*.json"))
            print("CI required after preflight: no journal or merge PUT")
            return

        if scenario == "kill-after-put":
            write(fixture, "protection", {**protection, "extra_policy": "changed"})
            run(*pin, error="protection changed since the reviewed preflight")
            write(fixture, "protection", protection)
        assert put_count() == 0
        write_mode(scenario)
        start = time.perf_counter()
        if scenario == "kill-after-put":
            first = subprocess.Popen(command(*pin), env=env, cwd=repo,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                for _ in range(500):
                    if (fixture / "effect").exists() or first.poll() is not None:
                        break
                    time.sleep(0.01)
                assert (fixture / "effect").exists(), first.communicate(timeout=2)
                with subprocess.Popen(command(*pin, key="rival"), env=env, cwd=repo,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as rival:
                    try:
                        first.kill()
                        _, error = rival.communicate(timeout=5)
                        assert rival.returncode != 0 and "conflicts with the existing PR journal" in error, error
                    finally:
                        if rival.poll() is None:
                            rival.kill()
                assert first.wait(timeout=5) == -signal.SIGKILL, first.communicate()
            finally:
                if first.poll() is None:
                    first.kill()
                first.communicate(timeout=5)
            first_ms = (time.perf_counter() - start) * 1000
            start = time.perf_counter()
            receipt = run(*pin)
            recovery_ms = (time.perf_counter() - start) * 1000
            assert put_count() == 1
        elif scenario == "conflict":
            run(*pin, error="GitHub rejected conditional merge (409)")
            run(*pin, error="GitHub rejected conditional merge (409)")
            run(*pin, key="fresh", error="conflicts with the existing PR journal")
            reference = json.loads((fixture / "ref.json").read_text())
            write(fixture, "ref", {**reference, "object": {**reference["object"], "sha": "3" * 40}})
            run(*pin, "--retry-rejected", "recover", key="fresh", error="target base changed")
            assert put_count() == 1
            write(fixture, "ref", reference)
            write_mode("acknowledge")
            receipt = run(*pin, "--retry-rejected", "recover", key="fresh")
            assert put_count() == 2
        else:
            error = {
                "wrong-tree": "conflicting base, parent list or reviewed tree",
                "base-race": "conflicting base, parent list or reviewed tree",
                "wrong-ack": "conflicts with the intent or acknowledgment",
                "unavailable": "no verified merged effect",
            }[scenario]
            run(*pin, error=error)
            run(*pin, error=error)
            run(*pin, "--retry-rejected", "recover", key="fresh", error="conflicts with the existing PR journal")
            send("GET", route + f"/integration-receipts/integrator/{integrator}/recover", actor=8, expect=404)
            assert put_count() == 1
            print(f"{scenario}: held twice, one PUT, no Tix receipt")
            return

        assert receipt["proof"]["merge_commit"] == objects["merge_commit"]
        assert receipt["proof"]["merge_tree"] == objects["merge_tree"]
        calls = (fixture / "calls").read_text()
        key = "fresh" if scenario == "conflict" else "recover"
        assert send("GET", route + f"/integration-receipts/integrator/{integrator}/{key}", actor=8) == receipt
        assert run(*pin, key=key) == receipt and (fixture / "calls").read_text() == calls
        if scenario == "kill-after-put":
            print(f"{scenario}: one PUT, preflight {check_ms:.0f} ms, lost reply and rival {first_ms:.0f} ms, "
                  f"recovery {recovery_ms:.0f} ms")
        else:
            print("conflict: explicit reviewed retry only after definitive rejection and exact open readback")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "worker"))
    parser.add_argument("signer", type=Path)
    parser.add_argument("host_config", nargs="?", type=Path)
    parser.add_argument("--cli", required=True, type=Path)
    parser.add_argument("--scenario", action="append",
                        choices=("kill-after-put", "conflict", "unavailable", "wrong-tree", "base-race", "wrong-ack", "ci-after-preflight"))
    args = parser.parse_args()
    config = args.host_config.resolve() if args.host_config else None
    host = (partial(native, executable=config, workflow_role_preview=True) if args.host == "native"
            else partial(suite_worker(), config=config, workflow_role_preview=True))
    for scenario in args.scenario or ("kill-after-put", "conflict", "unavailable", "wrong-tree", "base-race", "wrong-ack", "ci-after-preflight"):
        run_case(host, args.signer.resolve(), args.cli.resolve(), scenario)
