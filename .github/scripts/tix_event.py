"""Admit authenticated GitHub PR deliveries against one preapproved Tix plan."""
import argparse
from hashlib import sha256
import fcntl
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tix_shadow import Refused, check_pull, current, github_client, private, require

LIMIT = 25 * 1024 * 1024


def unique(items):
    value = dict(items)
    require(len(items) == len(value))
    return value


def digest(document):
    data = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return sha256(data.encode()).hexdigest()


def requester(command, pin, env, cwd):
    def execute(*args):
        result = subprocess.run([*command, "--project", pin["project"], "ci", *args],
                                env=env, cwd=cwd, timeout=60, capture_output=True)
        require(result.returncode == 0)
        return json.loads(result.stdout, object_pairs_hook=unique)
    return execute


class AwaitingPlan(Refused):
    pass


class Superseded(Refused):
    pass


class Unconfirmed(Refused):
    pass


def live(target, github):
    tip = github("git/ref/heads/main")["object"]
    require(tip["type"] == "commit" and tip["sha"] == target["base"])
    require(current(target, github)["base"]["ref"] == "main")


def admit(pin, plan, secret, signature, raw, github, tix, now=time.time):
    require(len(secret) >= 32 and 0 < len(raw) <= LIMIT)
    expected = "sha256=" + hmac.digest(secret, raw, "sha256").hex()
    require(hmac.compare_digest(expected, signature))
    event = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    require(event["action"] in ("opened", "synchronize", "reopened"))
    require(set(pin) == {"project", "ticket", "revision", "plan_sha256", "repository_id",
                         "pr", "base", "expires_at"})
    for name in ("pr", "repository_id", "revision", "expires_at"):
        require(type(pin[name]) is int and pin[name] > 0)
    require(now() < pin["expires_at"])
    fields = {"repository", "head", "tree", "checks", "execution", "execution_sha256", "policy_sha256"}
    require(set(plan) == fields or (set(plan) == fields | {"optional_checks"} and plan["optional_checks"]))
    require(digest(plan) == pin["plan_sha256"] and plan["execution"]["approval"])
    require(re.fullmatch("[A-Za-z0-9_-]+/[A-Za-z0-9_][A-Za-z0-9_.-]*", plan["repository"]))
    for oid in (pin["base"], plan["head"], plan["tree"]):
        require(re.fullmatch("[a-f0-9]{40}", oid))
    checks = plan["checks"]
    require(1 <= len(checks) <= 32 and all(c["kind"] == "command" for c in checks))
    ids = [c["check_id"] for c in checks]
    require(len(set(ids)) == len(ids))
    for value in (pin["project"], pin["ticket"], *ids):
        require(re.fullmatch("[A-Za-z0-9_][A-Za-z0-9_./-]{0,127}", value))
    target = dict(pin, head=plan["head"], repository=plan["repository"])
    require(event["repository"]["id"] == pin["repository_id"] and
            event["repository"]["full_name"] == plan["repository"] and event["number"] == pin["pr"])
    if event["pull_request"]["head"]["sha"] != plan["head"]:
        raise AwaitingPlan()
    check_pull(target, event["pull_request"])
    require(event["pull_request"]["base"]["ref"] == "main")
    commit = github("git/commits/" + plan["head"])
    require(commit["sha"] == plan["head"] and commit["tree"]["sha"] == plan["tree"])
    live(target, github)
    # Bind retries to the authorized work even across delivery IDs or renewed approval.
    operation = "pr-v1-" + digest({k: v for k, v in pin.items() if k != "expires_at"})
    args = ["request", pin["ticket"], "--revision", str(pin["revision"]),
            "--plan-sha256", pin["plan_sha256"], "--operation-key", operation]
    for check in ids:
        args.extend(["--check", check])
    require(now() < pin["expires_at"])
    request = tix(*args)
    frozen = {k: pin[k] for k in ("project", "ticket", "revision", "plan_sha256")}
    frozen.update({k: plan[k] for k in ("repository", "tree", "head", "checks", "policy_sha256")})
    frozen.update(state="ready_for_ci", version=1)
    frozen["request_id"] = digest(frozen)
    require(request == frozen)
    try:
        confirm(pin, frozen, target, github, tix)
    except Superseded:
        raise
    except (Refused, ValueError, KeyError, TypeError, OSError, http.client.HTTPException,
            RecursionError, subprocess.SubprocessError):
        raise Unconfirmed(f"Inspect request {frozen['request_id']} and cancel any stale runs.") from None
    return frozen["request_id"]


def confirm(pin, frozen, target, github, tix):
    observed = tix("inspect", pin["ticket"], frozen["request_id"])
    if observed["dispatch"]["state"] == "superseded":
        raise Superseded()
    require(observed["request"] == frozen and
            observed["dispatch"]["state"] in ("waiting_for_listener", "blocked", "passed"))
    live(target, github)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("state", type=Path, help="private directory for one shadow ticket and PR")
    parser.add_argument("--tix", type=Path, required=True)
    parser.add_argument("--profile", required=True, help="scoped writer for the dedicated shadow ticket")
    parser.add_argument("--origin", required=True)
    parser.add_argument("--submit", required=True, action="store_true",
                        help="enqueue a profiled request, affecting this ticket's completion gate")
    args = parser.parse_args()
    require(args.tix.is_absolute() and re.fullmatch(r"https://[A-Za-z0-9.-]+(:[0-9]+)?", args.origin))
    state = args.state.absolute()
    private(state, directory=True)
    signature = sys.stdin.buffer.readline(73)
    require(re.fullmatch(rb"sha256=[0-9a-f]{64}\n", signature))
    raw = sys.stdin.buffer.read(LIMIT + 1)
    require(len(raw) <= LIMIT)

    def read(name):
        path = state / name
        private(path)
        return path.read_bytes()

    # One stable directory per ticket, even when the plan or base changes.
    fd = os.open(state, os.O_DIRECTORY | os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        pin = json.loads(read("admission.json"), object_pairs_hook=unique)
        plan = json.loads(read("plan.json"), object_pairs_hook=unique)
        token = read("github.token").decode("ascii").strip()
        require(token and token.isprintable())
        github = github_client(plan["repository"], token)
        command = [args.tix, "--origin", args.origin, "--profile", args.profile]
        env = {k: os.environ[k] for k in ("HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME") if k in os.environ}
        env["PATH"] = os.defpath
        key = admit(pin, plan, read("hook.key"), signature[:-1].decode(), raw,
                    lambda path: github(path), requester(command, pin, env, state))
        print(json.dumps({"request_id": key}))
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        main()
    except Unconfirmed as error:
        sys.exit(str(error))
    except AwaitingPlan:
        sys.exit("Different head. Check the live PR and obtain approval for its current plan.")
    except Superseded:
        sys.exit("Superseded request. Check ticket revision and plan before resubmitting.")
    except (Refused, ValueError, KeyError, TypeError, OSError, http.client.HTTPException,
            RecursionError, subprocess.SubprocessError):
        sys.exit("Admission failed. Check delivery, approval and current dispatch before retrying.")
