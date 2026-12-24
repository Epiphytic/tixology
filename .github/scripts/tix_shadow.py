"""Report one authenticated command attempt from a trusted operator host."""
import argparse
from hashlib import sha256
import http.client
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode


class Refused(Exception):
    pass


def require(ok):
    if not ok:
        raise Refused("inconsistent shadow evidence")


def private(path, directory=False):
    info = path.lstat()
    require(info.st_uid == os.getuid() and not info.st_mode & 0o077)
    require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))


def current(pin, github):
    pr = github(f"pulls/{pin['pr']}")
    check_pull(pin, pr)
    return pr


def check_pull(pin, pr):
    require(pr["state"] == "open" and pr["number"] == pin["pr"])
    for ref in ("head", "base"):
        require(pr[ref]["repo"] and pr[ref]["repo"]["id"] == pin["repository_id"])
        require(pr[ref]["repo"]["full_name"] == pin["repository"] and pr[ref]["sha"] == pin[ref])


def validate_pin(pin):
    require(set(pin) == {"repository", "repository_id", "app", "pr", "base", "head", "tree",
                         "project", "ticket", "revision", "request_id", "run_id", "check_id"})
    require(re.fullmatch(r"[A-Za-z0-9_-]+/[A-Za-z0-9_][A-Za-z0-9_.-]*", pin["repository"]))
    for key in ("base", "head", "tree"):
        require(re.fullmatch("[a-f0-9]{40}", pin[key]))
    for key in ("app", "pr", "revision", "repository_id"):
        require(type(pin[key]) is int and pin[key] > 0)
    for key in ("ticket", "project", "request_id", "run_id", "check_id"):
        require(re.fullmatch("[A-Za-z0-9_][A-Za-z0-9_./-]{0,127}", pin[key]))


def publish(pin, verify, github, state):
    private(state, directory=True)
    validate_pin(pin)
    current(pin, github)
    head = pin["head"]
    commit = github(f"git/commits/{head}")
    require(commit["sha"] == head and commit["tree"]["sha"] == pin["tree"])
    identity = sha256(json.dumps(pin, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    name = "Tix shadow " + identity[:24]
    query = urlencode(dict(check_name=name, filter="all", per_page=100))
    listing = github(f"commits/{head}/check-runs?{query}")
    rows = listing["check_runs"]
    require(len(rows) == listing["total_count"] and len(rows) <= 1)
    outcome = verify()
    require(outcome in ("passed", "failed"))
    body = dict(name=name, external_id=identity, head_sha=head, status="completed",
                conclusion="neutral", output=dict(title="Shadow command " + outcome,
                summary="Informational Tix command receipt for this commit."))
    current(pin, github)
    if rows:
        result = rows[0]
    else:
        # Reserve before POST. On lost replies reconcile by GET only.
        try:
            with (state / identity).open("xb") as marker:
                os.fsync(marker.fileno())
        except FileExistsError:
            raise Refused("unresolved previous delivery") from None
        directory = os.open(state, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        result = github("check-runs", body)
    require(result["app"]["id"] == pin["app"] and all(result[k] == v for k, v in body.items() if k != "output")
            and all(result["output"][k] == v for k, v in body["output"].items()))
    require(type(result["id"]) is int and result["id"] > 0)
    return result["id"]


def verify_attempt(pin, command, trust, env):
    private(trust)
    data = trust.read_bytes()
    require(len(data) < 65536)
    record = json.loads(data)
    require(record["admitted_at_ms"] <= time.time_ns() // 1_000_000)
    ids = [pin[key] for key in ("ticket", "request_id", "run_id")]
    prefix = [*command, "--project", pin["project"], "ci"]

    def invoke(*args, discard=False):
        proc = subprocess.run([*prefix, *args], cwd=trust.parent, env=env, timeout=120,
                              stdout=subprocess.DEVNULL if discard else subprocess.PIPE,
                              stderr=subprocess.PIPE)
        require(proc.returncode == 0)
        if discard:
            require(b"archive is incomplete" not in proc.stderr)
        else:
            return json.loads(proc.stdout)

    with tempfile.TemporaryDirectory(dir=trust.parent) as tmp:
        copy = Path(tmp) / "assignment.json"
        copy.write_bytes(data)
        result = invoke("verify", *ids, "--trust", str(copy))
    require(result["verification"] == "signature_and_assignment")
    run = result["run"]
    for key in ("project", "ticket", "revision", "repository", "head", "tree", "request_id", "run_id"):
        require(run[key] == pin[key])
    require(run["check"]["kind"] == "command" and run["check"]["check_id"] == pin["check_id"])
    outcome = run["result_code"]
    require(outcome in ("passed", "failed") and run["archive"]["complete"] is True)
    if run["signal"] is None:
        require(type(run["exit_code"]) is int and (run["exit_code"] == 0) == (outcome == "passed"))
    else:
        require(outcome == "failed" and run["exit_code"] is None and
                isinstance(run["signal"], str) and run["signal"])
    server = invoke("inspect", *ids)
    require(server["run"] == run and server["verified_outcome"] == outcome
            and server["archive_key_version"] > 0)
    invoke("logs", *ids, "--raw", discard=True)
    dispatch = invoke("inspect", *ids[:2])["dispatch"]
    require(dispatch["state"] in ("passed", "blocked", "waiting_for_listener"))
    selected = [row for row in dispatch["checks"] if row["check_id"] == pin["check_id"]]
    require(len(selected) == 1 and selected[0]["state"] == outcome and
            selected[0]["run_id"] == pin["run_id"] and selected[0]["attempt"] == run["attempt"]
            and not selected[0].get("retry_authorized"))
    require(json.loads(trust.read_bytes()) == record)
    return outcome


def github_client(repository, token):
    def github(path, body=None):
        client = http.client.HTTPSConnection("api.github.com", timeout=20)
        try:
            client.request("GET" if body is None else "POST",
                           f"/repos/{repository}/{path}",
                           None if body is None else json.dumps(body),
                           {"Authorization": "Bearer " + token, "User-Agent": "tix-shadow",
                            "Accept": "application/vnd.github+json", "Content-Type": "application/json"})
            response = client.getresponse()
            require(response.status == (200 if body is None else 201))
            return json.loads(response.read(4 * 1024 * 1024))
        finally:
            client.close()

    return github


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("state", type=Path, help="private operator directory with pin.json and trust.json")
    parser.add_argument("--tix", type=Path, required=True, help="absolute trusted Tix binary path")
    parser.add_argument("--origin", required=True)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--publish", type=Path, metavar="TOKEN_FILE",
                        help="post a neutral shadow check using this GitHub App installation token")
    args = parser.parse_args()
    state = args.state.absolute()
    private(state, directory=True)
    private(state / "pin.json")
    pin = json.loads((state / "pin.json").read_bytes())
    validate_pin(pin)
    require(args.tix.is_absolute() and args.origin.startswith("https://"))
    command = [args.tix, "--origin", args.origin, "--profile", args.profile]
    env = {k: os.environ[k] for k in ("HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME") if k in os.environ}
    env["PATH"] = os.defpath

    def verify():
        return verify_attempt(pin, command, state / "trust.json", env)

    if not args.publish:
        print("Verified locally:", verify())
        return
    private(args.publish)
    token = args.publish.read_text().strip()
    require(token and token.isascii() and token.isprintable())

    github = github_client(pin["repository"], token)
    print("Verified GitHub check", publish(pin, verify, github, state))


if __name__ == "__main__":
    try:
        main()
    except (Refused, ValueError, KeyError, TypeError, OSError, http.client.HTTPException,
            subprocess.SubprocessError):
        sys.exit("Shadow verification or delivery failed. Reconcile any reserved check before retrying.")
