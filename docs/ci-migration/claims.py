"""Freeze claimed attempts for one isolated Tix shadow request."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from observations import reconcile, require, unique


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode()


def collect(get, project, ticket, request_id, page_size=50):
    for name in (project, ticket):
        require(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", name))
    require(re.fullmatch("[0-9a-f]{64}", request_id))
    route = f"/tasks/{ticket}/ci/requests/{request_id}"
    request = dict(get(route))
    require(request.pop("request_id") == request_id == sha256(encode(request)).hexdigest())
    require(request["project"] == project and request["ticket"] == ticket)
    plan = get(route+"/plan")
    require(sha256(encode(plan)).hexdigest() == request["plan_sha256"])
    require(all(request[k] == plan[k] for k in ("repository","head","tree","policy_sha256")))
    selection = request["checks"]
    require(1 <= len(selection) <= 32 and all(check in plan["checks"] for check in selection))
    profile = plan["execution"]
    common = {k: request[k] for k in ("repository","head","tree","plan_sha256","ticket","revision")}
    common.update(run=request_id, image=profile["image"], platform=profile["devcontainer"]["platform"])

    dispatch = get(route+"/dispatch")
    latest = dispatch["checks"]
    require(len(latest) == len(selection))
    operations = {}
    for ordinal, check in enumerate(latest):
        name = check["check_id"]
        require(name == selection[ordinal]["check_id"] and name not in operations)
        require(check["operation_id"] == f"{request_id}.{ordinal}")
        operations[name] = check["operation_id"]

    cursor = 0
    pins = []
    progress = {}
    while True:
        suffix = f"&after={cursor}" if cursor else ""
        page = get(f"{route}/attempts?limit={page_size}{suffix}")
        rows = page["attempts"]
        require(len(rows) <= page_size)
        for row in rows:
            require(type(row["listener_claimed"]) is int and row["listener_claimed"] == 1)
            name, number = row["check_id"], row["attempt"]
            previous, _ = progress.get(name, (0, None))
            require(type(number) is int and previous+1 == number <= 3)
            # Rust formats the operation as a JSON string, including quotes.
            job = sha256(f"ci-run:{json.dumps(operations[name])}:{number}".encode()).hexdigest()
            require(job == row["run_id"])
            progress[name] = (number, job)
            pins.append(encode(dict(common, attempt=number, job=job)))
        after = page["next_cursor"]
        if after is None:
            break
        require(rows and type(after) is int and after > cursor)
        cursor = after
    for check in latest:
        require(progress.get(check["check_id"], (None, None)) == (check["attempt"], check["run_id"]))

    def identities(status):
        require(all(c["state"] not in ("leased", "running") for c in status["checks"]))
        # Expiry and listener freshness can change without another claim.
        return encode([[c[k] for k in ("check_id", "operation_id", "attempt", "run_id")]
                       for c in status["checks"]])

    require(identities(dispatch) == identities(get(route+"/dispatch")))
    # Reuse the consumer's validation before publishing any bytes.
    reconcile(pins, [], [])
    return pins


def publish(path, pins):
    data = b"\n".join(pins)+b"\n"
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        staged = Path(tmp)/"inventory"
        with staged.open("xb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(data)
        os.link(staged, path)
    return sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project")
    parser.add_argument("ticket")
    parser.add_argument("request")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    def get(route):
        proc = subprocess.run(["tix", "--project", args.project, "request", "GET", route],
                              check=True, capture_output=True, timeout=120)
        return json.loads(proc.stdout, object_pairs_hook=unique)

    pins = collect(get, args.project, args.ticket, args.request)
    print(publish(args.output, pins))


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, RecursionError):
        sys.exit("Cannot freeze claims. Check the Tix profile, request, stable dispatch and unused output path.")
