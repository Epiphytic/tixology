"""Exercise finding replay with real scoped Tix signers and disposable hosts."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic

from run import native, worker
from test_retrospective_findings import batch
import retrospective_findings as filing
import retrospective_history as history


def exercise(root, origin):
    env = dict(
        HOME=str(root),
        PATH=os.environ["PATH"],
        XDG_CONFIG_HOME=str(root / "config"),
        XDG_STATE_HOME=str(root / "state"),
        TIXOLOGY_ORIGIN=origin,
        TIXOLOGY_PROJECT="pilot",
    )

    def command(*args, actor=1, body=None):
        return subprocess.run(
            ["tix", *args],
            cwd=root,
            env=dict(env, TIXOLOGY_SECRET_KEY=f"{actor:064x}"),
            input=json.dumps(body) if body else "",
            text=True,
            timeout=60,
            capture_output=True,
            check=True,
        ).stdout

    def post(route, body):
        return command("request", "POST", route, "--json", "-", body=body)

    command("bootstrap")
    for actor, actions in [(2, ["read", "write"]), (3, ["read"])]:
        post(
            "/grants",
            dict(
                id=f"reader-{actor}",
                parent_id="root-task",
                recipient=command("pubkey", actor=actor).strip(),
                branch="/task/pilot/",
                actions=actions,
            ),
        )
    for key in ("pilot", "one", "two"):
        path = "/task/pilot/" + (key + "/" if key != "pilot" else "")
        post(
            "/nodes",
            dict(id=key, title=key, path=path, document=dict(issue_type="task")),
        )
        if key != "pilot":
            command("comment", key, "tix status incomplete help")

    def reader(actor):
        return lambda *args: history.cli(
            *args, env=dict(env, TIXOLOGY_SECRET_KEY=f"{actor:064x}")
        )

    scope = dict(
        origin=origin, project="pilot", public_key=command("pubkey", actor=2).strip()
    )

    def load(key):
        return filing.snapshot(scope, reader(2), key)

    data = batch(load("one"), load("two"))
    assert len(data["report"]["findings"]) == 1
    start = monotonic()

    def send(read):
        return filing.process(data, "pilot", read, load, apply=True)[0]

    try:
        send(reader(3))
    except (history.Gap, ValueError):
        pass
    else:
        raise AssertionError("reader wrote a finding")

    def race(_):
        try:
            return send(reader(2))
        except history.Gap:
            return send(reader(2))

    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(race, range(2)))
    # Discard both responses as if the transport failed after commit.
    assert send(reader(2))["action"] == "recorded"
    items = reader(2)("list", "--include-completed", "--json")["items"]
    assert len([row for row in items if row["id"].startswith("finding-")]) == 1
    target = next(row["id"] for row in items if row["id"].startswith("finding-"))
    for key in ("one", "two"):
        command("comment", key, "tix status missing documentation")
    data = batch(load("one"), load("two"))
    assert send(reader(2))["action"] == "attach"
    assert send(reader(2))["action"] == "recorded"
    comments = reader(2)("comments", target)["updates"]
    assert len([c for c in comments if c["comment"].startswith(filing.MARK)]) == 1
    assert not any(e.get("signals") for e in load(target)["events"])
    data["report"]["findings"][0]["evidence"][0]["task"] = "outside"
    try:
        send(reader(2))
    except ValueError:
        pass
    else:
        raise AssertionError("accepted foreign link")
    print(
        f"2 racers, denied writer, replay, attachment, scope denial and rescan in {monotonic()-start:.3f}s",
        flush=True,
    )


if __name__ == "__main__":
    for host in (native, worker):
        with TemporaryDirectory() as tmp, host(Path(tmp)) as origin:
            exercise(Path(tmp), origin)
