"""Check signed dashboard observation visibility on disposable Tix hosts."""

from functools import partial
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, time

from managed_stream import ONTOLOGY, OPERATOR, PROJECT, native, signed, suite_worker
from signing import build_signer


def exercise(host, signer):
    with TemporaryDirectory() as state, host(Path(state)) as origin:
        api = partial(signed, origin, signer)
        api("POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, expect=201)
        for node, branch in (
            ("builds", "/task/builds/"),
            ("observations", "/task/observations/"),
            ("obs-reader", "/task/observations/obs-reader/"),
            ("obs-supervisor", "/task/observations/obs-supervisor/"),
        ):
            api("POST", PROJECT + "/nodes", dict(id=node, title=node, path=branch), expect=201)

        def grant(name, branch):
            api("POST", PROJECT + "/grants", {
                "id": name, "parent_id": "root-task", "recipient": ONTOLOGY,
                "branch": branch, "actions": ["read"], "delegable": False,
            }, expect=201)

        grant("display", "/task/builds/")
        base = PROJECT + "/tasks/obs-reader"
        snapshot = dict(version=1, ticket="builds", observedAtMs=int(time() * 1000),
                        nodes=[dict(id="builds", kind="ticket")], edges=[])
        row = api("POST", base + "/comment", {"comment": json.dumps(snapshot)})
        route = base + "/turns?after=0"
        api("GET", route, actor=4, expect=404)
        grant("reader", "/task/observations/obs-reader/")
        start = monotonic()
        for _ in range(10):
            page = api("GET", route, actor=4)
            [entry] = page["updates"]
            assert all(entry[key] == row[key] for key in
                       ("task_id", "owner", "kind", "comment", "sequence", "recorded_at"))
            assert row["owner"] == OPERATOR and page["cursor"] == row["sequence"]
            assert page["next_cursor"] is None
        print(host.__name__, "10 signed reads", round(1000 * (monotonic() - start), 1), "ms")
        api("POST", base + "/comment", dict(comment="denied"), actor=4, expect=403)
        api("GET", route.replace("reader", "supervisor"), actor=4, expect=404)
        api("POST", PROJECT + "/grants/reader/revoke")
        api("GET", route, actor=4, expect=404)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled.")
    for engine in (native, suite_worker()):
        exercise(engine, build_signer())
