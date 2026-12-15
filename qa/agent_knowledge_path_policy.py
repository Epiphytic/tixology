"""Exercise signed runtime path policy on SQLite and local workerd."""

import argparse
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic

from agent_knowledge_brief import REQUEST
from run import ROOT, native, suite_worker
from signing import OPERATOR, build_signer
from slot2_exact_claim import BUILDER, signed


PROJECT = "/projects/ak07-policy"
TASK = "/tasks/sample"
RULE = "/rules/path-restriction"
ROUTE = TASK + "/policy/check"


def exercise(origin, signer):
    def send(method, route, body=None, *, actor=1, expect=200):
        return signed(origin, signer, method, PROJECT + route, body, actor=actor, expect=expect)

    send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
    for id_, parent, branch, actions in (
        ("ak07-task", "root-task", "/task/sample/", ["claim", "read", "write"]),
        ("ak07-rule", "root-spec", "/spec/rules/", ["read"]),
    ):
        send("POST", "/grants", {"id": id_, "parent_id": parent, "recipient": BUILDER,
                                "branch": branch, "actions": actions}, expect=201)
    send("POST", "/nodes", {"id": "sample", "title": "Sample", "path": "/task/sample/",
                            "document": {"affected": {"files": ["src/known.rs"]}}}, expect=201)
    lease = send("POST", TASK + "/claim", REQUEST, actor=2)
    restriction = {"kind": "permission", "action": "read", "path": "/task/sample/", "effect": "forbid"}
    rule = {"selector": {"path_pattern": "private/**/*.rs"}, "requirements": [restriction]}
    send("POST", RULE + "/promote", rule | {"expected_revision": 0}, expect=201)
    send("POST", "/rules/test-path/promote", {"expected_revision": 0,
         "selector": {"file": "src/extra.rs"}, "requirements": [{"kind": "test", "test": "fixture"}]}, expect=201)

    fence = {"generation": lease["generation"], "revision": lease["revision"]}

    def check(paths=(), *, unknown=False, access="edit", update=None, actor=2, expect=200):
        return send("POST", ROUTE, fence | {"access": access, "paths": list(paths),
                                           "unknown": unknown} | (update or {}), actor=actor, expect=expect)

    started = monotonic()
    times = []
    for _ in range(20):
        start = monotonic()
        result = check(["src/known.rs"])
        times.append(monotonic() - start)
        assert result["format"] == "path-policy-v1" and result["ready"]
        assert not result["rules"] and not result["unresolved_paths"]
    assert not send("GET", TASK + "/policy", actor=2)["rules"]
    assert check(["src/extra.rs"])["requirements"][0]["test"] == "fixture"
    assert not check(["src/extra.rs"], access="read")["rules"]
    assert check(unknown=True, access="test")["unresolved_paths"]
    found = check(["private/a.rs", "private/nested/b.rs"], access="read")
    assert found["requirements"] == [restriction | {"sources": [{"id": "path-restriction", "revision": 1}]}]
    assert check(unknown=True, access="read")["unresolved_paths"]
    assert check(unknown=True)["unresolved_paths"]
    assert not check(["private/a.txt"], access="read")["rules"]
    assert check(actor=1, expect=404) == {"error": "node not found"}
    check(update={"generation": "0" * 64}, expect=404)
    check(update={"revision": fence["revision"] + 1}, expect=409)
    check(["../escape"], expect=400)
    start = monotonic()
    boundary = check(f"src/f{index:03}.rs" for index in range(256))
    boundary_time = monotonic() - start
    assert boundary["ready"] and len(boundary["paths"]) == 256
    check((f"src/f{index}.rs" for index in range(257)), expect=400)
    check(["src/same.rs"] * 257, expect=400)

    updated = rule | {"expected_revision": 1, "selector": {"file": "elsewhere.rs"}}
    send("POST", RULE + "/promote", updated, expect=201)
    assert not check(["private/a.rs"], access="read")["rules"]
    assert check(["elsewhere.rs"], access="read")["rules"][0]["revision"] == 2
    send("POST", RULE + "/revoke", {"expected_revision": 2}, expect=201)
    assert not check(["elsewhere.rs"], access="read")["rules"]
    assert not check(unknown=True, access="read")["unresolved_paths"]
    assert not check(unknown=True, access="test")["unresolved_paths"]

    send("POST", RULE + "/promote", rule | {"expected_revision": 3}, expect=201)
    send("POST", "/grants/ak07-rule/revoke")
    check(["private/a.rs"], access="read", expect=403)
    check(unknown=True, access="read", expect=403)
    assert not check(["src/known.rs"], access="read")["rules"]
    send("POST", "/grants/ak07-task/revoke")
    check(["src/known.rs"], expect=404)
    print(f"path policy fixture {monotonic() - started:.3f}s; 20 ordinary reads, "
          f"mean {sum(times) / len(times) * 1000:.2f}ms; 256 paths {boundary_time * 1000:.2f}ms")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=("native", "workerd"), required=True)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--signer", type=Path)
    args = parser.parse_args()
    signer = args.signer or build_signer()
    with TemporaryDirectory(prefix="ak07-state-", dir=ROOT) as directory:
        state = Path(directory)
        runner = native(state, executable=args.native) if args.host == "native" else suite_worker()(state, config=args.worker_config)
        with runner as origin:
            exercise(origin, signer)


if __name__ == "__main__":
    main()
