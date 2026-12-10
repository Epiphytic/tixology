#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = ["rdflib==7.4.0"]
# ///
"""Qualify the repository history publisher on a disposable signed local host."""

import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic

from rdflib import Graph
from rdflib.compare import isomorphic

from rdf_stage import COMMIT_ROUTE, HISTORY, PART_ROUTE, hosted
from run import ROOT, native, worker


PROJECT = "repository-history-capacity-qa"
HIDDEN = f"urn:tixology:node:{PROJECT}:history-capacity-hidden"


def qualify(args, state, proxy, origin, restart):
    state.mkdir()
    repo = state / "repo"
    graph_dir = repo / "docs/ontology"
    graph_dir.mkdir(parents=True)
    env = {key: value for key, value in os.environ.items() if not key.startswith("TIXOLOGY_")}
    env.update(XDG_CONFIG_HOME=str(state / "config"), XDG_STATE_HOME=str(state / "state"))
    operator = {**env, "TIXOLOGY_SECRET_KEY": f"{1:064x}"}
    reader = {**env, "TIXOLOGY_SECRET_KEY": f"{2:064x}"}
    verifier = {**env, "TIXOLOGY_SECRET_KEY": f"{3:064x}"}
    cli = [args.cli, "--origin", origin, "--project", PROJECT]
    publisher = [sys.executable, args.publisher, "--origin", origin, "--project", PROJECT, "--tix", args.cli]

    def invoke(command, identity=operator, data=None, check=True):
        return subprocess.run(command, cwd=state, env=identity, input=data, capture_output=True,
                              check=check, timeout=240)

    def git(*command):
        return invoke(["git", "-C", repo, *command], identity=env).stdout.decode().strip()

    def post(route, body):
        return invoke([*cli, "request", "POST", route, "--json", "-"], data=json.dumps(body).encode())

    invoke([*cli, "bootstrap"])
    principal = invoke([*cli, "pubkey"], identity=reader).stdout.decode().strip()
    post("/grants", {"id": "history-capacity-reader", "parent_id": "root-history", "recipient": principal,
                     "branch": HISTORY, "actions": ["read"], "delegable": False})
    post("/nodes", {"id": "history-capacity-hidden", "path": "/task/history-capacity-hidden/",
                    "title": "Restricted history reference"})

    git("init", "-q", "-b", "main")
    git("remote", "add", "origin", ".")
    for name in ("vocabulary", "specification"):
        (graph_dir / f"{name}.ttl").write_text(f"<urn:qa:{name}> <urn:qa:fixture> <urn:qa:object> .\n")
    vocabulary = {"destination": "/spec/repository/", "source": "vocabulary"}
    checksum_route = "/imports/rdf-stage/checksum"
    if not args.expect_old:
        inline_vocabulary = "<urn:qa:z> a <urn:qa:o> .\n<urn:qa:a> a <urn:qa:o> .\n"
        (graph_dir / "vocabulary.ttl").write_text(inline_vocabulary)
        post("/imports", {**vocabulary, "format": "turtle", "content": inline_vocabulary})
        legacy_vocabulary = json.loads(post(checksum_route, vocabulary).stdout)
        assert legacy_vocabulary["version"] == 1
        manifest = json.loads(invoke([
            *cli, "import", "turtle", vocabulary["destination"], vocabulary["source"], "-", "--preflight",
        ], data=inline_vocabulary.encode()).stdout)["manifest"]
        assert len(legacy_vocabulary["parts"]) == 1
        packed_vocabulary_part = manifest[-64:]
        assert legacy_vocabulary["parts"] != [packed_vocabulary_part]

    def reviewed_main(raw):
        (graph_dir / "history.ttl").write_bytes(raw)
        git("add", "docs/ontology")
        git("-c", "user.name=History QA", "-c", "user.email=history-qa@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-qm", "Set reviewed history")
        revision = git("rev-parse", "HEAD")
        return revision, "history-" + revision[:12]

    def wire_count(raw):
        packed = json.loads(invoke([*cli, "import", "turtle", HISTORY, "count", "-", "--preflight"], data=raw).stdout)
        manifest = bytes.fromhex(packed["manifest"])
        return sum(int.from_bytes(manifest[offset + 4:offset + 8], "big")
                   for offset in range(16, len(manifest), 40))

    def export(source, identity=operator):
        return invoke([*publisher, "--read-history", source], identity=identity, check=False)

    def direct(source):
        selection = json.dumps({"mode": "import", "destination": HISTORY, "source": source}).encode()
        return invoke([*cli, "export", "turtle", "-"], data=selection, check=False)

    def assert_graph(received, raw):
        assert received.returncode == 0, received.stderr.decode()
        assert isomorphic(Graph().parse(data=received.stdout, format="turtle"),
                          Graph().parse(data=raw, format="turtle"))

    def interrupt(command, kind):
        proxy.hold_next(kind)
        with subprocess.Popen(command, cwd=state, env=operator, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, start_new_session=True) as child:
            try:
                assert proxy.interrupted.wait(150), "publisher did not reach the interrupted request"
                assert child.poll() is None
                os.killpg(child.pid, signal.SIGKILL)
                child.wait(timeout=15)
            finally:
                proxy.continue_response.set()
        restart()

    def transport_writes():
        return sum(record[2] < 300 and (PART_ROUTE.search(record[1]) or COMMIT_ROUTE.search(record[1])) is not None
                   for record in proxy.observations)

    def publish(command, identity=operator):
        start = len(proxy.observations)
        result = invoke(command, identity=identity, check=False)
        if not args.expect_old:
            payload_reads = [row for row in proxy.observations[start:]
                             if row[1].endswith(("/exports/turtle", "/checksum/part"))]
            assert not payload_reads, ("publisher fetched graph payload", payload_reads)
        return result

    visible_boundary = b"".join(
        f"<urn:qa:s:{i}> <urn:qa:p> <urn:qa:o:{i}> .\n".encode() for i in range(8191))
    boundary = visible_boundary + f"<urn:qa:direct-hidden> <urn:qa:p> <{HIDDEN}> .\n".encode()
    cases = ((args.previous.read_bytes(), 8191, None),
             (boundary, 8192, None),
             (boundary + f"<urn:qa:hidden> <urn:qa:p> <{HIDDEN}> .\n".encode(), 8193, "part"),
             (args.reviewed.read_bytes(), args.reviewed_statements, "commit"))
    legacy = []
    for raw, count, fault in cases:
        assert wire_count(raw) == count
        revision, source = reviewed_main(raw)
        command = [*publisher, "--repo", repo, "--revision", revision]
        start = monotonic()
        if fault and not args.expect_old:
            interrupt(command, fault)
            incomplete = export(source)
            assert incomplete.returncode != 0 and not incomplete.stdout
            assert not direct("history-v1-manifest-" + revision[:12]).stdout
        result = publish(command)
        if fault and args.expect_old:
            assert result.returncode and f"{count} > 8192".encode() in result.stderr, result.stderr.decode()
            assert not direct(source).stdout
        else:
            assert result.returncode == 0, result.stderr.decode()
            if not fault:
                assert_graph(direct(source), raw)
                legacy.append((source, raw))
            else:
                obsolete = direct(source)
                assert obsolete.returncode != 0 and b"graph not found" in obsolete.stderr and not obsolete.stdout
            if not args.expect_old:
                assert_graph(export(source), raw)
                if count == 8192:
                    filtered = export(source, reader)
                    assert_graph(filtered, visible_boundary)
                if count == 8193:
                    filtered = export(source, reader)
                    assert filtered.returncode != 0 and not filtered.stdout
                    assert b"history snapshot incomplete" in filtered.stderr
                before = transport_writes()
                replay = publish(command)
                assert replay.returncode == 0, replay.stderr.decode()
                assert b'"result": "verified"' in replay.stdout
                assert transport_writes() == before
                assert_graph(export(source), raw)
        print(json.dumps(dict(host=args.host, wire_statements=count, interrupted=fault if not args.expect_old else None,
                              result=result.returncode, elapsed_seconds=round(monotonic() - start, 2))), flush=True)

    for source, raw in legacy:
        assert_graph(direct(source), raw)
        if not args.expect_old:
            assert_graph(export(source), raw)

    if args.expect_old:
        return

    def link(family, module):
        return (f"<urn:qa:{family}> <http://www.w3.org/2002/07/owl#imports> "
                f"<https://github.com/Epiphytic/tixology/blob/main/docs/ontology/{family}/{module}.ttl> .\n"
                ).encode()

    for family in ("history", "specification"):
        (graph_dir / family).mkdir()
    (graph_dir / "history/a.ttl").write_bytes(link("history", "b"))
    (graph_dir / "history/b.ttl").write_bytes(cases[0][0] + b"\n" + link("history", "a"))
    (graph_dir / "specification/detail.ttl").write_bytes(b"<urn:qa:s> <urn:qa:p> <urn:qa:o> .\n")
    specification = link("specification", "detail")
    (graph_dir / "specification.ttl").write_bytes(specification)
    root = link("history", "a")
    revision, source = reviewed_main(root)
    expected = root + link("history", "b") + cases[0][0]
    # The link to a occurs in a second module. It must count as one triple.
    command = [*publisher, "--repo", repo, "--revision", revision]
    linked = publish(command)
    assert linked.returncode == 0, linked.stderr.decode()
    assert_graph(export(source), expected)
    selection = json.dumps({"mode": "import", "destination": "/spec/repository/",
                            "source": "specification"}).encode()
    assert_graph(invoke([*cli, "export", "turtle", "-"], data=selection),
                 specification + (graph_dir / "specification/detail.ttl").read_bytes())

    with (graph_dir / "history/b.ttl").open("ab") as shard:
        addition = b"\n<urn:qa:shard-only> <urn:qa:p> <urn:qa:o> .\n"
        shard.write(addition)
    new_revision, new_source = reviewed_main(root)
    (graph_dir / "history/b.ttl").unlink()
    linked = publish([*publisher, "--repo", repo, "--revision", new_revision])
    assert linked.returncode == 0, linked.stderr.decode()
    assert_graph(export(new_source), expected + addition)
    assert_graph(export(source), expected)
    for snapshot, raw in legacy:
        assert_graph(export(snapshot), raw)

    verifier_key = invoke([*cli, "pubkey"], identity=verifier).stdout.decode().strip()
    for root in ("task", "spec", "history"):
        post("/grants", {"id": f"history-verifier-{root}", "parent_id": f"root-{root}",
                         "recipient": verifier_key, "branch": f"/{root}/", "actions": ["read"],
                         "delegable": False})
    command = [*publisher, "--repo", repo, "--revision", new_revision]
    before = transport_writes()
    result = publish(command, verifier)
    assert result.returncode == 0, result.stderr.decode()
    assert [json.loads(line)["result"] for line in result.stdout.splitlines()] == ["verified"] * 3
    assert json.loads(post(checksum_route, vocabulary).stdout) == legacy_vocabulary
    assert transport_writes() == before

    spec = {"destination": "/spec/repository/", "source": "specification"}
    post("/imports", {**spec, "format": "turtle", "content": "<urn:qa:drift> a <urn:qa:o> .",
                      "policy": "trust_import"})
    repaired = publish(command)
    assert repaired.returncode == 0, repaired.stderr.decode()
    assert json.loads(repaired.stdout.splitlines()[-1])["result"] == "published"
    assert_graph(invoke([*cli, "export", "turtle", "-"], data=selection),
                 specification + (graph_dir / "specification/detail.ttl").read_bytes())

    post("/imports", {**vocabulary, "format": "turtle", "content": "<urn:qa:drift> a <urn:qa:o> .",
                      "policy": "trust_import"})
    assert json.loads(post(checksum_route, vocabulary).stdout)["version"] == 2
    repaired = publish(command)
    assert repaired.returncode == 0, repaired.stderr.decode()
    assert [json.loads(line)["result"] for line in repaired.stdout.splitlines()] == [
        "verified", "published", "verified",
    ]
    normalized = json.loads(post(checksum_route, vocabulary).stdout)
    assert normalized["version"] == 3 and normalized["parts"] == [packed_vocabulary_part]
    offset = len(proxy.observations)
    replay = publish(command)
    assert replay.returncode == 0, replay.stderr.decode()
    assert [json.loads(line)["result"] for line in replay.stdout.splitlines()] == ["verified"] * 3
    assert all(method == "GET" or path.endswith("/checksum")
               for method, path, *_ in proxy.observations[offset:])
    assert json.loads(post(checksum_route, vocabulary).stdout) == normalized

    result = publish([*publisher, "--repo", repo, "--revision", revision])
    assert result.returncode != 0 and b"origin/main changed" in result.stderr, result.stderr.decode()

    inline = b"<urn:qa:z> a <urn:qa:o> .\n<urn:qa:a> a <urn:qa:o> .\n"
    legacy_revision, legacy_source = reviewed_main(inline)
    binding = {"destination": HISTORY, "source": legacy_source}
    post("/imports", {**binding, "format": "turtle", "content": inline.decode()})
    proof = post(checksum_route, binding).stdout
    before = transport_writes()
    result = publish([*publisher, "--repo", repo, "--revision", legacy_revision])
    assert result.returncode != 0 and b"immutable history source" in result.stderr, result.stderr.decode()
    assert transport_writes() == before and post(checksum_route, binding).stdout == proof
    assert_graph(direct(legacy_source), inline)

    print(json.dumps(dict(host=args.host, linked_snapshots=[source, new_source],
                          direct_snapshots=len(legacy), publisher_payload_bytes=0,
                          read_only_replay=True, repaired_drift=True, legacy_checksum_refused=True,
                          legacy_vocabulary_version=legacy_vocabulary["version"],
                          repaired_vocabulary_version=normalized["version"])), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--cli", type=lambda path: str(Path(path).resolve()), required=True)
    parser.add_argument("--publisher", type=Path, default=ROOT / "deploy/cloudflare/publish_ontology.py")
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--previous", type=Path, required=True, help="reviewed 8,191-statement history Turtle")
    parser.add_argument("--reviewed", type=Path, required=True, help="reviewed oversized history Turtle")
    parser.add_argument("--reviewed-statements", type=int, default=8277)
    parser.add_argument("--expect-old", action="store_true", help="verify older publisher fails above 8,192")
    args = parser.parse_args()
    args.publisher = args.publisher.resolve()
    host = native if args.host == "native" else worker
    options = {"executable": args.native} if host is native else {"config": args.worker_config}
    with TemporaryDirectory(prefix="tix-history-capacity-") as temp:
        directory = Path(temp)
        with hosted(host, directory / "server", **options) as (proxy, origin, restart):
            qualify(args, directory / "fixtures", proxy, origin, restart)
