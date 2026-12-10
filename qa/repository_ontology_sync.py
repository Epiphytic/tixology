"""Exercise the repository ontology command on real signed local hosts."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic

from rdflib import Graph, Literal

from rdf_stage import hosted
from run import native, worker


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploy/cloudflare"))
from publish_ontology import DESCRIPTOR, HISTORY, MANIFEST, digest, manifest_source, shard_source, statement
from repository_ontology_sync import source_manifest

PUBLISHER = ROOT / "deploy/cloudflare/sync_repository_ontology.py"
ONTOLOGY = "docs/ontology/specification.ttl"
MODULE = "docs/ontology/specification/root.ttl"
DESTINATION = "/spec/repository/"
CHECKSUM = "/imports/rdf-stage/checksum"
IMPORT = (
    '<urn:fixture:ontology> <http://www.w3.org/2002/07/owl#imports> '
    f'<https://github.com/Epiphytic/tixology/blob/main/{MODULE}> .\n'
).encode()
BEFORE = b'<urn:fixture:x> <urn:fixture:label> "initial" .\n'
REMOTE = BEFORE.replace(b'"initial"', b'"remote"')
FINAL = REMOTE + b'<urn:fixture:x> <urn:fixture:status> "reviewed" .\n'


def repository_fixture(args, directory, origin, project):
    repo = directory / "repo"
    remote = directory / "remote.git"
    state = directory / "agreement.json"
    repo.mkdir(parents=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("TIXOLOGY_", "GIT_"))}
    env.update(TIXOLOGY_ORIGIN=origin, TIXOLOGY_PROJECT=project, TIXOLOGY_SECRET_KEY=f"{1:064x}",
               GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
               GIT_AUTHOR_DATE="2026-01-01T00:00:00Z", GIT_COMMITTER_DATE="2026-01-01T00:00:00Z",
               XDG_CONFIG_HOME=str(directory / "config"), XDG_STATE_HOME=str(directory / "state"),
               PYTHONDONTWRITEBYTECODE="1")

    def run(command, data=None, expected=0):
        result = subprocess.run(command, cwd=repo, env=env, input=data,
                                capture_output=True, timeout=55)
        if expected is not None and result.returncode != expected:
            raise AssertionError(f"{command[:3]} returned {result.returncode}: {result.stderr.decode()}")
        return result

    def git(*argv, data=None):
        return run(["git", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *argv], data).stdout

    def tix(*argv, data=None):
        return run([str(args.tix), *argv], data).stdout

    def sync(action, expected=0, source_options=None):
        options = source_options or ["--family", "specification", "--state", str(state)]
        return run([sys.executable, str(PUBLISHER), action, "--origin", origin, "--project", project,
                    "--repo", str(repo), *options,
                    "--tix", str(args.tix)], expected=expected)

    def commit(description, files):
        for path, data in files.items():
            (repo / path).write_bytes(data)
        git("add", "docs")
        git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.com",
            "commit", "--quiet", "-m", description)
        git("push", "-q", "origin", "HEAD:refs/heads/main")
        return git("rev-parse", "HEAD").decode().strip()

    git("init", "--bare", "--quiet", str(remote))
    git("init", "--quiet")
    git("remote", "add", "origin", str(remote))
    (repo / MODULE).parent.mkdir(parents=True)
    return repo, state, git, tix, sync, commit


def exercise(args, directory, proxy, origin):
    started = monotonic()
    repo, state, git, tix, sync, commit_files = repository_fixture(
        args, directory, origin, "repo-sync-fixture",
    )

    def commit(description, data):
        return commit_files(description, {MODULE: data})

    (repo / ONTOLOGY).write_bytes(IMPORT)
    revision = commit("initial split ontology", BEFORE)
    tix("bootstrap")
    tix("import", "turtle", DESTINATION, "specification", "-", data=IMPORT + BEFORE)
    agreed = json.loads(sync("adopt").stdout)
    assert agreed["git_revision"] == revision and agreed["remote_version"] == 1

    proxy.observations.clear()
    check = json.loads(sync("check").stdout)
    assert not check["service_changed"] and not check["repository_changed"], check
    assert [(method, path.rsplit("/", 1)[-1]) for method, path, *_ in proxy.observations] == [
        ("GET", "rdf-stage"), ("POST", "checksum"),
    ], proxy.observations
    metadata_bytes = next(row[4] for row in proxy.observations if row[1].endswith(CHECKSUM))
    metadata_payload_bytes = sum(row[4] for row in proxy.observations if row[1].endswith("/checksum/part"))

    tix("import", "turtle", DESTINATION, "specification", "-", "--policy", "trust_import",
        "--expected-version", "1", data=IMPORT + REMOTE)
    before = state.read_bytes()
    patch = sync("pull").stdout
    assert patch and (repo / MODULE).read_bytes() == BEFORE and state.read_bytes() == before
    git("apply", "--check", "-", data=patch)
    git("apply", "-", data=patch)
    assert (repo / MODULE).read_bytes() == REMOTE and (repo / ONTOLOGY).read_bytes() == IMPORT

    (repo / MODULE).write_bytes(REMOTE.replace(b'"remote"', b'"overlap"'))
    rejected = json.loads(sync("pull", expected=1).stderr)
    assert rejected["conflicts"][0]["reason"] == "overlapping_changes"
    assert state.read_bytes() == before

    peer_revision = commit("reviewed Tix patch", REMOTE)
    assert json.loads(sync("adopt").stdout)["git_revision"] == peer_revision
    final_revision = commit("reviewed repository change", FINAL)
    proxy.observations.clear()
    proxy.hold_next("commit")
    with ThreadPoolExecutor(max_workers=1) as executor:
        pending = executor.submit(sync, "push", None)
        try:
            assert proxy.interrupted.wait(timeout=30), "staged commit response could not be intercepted"
        finally:
            proxy.continue_response.set()
        first_push = pending.result()
    if first_push.returncode:
        assert json.loads(state.read_text())["remote_version"] == 2
        receipt = json.loads(sync("push").stdout)
    else:
        receipt = json.loads(first_push.stdout)
    assert receipt["git_revision"] == final_revision and receipt["remote_version"] == 3, receipt
    assert not any(row[1].endswith("/checksum/part") for row in proxy.observations)
    assert len({row[1] for row in proxy.observations if row[1].endswith("/commit") and row[2] == 200}) == 1
    proxy.observations.clear()
    replay = json.loads(sync("push").stdout)
    assert replay == receipt and not any(row[1].endswith("/commit") for row in proxy.observations)
    assert sync("pull").stdout == b""

    commit("candidate racing a Tix write", FINAL + b'<urn:fixture:x> <urn:fixture:race> "local" .\n')
    before_race = state.read_bytes()
    proxy.hold_next("before-commit")
    with ThreadPoolExecutor(max_workers=1) as executor:
        pending = executor.submit(sync, "push", None)
        try:
            assert proxy.interrupted.wait(timeout=30), "staged commit could not be paused"
            competing = FINAL + b'<urn:fixture:x> <urn:fixture:race> "peer" .\n'
            tix("import", "turtle", DESTINATION, "specification", "-", "--policy", "trust_import",
                data=IMPORT + competing)
        finally:
            proxy.continue_response.set()
        stale = pending.result()
    assert stale.returncode and state.read_bytes() == before_race, stale
    peer_check = json.loads(sync("check").stdout)
    assert peer_check["service_changed"] and peer_check["source_version"] == 4, peer_check

    history_root = "docs/ontology/history.ttl"
    history_part = "docs/ontology/history/records.ttl"
    history_import = IMPORT.replace(MODULE.encode(), history_part.encode())
    (repo / history_part).parent.mkdir()
    (repo / history_root).write_bytes(history_import)
    (repo / history_part).write_bytes(BEFORE)
    commit("reviewed history layout", FINAL)
    name = "history-" + "1" * 12
    shards = sorted((history_import, BEFORE))
    for shard in shards:
        tix("import", "turtle", HISTORY, shard_source(digest(shard)), "-", "--expected-version", "0", data=shard)
    descriptor = json.dumps([name, len(shards), digest(b"".join(shards)),
                             [[digest(shard), 1] for shard in shards]], separators=(",", ":"))
    manifest = statement((MANIFEST, DESCRIPTOR, Literal(descriptor)))
    tix("import", "turtle", HISTORY, manifest_source(name), "-", "--expected-version", "0", data=manifest)
    history = ["--family", "history", "--source", name, "--state", str(directory / "history-agreement.json")]
    assert json.loads(sync("adopt", source_options=history).stdout)["history_manifest"]
    proxy.observations.clear()
    result = json.loads(sync("check", source_options=history).stdout)
    assert not result["service_changed"] and not result["repository_changed"], result
    assert not any(row[1].endswith("/checksum/part") for row in proxy.observations)
    assert sum(row[1].endswith(CHECKSUM) and row[2] == 200 for row in proxy.observations) == 3
    history_payload_bytes = sum(row[4] for row in proxy.observations if row[1].endswith("/checksum/part"))

    return dict(metadata_bytes=metadata_bytes, metadata_payload_bytes=metadata_payload_bytes,
                patch_bytes=len(patch),
                version=receipt["remote_version"], graph_sha256=receipt["graph_sha256"],
                transport_sha256=receipt["remote_sha256"], history_signed_bindings=3,
                history_payload_bytes=history_payload_bytes, lost_response_recovered=True,
                competing_revision=peer_check["source_version"], seconds=round(monotonic() - started, 3))


def exercise_linked_checksum(args, directory, proxy, origin):
    started = monotonic()
    project = "repo-sync-linked-checksum"
    _, state, _, tix, sync, commit = repository_fixture(
        args, directory, origin, project,
    )
    start, middle, leaf, edited, beyond, anchor = (
        f"urn:e1:{name}" for name in ("start", "middle", "leaf", "edited", "beyond", "anchor")
    )
    predicate = "urn:e1:edge"

    def edge(subject, target):
        return f"<{subject}> <{predicate}> <{target}> .\n".encode()

    first = edge(start, middle)
    second = edge(middle, leaf)
    edited_edge = edge(middle, edited)
    tail = edge(leaf, beyond) + edge(edited, beyond)
    label = f'<{anchor}> <urn:e1:label> "anchor" .\n'.encode()
    reformatted = b"@prefix e: <urn:e1:> .\n\n# Same named statement.\ne:start e:edge\n  e:middle .\n"
    initial = {ONTOLOGY: IMPORT + first + label, MODULE: second + tail}
    reformat = {**initial, ONTOLOGY: IMPORT + reformatted + label}
    moved = {ONTOLOGY: IMPORT + second + label, MODULE: reformatted + tail}
    changed = {**moved, ONTOLOGY: IMPORT + edited_edge + label}
    expected_initial = IMPORT + first + second + tail + label
    expected_changed = IMPORT + first + edited_edge + tail + label

    def metadata_only(action):
        proxy.observations.clear()
        output = sync(action).stdout
        observed = [(method, path.removeprefix(f"/projects/{project}"), status)
                    for method, path, status, *_ in proxy.observations]
        assert observed == [
            ("GET", "/imports/rdf-stage", 200), ("POST", CHECKSUM, 200),
        ], (action, proxy.observations)
        return output, dict(requests=len(observed), response_bytes=sum(row[4] for row in proxy.observations))

    def retained_graph(expected, target):
        neighborhood = json.loads(tix(
            "neighborhood", start, "--predicate", predicate, "--depth", "2", "--page-size", "4",
        ))
        assert neighborhood["cursor"] is None, neighborhood
        assert [(entity["iri"], entity["depth"]) for entity in neighborhood["entities"]] == [
            (start, 0), (middle, 1), (target, 2),
        ], neighborhood
        export = tix("export", "turtle", "-", data=json.dumps({
            "mode": "import", "destination": DESTINATION, "source": "specification",
        }).encode())
        assert len(export) <= 4096, len(export)
        assert set(Graph().parse(data=export, format="turtle")) == set(
            Graph().parse(data=expected, format="nt")
        ), export
        return {"traversal": neighborhood, "export_bytes": len(export), "export_sha256": digest(export)}

    tix("bootstrap")
    stages = []
    previous = None
    for name, files, expected, target in (
        ("initial", initial, expected_initial, leaf),
        ("reformat", reformat, expected_initial, leaf),
        ("move", moved, expected_initial, leaf),
        ("edge", changed, expected_changed, edited),
    ):
        revision = commit(name, files)
        source = source_manifest("specification", files)
        source_shas = {path: digest(raw) for path, raw in files.items()}
        assert dict(source.entries) == source_shas, source
        semantic_sha = digest(b"".join(sorted(expected.splitlines(keepends=True))))
        assert source.graph_sha256 == semantic_sha, source
        metadata_requests = {}
        if previous is None:
            tix("import", "turtle", DESTINATION, "specification", "-", data=expected)
            receipt = json.loads(sync("adopt").stdout)
        else:
            before = state.read_bytes()
            output, metadata_requests["check"] = metadata_only("check")
            check = json.loads(output)
            assert check["repository_changed"] and check["graph_changed"] == (name == "edge"), check
            assert not check["service_changed"] and not check["service_version_changed"], check
            assert check["manifest_sha256"] == source.manifest_sha256, check
            assert check["graph_sha256"] == semantic_sha, check
            output, metadata_requests["pull"] = metadata_only("pull")
            assert output == b"" and state.read_bytes() == before
            assert source.manifest_sha256 != previous["manifest_sha256"]
            changed_paths = {path for path, sha in source_shas.items() if sha != previous["source_sha256"][path]}
            assert changed_paths == {
                "reformat": {ONTOLOGY}, "move": {ONTOLOGY, MODULE}, "edge": {ONTOLOGY},
            }[name], changed_paths
            if name == "edge":
                receipt = json.loads(sync("push").stdout)
                assert receipt["remote_sha256"] != previous["remote_sha256"], receipt
                assert semantic_sha != previous["graph_sha256"]
            else:
                output, metadata_requests["push"] = metadata_only("push")
                receipt = json.loads(output)
                assert receipt["remote_sha256"] == previous["remote_sha256"], receipt
                assert semantic_sha == previous["graph_sha256"]

        assert receipt["git_revision"] == revision, receipt
        assert receipt["remote_version"] == (2 if name == "edge" else 1), receipt
        assert receipt["manifest_sha256"] == source.manifest_sha256, receipt
        assert receipt["graph_sha256"] == semantic_sha, receipt
        if name in {"initial", "edge"}:
            output, metadata_requests["unchanged_check"] = metadata_only("check")
            check = json.loads(output)
            assert not any(check[key] for key in (
                "repository_changed", "graph_changed", "service_changed", "service_version_changed",
            )), check
            output, metadata_requests["unchanged_pull"] = metadata_only("pull")
            assert output == b""
        oracle = retained_graph(expected, target)
        if name in {"reformat", "move"}:
            assert oracle["traversal"] == stages[0]["traversal"], oracle
        stages.append(dict(
            name=name, git_revision=revision, source_sha256=source_shas,
            source_bytes={path: len(raw) for path, raw in files.items()},
            manifest_sha256=receipt["manifest_sha256"], graph_sha256=receipt["graph_sha256"],
            remote_sha256=receipt["remote_sha256"], remote_version=receipt["remote_version"],
            metadata_requests=metadata_requests,
            **oracle,
        ))
        previous = stages[-1]
    return {"stages": stages, "seconds": round(monotonic() - started, 3)}


def exercise_host(args, name):
    host = native if name == "native" else worker
    options = {"executable": args.native} if name == "native" else {"config": args.worker_config}
    with TemporaryDirectory(prefix="tix-repository-sync-") as target:
        directory = Path(target)
        with hosted(host, directory / "service", **options) as (proxy, origin, _):
            result = exercise(args, directory, proxy, origin) if args.case != "linked-checksum" else {}
            if args.case != "roundtrip":
                result["linked_checksum"] = exercise_linked_checksum(args, directory / "linked", proxy, origin)
            result["source_revision"] = subprocess.check_output(
                ["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip()
            result["cli_sha256"] = digest(args.tix.read_bytes())
            tested_host = args.native if name == "native" else args.worker_config
            if tested_host is not None:
                result["host_input_sha256"] = digest(tested_host.read_bytes())
            return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd", "paired"))
    parser.add_argument("--tix", type=lambda p: Path(p).resolve(), required=True)
    parser.add_argument("--native", type=lambda p: Path(p).resolve())
    parser.add_argument("--worker-config", type=lambda p: Path(p).resolve())
    parser.add_argument("--case", choices=("all", "roundtrip", "linked-checksum"), default="all")
    args = parser.parse_args()
    if args.host == "paired":
        result = {name: exercise_host(args, name) for name in ("native", "workerd")}
        if args.case != "roundtrip":
            sqlite_stages = result["native"]["linked_checksum"]["stages"]
            workerd_stages = result["workerd"]["linked_checksum"]["stages"]
            for left, right in zip(sqlite_stages, workerd_stages, strict=True):
                for field in ("graph_sha256", "manifest_sha256", "remote_sha256", "traversal"):
                    assert left[field] == right[field], (left["name"], field, left[field], right[field])
    else:
        result = exercise_host(args, args.host)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
