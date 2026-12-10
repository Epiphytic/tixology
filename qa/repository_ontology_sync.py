"""Exercise the repository ontology command on real signed local hosts."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic

from rdflib import Literal

from rdf_stage import hosted
from run import native, worker


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploy/cloudflare"))
from publish_ontology import DESCRIPTOR, HISTORY, MANIFEST, digest, manifest_source, shard_source, statement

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


def exercise(args, directory, proxy, origin):
    project = "repo-sync-fixture"
    repo = directory / "repo"
    remote = directory / "remote.git"
    state = directory / "agreement.json"
    repo.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith(("TIXOLOGY_", "GIT_"))}
    env.update(TIXOLOGY_ORIGIN=origin, TIXOLOGY_PROJECT=project, TIXOLOGY_SECRET_KEY=f"{1:064x}",
               XDG_CONFIG_HOME=str(directory / "config"), XDG_STATE_HOME=str(directory / "state"),
               PYTHONDONTWRITEBYTECODE="1")

    def run(command, data=None, expected=0):
        result = subprocess.run(command, cwd=repo, env=env, input=data,
                                capture_output=True, timeout=55)
        if result.returncode != expected:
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

    def commit(description, data):
        (repo / MODULE).write_bytes(data)
        git("add", "docs")
        git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.com",
            "commit", "--quiet", "-m", description)
        git("push", "-q", "origin", "HEAD:refs/heads/main")
        return git("rev-parse", "HEAD").decode().strip()

    started = monotonic()
    git("init", "--bare", "--quiet", str(remote))
    git("init", "--quiet")
    git("remote", "add", "origin", str(remote))
    (repo / MODULE).parent.mkdir(parents=True)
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
    receipt = json.loads(sync("push").stdout)
    assert receipt["git_revision"] == final_revision and receipt["remote_version"] == 3, receipt
    assert not any(row[1].endswith("/checksum/part") for row in proxy.observations)
    assert sum(row[1].endswith("/commit") and row[2] == 200 for row in proxy.observations) == 1
    proxy.observations.clear()
    replay = json.loads(sync("push").stdout)
    assert replay == receipt and not any(row[1].endswith("/commit") for row in proxy.observations)
    assert sync("pull").stdout == b""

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

    return dict(metadata_bytes=metadata_bytes, metadata_payload_bytes=0, patch_bytes=len(patch),
                version=receipt["remote_version"], graph_sha256=receipt["graph_sha256"],
                transport_sha256=receipt["remote_sha256"], history_signed_bindings=3,
                history_payload_bytes=0, seconds=round(monotonic() - started, 3))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--tix", type=lambda p: Path(p).resolve(), required=True)
    parser.add_argument("--native", type=lambda p: Path(p).resolve())
    parser.add_argument("--worker-config", type=lambda p: Path(p).resolve())
    args = parser.parse_args()
    host = native if args.host == "native" else worker
    options = {"executable": args.native} if args.host == "native" else {"config": args.worker_config}
    with TemporaryDirectory(prefix="tix-repository-sync-") as target:
        directory = Path(target)
        with hosted(host, directory / "service", **options) as (proxy, origin, _):
            print(json.dumps(exercise(args, directory, proxy, origin), sort_keys=True))


if __name__ == "__main__":
    main()
