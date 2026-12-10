"""Check the pinned publisher and its replacement against two real host revisions."""

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from rdf_revision_index import DESTINATION, OPERATOR, PROJECT, build_signer, project_db, schema_version, signed_post
from run import native, worker


OLD_CLI_SHA256 = "6cd00a9315892eaf146c773f4f1dc324e5959b08885db4f81fa0dc6589a664e8"
PUBLISHER = Path(__file__).resolve().parents[1] / "deploy/cloudflare/publish_ontology.py"


def exercise(previous_host, current_host, signer, previous_cli, current_cli, root, publisher_python):
    state = root / "service"
    small = root / "small.ttl"
    small.write_text("<urn:s> <urn:p> <urn:o> .\n")
    large = root / "large.ttl"
    large.write_text("".join(f'<urn:row:{i}> <urn:p> "reference-{i}" .\n' for i in range(2400)))
    assert large.stat().st_size == 98580

    environment = {key: value for key, value in os.environ.items() if not key.startswith("TIXOLOGY_")}
    environment.update(
        TIXOLOGY_SECRET_KEY=f"{1:064x}",
        XDG_CONFIG_HOME=str(root / "cli-config"),
        XDG_STATE_HOME=str(root / "cli-state"),
    )
    project = PROJECT.rsplit("/", 1)[-1]

    def publish(cli, origin, source, path, *, status=0):
        reply = subprocess.run(
            [cli, "--origin", origin, "--project", project, "import", "turtle", DESTINATION, source, path],
            env=environment, cwd=root, capture_output=True, timeout=120,
        )
        assert reply.returncode == status, f"{source}: CLI returned {reply.returncode}, expected {status}"
        return reply.stderr

    repository = root / "repository"

    def git(*args):
        return subprocess.check_output(["git", "-C", repository, *args], env=environment, text=True).strip()

    def publish_repository(origin, *, unsupported=False):
        result = subprocess.run([
            publisher_python, PUBLISHER, "--repo", repository, "--revision", git("rev-parse", "HEAD"),
            "--origin", origin, "--project", project, "--tix", current_cli,
        ], env=environment, text=True, capture_output=True, timeout=120)
        if unsupported:
            assert result.returncode and not result.stdout and "checksum profile" in result.stderr, result
            return
        assert result.returncode == 0, result.stderr
        return {record["source"]: record["result"] for record in map(json.loads, result.stdout.splitlines())}

    def save_graphs():
        git("add", "docs/ontology")
        git("-c", "user.name=RDF QA", "-c", "user.email=rdf-qa@example.invalid",
            "-c", "core.hooksPath=/dev/null", "commit", "--no-gpg-sign", "-m", "Update repository fixture")

    if publisher_python:
        graphs = repository / "docs/ontology"
        graphs.mkdir(parents=True)
        git("init", "-b", "main")
        git("remote", "add", "origin", ".")
        for name, fixture in (("history", small), ("vocabulary", small), ("specification", large)):
            (graphs / f"{name}.ttl").write_bytes(fixture.read_bytes())
        save_graphs()

    with previous_host(state) as origin:
        signed_post(origin, signer, "/bootstrap", {"recipient": OPERATOR}, 201)
        publish(previous_cli, origin, "previous-small", small)
        publish(previous_cli, origin, "previous-large", large)
        publish(current_cli, origin, "candidate-on-old", large)
        if publisher_python:
            publish_repository(origin, unsupported=True)
    database = project_db(state)
    with closing(sqlite3.connect(database)) as db:
        assert schema_version(db) == 54
    snapshot = root / "frozen-schema-54"
    shutil.copytree(state, snapshot)

    with current_host(state) as origin:
        publish(previous_cli, origin, "upgraded-small", small)
        error = publish(previous_cli, origin, "resumed-large", large, status=1)
        assert b"HTTP 409" in error and b"RDF validation required" in error
        with closing(sqlite3.connect(database)) as db:
            pending = db.execute("SELECT id,version FROM rdf_stages WHERE source='resumed-large'").fetchall()
            assert len(pending) == 1 and pending[0][1] is None
            assert db.execute("SELECT count(*) FROM rdf_publications WHERE source='resumed-large'").fetchone() == (0,)
        publish(current_cli, origin, "resumed-large", large)
        publish(previous_cli, origin, "resumed-large", large)
        export = signed_post(origin, signer, "/exports/turtle", {
            "destination": DESTINATION, "source": "resumed-large", "mode": "import",
        })
        assert sorted(export.splitlines()) == sorted(large.read_bytes().splitlines())
        if publisher_python:
            original = publish_repository(origin)
            assert len(original) == 3 and set(original.values()) == {"published"}
            assert publish_repository(origin) == dict.fromkeys(original, "verified")
            with (graphs / "specification.ttl").open("a") as specification:
                specification.write("<urn:new> <urn:p> <urn:o> .\n")
            save_graphs()
            assert publish_repository(origin) == {**dict.fromkeys(original, "verified"), "specification": "published"}
    with closing(sqlite3.connect(database)) as db:
        assert schema_version(db) >= 55
        assert db.execute("SELECT id,version FROM rdf_stages WHERE source='resumed-large'").fetchall() == [
            (pending[0][0], 1),
        ]
        assert db.execute("SELECT version FROM rdf_publications WHERE source='resumed-large'").fetchall() == [(1,)]
    with previous_host(snapshot) as origin:
        export = signed_post(origin, signer, "/exports/turtle", {
            "destination": DESTINATION, "source": "previous-large", "mode": "import",
        })
        assert sorted(export.splitlines()) == sorted(large.read_bytes().splitlines())
        signed_post(origin, signer, "/exports/turtle", {
            "destination": DESTINATION, "source": "resumed-large", "mode": "import",
        }, 404)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--previous-host", type=Path, required=True)
    parser.add_argument("--current-host", type=Path, required=True)
    parser.add_argument("--previous-cli", type=Path, required=True)
    parser.add_argument("--current-cli", type=Path, required=True)
    parser.add_argument("--signer", type=Path)
    parser.add_argument("--publisher-python", type=Path, help="Python interpreter with the publisher's rdflib dependency")
    args = parser.parse_args()
    assert hashlib.sha256(args.previous_cli.read_bytes()).hexdigest() == OLD_CLI_SHA256

    def host(config, state):
        return native(state, executable=config) if args.host == "native" else worker(state, config=config)

    with TemporaryDirectory(prefix="tix-rdf-publisher-upgrade-") as state:
        exercise(lambda path: host(args.previous_host, path), lambda path: host(args.current_host, path),
                 args.signer or build_signer(), args.previous_cli.resolve(), args.current_cli.resolve(), Path(state),
                 args.publisher_python)
    print(f"{args.host} 54 -> 55: pinned old CLI small import and multipart resume confirmed")
