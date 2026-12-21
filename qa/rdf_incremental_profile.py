"""Compare legacy and stable history packing on disposable signed SQL hosts.

Counts SQLite logical INSERT/UPDATE/DELETE events by table. The profile's
extra audit counter writes are excluded. This is not Cloudflare billing.
"""

from argparse import ArgumentParser
from contextlib import closing, nullcontext
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic
from unittest.mock import patch

from rdf_revision_index import project_db
from run import ROOT, native, suite_worker

sys.path.insert(0, str(ROOT / "deploy/cloudflare"))
import publish_ontology as publisher
from repository_ontology_transport import SignedHistory, SourceNotFound


class InterruptedBeforeManifest(Exception):
    pass


def install_counters(db_path):
    with closing(sqlite3.connect(db_path)) as db, db:
        tables = db.execute(
            "SELECT name FROM pragma_table_list WHERE schema='main' AND type='table' AND substr(name,1,7)<>'sqlite_' "
            "AND substr(name,1,4)<>'_cf_'"
        ).fetchall()
        db.execute("CREATE TABLE qa_incremental_writes (name TEXT PRIMARY KEY, operations INTEGER NOT NULL)")
        for index, (name,) in enumerate(tables):
            if not name.replace("_", "").isalnum():
                raise ValueError("unexpected SQL table name")
            db.execute("INSERT INTO qa_incremental_writes VALUES (?,0)", (name,))
            for operation in ("INSERT", "UPDATE", "DELETE"):
                db.execute(f"""CREATE TRIGGER qa_incremental_{index}_{operation} AFTER {operation} ON "{name}"
                    BEGIN UPDATE qa_incremental_writes SET operations=operations+1 WHERE name='{name}'; END""")


def counters(db_path):
    with closing(sqlite3.connect(db_path)) as db:
        return dict(db.execute("SELECT name, operations FROM qa_incremental_writes"))


def by_stage(before, after):
    result = {}
    for table, current in after.items():
        count = current - before[table]
        if not count:
            continue
        if table.startswith(("rdf_index_", "rdf_assertions", "rdf_part_content", "rdf_adjacent")):
            stage = "index"
        elif table.startswith(("rdf_stage", "rdf_transfer")):
            stage = "staging_validation"
        elif table.startswith(("rdf_", "import_graphs")):
            stage = "publication"
        else:
            stage = "other"
        result[stage] = result.get(stage, 0) + count
    return result


def worktree_graphs(ref):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=ROOT, env=publisher.local_git_environment())

    revision = git("rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}").decode().strip()
    graphs = {name: publisher.read_ontology(
        lambda path: publisher.read_tree_file(git, revision, path), name).turtle()
        for name in ("history", "specification", "vocabulary")}
    return revision, graphs


def measure(host, state, cli, revision, graphs, incremental):
    project = "incremental-profile"

    def command(origin):
        return [str(cli), "--origin", origin, "--project", project]

    with host(state) as origin:
        subprocess.run([*command(origin), "bootstrap"], check=True, stdout=subprocess.DEVNULL)
        signer = subprocess.check_output([*command(origin), "pubkey"],
                                         env={**os.environ, "TIXOLOGY_SECRET_KEY": f"{2:064x}"}, text=True).strip()
        signed = publisher.SignedPublication(command(origin), revision, lambda: None)
        signed.request("POST", "/grants", {
            "id": "limited-profile-reader", "recipient": signer, "parent_id": "root-task",
            "branch": "/task/private/", "actions": ["read"], "delegable": False,
        })
    db_path = project_db(state)
    install_counters(db_path)
    before = counters(db_path)
    old_source = "history-" + revision[:12]
    new_source = "history-" + publisher.digest(graphs["history"] + b"incremental")[:12]
    history = graphs["history"]
    change = b'<urn:tixology:qa:incremental> <urn:tixology:qa:change> "one statement" .\n'
    changed = history + change
    run = subprocess.run
    mode = nullcontext() if incremental else patch.object(
        publisher, "pack_incremental_history", publisher.pack_shards)
    limit = {}
    old_proof = None
    cases = [(phase, family) for family in ("vocabulary", "specification", "history")
             for phase in ("full", "retry", "incremental")]
    for phase, family in cases:
        started = monotonic()
        upload = []

        def count_input(args, *other, **kwargs):
            if "import" in args and "--operation" in args:
                upload.append(len(kwargs["input"]))
            return run(args, *other, **kwargs)

        raw = graphs[family]
        with host(state) as origin:
            signed = publisher.SignedPublication(command(origin), revision, lambda: None)
            with mode, patch.object(publisher.subprocess, "run", side_effect=count_input):
                if family != "history":
                    data = raw + change if phase == "incremental" else raw
                    expected = "verified" if phase == "retry" else "published"
                    assert signed.reconcile(publisher.REPOSITORY_SPEC, family, data) == expected
                else:
                    if phase == "full":
                        assert publisher.publish_history(raw, old_source, signed) == "published"
                    elif phase == "retry":
                        assert publisher.publish_history(raw, old_source, signed) == "verified"
                    else:
                        reconcile = signed.reconcile

                        def stop_before_manifest(destination, source, raw, **kwargs):
                            if source == publisher.manifest_source(new_source):
                                raise InterruptedBeforeManifest
                            return reconcile(destination, source, raw, **kwargs)

                        with patch.object(signed, "reconcile", side_effect=stop_before_manifest):
                            try:
                                publisher.publish_history(changed, new_source, signed)
                            except InterruptedBeforeManifest:
                                pass
                            else:
                                raise AssertionError("interruption did not precede manifest publication")
                        assert SignedHistory(signed.request, new_source).bindings() == (None, None)
                        assert SignedHistory(signed.request, old_source).check() == old_proof
                        assert publisher.publish_history(changed, new_source, signed) == "published"
            if family == "history":
                reader = SignedHistory(signed.request, old_source)
                proof = reader.check()
                if old_proof is None:
                    old_proof = proof
                else:
                    assert proof == old_proof, "historical pins changed"
                assert reader.download(proof) == publisher.canonical_graph_bytes(publisher.history_graph(history))
                if phase == "incremental":
                    new_reader = SignedHistory(signed.request, new_source)
                    assert new_reader.download(new_reader.check()) == publisher.canonical_graph_bytes(
                        publisher.history_graph(changed))
                    with patch.dict(os.environ, {"TIXOLOGY_SECRET_KEY": f"{2:064x}"}):
                        private = publisher.SignedPublication(command(origin), revision, lambda: None)
                        try:
                            SignedHistory(private.request, new_source).check()
                        except SourceNotFound:
                            pass
                        else:
                            raise AssertionError("restricted signer obtained cross-tree history commitments")
        after = counters(db_path)
        stats = by_stage(before, after)
        total = sum(stats.values())
        row = dict(family=family, phase=phase, writes=total, rdf_writes=total - stats.get("other", 0),
                   by_stage=stats, signed_imports=len(upload), cli_input_bytes=sum(upload),
                   elapsed_seconds=round(monotonic() - started, 3))
        print(json.dumps(row), flush=True)
        before = after
        if phase == "retry":
            # Restarting workerd can write unrelated runtime metadata.
            assert row["rdf_writes"] == row["signed_imports"] == 0, row
        if family == "history":
            limit[phase] = row
    return limit


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--revision", default="HEAD", help="local Git commit to profile")
    args = parser.parse_args()
    cli = args.cli.resolve(strict=True)
    revision, graphs = worktree_graphs(args.revision)
    host = native if args.host == "native" else suite_worker()
    with TemporaryDirectory(prefix="tix-history-profile-") as temp:
        root = Path(temp)
        env = {key: value for key, value in os.environ.items() if not key.startswith("TIXOLOGY_")}
        env.update(XDG_CONFIG_HOME=str(root), XDG_STATE_HOME=str(root), TIXOLOGY_SECRET_KEY=f"{1:064x}",
                   CLOUDFLARE_CF_FETCH_ENABLED="false", CLOUDFLARE_DEV_REGISTRY_PATH=str(root / "registry"),
                   WRANGLER_LOG_PATH=str(root / "wrangler.log"), WRANGLER_SEND_METRICS="false",
                   npm_config_offline="true", CARGO_NET_OFFLINE="true")
        with patch.dict(os.environ, env, clear=True):
            results = []
            for incremental in (False, True):
                label = "incremental" if incremental else "legacy"
                print(json.dumps(dict(host=args.host, mode=label, revision=revision,
                                      graph_bytes={name: len(raw) for name, raw in graphs.items()})), flush=True)
                state = root / label
                state.mkdir()
                results.append(measure(host, state, cli, revision, graphs, incremental))
            baseline, improved = results
            assert improved["incremental"]["rdf_writes"] * 2 < baseline["incremental"]["rdf_writes"], results


if __name__ == "__main__":
    main()
