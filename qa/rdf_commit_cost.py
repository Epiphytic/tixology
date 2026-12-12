"""Replay one signed final commit against a private fixture snapshot."""
import argparse
from contextlib import closing
from functools import partial
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
from tempfile import TemporaryDirectory

from rdf_revision_index import (
    DESTINATION, OPERATOR, PROJECT, ROUTE, build_signer, manifest, native, pack,
    project_db, signed_post, validate, worker,
)

QA = Path(__file__).resolve().parent
ROOT = QA.parent
TARGET = QA / "target/commit-cost"


def build():
    with TemporaryDirectory(prefix="tix-counter-") as name:
        root = Path(name)
        domain = root / "crates/domain"
        examples = domain / "examples"
        examples.mkdir(parents=True)
        for path in ("Cargo.toml", "src", "migrations", "crates/workflow", "crates/domain/src"):
            (root / path).symlink_to(ROOT / path)
        for file in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(ROOT / "crates/domain" / file, domain / file)
        # Reuse the native JSON adapter exactly, including RETURNING and cached statements.
        store = (ROOT / "crates/native/src/store.rs").read_text()
        start = store.index("struct Sqlite<'a>")
        end = store.index("#[cfg(test)]", start)
        (examples / "adapter.rs").write_text(store[start:end])
        shutil.copyfile(QA / "rdf_commit_cost.rs", examples / "rdf_commit_cost.rs")
        subprocess.run(["cargo", "build", "--locked", "--example", "rdf_commit_cost"], cwd=domain,
                       env={**os.environ, "CARGO_TARGET_DIR": str(TARGET),
                            "LIBSQLITE3_FLAGS": "-DSQLITE_ENABLE_STMT_SCANSTATUS"}, check=True)
    return TARGET / "debug/examples/rdf_commit_cost"


def sources(count):
    for i in range(13):
        yield pack(f"<urn:s:{n}> <urn:p> <urn:s:{n+1}> .\n".encode()
                   for n in range(count * i // 13, count * (i + 1) // 13))


def check_effect(receipt, actual, replay):
    if receipt.get("version") != 1 or not actual or actual != replay:
        raise ValueError("commit effect mismatch")


def check_cost(stats, baseline):
    limits = {"row_visits": 6400, "schema_visits": 6400, "vm_steps": 21000, "total_changes": 13}
    if set(stats) != set(limits):
        raise ValueError("missing or unexpected counter")
    for metric, cap in limits.items():
        n = stats.get(metric)
        if type(n) is not int or n <= 0 or n > cap or (baseline and n != baseline[metric]):
            raise ValueError(f"missing or unbounded {metric}")
    if not 0 < stats["row_visits"] - stats["schema_visits"] <= 64:
        raise ValueError("unexpected non-schema scan cost")


def stage(post, source, parts):
    stage_id = post(ROUTE, {
        "destination": DESTINATION, "source": source, "expected_version": 0,
        "manifest": manifest(parts), "policy": "trust_import",
    })["id"]
    for index, part in enumerate(parts):
        post(f"{ROUTE}/{stage_id}/parts/{index}", part)
    commit = f"{ROUTE}/{stage_id}/commit"
    validate(post, commit)
    return commit


def effect(path):
    with closing(sqlite3.connect(path)) as db:
        rows = db.execute("""
            SELECT p.actor,p.event_id,p.published_at,e.valid_until,p.*,s.*,r.*,a.*
            FROM rdf_publications p JOIN consumed_events e ON e.id=p.event_id
            JOIN rdf_stages s ON s.source=p.source AND s.version=p.version
            JOIN rdf_index_revisions r ON r.source=p.source AND r.version=p.version
            JOIN rdf_assertions a ON a.revision=r.id
            WHERE p.source='probe' AND p.version=1 AND p.parts=1
              AND r.retired=0 AND r.ready=1 AND r.adjacency_ready=1 AND r.assertions=1
              AND a.subject='<urn:probe>' AND a.predicate='urn:p' AND a.object='<urn:end>'
        """).fetchall()
    if len(rows) != 1 or rows[0][0] != OPERATOR:
        raise ValueError("expected one fresh indexed publication")
    return rows[0]


def measure(host, root, signer, replay, count):
    state = root / "state"
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        post("/bootstrap", {"recipient": OPERATOR}, 201)
        for i, parts in enumerate(sources(count)):
            if post(stage(post, f"prior-{i}", parts), {})["version"] != 1:
                raise ValueError("failed prior publication")
        route = stage(post, "probe", [b"<urn:probe> <urn:p> <urn:end> .\n"])

    snapshot = root / "snapshot.sqlite"
    with closing(sqlite3.connect(project_db(state))) as db, closing(sqlite3.connect(snapshot)) as copy:
        prior = db.execute("""
            SELECT count(*),count(DISTINCT r.source) FROM rdf_index_revisions r
            JOIN rdf_assertions a ON a.revision=r.id
            WHERE r.retired=0 AND r.ready=1 AND r.adjacency_ready=1 AND r.version=1
        """).fetchone()
        if prior != (count, 13) or db.execute("SELECT 1 FROM rdf_publications WHERE source='probe'").fetchone():
            raise ValueError("invalid pre-commit state")
        db.backup(copy)

    with host(state) as origin:
        receipt = signed_post(origin, signer, route, {})
    actual = effect(project_db(state))
    actor, event, now, deadline = actual[:4]
    payload = dict(route=route, receipt=receipt, project=PROJECT.split("/")[-1],
                   actor=actor, event=event, now=now, deadline=deadline)
    output = subprocess.check_output([replay], cwd=root, input=json.dumps(payload).encode())
    check_effect(receipt, actual, effect(snapshot))
    return json.loads(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=("native", "workerd"))
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--replay", type=Path)
    parser.add_argument("--sizes", type=int, nargs="+", choices=(1000, 10000, 100000))
    args = parser.parse_args()
    replay = args.replay.resolve() if args.replay else build()
    signer = build_signer()
    hosts = {"native": partial(native, release=True, executable=args.native),
             "workerd": partial(worker, config=args.worker_config.resolve() if args.worker_config else None)}
    for label in [args.host] if args.host else hosts:
        baseline = None
        for count in sorted(args.sizes or [1000, 10000, 100000]):
            with TemporaryDirectory(prefix="tix-cost-") as name:
                stats = measure(hosts[label], Path(name), signer, replay, count)
            check_cost(stats, baseline)
            print(json.dumps(dict(host=label, prior_assertions=count, **stats)), flush=True)
            baseline = stats


if __name__ == "__main__":
    main()
