"""Measure writes and storage using only the disposable Worker success fixture."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
from tempfile import NamedTemporaryFile
from urllib.request import urlopen

from ticket_archive_worker import ROOT, exercise, build_signer


def verify(report):
    assert report["first"] >= report["access"] > 0
    assert report["repeat"] == 0
    assert report["batch"] >= report["projection"] > 0
    assert 0 < report["hot"] < report["original"]
    assert report["node_delta"] < 0 and report["search_delta"] < 0
    assert report["sidecars"] == 4
    assert report["blobs"] == [report["original"] // 4 + 41] * 4


def snapshot(path):
    # A stopped workerd may leave a WAL requiring recovery before the first query.
    with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        return {
            "documents": db.execute("SELECT sum(length(CAST(document AS BLOB))) FROM nodes WHERE id LIKE 'archive-%'").fetchone()[0],
            "sidecars": db.execute("SELECT count(*) FROM ticket_archive_documents").fetchone()[0],
            "free": db.execute("PRAGMA freelist_count").fetchone()[0],
            "trees": {name: values for name, *values in db.execute(
                "SELECT name,sum(pgsize),sum(payload),sum(unused) FROM dbstat GROUP BY name"
            )},
        }


class Profile:
    def __init__(self, module):
        self.module = module

    def configure(self, config):
        return config.replace("build/worker/shim.mjs", self.module)

    def snapshot(self, database):
        self.before = snapshot(database)

    def reset(self, origin):
        with urlopen(origin + "/__archive_cost", timeout=5) as response:
            counters = json.load(response)
            assert counters["statements"] > 0, "SQL probe missed the request"
            return counters["writes"]

    def reads(self, origin, call):
        self.batch = self.reset(origin)
        for index in range(2):
            call("GET", "/nodes/archive-0?access=foreground")
            counts = self.reset(origin)
            if index == 0:
                self.first = counts
            else:
                self.repeat = counts

    def finish(self, database, state):
        after = snapshot(database)
        before = self.before
        trees = {}
        for name in before["trees"].keys() | after["trees"].keys():
            delta = [a - b for a, b in zip(after["trees"].get(name, [0]*3), before["trees"].get(name, [0]*3))]
            if any(delta):
                trees[name] = delta
        blobs = [p.stat().st_size for p in Path(state).rglob("*") if p.is_file() and "blobs" in p.relative_to(state).parts]
        report = dict(first=sum(self.first.values()), repeat=self.repeat.get("ticket_archive_access", 0),
                      access=self.first.get("ticket_archive_access", 0),
                      batch=sum(self.batch.values()), projection=self.batch.get("ticket_archive_description_swap", 0),
                      original=before["documents"], hot=after["documents"],
                      node_delta=trees["nodes"][1],
                      search_delta=trees["knowledge_search_documents"][1],
                      blobs=blobs, sidecars=after["sidecars"])
        print(json.dumps(dict(report=report, writes=self.batch, first=self.first, repeat=self.repeat,
                              free_pages=after["free"]-before["free"], tree_deltas=trees), sort_keys=True))
        verify(report)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reuse-build", action="store_true")
    args = parser.parse_args()
    with NamedTemporaryFile(dir=ROOT / "crates/worker", suffix=".mjs") as module:
        module.write(Path(__file__).with_name("archive_cost.mjs").read_bytes())
        module.flush()
        exercise(build_signer(), reuse_build=args.reuse_build, scenarios=("success",),
                 profile=Profile(Path(module.name).name))
