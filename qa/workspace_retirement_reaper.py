# /// script
# requires-python = ">=3.11"
# dependencies = ["coincurve==21.0.0", "bech32==1.2.0", "jsonschema==4.25.1"]
# ///
"""Verify signed access and quota across physical retirement retries."""
import argparse
from contextlib import closing, nullcontext
from hashlib import sha256
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time

from workspace_retirement import (
    ARTIFACT, MANIFEST, OPERATION, PROJECT, QUOTA, ROOT, UPLOAD, URL,
    OPERATOR, build_signer, native, raw, signed, stage, worker, workerd_config,
)
from workspace_uploads import DATA, TAIL


def project_db(state):
    for path in state.rglob("*.sqlite*"):
        if path.suffix not in (".sqlite", ".sqlite3"):
            continue
        with closing(sqlite3.connect(path)) as db:
            if db.execute("SELECT 1 FROM sqlite_schema WHERE name='workspace_uploads'").fetchone():
                if db.execute("SELECT 1 FROM workspace_uploads WHERE id=?", (ROOT,)).fetchone():
                    return path
    raise AssertionError("missing fixture project database")


def wait_for(check):
    start = monotonic()
    while not check():
        assert monotonic() - start < 14, "retirement did not make progress"
        sleep(0.2)
    return monotonic() - start


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workerd", action="store_true")
    args = parser.parse_args()
    signer = build_signer()
    size = len(DATA) + len(TAIL)
    with TemporaryDirectory() as location, TemporaryDirectory() as archive:
        state = Path(location)
        config = workerd_config() if args.workerd else nullcontext(None)
        with config as settings:
            def host():
                if args.workerd:
                    return worker(state, config=settings)
                return native(state, environment={"TIXOLOGY_LOCAL_CI_ARCHIVE_DIR": archive})

            with host() as origin:
                signed(origin, signer, "POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, expect=201)
                signed(origin, signer, "POST", UPLOAD, {
                    **MANIFEST, "size": size, "sha256": sha256(DATA + TAIL).hexdigest(),
                })
                for position, chunk in enumerate((DATA, TAIL)):
                    raw(origin, signer, "PUT", f"{UPLOAD}/chunks/{position}", chunk)
                signed(origin, signer, "POST", UPLOAD + "/finalize", {})
            stage(state, "lock")
            database = project_db(state)
            with closing(sqlite3.connect(database)) as db, db:
                db.execute("UPDATE workspace_retirements SET retired_at=? WHERE operation=?", (int(time()), OPERATION))
                assert db.execute("SELECT count(*) FROM workspace_retirement_objects").fetchone() == (2,)
                db.execute("UPDATE workspace_retirement_objects SET digest=? WHERE record_id LIKE '%/1'", ("0" * 64,))
            unrelated = PROJECT + "/artifacts/" + "d" * 32
            with host() as origin:
                signed(origin, signer, "PUT", unrelated, URL)
                signed(origin, signer, "POST", PROJECT + "/nodes",
                       {"id": "wake-first", "title": "First retirement wake", "path": "/task/reaper/"}, expect=201)

                def one_ack():
                    with closing(sqlite3.connect(database)) as db:
                        return db.execute("SELECT count(fenced_at) FROM workspace_retirement_objects").fetchone() == (1,)

                partial = wait_for(one_ack)
                assert signed(origin, signer, "GET", QUOTA)["used_bytes"] == size
                raw(origin, signer, "GET", ARTIFACT + "/chunks/0", status=404)
            with closing(sqlite3.connect(database)) as db, db:
                # Simulate loss of the first acknowledgment after its durable storage fence.
                db.execute("UPDATE workspace_retirement_objects SET fenced_at=NULL,retry_at=0")
                db.execute("UPDATE workspace_retirement_objects SET digest=? WHERE record_id LIKE '%/1'",
                           (sha256(TAIL).hexdigest(),))
                db.execute("UPDATE workspace_retirements SET retry_at=0")
            with host() as origin:
                signed(origin, signer, "POST", PROJECT + "/nodes",
                       {"id": "wake-replay", "title": "Replay retirement wake", "path": "/task/reaper-replay/"}, expect=201)
                repaired = wait_for(lambda: signed(origin, signer, "GET", QUOTA)["used_bytes"] == 0)
                assert signed(origin, signer, "GET", unrelated)["url"] == URL["url"]
                signed(origin, signer, "PUT", ARTIFACT, URL, expect=404)
            print(f"{size} bytes, two exact fences: partial {partial:.3f}s, replay and quota release {repaired:.3f}s")


if __name__ == "__main__":
    main()
