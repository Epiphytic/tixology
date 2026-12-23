# /// script
# requires-python = ">=3.11"
# dependencies = ["coincurve==21.0.0", "bech32==1.2.0", "jsonschema==4.25.1"]
# ///
"""Check that signed collection wakes physical cleanup without another write."""
import argparse
from contextlib import closing, nullcontext
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
from time import monotonic, time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "crates/native/scripts"))

from artifact_retention_audit import COLD, request
from signing import authorize
from workspace_retirement import (
    ARTIFACT, MANIFEST, OPERATION, PROJECT, QUOTA, RETENTION, ROOT, UPLOAD,
    OPERATOR, build_signer, native, raw, signed, worker, workerd_config,
)
from workspace_retirement_reaper import project_db, wait_for
from workspace_uploads import DATA, TAIL


def age(database, sql, seconds):
    with closing(sqlite3.connect(database)) as db, db:
        assert db.execute(sql, (int(time()) - seconds, ROOT)).rowcount == 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workerd", action="store_true")
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    args = parser.parse_args()
    if args.worker_config:
        args.workerd = True
    if args.workerd and args.native:
        parser.error("choose either native or workerd")
    signer = build_signer()
    size = len(DATA) + len(TAIL)
    with TemporaryDirectory() as location, TemporaryDirectory() as archive:
        state = Path(location)
        config = (workerd_config() if args.workerd and not args.worker_config
                  else nullcontext(args.worker_config))
        with config as settings:
            def host():
                if args.workerd:
                    return worker(state, config=settings, cold_root=COLD)
                return native(state, cold_root=COLD, executable=args.native,
                              environment={"TIXOLOGY_LOCAL_CI_ARCHIVE_DIR": archive})

            with host() as origin:
                epoch = {"id": "fixture-admin", "recipient": OPERATOR}
                route = "/v1/deployment/epochs"
                credential = authorize(signer, origin, "POST", route, json.dumps(epoch).encode(), f"{3:064x}")
                request(origin, signer, "POST", route, epoch, status=201, token=credential)
                signed(origin, signer, "POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, expect=201)
                signed(origin, signer, "POST", UPLOAD, {
                    **MANIFEST, "size": size, "sha256": sha256(DATA + TAIL).hexdigest(),
                })
                for position, chunk in enumerate((DATA, TAIL)):
                    raw(origin, signer, "PUT", f"{UPLOAD}/chunks/{position}", chunk)
                signed(origin, signer, "POST", UPLOAD + "/finalize", {})
                assert signed(origin, signer, "GET", QUOTA)["used_bytes"] == size
            database = project_db(state)
            age(database, "UPDATE workspace_uploads SET created_at=? WHERE id=?", 170 * 86400)
            with host() as origin:
                notice = signed(origin, signer, "POST", RETENTION + "/audit", {})
                assert notice["status"] == "notice", notice
                assert notice["grace_at"] - notice["notice_at"] == 7 * 86400
            age(database, "UPDATE artifact_retention_notices SET noticed_at=? WHERE artifact=?", 8 * 86400)
            with host() as origin:
                start = monotonic()
                collect = RETENTION + "/collect"
                outcome = signed(origin, signer, "POST", collect, {"operation": OPERATION})
                assert outcome == {"status": "retired", "operation": OPERATION}, outcome
                wait_for(lambda: signed(origin, signer, "GET", QUOTA)["used_bytes"] == 0)
                raw(origin, signer, "GET", ARTIFACT + "/chunks/0", status=404)
                assert signed(origin, signer, "POST", collect, {"operation": OPERATION}) == outcome
                print(f"{size} bytes collected and quota released in {monotonic() - start:.3f}s")


if __name__ == "__main__":
    main()
