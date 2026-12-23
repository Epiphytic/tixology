"""Signed notice lifecycle against isolated project and deployment stores."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from time import perf_counter, time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from run import native, suite_worker, worker
from signing import OPERATOR, authorize, build_signer

COLD = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
PROJECT = "/projects/audit"
ARTIFACT = "a" * 32
REPORT = PROJECT + "/artifact-retention/" + ARTIFACT
AUDIT = REPORT + "/audit"
LINK = {"url": "https://example.invalid/audit", "provenance": "fixture"}


def request(origin, signer, method, path, body=None, status=200, token=None):
    data = body if isinstance(body,bytes) else (None if body is None else json.dumps(body).encode())
    headers = {"Content-Type": "application/json",
               "Authorization": token or authorize(signer, origin, method, path, data)}
    req = Request(origin + path, data, headers, method=method)
    try:
        response = urlopen(req, timeout=15)
    except HTTPError as error:
        response = error
    with response:
        answer = json.load(response)
        assert response.code == status, (path, response.code, answer)
        return answer


def update_disk(state, statement, args):
    for path in Path(state).rglob("*.sqlite*"):
        if path.suffix not in (".sqlite", ".sqlite3"):
            continue
        with closing(sqlite3.connect(path)) as db, db:
            if db.execute(
                "SELECT 1 FROM sqlite_schema WHERE name='artifact_retention_notices'"
            ).fetchone():
                result = db.execute(statement, args)
                if result.rowcount == 1:
                    return
    raise AssertionError("project audit database unavailable")


def exercise(launch, options, signer):
    with TemporaryDirectory() as state:
        with launch(Path(state), **options) as origin:
            epoch_route = "/v1/deployment/epochs"
            epoch = {"id":"fixture-admin","recipient":OPERATOR}
            credential = authorize(signer,origin,"POST",epoch_route,json.dumps(epoch).encode(),f"{3:064x}")
            request(origin, signer, "POST", epoch_route, epoch, status=201, token=credential)
            request(origin, signer, "POST", PROJECT + "/bootstrap",
                    {"recipient": OPERATOR}, status=201)
            request(origin, signer, "PUT", PROJECT + "/artifacts/" + ARTIFACT, LINK)
            initial = request(origin, signer, "POST", AUDIT, {})
            assert initial["status"] == "waiting_for_deadline", initial
            # The literal destination project is independent of deployment chat.
            destination = "/projects/conversations"
            request(origin,signer,"POST",destination+"/bootstrap",{"recipient":OPERATOR},status=201)
            remote_artifact = "c"*32
            request(origin,signer,"PUT",PROJECT+"/artifacts/"+remote_artifact,LINK)
            node = destination+"/nodes/remote"
            request(origin,signer,"POST",destination+"/nodes",
                    {"id":"remote","title":"Fixture","path":"/task/remote/"},status=201)
            request(origin,signer,"PUT",node+"/artifact-links/reference",
                    {"source_project":"audit","artifact":remote_artifact,"relation":"cites"},status=201)
            remote_audit = PROJECT+"/artifact-retention/"+remote_artifact+"/audit"
            unauthorized = authorize(signer,origin,"POST",remote_audit,b"{}",f"{2:064x}")
            request(origin,signer,"POST",remote_audit,{},status=403,token=unauthorized)
            blocked = request(origin,signer,"POST",remote_audit,{})
            assert "unfinished_ticket" in blocked["blockers"],blocked
            resolve = destination+"/tasks/remote/resolve"
            version=request(origin,signer,"GET",node)["version"]
            request(origin,signer,"POST",resolve,{"expected_version":version,"outcome":"obsolete",
                    "reason":"Fixture","evidence":["urn:fixture:closed"]})
            closed=request(origin,signer,"POST",remote_audit,b"{ }")
            assert closed["status"] == "waiting_for_deadline",closed
        update_disk(state, "UPDATE workspace_artifacts SET created_at=? WHERE id=?",
                    (int(time()) - 170 * 86400, ARTIFACT))
        with launch(Path(state), **options) as origin:
            token = authorize(signer, origin, "POST", AUDIT, b"{}")
            first = request(origin, signer, "POST", AUDIT, {}, token=token)
            assert first["status"] == "notice", first
            assert first["grace_at"] - first["notice_at"] == 7 * 86400
            request(origin, signer, "POST", AUDIT, {}, status=409, token=token)
        update_disk(state, "UPDATE artifact_retention_notices SET noticed_at=? WHERE artifact=?",
                    (int(time()) - 7 * 86400 - 20, ARTIFACT))
        with launch(Path(state), **options) as origin:
            # An unrelated publication must not invalidate a family notice.
            request(origin, signer, "PUT", PROJECT + "/artifacts/" + "b" * 32, LINK)
            start = perf_counter()
            elapsed = request(origin, signer, "POST", AUDIT, {})
            assert elapsed["status"] == "grace_elapsed", elapsed
            print(f"Signed grace audit {(perf_counter()-start)*1000:.1f} ms", flush=True)
            assert request(origin, signer, "GET", PROJECT + "/artifacts/" + ARTIFACT)["url"] == LINK["url"]
            override = {"finished_days": None, "unused_months": None, "pinned": True}
            request(origin, signer, "PUT", REPORT, override)
            blocked = request(origin, signer, "POST", AUDIT, {})
            assert blocked["status"] == "blocked" and "pinned" in blocked["blockers"]
            assert blocked["notice_at"] is None
            request(origin, signer, "PUT", REPORT, {**override, "pinned": False})
            reset = request(origin, signer, "POST", AUDIT, b"{ }")
            assert reset["status"] == "notice" and reset["notice_at"] > elapsed["notice_at"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", choices=["sqlite", "workerd"], required=True)
    parser.add_argument("--worker-config", type=Path)
    args = parser.parse_args()
    launch = native if args.host == "sqlite" else (worker if args.worker_config else suite_worker())
    options = {"cold_root":COLD}
    if args.worker_config:
        options["config"] = args.worker_config
    exercise(launch, options, build_signer())
