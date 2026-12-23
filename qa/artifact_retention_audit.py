"""Signed notice lifecycle against isolated project and deployment stores."""
import argparse
from contextlib import closing
import json
import os
import subprocess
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


def update_disk(state, statement, args, table="artifact_retention_notices"):
    for path in Path(state).rglob("*.sqlite*"):
        if path.suffix not in (".sqlite", ".sqlite3"):
            continue
        with closing(sqlite3.connect(path)) as db, db:
            if db.execute(
                "SELECT 1 FROM sqlite_schema WHERE name=?", (table,)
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
        update_disk(state, "INSERT INTO workspace_transcription_jobs "
                    "SELECT 'failed-fixture',?,?,'digest','owner',1,'config','engine','en','running',1,1,3,1,1 "
                    "WHERE EXISTS(SELECT 1 FROM workspace_artifacts WHERE id=?)",
                    ("f"*32,ARTIFACT,ARTIFACT))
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
            collect = REPORT + "/collect"
            rejected = authorize(signer,origin,"POST",collect,b'{"operation":"dddddddddddddddddddddddddddddddd"}',f"{2:064x}")
            request(origin,signer,"POST",collect,b'{"operation":"dddddddddddddddddddddddddddddddd"}',status=403,token=rejected)
            assert request(origin, signer, "GET", PROJECT + "/artifacts/" + ARTIFACT)["url"] == LINK["url"]
            override = {"finished_days": None, "unused_months": None, "pinned": True}
            request(origin, signer, "PUT", REPORT, override)
            blocked = request(origin, signer, "POST", AUDIT, {})
            assert blocked["status"] == "blocked" and "pinned" in blocked["blockers"]
            assert blocked["notice_at"] is None
            request(origin, signer, "PUT", REPORT, {**override, "pinned": False})
            reset = request(origin, signer, "POST", AUDIT, b"{ }")
            assert reset["status"] == "notice" and reset["notice_at"] > elapsed["notice_at"]

        update_disk(state, "UPDATE artifact_retention_notices SET noticed_at=? WHERE artifact=?",
                    (int(time()) - 7 * 86400 - 20, ARTIFACT))
        interrupted = "e"*32
        now = int(time())
        update_disk(state, "INSERT INTO workspace_retirements(operation,root,expires_at) SELECT ?,?,? "
                    "WHERE EXISTS(SELECT 1 FROM workspace_artifacts WHERE id=?)",
                    (interrupted, ARTIFACT, now + 45, ARTIFACT))
        update_disk(state, "INSERT INTO workspace_collection_receipts (operation,root,actor,family) SELECT ?,?,?,? "
                    "WHERE EXISTS(SELECT 1 FROM workspace_artifacts WHERE id=?)",
                    (interrupted, ARTIFACT, OPERATOR, json.dumps([ARTIFACT]),ARTIFACT))
        update_disk(state, "INSERT INTO deployment_attachment_retirement_fences VALUES (?,?,?,NULL)",
                    ("audit",ARTIFACT,interrupted),table="deployment_attachment_retirement_fences")
        second_secret = f"{2:064x}"
        recovered_body = json.dumps({"operation":interrupted}).encode()
        with launch(Path(state), **options) as origin:
            second_admin = subprocess.check_output([signer,"pubkey"], text=True,
                env={**os.environ,"TIXOLOGY_SECRET_KEY":second_secret}).strip()
            epoch_route = "/v1/deployment/epochs"
            epoch = {"id":"recovery-admin","recipient":second_admin}
            credential = authorize(signer,origin,"POST",epoch_route,json.dumps(epoch).encode(),f"{3:064x}")
            request(origin,signer,"POST",epoch_route,epoch,status=201,token=credential)
            collect = REPORT+"/collect"
            token = authorize(signer,origin,"POST",collect,recovered_body,second_secret)
            request(origin,signer,"POST",collect,recovered_body,status=409,token=token)
            recover = REPORT + "/recover"
            assert request(origin,signer,"POST",recover,{}) == {"reconciled":0,"failed":0,"more":False}
            request(origin,signer,"GET",PROJECT+"/artifacts/"+ARTIFACT,status=409)
        update_disk(state,"UPDATE workspace_retirements SET expires_at=? WHERE operation=?",
                    (int(time())-1,interrupted))
        for index in range(16):
            abandoned = f"{index + 32:032x}"
            update_disk(state, "INSERT INTO workspace_retirement_closed_leases "
                        "SELECT ? WHERE EXISTS(SELECT 1 FROM workspace_artifacts WHERE id=?)",
                        (abandoned,ARTIFACT))
            update_disk(state, "INSERT INTO workspace_collection_receipts (operation,root,actor,family) "
                        "SELECT ?,?,?,? WHERE EXISTS(SELECT 1 FROM workspace_artifacts WHERE id=?)",
                        (abandoned,ARTIFACT,OPERATOR,json.dumps([ARTIFACT]),ARTIFACT))
        with launch(Path(state), **options) as origin:
            recover = REPORT + "/recover"
            override = {"finished_days":None,"unused_months":None,"pinned":True}
            request(origin,signer,"PUT",REPORT,override)
            request(origin,signer,"POST",REPORT+"/use",{})
            wrong = PROJECT+"/artifact-retention/"+("9"*32)+"/recover"
            assert request(origin,signer,"POST",wrong,{}) == {"reconciled":0,"failed":0,"more":False}
            token = authorize(signer,origin,"POST",recover,b"{}",second_secret)
            assert request(origin,signer,"POST",recover,{},token=token) == {"reconciled":16,"failed":0,"more":True}
            request(origin,signer,"POST",recover,{},status=409,token=token)
            assert request(origin,signer,"POST",recover,b"{ }") == {"reconciled":1,"failed":0,"more":False}
            request(origin,signer,"POST",recover,{"operation":interrupted},status=400)
            protected = request(origin,signer,"POST",AUDIT,b"{  }")
            assert protected["status"] == "blocked" and "pinned" in protected["blockers"]
            request(origin,signer,"GET",PROJECT+"/artifacts/"+ARTIFACT)
            request(origin,signer,"PUT",REPORT,{**override,"pinned":False})
        update_disk(state, "UPDATE artifact_retention_usage SET last_used_at=? WHERE artifact=?",
                    (int(time()) - 170*86400,ARTIFACT))
        with launch(Path(state), **options) as origin:
            assert request(origin,signer,"POST",AUDIT,b"{   }")["status"] == "notice"
        update_disk(state, "UPDATE artifact_retention_notices SET noticed_at=? WHERE artifact=?",
                    (int(time()) - 7*86400 - 20,ARTIFACT))
        with launch(Path(state), **options) as origin:
            collect = REPORT + "/collect"
            request(origin,signer,"GET",PROJECT+"/artifacts/"+ARTIFACT)
            action = {"operation":"d"*32}
            started = perf_counter()
            retired = request(origin,signer,"POST",collect,action)
            assert retired == {"status":"retired","operation":action["operation"]},retired
            print(f"Signed fenced collection {(perf_counter()-started)*1000:.1f} ms",flush=True)
            assert request(origin,signer,"POST",collect,action) == retired
            assert request(origin,signer,"POST",REPORT+"/recover",b"{    }") == {
                "reconciled":0,"failed":0,"more":False,
            }
            request(origin,signer,"GET",PROJECT+"/artifacts/"+ARTIFACT,status=404)
            request(origin,signer,"GET",REPORT,status=404)
            request(origin,signer,"PUT",PROJECT+"/artifacts/"+ARTIFACT,LINK,status=404)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", choices=["sqlite", "workerd"], required=True)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    args = parser.parse_args()
    launch = native if args.host == "sqlite" else (worker if args.worker_config else suite_worker())
    options = {"cold_root":COLD}
    if args.native and args.host == "sqlite":
        options["executable"] = args.native
    if args.worker_config:
        options["config"] = args.worker_config
    exercise(launch, options, build_signer())
