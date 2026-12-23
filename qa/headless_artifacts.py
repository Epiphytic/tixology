"""Signed project-signer CLI transfers against disposable native and Worker hosts."""
import argparse
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
import hashlib
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from functools import partial
from iam_passkeys import local_origin
from time import perf_counter

from run import native, worker
from signing import build_signer
from workspace_artifacts import signed, workerd_config
from workspace_uploads import raw, CHUNK

PROJECT = "headless"
ROUTE = "/projects/" + PROJECT


def reject_unverified_download(cli, directory):
    file_id = "25"*16
    meta = {"id":file_id,"size":4,"sha256":hashlib.sha256(b"safe").hexdigest(),
            "download":{"mode":"chunks"}}
    calls = []
    class Corrupt(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass

        def do_GET(self):
            calls.append(self.path)
            raw = self.path.endswith("/chunks/0")
            body = self.server.payload if raw else json.dumps(meta).encode()
            self.send_response(200)
            self.send_header("content-type","application/octet-stream" if raw else "application/json")
            self.send_header("content-length",str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with ThreadingHTTPServer(("127.0.0.1",0),Corrupt) as server:
        task = Thread(target=server.serve_forever,daemon=True)
        task.start()
        target = directory / "unverified"
        try:
            def request(*args):
                args = args or ("artifact","download",file_id,str(target))
                return subprocess.run([str(cli.resolve()),"--origin",f"http://127.0.0.1:{server.server_port}",
                    "--project",PROJECT,*args],
                    env={"HOME":str(directory),"PATH":os.environ["PATH"],"TIXOLOGY_SECRET_KEY":f"{2:064x}"},
                    capture_output=True,text=True,timeout=8)
            server.payload = b"evil"
            mismatch = request()
            assert mismatch.returncode and "digest mismatch" in mismatch.stderr and not target.exists()
            server.payload = b"shorter or longer"
            mismatch = request()
            assert mismatch.returncode and "length mismatch" in mismatch.stderr and not target.exists()
            calls.clear()
            meta["size"] = 256*CHUNK + 1
            oversized = request()
            assert oversized.returncode and "file limit" in oversized.stderr and not target.exists()
            assert calls == [ROUTE + "/artifacts/" + file_id],calls
            calls.clear()
            oversized_source = directory / "sparse-oversized"
            with oversized_source.open("wb") as stream:
                stream.truncate(256*CHUNK + 1)
            rejected = request("artifact","upload",file_id,str(oversized_source),"--media-type","text/plain",
                "--provenance","fixture","--retention-policy","fixture")
            assert rejected.returncode and "file limit" in rejected.stderr and not calls
            oversized_source.unlink()
        finally:
            server.shutdown()
            task.join()


def qualify_mutation_outcomes(cli, directory):
    artifact = "26"*16
    route = ROUTE + "/artifact-uploads/" + artifact
    source = directory / "outcome-fixture"
    source.write_bytes(b"small fixture")

    class Finalization(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass

        def reply(self,status,body):
            encoded = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("content-type","application/json")
            self.send_header("content-length",str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def do_GET(self):
            self.reply(200,{**self.server.manifest,"id":artifact,"chunk_size":CHUNK,"next_position":0})

        def do_POST(self):
            payload = self.rfile.read(int(self.headers.get("Content-Length",0)))
            if self.path == route:
                self.server.manifest = json.loads(payload)
                self.reply(200,{})
            else:
                assert self.path == route + "/finalize"
                status = self.server.outcomes.pop(0)
                if status is None:
                    self.close_connection = True
                else:
                    self.reply(status,{"error":"fixture response"})

        def do_PUT(self):
            self.rfile.read(int(self.headers.get("Content-Length",0)))
            self.reply(200,{})

    with ThreadingHTTPServer(("127.0.0.1",0),Finalization) as server:
        task = Thread(target=server.serve_forever,daemon=True)
        task.start()
        try:
            for responses,expected in [([500],3),([408],3),([None,403],3),([403],1),([429],1)]:
                server.outcomes = responses.copy()
                result = subprocess.run([str(cli.resolve()),"--origin",f"http://127.0.0.1:{server.server_port}",
                    "--project",PROJECT,"artifact","upload",artifact,str(source),"--media-type","text/plain",
                    "--provenance","fixture","--retention-policy","fixture"],
                    env={"HOME":str(directory),"PATH":os.environ["PATH"],"TIXOLOGY_SECRET_KEY":f"{2:064x}"},
                    capture_output=True,text=True,timeout=8)
                assert result.returncode == expected,(responses,result.returncode,result.stderr)
                assert not server.outcomes,server.outcomes
        finally:
            server.shutdown()
            task.join()


def verify(origin, signer, cli, broker, directory, dropped):
    identity = subprocess.check_output([signer,"pubkey"],text=True,
        env={**os.environ,"TIXOLOGY_SECRET_KEY":f"{2:064x}"}).strip()
    admin = subprocess.check_output([signer,"pubkey"],text=True,
        env={**os.environ,"TIXOLOGY_SECRET_KEY":f"{3:064x}"}).strip()
    signed(origin,signer,"POST","/v1/deployment/epochs",{"id":"directory","recipient":admin},expect=201)
    signed(origin,signer,"POST",ROUTE + "/bootstrap",actor=3,expect=201)
    for role in ("viewer","contributor"):
        signed(origin,signer,"POST","/v1/deployment/roles",{"id":"headless-"+role,
            "parent_id":"directory","recipient":identity,"project":PROJECT,"role":role},actor=3,expect=201)
    env = {"PATH":os.environ["PATH"],"HOME":str(directory),"XDG_CONFIG_HOME":str(directory),
           "XDG_STATE_HOME":str(directory),"TIXOLOGY_ORIGIN":origin,"TIXOLOGY_PROJECT":PROJECT}
    def command(*args, via_broker=False, actor=2, ok=True):
        argv = [str(cli.resolve()),*map(str,args)]
        if via_broker:
            result = subprocess.run([str(broker.resolve()),"--exact","session::tests::isolated_exact_claim_session",
                "--nocapture"],env={**env,"TIXOLOGY_PROFILE":"qa","TIX_TEST_SESSION_KEY":str(actor),
                "TIX_TEST_SESSION_COMMAND":json.dumps(argv)},cwd=directory,capture_output=True,text=True,timeout=45)
        else:
            result = subprocess.run(argv,env={**env,"TIXOLOGY_SECRET_KEY":f"{actor:064x}"},
                cwd=directory,capture_output=True,text=True,timeout=45)
        assert (result.returncode == 0) == ok,(args,result.stdout,result.stderr)
        return json.loads(result.stdout) if ok and not via_broker else None
    payload = (b"disposable bounded text fixture\n" * (CHUNK//16+1))[:CHUNK] + b"\nsecond chunk"
    source = directory / "source.txt"
    source.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()
    transfer = "21"*16
    upload = ["artifact","upload",transfer,source,"--media-type","text/plain","--provenance","fixture",
              "--retention-policy","fixture"]
    start = perf_counter()
    result = command(*upload,via_broker=bool(broker))
    upload_elapsed = perf_counter()-start
    assert dropped == [ROUTE + "/artifact-uploads/" + transfer + "/chunks/0"]
    if result:
        assert result["sha256"] == digest and result["size"] == len(payload)
    target = directory / "download.txt"
    start = perf_counter()
    assert command("artifact","download",transfer,target)["sha256"] == digest
    download_elapsed = perf_counter()-start
    assert target.read_bytes() == payload
    command("artifact","download",transfer,target,ok=False)
    assert target.read_bytes() == payload
    command("artifact","download",transfer,directory/"denied",actor=4,ok=False)
    assert not (directory/"denied").exists()

    legacy = "24"*16
    single = b"verified single archive bytes"
    signed(origin,signer,"PUT",ROUTE + "/artifacts/" + legacy,{
        "data":base64.b64encode(single).decode(),"media_type":"text/plain",
        "provenance":"fixture","retention_policy":"fixture"},actor=2)
    assert signed(origin,signer,"GET",ROUTE + "/artifacts/" + legacy,actor=2)["download"]["mode"] == "bytes"
    legacy_output = directory / "legacy.txt"
    assert command("artifact","download",legacy,legacy_output)["size"] == len(single)
    assert legacy_output.read_bytes() == single


    resumed = "22"*16
    base = ROUTE + "/artifact-uploads/" + resumed
    manifest = {"size":len(payload),"sha256":digest,"media_type":"text/plain","provenance":"fixture",
                "retention_policy":"fixture"}
    signed(origin,signer,"POST",base,manifest,actor=2)
    raw(origin,signer,"PUT",base+"/chunks/0",payload[:CHUNK],actor=2)
    assert signed(origin,signer,"GET",base,actor=2)["next_position"] == 1
    assert command("artifact","upload",resumed,*upload[3:])["sha256"] == digest
    assert command("artifact","upload",resumed,*upload[3:])["sha256"] == digest

    abandoned = "23"*16
    base = ROUTE + "/artifact-uploads/" + abandoned
    signed(origin,signer,"POST",base,manifest,actor=2)
    command("artifact","abort-upload",abandoned)
    command("artifact","upload",abandoned,*upload[3:],ok=False)
    signed(origin,signer,"POST",ROUTE + "/nodes",{"id":"fixture","title":"Fixture","path":"/task/"},actor=3,expect=201)
    command("artifact","attach","fixture","file",PROJECT,transfer)
    page = command("artifact","list-links","--node","fixture")
    assert [entry["link"]["id"] for entry in page["links"]] == ["file"],page
    command("artifact","reconcile","file",PROJECT,transfer,"--node","fixture")
    assert len(command("artifact","list-links","--node","fixture")["links"]) == 1
    command("artifact","detach","fixture","file")
    assert command("artifact","list-links","--node","fixture")["links"] == []
    reject_unverified_download(cli,directory)
    qualify_mutation_outcomes(cli,directory)
    print(f"{len(payload)} bytes: upload {upload_elapsed:.3f}s, verified download {download_elapsed:.3f}s",flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host",choices=["sqlite","workerd"],required=True)
    parser.add_argument("--native",type=Path)
    parser.add_argument("--worker-config",type=Path)
    parser.add_argument("--cli",type=Path,required=True)
    parser.add_argument("--broker",type=Path)
    args = parser.parse_args()
    signer = build_signer()
    with TemporaryDirectory() as state, TemporaryDirectory() as archive, TemporaryDirectory() as home:
        dropped = []
        def drop_reply(path, status):
            if path == ROUTE + "/artifact-uploads/" + "21"*16 + "/chunks/0" and status == 200 and not dropped:
                dropped.append(path)
                return True
            return False
        def check(host):
            with local_origin(host,Path(state),drop_reply=drop_reply) as origin:
                verify(origin,signer,args.cli,args.broker,Path(home),dropped)
        if args.host == "sqlite":
            check(partial(native,executable=args.native,environment={"TIXOLOGY_LOCAL_CI_ARCHIVE_DIR":archive}))
        elif args.worker_config:
            check(partial(worker,config=args.worker_config))
        else:
            with workerd_config() as config:
                check(partial(worker,config=config))
