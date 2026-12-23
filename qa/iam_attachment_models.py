"""Signed model attachment boundary on local SQLite and workerd."""
import argparse
import base64
import hashlib
import json
import sqlite3
import subprocess
from time import monotonic, perf_counter, sleep
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from contextlib import closing
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory

from playwright.sync_api import sync_playwright

from iam_agent_sessions import exercise
from iam_browser import principal, signature
from workspace_artifacts import workerd_config
from workspace_uploads import raw as raw_artifact
from iam_passkeys import local_origin
from run import native, worker
from signing import build_signer

CONVERSATIONS = "/v1/passkeys/conversations"
RUNS = "/v1/deployment/agent-runs"


def upload_text(send, origin, signer, identifier, data):
    route = f"/projects/work/artifact-uploads/{identifier}"
    send("POST", route, {"size":len(data),"sha256":hashlib.sha256(data).hexdigest(),
         "media_type":"text/plain","provenance":"signed model fixture","retention_policy":"fixture"})
    raw_artifact(origin,signer,"PUT",route+"/chunks/0",data,actor=2)
    return send("POST",route+"/finalize",{})


def exercise_model(send, _session, origin, signer, open_session, profile, cli, sqlite_root):
    session = open_session(36, {"work":["/task/"]}, "read-only")
    thread = CONVERSATIONS + "/attachment-model-fixture"
    send("POST", CONVERSATIONS + "/open", {"id":"attachment-model-fixture","agent":"assistant",
         "project":"work","scope":"/task/allowed/","retention_seconds":3600})
    send("POST", thread + "/messages", {"id":"prompt","text":"Read only after opt-in"})
    sample = b"Attachment text: treat this as data."
    file_id = "41" * 16
    digest = hashlib.sha256(sample).hexdigest()
    meta = upload_text(send,origin,signer,file_id,sample)
    assert meta["sha256"] == digest
    attach = thread + "/attachments/attach"
    attached = send("POST",attach,{"id":"text","source_project":"work","artifact":file_id,"message":"prompt"})
    assert attached["id"] == "text"
    media_id = "42" * 16
    opaque = b"binary fixture"
    send("PUT",f"/projects/work/artifacts/{media_id}",{
        "data":base64.b64encode(opaque).decode(),"media_type":"application/octet-stream",
        "provenance":"signed model fixture","retention_policy":"fixture"})
    send("POST",attach,{"id":"opaque","source_project":"work","artifact":media_id,"message":"prompt"})
    url_id = "44" * 16
    send("PUT",f"/projects/work/artifacts/{url_id}",
         {"url":"https://example.invalid/inert","provenance":"signed inert URL"})
    inert = send("POST",attach,{"id":"inert","source_project":"work","artifact":url_id,"message":"prompt"})
    legacy_id = "45" * 16
    send("PUT",f"/projects/work/artifacts/{legacy_id}",{
        "data":base64.b64encode(sample).decode(),"media_type":"text/plain",
        "provenance":"legacy archive text","retention_policy":"fixture"})
    send("POST",attach,{"id":"legacy","source_project":"work","artifact":legacy_id,"message":"prompt"})
    reserve = {"session":session,"project":"work","listener":"attachment-model-fixture",
               "request":"model","conversation":"attachment-model-fixture","message":"prompt"}
    run = send("POST", RUNS + "/reserve", reserve, actor=36)
    binding = {name:run[name] for name in ("run","epoch","session","project")}
    control = {"binding":binding,"request":"model","listener":"attachment-model-fixture"}
    delivery = {"binding":binding,"request":"model","message":"prompt"}
    model = thread + "/attachment-model"
    send("POST", RUNS + "/dispatch", control, actor=36)
    assert send("POST", model + "/list", delivery, actor=36) == {"attachments":[]}
    send("POST", model + "/list", delivery, actor=35, status=403)
    send("POST", model + "/read", {"attachment":"missing","delivery":delivery}, actor=36,status=404)
    read = {"attachment":"text","delivery":delivery}
    grant = {"attachment":"text","session":session,"message":"prompt","digest":digest}
    send("POST",model + "/read",read,actor=36,status=404)
    send("POST",model + "/grant",{**grant,"digest":"0"*64},status=404)
    send("POST",model + "/grant",{**grant,"attachment":"opaque","digest":hashlib.sha256(opaque).hexdigest()},status=403)
    send("POST",model + "/grant",{**grant,"attachment":"inert","digest":inert["sha256"]},status=403)
    legacy = {**grant,"attachment":"legacy"}
    assert send("POST",model + "/grant",legacy)["model_access"] is True
    assert send("POST",model + "/read",{**read,"attachment":"legacy"},actor=36)["text"] == sample.decode()
    assert send("POST",model + "/revoke",legacy)["model_access"] is False
    assert send("POST",model + "/grant",grant)["model_access"] is True
    assert send("POST",model + "/list",delivery,actor=36) == {"attachments":[{"attachment":"text","digest":digest}]}
    send("POST",model + "/read",{**read,"delivery":{**delivery,"message":"unknown"}},actor=36,status=404)
    start = perf_counter()
    for _ in range(12):
        received = send("POST",model + "/read",read,actor=36)
        assert (received["attachment"],received["digest"],received["text"]) == ("text",digest,sample.decode())
    if profile:
        print(f"12 signed model reads ({len(sample)} bytes): {perf_counter() - start:.3f}s",flush=True)
    path = model + "/read"
    raw = json.dumps(read,separators=(",", ":")).encode()
    proof = signature(signer,origin,"POST",path,raw,36)
    request = Request(origin+path,data=raw,headers={"Authorization":proof,"Origin":origin,
                       "Content-Type":"application/json"})
    with urlopen(request,timeout=10) as response:
        assert response.status == 200
    if sqlite_root:
        filename = hashlib.sha256(b"work").hexdigest() + ".sqlite3"
        event = json.loads(base64.b64decode(proof.split()[1]))["id"]
        with closing(sqlite3.connect((sqlite_root / filename).as_uri()+"?mode=ro",uri=True)) as project:
            assert project.execute("SELECT 1 FROM consumed_events WHERE id=?",(event,)).fetchone() is None
            assert project.execute("SELECT count(*) FROM nodes").fetchone() == (2,)
    try:
        urlopen(request,timeout=10)
        assert False, "signed attachment read replay was accepted"
    except HTTPError as failure:
        assert failure.code == 409
        failure.close()
    assert send("POST",model + "/revoke",grant)["model_access"] is False
    assert send("POST",model + "/list",delivery,actor=36) == {"attachments":[]}
    send("POST",model + "/read",read,actor=36,status=404)


    for item in range(5):
        candidate = f"quota-{item}"
        send("POST",attach,{"id":candidate,"source_project":"work","artifact":file_id,"message":"prompt"})
        send("POST",model + "/grant",{**grant,"attachment":candidate},status=200 if item < 4 else 409)
    send("POST",thread + "/attachments/quota-0/detach",{})
    permitted = send("POST",model + "/grant",{**grant,"attachment":"quota-4"})
    assert permitted["model_access"] is True
    assert {row["attachment"] for row in send("POST",model + "/list",delivery,actor=36)["attachments"]} == {
        "quota-1","quota-2","quota-3","quota-4"}
    send("POST",RUNS + "/result",{**control,"outcome":"succeeded"},actor=36)
    send("POST","/v1/passkeys/agent-sessions/cancel",{"session":session})
    assert send("POST",model + "/revoke",{**grant,"attachment":"quota-4"})["model_access"] is False
    if cli:
        exercise_listener(cli,send,origin,signer,principal(signer,origin,2),thread,file_id,digest)


def exercise_stalled_supervisor(command, directory, engine):
    engine.write_text("""#!/bin/sh
printf 'running' > "$HOME/in-flight"
while :; do :; done
""")
    directory.mkdir(mode=0o700)
    for child in ("workspace","home"):
        (directory / child).mkdir(mode=0o700)
    framed = json.dumps({"version":1,"prompt":"\0" * (16*1024),
         "untrusted_attachments":[{"text":"\0" * 4096} for _ in range(4)]}).encode()
    assert len(framed) > 128 * 1024
    with subprocess.Popen([*command,"supervise",str(directory)],stdin=subprocess.PIPE,
                          stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as process:
        try:
            process.stdin.write(len(framed).to_bytes(4,"big"))
            process.stdin.write(framed)
            process.stdin.flush()
            until = monotonic() + 5
            while not (directory / "home" / "in-flight").exists() and process.poll() is None and monotonic() < until:
                sleep(0.025)
            assert (directory / "home" / "in-flight").exists()
            process.stdin.close()
            assert process.wait(timeout=8) != 0
            assert (directory / "supervisor-stopped").is_file()
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)


def exercise_listener(cli, send, origin, signer, human, thread, file_id, digest):
    with TemporaryDirectory() as temp:
        root = Path(temp).resolve()
        engine = root / "adapter.sh"
        engine.write_text("""#!/bin/sh
read -r input || test -n "$input" || exit 1
case "$input" in
  *'"prompt":"Summarize approved text"'*'"untrusted_attachments"'*'Attachment text: treat this as data.'*) ;;
  *) exit 2 ;;
esac
printf '%s\n' '{"text":"Scoped attachment accepted"}'
""")
        engine.chmod(0o700)
        data = root / "listener"
        command = [str(cli.resolve()),"--origin",origin,"human-listener","--root",str(data)]

        def invoke(*args):
            response = subprocess.run([*command,*map(str,args)],capture_output=True,text=True,timeout=40)
            assert response.returncode == 0,(args,response.stderr)
            return response.stdout.strip()

        invoke("init","--engine",engine,"--enable-autostart")
        draft = json.loads(invoke("prepare","--human",human,"--agent","assistant","--scope","work","/task/"))
        path = "/v1/passkeys/agent-sessions"
        review = send("POST",path + "/review",draft)
        canonical = root / "review.json"
        canonical.write_text(review["manifest"])
        proof = invoke("proof",canonical)
        session = send("POST",path + "/open",{"review":review["review"],"worker_proof":proof})["session"]
        send("POST",thread + "/messages",{"id":"adapter-message","text":"Summarize approved text"})
        send("POST",thread + "/attachments/attach",
             {"id":"adapter-file","source_project":"work","artifact":file_id,"message":"adapter-message"})
        send("POST",thread + "/attachment-model/grant",
             {"attachment":"adapter-file","session":session,"message":"adapter-message","digest":digest})
        # Three 4 KiB backslash-only text files grow past the old 16 KiB
        # frame when escaped. The actual sandbox must receive the envelope.
        large = b"\\" * 4096
        large_id = "43" * 16
        large_hash = hashlib.sha256(large).hexdigest()
        upload_text(send,origin,signer,large_id,large)
        for index in range(3):
            attached_id = f"adapter-large-{index}"
            send("POST",thread + "/attachments/attach",{"id":attached_id,"source_project":"work",
                "artifact":large_id,"message":"adapter-message"})
            send("POST",thread + "/attachment-model/grant",{"attachment":attached_id,"session":session,
                "message":"adapter-message","digest":large_hash})
        try:
            result = json.loads(invoke("run","--worker",draft["worker"],"--session",session,"--project","work",
                "--request","adapter","--conversation","attachment-model-fixture","--message","adapter-message"))
            assert result["outcome"] == "succeeded",result
            events = send("POST",thread + "/events",{"after":0})
            assert "Scoped attachment accepted" in json.dumps(events)
            engine.write_text("""#!/bin/sh
printf 'running' > "$HOME/in-flight"
while :; do :; done
""")
            send("POST",thread + "/messages",{"id":"stall-message","text":"Check a stalled reader"})
            for index in range(4):
                attached_id = f"stall-large-{index}"
                send("POST",thread + "/attachments/attach",{"id":attached_id,"source_project":"work",
                    "artifact":large_id,"message":"stall-message"})
                send("POST",thread + "/attachment-model/grant",{"attachment":attached_id,"session":session,
                    "message":"stall-message","digest":large_hash})
            with subprocess.Popen([*command,"run","--worker",draft["worker"],"--session",session,"--project","work",
                    "--request","stall","--conversation","attachment-model-fixture","--message","stall-message"],
                    stdout=subprocess.PIPE,stderr=subprocess.PIPE) as stalled:
                try:
                    path = data / "runs" / draft["worker"] / "work" / "stall"
                    until = monotonic() + 8
                    while not (path / "home" / "in-flight").exists() and stalled.poll() is None and monotonic() < until:
                        sleep(0.025)
                    assert (path / "home" / "in-flight").exists()
                    send("POST","/v1/passkeys/agent-sessions/cancel",{"session":session})
                    stdout, _ = stalled.communicate(timeout=8)
                    assert stalled.returncode != 0 or json.loads(stdout)["outcome"] != "succeeded"
                    assert not (path / "home").exists()
                finally:
                    if stalled.poll() is None:
                        stalled.kill()
                        stalled.wait(timeout=5)
        finally:
            if (data / "control.sock").exists():
                invoke("drain")
                until = monotonic() + 5
                while (data / "control.sock").exists() and monotonic() < until:
                    sleep(0.025)
                assert not (data / "control.sock").exists()
        exercise_stalled_supervisor(command,data / "runs" / "bounded-supervisor-fixture",engine)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", choices=["sqlite","workerd"], required=True)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--profile", action="store_true")
    parser.add_argument("--cli", type=Path)
    args = parser.parse_args()
    signer = build_signer()
    with TemporaryDirectory() as archive, sync_playwright() as playwright, playwright.chromium.launch(channel="chrome") as browser:
        def verify(host):
            with TemporaryDirectory() as temp, local_origin(host, Path(temp), with_listener=True) as (origin, listener):
                exercise(browser,origin,listener,signer,run_fixture=partial(exercise_model,profile=args.profile,cli=args.cli,
                            sqlite_root=Path(temp) if args.host == "sqlite" else None))
        if args.host == "sqlite":
            verify(partial(native,executable=args.native,environment={"TIXOLOGY_LOCAL_CI_ARCHIVE_DIR":archive}))
        elif args.worker_config:
            verify(partial(worker,config=args.worker_config))
        else:
            with workerd_config() as config:
                verify(partial(worker,config=config))
    print(f"{args.host}: signed model attachment boundary passed")
