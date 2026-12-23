"""Qualify delegated chat attachment commands with disposable project signers."""
import argparse
from functools import partial
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter

from playwright.sync_api import sync_playwright

from iam_agent_sessions import exercise
from iam_browser import principal
from iam_passkeys import local_origin
from run import native, suite_worker, worker
from signing import build_signer

CONVERSATIONS = "/v1/passkeys/conversations"


def verify_chat(send, _session, origin, signer, _open_session, cli, broker, profile):
    thread = CONVERSATIONS + "/headless-attachment-cli"
    artifact = "a5" * 16
    owner_grant = "a6" * 16
    recipient_grant = "a7" * 16
    grants = thread + "/attachment-delegations"
    send("POST", CONVERSATIONS + "/open", {
        "id":"headless-attachment-cli","agent":"assistant","project":"work",
        "scope":"/task/allowed/","retention_seconds":3600,
    })
    send("PUT", "/projects/work/artifacts/" + artifact, {
        "url":"https://example.invalid/never-fetch","provenance":"headless chat fixture",
    })
    send("POST", thread + "/attachments/attach", {
        "id":"shared","source_project":"work","artifact":artifact,
    })
    send("POST", grants + "/issue", {
        "id":owner_grant,"recipient":principal(signer,origin,2),"ttl_seconds":120,"attachments":["shared"],
    })
    with TemporaryDirectory() as home:
        env = {"HOME":home,"XDG_CONFIG_HOME":home,"XDG_STATE_HOME":home,
               "PATH":os.environ["PATH"],"TIXOLOGY_ORIGIN":origin}

        def command(verb, *args, actor=2, project="work", inherited=False, allowed=True):
            argv = [str(cli.resolve()),"artifact",verb,*args]
            scoped = {**env,"TIXOLOGY_PROJECT":project}
            if inherited:
                assert broker, "the fixture requires the broker test binary"
                result = subprocess.run([str(broker.resolve()),"--exact",
                    "session::tests::isolated_exact_claim_session","--nocapture"],cwd=home,
                    env={**scoped,"TIXOLOGY_PROFILE":"fixture","TIX_TEST_SESSION_KEY":str(actor),
                         "TIX_TEST_SESSION_COMMAND":json.dumps(argv)},
                    capture_output=True,text=True,timeout=20)
            else:
                result = subprocess.run(argv,cwd=home,
                    env={**scoped,"TIXOLOGY_SECRET_KEY":f"{actor:064x}"},
                    capture_output=True,text=True,timeout=15)
            assert (result.returncode == 0) == allowed,(verb,result.stdout,result.stderr)
            if allowed:
                return json.loads(next(line for line in result.stdout.splitlines() if line.startswith("{")))
            return result.stderr

        def ids(grant, **kwargs):
            return [row["id"] for row in command("chat-list",grant,**kwargs)["attachments"]]

        assert ids(owner_grant) == ["shared"]
        command("chat-list",owner_grant,actor=3,allowed=False)
        command("chat-list",owner_grant,project="second",allowed=False)
        command("chat-list","../" + owner_grant,allowed=False)
        command("chat-attach",owner_grant,"missing","11"*16,allowed=False)
        command("chat-detach",owner_grant,"shared",allowed=False)
        began = perf_counter()
        created = command("chat-attach",owner_grant,"exchange",artifact,inherited=True)
        assert created["id"] == "exchange" and created["artifact"] == artifact
        assert command("chat-attach",owner_grant,"exchange",artifact,inherited=True) == created
        assert "message" not in created and "source_project" not in created
        assert ids(owner_grant,inherited=True) == ["exchange","shared"]
        if profile:
            print(f"three broker-backed chat calls: {perf_counter() - began:.3f}s",flush=True)

        send("POST",grants + "/issue",{"id":recipient_grant,"recipient":principal(signer,origin,3),
             "ttl_seconds":120,"attachments":["exchange"]})
        assert ids(recipient_grant,actor=3) == ["exchange"]
        command("chat-detach",recipient_grant,"exchange",actor=3,allowed=False)
        assert command("chat-detach",owner_grant,"exchange",inherited=True) == {"id":"exchange","detached":1}
        assert ids(recipient_grant,actor=3) == []
        assert ids(owner_grant) == ["shared"]
        send("POST",grants + "/" + owner_grant + "/revoke",{})
        command("chat-list",owner_grant,inherited=True,allowed=False)
        assert send("GET","/projects/work/artifacts/" + artifact)["url"] == "https://example.invalid/never-fetch"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host",choices=["sqlite","workerd"],required=True)
    parser.add_argument("--native",type=Path)
    parser.add_argument("--worker-config",type=Path)
    parser.add_argument("--cli",type=Path,required=True)
    parser.add_argument("--broker",type=Path,required=True)
    parser.add_argument("--profile",action="store_true")
    args = parser.parse_args()
    host = partial(native,executable=args.native) if args.host == "sqlite" else (
        partial(worker,config=args.worker_config) if args.worker_config else suite_worker())
    signer = build_signer()
    with sync_playwright() as playwright, playwright.chromium.launch(channel="chrome") as browser:
        with TemporaryDirectory() as temp, local_origin(host,Path(temp),with_listener=True) as (origin,listener):
            exercise(browser,origin,listener,signer,
                run_fixture=partial(verify_chat,cli=args.cli,broker=args.broker,profile=args.profile))
    print(f"{args.host}: delegated chat artifact CLI passed")
