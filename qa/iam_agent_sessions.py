"""Qualify passkey-bound worker sessions with synthetic independent signing keys."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
import os
import socket
import subprocess
import sqlite3
import json
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter, sleep, time
from urllib.parse import urlsplit
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from playwright.sync_api import expect, sync_playwright

from iam_browser import fetch, install_browser_signer, principal, register_passkey, signature
from iam_passkeys import local_origin
from run import native, suite_worker, worker
from signing import build_signer

SESSION = "/v1/passkeys/agent-sessions"
DEPLOYMENT = "/v1/deployment"


@contextmanager
def watch_creation(origin, listener, signer, project, node_path):
    address = urlsplit(listener)
    path = f"/projects/{project}/watch?branch=/task/allowed/"
    auth = signature(signer, origin, "GET", path, None, 3)
    key = base64.b64encode(os.urandom(16)).decode()
    with socket.create_connection((address.hostname, address.port), timeout=5) as sock:
        sock.sendall((
            f"GET {path} HTTP/1.1\r\nHost: {urlsplit(origin).netloc}\r\n"
            f"Authorization: {auth}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        ).encode())
        with sock.makefile("rb") as stream:
            status = stream.readline()
            assert status.split()[1] == b"101", status
            while (header := stream.readline()) != b"\r\n":
                assert header, "incomplete watch upgrade"
            yield
            opcode, length = stream.read(2)
            assert opcode == 0x81
            if length == 126:
                length = int.from_bytes(stream.read(2), "big")
            assert json.loads(stream.read(length))["path"] == node_path


def exercise_conversation_listener(send, origin, human, cli):
    with TemporaryDirectory() as temporary:
        root = Path(temporary).resolve()
        adapter = root / "adapter.sh"
        adapter.write_text(r"""#!/bin/sh
IFS= read -r prompt || test -n "$prompt" || exit 1
case "$prompt" in
  interrupted-*)
    printf 'started' > "$HOME/in-flight"
    while :; do :; done ;;
  "Only the signed delivery can read this")
    test ! -e "$HOME/previous" || exit 1
    printf 'fresh turn' > "$HOME/previous" ;;
  *) exit 1 ;;
esac
printf '%s\n' '{"text":"Private fixture reply"}'
""")
        adapter.chmod(0o700)
        data = root / "listener"
        home = root / "fixture-home"
        home.mkdir(mode=0o700)
        env = {"HOME":str(home), "PATH":"/usr/bin:/bin"}
        base = [str(cli.resolve()), "--origin", origin, "human-listener", "--root", str(data)]

        def command(*args):
            process = subprocess.run([*base, *map(str, args)], env=env, capture_output=True, text=True, timeout=45)
            assert process.returncode == 0, (args[0], process.stderr)
            return process.stdout.strip()

        command("init", "--engine", adapter, "--simulator-project", "second")
        manifest = json.loads(command("prepare", "--human", human, "--agent", "assistant",
                                      "--scope", "second", "/task/allowed/"))
        reviewed = send("POST", SESSION + "/review", manifest)
        reviewed_bytes = root / "reviewed.json"
        reviewed_bytes.write_text(reviewed["manifest"])
        proof = command("proof", reviewed_bytes)
        session = send("POST", SESSION + "/open", {"review":reviewed["review"],"worker_proof":proof})["session"]
        conversation = "/v1/passkeys/conversations"
        preface = "Only the signed delivery can read this"
        send("POST", conversation + "/open", {
            "id":"cli","agent":"assistant","project":"second","scope":"/task/allowed/","retention_seconds":3600,
        })
        send("POST", conversation + "/cli/messages", {"id":"prompt","text":preface})
        run = ["run","--worker",manifest["worker"],"--session",session,"--project","second",
               "--request","conversation-cli","--conversation","cli","--message","prompt"]
        def wait_until(predicate):
            deadline = perf_counter() + 12
            while not predicate() and perf_counter() < deadline:
                sleep(0.025)
            assert predicate()

        def start_listener():
            process = subprocess.Popen([*base, "serve"], env=env, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL)
            wait_until(lambda: json.loads(command("status"))["ready"])
            return process

        expires = send("POST", conversation + "/open", {
            "id":"interrupted-expiry","agent":"assistant","project":"second",
            "scope":"/task/allowed/","retention_seconds":60,
        })["expires_at"]
        send("POST", conversation + "/interrupted-expiry/messages", {"id":"prompt","text":"interrupted-expiry"})
        listener_process = start_listener()
        try:
            result = json.loads(command(*run))
            assert result["outcome"] == "succeeded", result
            assert "output" not in result
            assert json.loads(command(*run)) == result
            stream = send("POST", conversation + "/cli/events", {"after":1})["events"]
            assert [(event["kind"], event["body"]["text"]) for event in stream] == [
                ("agent_message", "Private fixture reply"),
            ]
            files = data / "runs" / manifest["worker"] / "second" / "conversation-cli"
            assert not (files / "engine-in").exists()
            assert "Private fixture reply" not in (files / "result.json").read_text()
            simulator = data / "simulator"
            instances = simulator / "instances.db"
            def simulated_request(name, mode):
                send("POST", conversation + "/cli/messages", {"id":name,"text":preface})
                return [*run[:-6], "--request", name, "--conversation", "cli",
                        "--message", name, "--simulated", mode]

            def arm_fault(number):
                with closing(sqlite3.connect(instances)) as db, db:
                    assert db.execute("UPDATE metadata SET fault=? WHERE fault IS NULL", (number,)).rowcount == 1

            unavailable = json.loads(command(*simulated_request("no-warm", "warm")))
            assert unavailable["outcome"] == "uncertain", unavailable
            assert not (files.parent / "no-warm" / "supervisor-intent").exists()

            arm_fault(1)  # Lose the first create reply. Reconcile the exact instance.
            cold = simulated_request("cold", "cold")
            started = perf_counter()
            cold_reply = json.loads(command(*cold))
            assert cold_reply["outcome"] == "succeeded"
            assert cold_reply["placement"] == {"provider":"simulator","mode":"cold"}
            cold_ms = (perf_counter() - started) * 1000
            warm_owner = json.loads((simulator / "warm-owner").read_bytes())
            warm = simulated_request("warm", "warm")
            started = perf_counter()
            warm_reply = json.loads(command(*warm))
            assert warm_reply["outcome"] == "succeeded"
            assert warm_reply["placement"] == {"provider":"simulator","mode":"warm"}
            warm_ms = (perf_counter() - started) * 1000
            assert json.loads((simulator / "warm-owner").read_bytes()) == warm_owner
            assert not (files.parent / "warm" / "home").exists()
            assert not (files.parent / "cold" / "home").exists()
            changed = subprocess.run([*base, *warm[:-1], "cold"], env=env,
                                     capture_output=True, timeout=5)
            assert changed.returncode != 0
            with closing(sqlite3.connect(instances)) as db:
                assert db.execute("SELECT count(*) FROM instances").fetchone()[0] == 1
                assert db.execute("SELECT count(*) FROM warm_loans").fetchone()[0] == 0

            arm_fault(0)  # Provider queues create, then cancellation must fence it.
            delayed = json.loads(command(*simulated_request("delayed", "cold")))
            assert delayed["outcome"] == "uncertain", delayed
            assert not (files.parent / "delayed" / "supervisor-intent").exists()
            with closing(sqlite3.connect(instances)) as db:
                assert db.execute("SELECT count(*) FROM instances WHERE status=2").fetchone()[0] == 1

            local = simulated_request("local-after-faults", "cold")[:-2]
            local_reply = json.loads(command(*local))
            assert local_reply["outcome"] == "succeeded" and "placement" not in local_reply
            print(f"signed simulated coding turn cold {cold_ms:.1f} ms, warm {warm_ms:.1f} ms",
                  flush=True)
            for removal, payload in (("delete", {}), ("cancel", {}), ("prune", {"through":1}), ("expiry", None)):
                thread = f"interrupted-{removal}"
                route = conversation + "/" + thread
                if removal == "expiry":
                    sleep(max(0, expires - time() - 8))
                else:
                    send("POST", conversation + "/open", {
                        "id":thread,"agent":"assistant","project":"second","scope":"/task/allowed/","retention_seconds":3600,
                    })
                    send("POST", route + "/messages", {"id":"prompt","text":thread})
                args = [*run[:-6],"--request",thread,"--conversation",thread,"--message","prompt"]
                if removal == "delete":
                    args += ["--simulated", "warm"]
                abandoned = files.parent / thread
                with subprocess.Popen([*base, *args], env=env, stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL) as interrupted:
                    try:
                        wait_until(lambda: (abandoned / "home" / "in-flight").exists())
                        assert not any((abandoned / name).exists() for name in ("engine-in", "engine-out"))
                    finally:
                        listener_process.kill()
                        listener_process.wait(timeout=5)
                        if interrupted.poll() is None:
                            interrupted.kill()
                if removal == "delete":
                    # Upgrade recovery has to recognize a legacy named payload
                    # even when the old listener never recorded cleanup intent.
                    legacy = abandoned / "engine-in"
                    legacy.write_text(thread)
                    legacy.chmod(0o600)
                    (abandoned / "cleanup-needed").unlink()
                if removal == "expiry":
                    sleep(max(0, expires - time() + 1))
                    send("POST", route + "/info", {}, status=410)
                else:
                    send("POST", route + "/" + removal, payload)
                listener_process = start_listener()
                wait_until(lambda: not (abandoned / "home").exists())
                assert not (abandoned / "engine-in").exists()
                replay = subprocess.run([*base, *args], env=env, capture_output=True, timeout=5)
                assert replay.returncode != 0 and not (abandoned / "home").exists()
                next_run = [*run[:-6],"--request",thread + "-next","--conversation","cli","--message",thread]
                send("POST", conversation + "/cli/messages", {"id":thread,"text":preface})
                assert json.loads(command(*next_run))["outcome"] == "succeeded"
                retired = json.loads(command("cancel", "--worker", manifest["worker"],
                                             "--project", "second", "--request", thread))
                assert (retired["state"], retired["outcome"]) == ("cancelled", "uncertain")
                if removal == "delete":
                    assert (abandoned / "provider-released").exists()
                    with closing(sqlite3.connect(instances)) as db:
                        assert db.execute("SELECT count(*) FROM warm_loans").fetchone()[0] == 0
            print("HAC17: interrupted conversation restart and rollback", flush=True)
        finally:
            if (data / "control.sock").exists():
                command("drain")
                limit = perf_counter() + 5
                while (data / "control.sock").exists() and perf_counter() < limit:
                    sleep(0.025)
                assert not (data / "control.sock").exists()
            if listener_process.poll() is None:
                listener_process.kill()
            listener_process.wait(timeout=5)


def exercise(browser, origin, listener, signer, profile=False, run_fixture=None, conversation_cli=None, state_root=None):
    with browser.new_context() as context:
        page = context.new_page()
        human = principal(signer, origin, 2)
        directory = principal(signer, origin, 3)

        def send(method, path, data=None, actor=2, status=200):
            return fetch(context, signer, origin, method, path, data, actor=actor, status=status)

        send("POST", DEPLOYMENT + "/epochs", {"id": "directory", "recipient": directory}, 1, 201)
        for project in ("work", "second", "hidden"):
            send("POST", f"/projects/{project}/bootstrap", actor=3, status=201)
            send("POST", f"/projects/{project}/nodes", {
                "id": "record", "title": project, "path": "/task/allowed/",
                "document": {"description": "Document visible through the regular human API"},
            }, 3, 201)
        send("POST", "/projects/work/nodes", {
            "id": "outside", "title": "outside", "path": "/task/excluded/",
        }, 3, 201)
        for project in ("work", "second"):
            for role in ("viewer", "contributor"):
                send("POST", DEPLOYMENT + "/roles", {
                    "id": f"{project}-{role}", "parent_id": "directory", "recipient": human,
                    "role": role, "project": project,
                }, 3, 201)
        send("POST", DEPLOYMENT + "/agents", {"id": "assistant", "name": "Assistant"}, 3, 201)
        send("POST", DEPLOYMENT + "/agents/assistant/grants", {
            "id": "can-use", "principal": human, "actions": ["converse"],
        }, 3, 201)
        send("POST", SESSION + "/review", {}, status=403)
        register_passkey(page, context, signer, origin, human)
        install_browser_signer(page, signer, origin, human, 2, SESSION)
        assert page.goto(origin + "/v1/deployment/request").ok
        page.locator("#account").fill(human)
        page.get_by_role("button", name="Sign in with a passkey").click()
        expect(page.locator("#session")).to_contain_text(human)
        page.get_by_role("button", name="Connect browser signer").click()

        if os.environ.get("TIX_CONVERSATIONS"):
            conversation = "/v1/passkeys/conversations"
            opened = send("POST", conversation + "/open", {
                "id":"thread","agent":"assistant","project":"work","scope":"/task/allowed/","retention_seconds":3600,
            })
            assert opened["id"] == "thread" and opened["project"] == "work"
            send("POST", conversation + "/open", {
                "id":"thread","agent":"assistant","project":"work","scope":"/task/allowed/","retention_seconds":3601,
            }, status=409)
            thread = conversation + "/thread"
            assert send("POST", thread + "/attachments/list", {}) == {"attachments":[]}
            if os.environ.get("TIX_CONVERSATION_ATTACHMENTS"):
                send("POST", conversation + "/open", {"id":"attachment-thread","agent":"assistant",
                    "project":"work","scope":"/task/allowed/","retention_seconds":3600})
                ordinary_thread = thread
                thread = conversation + "/attachment-thread"
                artifact = "a" * 32
                artifact_path = "/projects/work/artifacts/" + artifact
                public_url = "https://example.invalid/attachment"
                send("PUT", artifact_path, {"url":public_url,"provenance":"conversation fixture"})
                before = send("GET", "/projects/work/nodes/record")
                message = send("POST", thread + "/messages", {"id":"attachment-message","text":"See attachment"})
                request = {"id":"reference","source_project":"work","artifact":artifact,"message":"attachment-message"}
                created = send("POST", thread + "/attachments/attach", request)
                assert created["model_access"] == "none"
                assert send("POST", thread + "/attachments/attach", request) == created
                attached = send("POST", thread + "/attachments/reference/inspect", {})
                assert attached["url"] == public_url and attached["sha256"] == created["sha256"]
                assert send("GET", "/projects/work/nodes/record") == before
                send("POST", thread + "/attachments/list", {}, 3, 403)
                send("POST", thread + "/attachments/attach", {**request,"id":"denied","source_project":"hidden"}, status=404)
                viewer = "attachment-viewer"
                send("POST", f"/projects/{viewer}/bootstrap", actor=3, status=201)
                send("POST", DEPLOYMENT + "/roles", {
                    "id":"attachment-viewer-role","parent_id":"directory","recipient":human,
                    "role":"viewer","project":viewer,
                }, 3, 201)
                if os.environ.get("TIX_ATTACHMENT_DELEGATIONS"):
                    temporary_writer = "attachment-temporary-writer"
                    send("POST", DEPLOYMENT + "/roles", {
                        "id":temporary_writer,"parent_id":"directory","recipient":human,
                        "role":"contributor","project":viewer,
                    }, 3, 201)
                    delegated_thread = conversation + "/attachment-read-only"
                    send("POST", conversation + "/open", {
                        "id":"attachment-read-only","agent":"assistant","project":viewer,
                        "scope":"/task/allowed/","retention_seconds":3600,
                    })
                    send("POST", DEPLOYMENT + f"/grants/{temporary_writer}/revoke", {}, actor=3)
                    assert send("POST", delegated_thread + "/info", {})["project"] == viewer
                    send("POST", delegated_thread + "/attachment-delegations/issue",
                         {"id":"9"*32,"recipient":human,"ttl_seconds":120}, status=403)
                readonly = f"/projects/{viewer}/artifacts/{artifact}"
                send("PUT", readonly, {"url":public_url,"provenance":"viewer fixture"}, actor=3)
                send("PUT", readonly.replace(artifact,"b"*32), {"url":public_url,"provenance":"denied"},
                     status=403)
                reference = send("POST", thread + "/attachments/attach",
                                 {**request,"id":"read-only","source_project":viewer})
                assert reference["artifact"] == artifact
                def holds():
                    records = []
                    for database in state_root.rglob("*.sqlite*"):
                        if database.suffix not in (".sqlite", ".sqlite3"):
                            continue
                        with closing(sqlite3.connect(database.as_uri()+"?mode=ro", uri=True)) as db:
                            if db.execute("SELECT 1 FROM sqlite_schema WHERE name='artifact_source_holds'").fetchone():
                                records.extend(db.execute("SELECT key,state FROM artifact_source_holds WHERE artifact=? AND destination='conversations'",(artifact,)))
                    return dict(records)

                first = holds()
                assert len(first) == 1 and next(iter(first.values())) in ("reserved", "confirmed"), first
                expires = None
                if os.environ.get("TIX_ATTACHMENT_TIMERS"):
                    expires = send("POST", conversation + "/open", {"id":"attachment-expiry","agent":"assistant",
                        "project":"work","scope":"/task/allowed/","retention_seconds":60})["expires_at"]
                    expiring_thread = conversation + "/attachment-expiry"
                    send("POST", expiring_thread + "/attachments/attach",
                         {"id":"expires","source_project":"work","artifact":artifact})
                assert send("POST", thread + "/attachments/reference/detach", {}) == {"id":"reference","detached":1}
                assert send("POST", thread + "/attachments/reference/detach", {}) == {"id":"reference","detached":1}
                assert send("GET", artifact_path)["url"] == public_url
                send("POST", thread + "/prune", {"through":message["seq"]})
                assert send("POST", thread + "/attachments/list", {}) == {"attachments":[]}
                assert send("GET", readonly)["url"] == public_url
                end = perf_counter() + 10
                while not all(holds().get(key) == "released" for key in first):
                    assert perf_counter() < end, holds()
                    sleep(.05)
                if expires is not None:
                    sleep(max(0, expires - time() + 1))
                    end = perf_counter() + 10
                    while len(holds()) != 2 or any(value != "released" for value in holds().values()):
                        assert perf_counter() < end, holds()
                        sleep(.05)
                    send("POST", expiring_thread + "/attachments/list", {}, status=410)
                    assert send("GET", artifact_path)["url"] == public_url
                    print("HAC17: conversation attachment timer", flush=True)
                send("POST", DEPLOYMENT + "/grants/attachment-viewer-role/revoke", {}, actor=3)
                if os.environ.get("TIX_ATTACHMENT_DELEGATIONS"):
                    grants = thread + "/attachment-delegations"
                    send("POST", thread + "/attachments/attach", {
                        "id":"shared","source_project":"work","artifact":artifact,
                    })
                    for key, recipient, actor in (("b",human,2),("c",directory,3)):
                        delegation = key * 32
                        active = send("POST", grants + "/issue",
                                      {"id":delegation,"recipient":recipient,"ttl_seconds":120,"attachments":["shared"]})
                        assert active["id"] == delegation
                        base = f"/projects/work/conversation-attachments/{delegation}"
                        with browser.new_context() as headless:
                            def api(action, data, status=200, signer_actor=actor, route=base):
                                return fetch(headless, signer, origin, "POST", route + "/" + action,
                                             data, actor=signer_actor, status=status)
                            assert [row["id"] for row in api("list",{})["attachments"]] == ["shared"]
                            api("list",{},status=404,signer_actor=(3 if actor==2 else 2))
                            api("list",{},status=404,route=base.replace("/work/","/second/"))
                            if actor == 2:
                                for n in range(16):
                                    api("attach",{"id":f"missing-{n}","artifact":"0"*32},status=404)
                            row = api("attach",{"id":"delegated-"+key,"artifact":artifact})
                            assert row["id"]=="delegated-"+key
                            assert "message" not in row and "source_project" not in row
                            assert [item["id"] for item in api("list",{})["attachments"]] == ["delegated-"+key,"shared"]
                            api("detach",{"id":"shared"},status=404)
                            assert api("detach",{"id":"delegated-"+key}) == {"id":"delegated-"+key,"detached":1}
                            send("POST", grants + "/" + delegation + "/revoke", {})
                            api("list",{},status=404)
                    recipient = principal(signer, origin, 4)
                    send("POST", DEPLOYMENT + "/roles", {
                        "id":"delegated-reader","parent_id":"directory","recipient":recipient,
                        "role":"viewer","project":"work",
                    }, 3, 201)
                    agent_grants = DEPLOYMENT + "/agents/assistant/grants"
                    send("POST", agent_grants, {
                        "id":"role-converse","project":"work","minimum_role":"viewer","actions":["converse"],
                    }, 3, 201)
                    send("POST", agent_grants, {
                        "id":"discover-only","principal":recipient,"actions":["discover"],
                    }, 3, 201)
                    send("POST", DEPLOYMENT + "/agents", {"id":"other-agent","name":"Other"}, 3, 201)
                    send("POST", DEPLOYMENT + "/agents/other-agent/grants", {
                        "id":"different-agent","principal":recipient,"actions":["converse"],
                    }, 3, 201)
                    grant = {"id":"d"*32,"recipient":recipient,"ttl_seconds":120,"attachments":["shared"]}
                    send("POST", grants + "/issue", grant, status=404)
                    send("POST", agent_grants, {
                        "id":"direct-recipient","principal":recipient,"actions":["converse"],
                    }, 3, 201)
                    send("POST", grants + "/issue", grant)
                    base = f"/projects/work/conversation-attachments/{grant['id']}"
                    with browser.new_context() as headless:
                        def recipient_api(action, body, status=200):
                            return fetch(headless, signer, origin, "POST", f"{base}/{action}",
                                         body, actor=4, status=status)
                        assert [item["id"] for item in recipient_api("list",{})["attachments"]] == ["shared"]
                        attachment = {"id":"recipient-file","artifact":artifact}
                        recipient_api("attach",attachment,status=404)
                        send("POST", DEPLOYMENT + "/roles", {
                            "id":"delegated-writer","parent_id":"directory","recipient":recipient,
                            "role":"contributor","project":"work",
                        }, 3, 201)
                        assert recipient_api("attach",attachment)["id"] == attachment["id"]
                        send("POST", DEPLOYMENT + "/grants/delegated-writer/revoke", {}, actor=3)
                        assert {item["id"] for item in recipient_api("list",{})["attachments"]} == {
                            "shared",attachment["id"],
                        }
                        recipient_api("detach",{"id":attachment["id"]},status=404)
                        send("POST", agent_grants + "/direct-recipient/revoke", {}, actor=3)
                        recipient_api("list",{},status=404)
                        temporary_issuer = principal(signer, origin, 5)
                        send("POST", DEPLOYMENT + "/epochs", {
                            "id":"temporary-delegation-issuer","recipient":temporary_issuer,
                        }, 1, 201)
                        send("POST", agent_grants, {
                            "id":"temporary-converse","principal":recipient,"actions":["converse"],
                        }, 5, 201)
                        recipient_api("list",{})
                        send("POST", DEPLOYMENT + "/grants/temporary-delegation-issuer/revoke", {}, actor=1)
                        recipient_api("list",{},status=404)

                        expires = int(time()) + 3
                        send("POST", agent_grants, {
                            "id":"expiring-converse","principal":recipient,"actions":["converse"],
                            "expires_at":expires,
                        }, 3, 201)
                        recipient_api("list",{})
                        sleep(max(0, expires - time() + .1))
                        recipient_api("list",{},status=404)
                    print("HAC17: signed conversation attachment delegation", flush=True)
                thread = ordinary_thread
            send("POST", thread + "/events", {"after":0}, 3, 403)
            with browser.new_context() as outsider:
                visitor = outsider.new_page()
                register_passkey(visitor, outsider, signer, origin, directory, actor=3)
                assert visitor.goto(origin + "/v1/deployment/request").ok
                visitor.locator("#account").fill(directory)
                visitor.get_by_role("button", name="Sign in with a passkey").click()
                expect(visitor.locator("#session")).to_contain_text(directory)
                fetch(outsider, signer, origin, "POST", thread + "/info", {}, actor=3, status=404)
                assert fetch(outsider, signer, origin, "POST", conversation + "/open", {
                    "id":"thread","agent":"assistant","retention_seconds":3600,
                }, actor=3)["project"] is None
                assert send("POST", thread + "/info", {})["project"] == "work"
                if profile:
                    for index in range(127):
                        id = f"retained-{index}"
                        fetch(outsider, signer, origin, "POST", conversation + "/open", {
                            "id":id,"agent":"assistant","retention_seconds":3600,
                        }, actor=3)
                        fetch(outsider, signer, origin, "POST", f"{conversation}/{id}/cancel", {}, actor=3)
                    extra = {"id":"over-limit","agent":"assistant","retention_seconds":3600}
                    fetch(outsider, signer, origin, "POST", conversation + "/open", extra, actor=3, status=409)
                    assert fetch(outsider, signer, origin, "POST", conversation + "/retained-0/delete",
                                 {}, actor=3) == {"deleted":True}
                    fetch(outsider, signer, origin, "POST", conversation + "/open", extra, actor=3)

            send("POST", conversation + "/open", {
                "id":"personal","agent":"assistant","retention_seconds":3600,
            })
            send("POST", conversation + "/personal/actions",
                 {"id":"no-context","action":{"kind":"read_ticket","id":"record"}}, status=400)
            message = {"id":"first","text":"Review the current ticket"}
            initial = send("POST", thread + "/messages", message)
            assert initial == {"id":"first","seq":1}
            assert send("POST", thread + "/messages", message) == initial
            send("POST", thread + "/messages", {**message,"text":"conflict"}, status=409)
            count = 32 if profile else 3
            started = perf_counter()
            for seq in range(2,count+1):
                assert send("POST", thread + "/messages",
                            {"id":f"message-{seq}","text":"Follow-up"})["seq"] == seq
            assert send("POST", thread + "/events", {"after":0,"limit":1})["more"]
            events = send("POST", thread + "/events", {"after":1})["events"]
            assert [item["seq"] for item in events] == list(range(2,count+1))
            assert [item["actor"] for item in events] == [human] * (count-1)
            assert send("POST", thread + "/prune", {"through":1}) == {"pruned_through":1}
            stale = send("POST", thread + "/events", {"after":0}, status=410)
            assert stale["resume_after"] == 1
            assert send("POST", thread + "/messages", message) == initial
            send("POST", DEPLOYMENT + "/grants", {
                "id":"history-only","parent_id":"directory","recipient":human,"project":"work",
                "branch":"/history/","actions":["read","append"],
            }, 3, 201)
            send("POST", conversation + "/open", {
                "id":"history","agent":"assistant","project":"work","scope":"/history/","retention_seconds":3600,
            })
            send("POST", conversation + "/history/actions", {"id":"wrong-tree","action":{
                "kind":"edit_ticket_title","id":"record","expected_version":1,"title":"Wrong tree",
            }}, status=404)
            readonly = {"id":"read","action":{"kind":"read_ticket","id":"record"}}
            assert send("POST", thread + "/actions", readonly)["state"] == "ready"
            mutation = {"id":"title","action":{
                "kind":"edit_ticket_title","id":"record","expected_version":1,"title":"Reviewed title",
            }}
            send("POST", thread + "/actions", {"id":"control-char","action":{
                "kind":"edit_ticket_title","id":"record","expected_version":1,"title":"First\nsecond",
            }}, status=400)
            compiled = send("POST", thread + "/actions", mutation)
            assert compiled["state"] == "pending"
            send("POST", thread + "/actions/title/approve", {"digest":"f"*64}, status=409)
            approval = {"digest":compiled["digest"]}
            approved = send("POST", thread + "/actions/title/approve", approval)
            assert approved == send("POST", thread + "/actions/title/approve", approval)
            assert approved["state"] == "ready"
            assert send("GET", "/projects/work/nodes/record", actor=3)["title"] == "work"
            send("POST", thread + "/actions", {"id":"hidden","action":{
                "kind":"propose_ontology_patch","destination":"/spec/hidden/","source":"test",
                "expected_version":0,"add":"<urn:a> <urn:b> <urn:c> .","retract":"",
            }}, status=404)
            if profile:
                print(f"Conversation fixture wrote {count-1} messages and checked paging in {perf_counter()-started:.3f}s",
                      flush=True)
            assert send("POST", thread + "/cancel", {}) == {"cancelled":True}
            if profile:
                for index in range(65):
                    id = f"released-{index}"
                    send("POST", conversation + "/open",
                         {"id":id,"agent":"assistant","retention_seconds":60})
                    send("POST", conversation + "/" + id + "/cancel", {})

            send("POST", thread + "/messages", {"id":"too-late","text":"Cancelled"}, status=409)


        def manifest(actor, projects, mode=None):
            data = {
                "origin": origin, "human": human, "device": human, "worker": principal(signer, origin, actor),
                "agent": "assistant", "nonce": f"manifest-{actor}",
                "expires_at": int(time()) + 240, "projects": projects,
            }
            if mode:
                data["mode"] = mode
            return data

        def open_session(actor, projects, mode=None, lifetime=None):
            request = manifest(actor, projects, mode)
            if lifetime:
                request["expires_at"] = int(time()) + lifetime
            review = send("POST", SESSION + "/review", request)
            proof = signature(signer, origin, "POST", SESSION + "/proof", review["manifest"].encode(), actor)
            control = {"review": review["review"], "worker_proof": proof}
            opened = send("POST", SESSION + "/open", control)
            send("POST", SESSION + "/open", control, status=403)
            return opened["session"]

        # Use the browser controls for the default read-only session.
        page.get_by_text("Delegate an agent session", exact=True).click()
        form = page.locator("#agent-session-review")
        form.locator("[name=agent]").fill("assistant")
        form.locator("[name=worker]").fill(principal(signer, origin, 20))
        form.get_by_role("button", name="Find accessible projects").click()
        expect(form.locator("[name=project] option")).to_have_count(2)
        assert form.locator("[name=project] option").all_text_contents() == ["second", "work"]
        form.locator("[name=project]").select_option("work")
        form.get_by_role("button", name="Review exact access").click()
        expect(page.locator("#agent-session-open")).to_be_visible()
        assert set(json.loads(page.locator("#agent-session-manifest").input_value())["projects"]) == {"work"}
        form.locator("[name=selection]").select_option("all")
        form.get_by_role("button", name="Review exact access").click()
        expect(page.locator("#agent-session-open")).to_be_visible()
        assert set(json.loads(page.locator("#agent-session-manifest").input_value())["projects"]) == {"work", "second"}
        form.locator("[name=selection]").select_option("custom")
        form.locator("[name=projects]").fill("work /task/allowed/")
        form.get_by_role("button", name="Review exact access").click()
        expect(page.locator("#agent-session-open")).to_be_visible()
        reviewed = page.locator("#agent-session-manifest").input_value()
        assert json.loads(reviewed)["mode"] == "read-only"
        assert json.loads(reviewed)["projects"] == {"work": ["/task/allowed/"]}
        page.locator("#agent-session-open [name=proof]").fill(
            signature(signer, origin, "POST", SESSION + "/proof", reviewed.encode(), 20))
        page.get_by_role("button", name="Confirm and open session").click()
        expect(page.locator("#agent-session-active")).to_be_visible()
        read = page.locator("#agent-session-id").input_value()
        target = f"/projects/work/agent-session/{read}/nodes/record"
        assert send("GET", target, actor=20)["title"] == "work"
        send("GET", target, actor=21, status=403)
        send("GET", target.replace("/work/", "/second/"), actor=20, status=403)
        outside = send("GET", target.replace("record", "outside"), actor=20, status=404)
        assert outside == send("GET", target.replace("record", "missing"), actor=20, status=404)
        send("PATCH", target, {"expected_version": 1, "title": "blocked"}, 20, 403)
        send("GET", f"/projects/work/agent-session/{read}/secrets", actor=20, status=403)
        send("GET", "/projects/work/nodes/record", actor=20, status=403)
        send("POST", DEPLOYMENT + "/grants", {}, 20, 403)
        form.get_by_role("button", name="Review exact access").click()
        expect(page.locator("#agent-session-open")).to_be_visible()
        expect(page.locator("#agent-session-cancel")).to_be_visible()
        assert page.locator("#agent-session-id").input_value() == read
        cancel_path = SESSION + "/cancel"
        cancel_body = json.dumps({"session": read}, separators=(",", ":")).encode()
        cancel_headers = {
            "Authorization": signature(signer, origin, "POST", cancel_path, cancel_body, 2),
            "Content-Type": "application/json",
        }
        # The first cancel takes effect, but the browser never sees its response.
        assert context.request.post(origin + cancel_path, data=cancel_body, headers=cancel_headers).status == 200
        assert context.request.post(origin + cancel_path, data=cancel_body, headers=cancel_headers).status == 409
        send("POST", cancel_path, {"session": read}, actor=3, status=404)
        send("POST", cancel_path, {"session": "missing"}, status=404)
        with page.expect_response(lambda response: response.url == origin + cancel_path) as retried:
            page.get_by_role("button", name="Cancel session").click()
        assert retried.value.status == 200
        expect(page.locator("#agent-session-active")).to_be_hidden()
        send("GET", target, actor=20, status=403)

        send("POST", SESSION + "/review", manifest(21, {"work": ["/task/"]}, "admin"), status=403)
        send("POST", SESSION + "/review", manifest(21, {"hidden": ["/task/"]}), status=403)
        encoded = json.dumps(manifest(21, {"work": ["/task/allowed/"]}), separators=(",", ":")).encode()
        review_headers = {"Authorization":signature(signer, origin, "POST", SESSION + "/review", encoded, 2),
                          "Content-Type":"application/json"}
        original = context.request.post(origin + SESSION + "/review", data=encoded, headers=review_headers)
        assert original.status == 200
        altered = original.json()
        sleep(1.1)
        replay = context.request.post(origin + SESSION + "/review", data=encoded, headers=review_headers)
        assert replay.status == 409
        wrong = signature(signer, origin, "POST", SESSION + "/proof", b"{}", 21)
        send("POST", SESSION + "/open", {"review": altered["review"], "worker_proof": wrong}, status=403)

        write = open_session(22, {"work": ["/task/allowed/"], "second": ["/task/allowed/"]}, "read-write")
        if run_fixture:
            run_fixture(send, write, origin, signer, open_session)
        if os.environ.get("TIX_CONVERSATIONS"):
            run_thread = conversation + "/run-thread"
            send("POST", conversation + "/open", {
                "id":"run-thread","agent":"assistant","project":"work","scope":"/task/allowed/","retention_seconds":3600,
            })
            send("POST", run_thread + "/messages", {"id":"prompt","text":"Read record"})
            send("POST", run_thread + "/messages", {"id":"other-prompt","text":"Not queued"})
            outside_action = send("POST", run_thread + "/actions", {
                "id":"outside","action":{"kind":"read_ticket","id":"outside"},
            })
            read_action = send("POST", run_thread + "/actions", {
                "id":"read","action":{"kind":"read_ticket","id":"record"},
            })
            edit_action = send("POST", run_thread + "/actions", {"id":"edit","action":{
                "kind":"edit_ticket_title","id":"record","expected_version":1,"title":"Scoped edit",
            }})
            runs = "/v1/deployment/agent-runs"
            reserve = {"session":write,"project":"work","listener":"qa","request":"conversation",
                       "conversation":"run-thread","message":"prompt","write":True}
            admitted = send("POST", runs + "/reserve", reserve, actor=22)
            assert send("POST", runs + "/reserve", reserve, actor=22) == admitted
            send("POST", runs + "/reserve", {**reserve,"message":"other-prompt"}, actor=22, status=409)
            binding = {key:admitted[key] for key in ("run","epoch","session","project")}
            delivery = {"binding":binding,"request":reserve["request"],"message":"prompt"}
            control = {"binding":binding,"request":reserve["request"],"listener":"qa"}
            send("POST", run_thread + "/deliver", delivery, actor=22, status=409)
            send("POST", runs + "/dispatch", control, actor=22)
            send("POST", run_thread + "/deliver", delivery, actor=21, status=403)
            send("POST", run_thread + "/deliver", {**delivery,"message":"missing"}, actor=22, status=404)
            with browser.new_context() as worker_context:
                assert fetch(worker_context, signer, origin, "POST", run_thread + "/deliver",
                             delivery, actor=22)["text"] == "Read record"
            reply = {"delivery":delivery,"id":"reply","text":"Read complete"}
            def concurrent_reply():
                path = run_thread + "/agent-events"
                raw = json.dumps(reply, separators=(",", ":")).encode()
                headers = {
                    "Authorization":signature(signer, origin, "POST", path, raw, 22),
                    "Content-Type":"application/json","Origin":origin,
                }
                with urlopen(Request(origin + path, data=raw, headers=headers), timeout=5) as response:
                    return json.load(response)
            with ThreadPoolExecutor(max_workers=2) as simultaneous:
                first = simultaneous.submit(concurrent_reply)
                second_reply = simultaneous.submit(concurrent_reply)
                receipt = first.result()
                assert receipt == second_reply.result()
            assert send("POST", run_thread + "/agent-events", reply, actor=22) == receipt
            send("POST", run_thread + "/agent-events", {**reply,"text":"Changed"}, actor=22, status=409)
            send("POST", run_thread + "/agent-events",
                 {**reply,"id":"invalid","reasoning":"Private fixture reasoning"}, actor=22, status=400)
            events = send("POST", run_thread + "/events", {"after":0})["events"]
            assert [event["kind"] for event in events].count("agent_message") == 1
            execute = f"/projects/work/agent-session/{write}/conversations/run-thread/actions/"
            read_input = {"delivery":delivery,"digest":read_action["digest"]}
            assert send("POST", execute + "read", read_input, actor=22)["result"]["title"] == "work"
            denied = send("POST", execute + "outside",
                 {"delivery":delivery,"digest":outside_action["digest"]}, actor=22, status=404)
            unknown = send("POST", run_thread + "/actions", {
                "id":"unknown","action":{"kind":"read_ticket","id":"missing"},
            })
            missing = send("POST", execute + "unknown",
                 {"delivery":delivery,"digest":unknown["digest"]}, actor=22, status=404)
            assert missing == denied
            edit_input = {"delivery":delivery,"digest":edit_action["digest"]}
            send("POST", execute + "edit", edit_input, actor=22, status=404)
            send("POST", run_thread + "/actions/edit/approve", {"digest":edit_action["digest"]})
            edited = send("POST", execute + "edit", edit_input, actor=22)
            assert send("POST", execute + "edit", edit_input, actor=22) == edited
            assert send("GET", "/projects/work/nodes/record", actor=3)["title"] == "Scoped edit"
            approver = principal(signer, origin, 28)
            send("POST", DEPLOYMENT + "/roles", {
                "id":"approval-admin","parent_id":"directory","recipient":human,
                "role":"project-administrator","project":"work",
            }, 3, 201)
            send("POST", DEPLOYMENT + "/devices/prepare", {"device":approver}, status=201)
            send("POST", DEPLOYMENT + "/devices/prove", {"owner":human}, 28)
            send("POST", DEPLOYMENT + "/devices/" + approver + "/enroll", {
                "id":"approval-device","parent_id":"approval-admin","recipient":approver,
                "project":"work","branch":"/task/allowed/","actions":["read","write"],
            }, status=201)
            revoked_approval = send("POST", run_thread + "/actions", {"id":"revoked-approval","action":{
                "kind":"edit_ticket_title","id":"record","expected_version":2,"title":"Do not execute",
            }})
            send("POST", run_thread + "/actions/revoked-approval/approve",
                 {"digest":revoked_approval["digest"]}, actor=28)
            send("POST", conversation + "/open", {
                "id":"other-project","agent":"assistant","project":"second",
                "scope":"/task/allowed/","retention_seconds":3600,
            })
            other_project = conversation + "/other-project"
            send("POST", other_project + "/messages", {"id":"keep","text":"Retained owner message"})
            for action, payload in (("info",{}),("delete",{}),("cancel",{}),("prune",{"through":1})):
                send("POST", other_project + "/" + action, payload, actor=28, status=403)
            assert send("POST", other_project + "/events", {"after":0})["events"][0]["body"]["text"] == "Retained owner message"
            send("POST", DEPLOYMENT + f"/devices/{approver}/revoke", {})
            send("POST", execute + "revoked-approval",
                 {"delivery":delivery,"digest":revoked_approval["digest"]}, actor=22, status=403)
            send("POST", DEPLOYMENT + "/grants/approval-admin/revoke", {}, actor=3)
            send("POST", run_thread + "/cancel", {})
            send("POST", run_thread + "/deliver", delivery, actor=22, status=404)
            send("POST", runs + "/guard", control, actor=22, status=404)
            send("POST", run_thread + "/agent-events", reply, actor=22, status=404)
            send("POST", execute + "read", read_input, actor=22, status=404)
            send("POST", runs + "/result", {**control,"outcome":"succeeded"}, actor=22)
            ontology_thread = conversation + "/ontology"
            send("POST", conversation + "/open", {
                "id":"ontology","agent":"assistant","project":"work","scope":"/spec/conversation/","retention_seconds":3600,
            })
            send("POST", "/projects/work/nodes", {
                "id":"ontology-record","title":"Scoped ontology","path":"/spec/conversation/",
            }, actor=3, status=201)
            send("POST", ontology_thread + "/messages", {"id":"prompt","text":"Suggest a graph change"})
            send("POST", ontology_thread + "/messages", {"id":"read-prompt","text":"Read the graph"})
            read_ontology = send("POST", ontology_thread + "/actions", {
                "id":"read","action":{"kind":"read_ontology","id":"ontology-record"},
            })
            patch = send("POST", ontology_thread + "/actions", {"id":"patch","action":{
                "kind":"propose_ontology_patch","destination":"/spec/conversation/graph/","source":"local",
                "expected_version":0,"add":'<urn:subject> <urn:predicate> "conversation" .',
                "retract":"",
            }})
            send("POST", ontology_thread + "/actions/patch/approve", {"digest":patch["digest"]})
            probes = {}
            for name, triple in (
                ("object-outside", "<urn:s> <urn:p> <urn:tixology:node:work:outside> ."),
                ("object-missing", "<urn:s> <urn:p> <urn:tixology:node:work:absent> ."),
                ("subject-outside", "<urn:tixology:node:work:outside> <urn:p> <urn:o> ."),
                ("subject-missing", "<urn:tixology:node:work:absent> <urn:p> <urn:o> ."),
            ):
                made = send("POST", ontology_thread + "/actions", {"id":name,"action":{
                    "kind":"propose_ontology_patch","destination":"/spec/conversation/graph/","source":name,
                    "expected_version":0,"add":triple,"retract":"",
                }})
                send("POST", ontology_thread + "/actions/" + name + "/approve", {"digest":made["digest"]})
                probes[name] = made["digest"]
            ontology_session = open_session(27, {"work":["/spec/conversation/"]}, "read-write")
            ontology_reserve = {**reserve,"session":ontology_session,"conversation":"ontology"}
            for writable in (False, True):
                request = "ontology-write" if writable else "ontology-read"
                message_id = "prompt" if writable else "read-prompt"
                run = send("POST", runs + "/reserve",
                           {**ontology_reserve,"request":request,"message":message_id,"write":writable}, actor=27)
                binding = {key:run[key] for key in ("run","epoch","session","project")}
                run_control = {"binding":binding,"request":request,"listener":"qa"}
                send("POST", runs + "/dispatch", run_control, actor=27)
                delivery = {"binding":binding,"request":request,"message":message_id}
                route = f"/projects/work/agent-session/{ontology_session}/conversations/ontology/actions/"
                response = send("POST", route + "read",
                                {"delivery":delivery,"digest":read_ontology["digest"]}, actor=27)
                assert response["result"]["title"] == "Scoped ontology"
                payload = {"delivery":delivery,"digest":patch["digest"]}
                response = send("POST", route + "patch", payload, actor=27, status=200 if writable else 403)
                if writable:
                    for name, digest in probes.items():
                        denial = send("POST", route + name, {"delivery":delivery,"digest":digest}, actor=27, status=404)
                        assert denial == missing
                    proposal = response["result"]["proposal"]
                    assert send("POST", route + "patch", payload, actor=27) == response
                    applied = send("POST", f"/projects/work/proposals/{proposal}/approve", {}, actor=3)
                    assert applied["outcome"] == "approved"
                send("POST", runs + "/result", {**run_control,"outcome":"succeeded"}, actor=27)
            send("POST", runs + "/reserve", {**ontology_reserve,"request":"already-delivered"},
                 actor=27, status=409)
            home = send("POST", DEPLOYMENT + "/home")["project"]
            home_session = open_session(29, {"work":["/task/allowed/"],home:["/task/"]})
            personal = conversation + "/personal"
            send("POST", personal + "/messages", {"id":"private","text":"Personal prompt"})
            private_reserve = {**reserve,"session":home_session,"conversation":"personal",
                               "request":"personal","message":"private","write":False}
            send("POST", runs + "/reserve", private_reserve, actor=29, status=404)
            private_run = send("POST", runs + "/reserve", {**private_reserve,"project":home}, actor=29)
            binding = {key:private_run[key] for key in ("run","epoch","session","project")}
            private_control = {"binding":binding,"request":"personal","listener":"qa"}
            send("POST", runs + "/dispatch", private_control, actor=29)
            private_delivery = {"binding":binding,"request":"personal","message":"private"}
            assert send("POST", personal + "/deliver", private_delivery, actor=29)["text"] == "Personal prompt"
            send("POST", runs + "/recover", private_control, actor=29)
            send("POST", runs + "/retire", private_control, actor=29)
            send("POST", runs + "/reserve",
                 {**private_reserve,"project":home,"request":"personal-duplicate"}, actor=29, status=409)
        if conversation_cli:
            exercise_conversation_listener(send, origin, human, conversation_cli)
        lane = f"/projects/work/agent-session/{write}"
        second = lane.replace("/work/", "/second/")
        one = {"path": "/task/allowed/new/", "title": "outside"}
        hidden_id = send("POST", lane + "/nodes", {**one, "id":"outside"}, 22, 400)
        assert hidden_id == send("POST", lane + "/nodes", {**one, "id":"missing"}, 22, 400)
        send("POST", lane.replace("/work/", "/never-initialized/") + "/nodes", one, 22, 403)
        with watch_creation(origin, listener, signer, "work", one["path"]):
            created = send("POST", lane + "/nodes", one, 22, 201)
            assert created["id"].startswith("session-")
            assert "duplicates" not in created and "document" not in created
        new = created["id"]
        ready = send("GET", "/projects/work/tasks/ready", actor=3)
        assert new not in {row["id"] for row in ready}, ready
        send("POST", f"/projects/work/tasks/{new}/accept", {}, actor=3)
        assert new in {row["id"] for row in send("GET", "/projects/work/tasks/ready", actor=3)}
        send("PATCH", second + "/nodes/record", {"expected_version": 1, "title": "Edited"}, 22)
        send("PATCH", lane + "/nodes/record", {
            "expected_version": 1, "title": "Smuggled", "document": {"workflow": "unsafe"},
        }, 22, 400)
        send("PUT", lane + "/priority/record", {"expected_version": 1, "priority": 2}, 22, 403)

        raw_signature = signature(signer, origin, "GET", lane + "/nodes/record", None, 22)
        headers = {"Authorization": raw_signature}
        response = context.request.get(origin + lane + "/nodes/record", headers=headers)
        assert response.status == 200 and "document" not in response.json()
        response = context.request.get(origin + lane + "/nodes/record", headers=headers)
        assert response.status == 409

        if profile:
            start = perf_counter()
            for _ in range(30):
                send("GET", lane + "/nodes/record", actor=22)
            print(f"30 authorized session reads: {perf_counter() - start:.3f}s", flush=True)

        send("POST", DEPLOYMENT + "/grants/work-contributor/revoke", {}, 3)
        send("PATCH", lane + "/nodes/record", {"expected_version": 1, "title": "Downgraded"}, 22, 403)
        send("GET", lane + "/nodes/record", actor=22)
        send("POST", DEPLOYMENT + "/grants/work-viewer/revoke", {}, 3)
        send("GET", lane + "/nodes/record", actor=22, status=403)
        send("GET", second + "/nodes/record", actor=22)

        revoked = open_session(23, {"second": ["/task/allowed/"]})
        another = f"/projects/second/agent-session/{revoked}/nodes/record"
        # A request racing revocation may be admitted before the revocation.
        with ThreadPoolExecutor(max_workers=2) as concurrent:
            def worker_read():
                request = Request(origin + another, headers={
                    "Authorization": signature(signer, origin, "GET", another, None, 23),
                })
                try:
                    with urlopen(request, timeout=5) as response:
                        return response.status
                except HTTPError as error:
                    with error:
                        return error.code
            pending = concurrent.submit(worker_read)
            send("POST", DEPLOYMENT + f"/keys/{principal(signer, origin, 23)}/revoke", {}, 1)
            assert pending.result() in (200, 403)
        send("GET", another, actor=23, status=403)
        send("POST", DEPLOYMENT + "/roles", {
            "id":"second-admin", "parent_id":"directory", "recipient":human,
            "role":"project-administrator", "project":"second",
        }, 3, 201)
        admin = open_session(26, {"second":["/task/allowed/"]}, "admin")
        admin_route = f"/projects/second/agent-session/{admin}"
        node = send("GET", admin_route + "/nodes/record", actor=26)
        priority = send("PUT", admin_route + "/priority/record",
                        {"expected_version":node["version"], "priority":2}, 26)
        assert priority["priority"] == 2

        device = principal(signer, origin, 24)
        send("POST", DEPLOYMENT + "/devices/prepare", {"device":device}, status=201)
        send("POST", DEPLOYMENT + "/devices/prove", {"owner":human}, 24)
        send("POST", DEPLOYMENT + "/devices/" + device + "/enroll", {
            "id":"second-device", "parent_id":"second-admin", "recipient":device,
            "project":"second", "branch":"/task/allowed/", "actions":["read"],
        }, status=201)
        device_manifest = manifest(25, {"second":["/task/allowed/"]})
        device_manifest["device"] = device
        review = send("POST", SESSION + "/review", device_manifest, 24)
        device_proof = signature(signer, origin, "POST", SESSION + "/proof", review["manifest"].encode(), 25)
        opened = send("POST", SESSION + "/open", {"review":review["review"], "worker_proof":device_proof}, 24)
        device_route = f"/projects/second/agent-session/{opened['session']}/nodes/record"
        send("GET", device_route, actor=25)
        if os.environ.get("TIX_ATTACHMENT_DELEGATIONS"):
            home = send("POST", DEPLOYMENT + "/home")["project"]
            send("POST", f"/projects/{home}/bootstrap", status=201)
            home_uri = f"/projects/{home}/artifacts/" + "d"*32
            send("PUT",home_uri,{"url":"https://example.invalid/private","provenance":"fixture"})
            grants = conversation + "/personal/attachment-delegations"
            send("POST",grants+"/issue",{"id":"e"*32,"recipient":directory,"ttl_seconds":120},status=404)
            send("POST", grants+"/issue", {"id":"e"*32,"recipient":human,"ttl_seconds":120}, actor=24, status=404)
            personal = send("POST",grants+"/issue",{"id":"e"*32,"recipient":human,"ttl_seconds":120})
            assert personal["project"] == home
            home_route=f"/projects/{home}/conversation-attachments/"+"e"*32
            assert send("POST",home_route+"/attach",{"id":"home","artifact":"d"*32})["id"]=="home"
            send("POST", grants+"/issue", {"id":"f"*32,"recipient":human,"ttl_seconds":1})
            sleep(1.1)
            send("POST", f"/projects/{home}/conversation-attachments/"+"f"*32+"/list",{},status=404)
        send("POST", DEPLOYMENT + f"/devices/{device}/revoke", {})
        send("GET", device_route, actor=25, status=403)

        send("POST", "/projects/second/nodes", {
            "id":"hidden-policy", "path":"/task/excluded/policy/", "title":"Hidden policy duplicate",
        }, 3, 201)
        send("POST", "/projects/second/rules/guard/promote", {
            "expected_revision":0, "selector":{"project":"second"},
            "lifecycle":{"block_duplicate_submission":True},
        }, 3, 201)
        blocked = send("POST", second + "/nodes", {
            "path":"/task/allowed/blocked/", "title":"Hidden policy duplicate",
        }, 22, 409)
        assert blocked == send("POST", second + "/nodes", {
            "path":"/task/allowed/blocked/", "title":"Different proposed title",
        }, 22, 409)
        assert blocked == {"error":"project policy requires human review before submission"}

        if os.environ.get("TIX_CONVERSATIONS"):
            logout_thread = conversation + "/logout"
            send("POST", conversation + "/open", {
                "id":"logout","agent":"assistant","project":"second","scope":"/task/allowed/","retention_seconds":3600,
            })
            send("POST", logout_thread + "/messages", {"id":"prompt","text":"Only while signed in"})
            reserve = {"session":write,"project":"second","listener":"qa","request":"logout",
                       "conversation":"logout","message":"prompt"}
            run = send("POST", runs + "/reserve", reserve, actor=22)
            binding = {key:run[key] for key in ("run","epoch","session","project")}
            send("POST", runs + "/dispatch",
                 {"binding":binding,"listener":"qa","request":"logout"}, actor=22)
            logout_delivery = {"binding":binding,"request":"logout","message":"prompt"}
            assert send("POST", logout_thread + "/deliver", logout_delivery, actor=22)["text"] == "Only while signed in"
        assert context.request.post(origin + "/v1/passkeys/logout").status == 200
        if os.environ.get("TIX_ATTACHMENT_DELEGATIONS"):
            send("POST",home_route+"/list",{},status=404)
        if os.environ.get("TIX_CONVERSATIONS"):
            send("POST", logout_thread + "/deliver", logout_delivery, actor=22, status=403)
            send("POST", thread + "/events", {"after":1}, status=403)
            assert page.goto(origin + "/v1/deployment/request").ok
            page.locator("#account").fill(human)
            page.get_by_role("button", name="Sign in with a passkey").click()
            expect(page.locator("#session")).to_contain_text(human)
            send("POST", thread + "/info", {}, status=403)
            assert send("POST", thread + "/cancel", {}) == {"cancelled":True}
            assert send("POST", thread + "/prune", {"through":1}) == {"pruned":True}
            assert send("POST", conversation + "/personal/info", {})["project"] is None
            assert send("POST", logout_thread + "/info", {})["id"] == "logout"
            send("POST", logout_thread + "/deliver", logout_delivery, actor=22, status=403)

        send("GET", second + "/nodes/record", actor=22, status=403)
        return read, cancel_headers["Authorization"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", choices=["sqlite", "workerd"], required=True)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--conversation-cli", type=Path)
    parser.add_argument("--profile", action="store_true")
    args = parser.parse_args()
    host = partial(native, executable=args.native) if args.host == "sqlite" else (
        partial(worker, config=args.worker_config) if args.worker_config else suite_worker())
    signer = build_signer()
    with sync_playwright() as pw, pw.chromium.launch(channel="chrome") as browser:
        with TemporaryDirectory() as temp, local_origin(host, Path(temp), with_listener=True) as (origin, listener):
            session, proof = exercise(browser, origin, listener, signer, args.profile,
                                      conversation_cli=args.conversation_cli,state_root=Path(temp).resolve())
            if args.host == "sqlite":
                ledger = (Path(temp) / "deployment-authority.sqlite3").as_uri()
                with closing(sqlite3.connect(ledger + "?mode=ro", uri=True)) as db:
                    event = json.loads(base64.b64decode(proof.split()[1]))
                    record = db.execute(
                        "SELECT event,proof FROM deployment_agent_session_cancellations WHERE session=?",
                        (session,),
                    ).fetchone()
                    assert record == (event["id"], proof)
    print(f"{args.host}: signed worker session lifecycle passed", flush=True)
