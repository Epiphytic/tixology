"""Send a single signed fixture event concurrently to disposable Tix hosts."""
from concurrent.futures import ThreadPoolExecutor
import hmac
import json
import os
from pathlib import Path
import sys
import tempfile
from time import time, monotonic

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".github/scripts"))
from tix_event import admit, requester


def replay(origin, plan, digest):
    pin = dict(repository_id=20, pr=7, base="b"*40, ticket="ticket", project="ci-fixture",
               revision=1, plan_sha256=digest, expires_at=int(time()) + 120)
    repo = dict(id=20, full_name=plan["repository"])
    pull = dict(number=7, state="open", base=dict(sha=pin["base"], ref="main", repo=repo),
                head=dict(sha=plan["head"], repo=repo))
    raw = json.dumps(dict(action="opened", number=7, repository=repo, pull_request=pull)).encode()
    secret = os.urandom(32)
    signature = "sha256=" + hmac.digest(secret, raw, "sha256").hex()

    def github(path):
        if path == "git/ref/heads/main":
            return {"object": {"type": "commit", "sha": pin["base"]}}
        if path == "pulls/7":
            return pull
        assert path == "git/commits/" + plan["head"]
        return dict(sha=plan["head"], tree=dict(sha=plan["tree"]))

    def submit(_):
        with tempfile.TemporaryDirectory() as home:
            env = dict(HOME=home, PATH=os.defpath, TIXOLOGY_SECRET_KEY=f"{1:064x}",
                       XDG_CONFIG_HOME=home+"/config", XDG_STATE_HOME=home+"/state")
            command = [os.environ["TIX_EVENT_TEST_CLI"], "--origin", origin]
            return admit(pin, plan, secret, signature, raw, github, requester(command, pin, env, home))

    start = monotonic()
    with ThreadPoolExecutor(4) as pool:
        requests = set(pool.map(submit, range(4)))
    assert len(requests) == 1
    print(f"Four concurrent PR deliveries yielded one request in {monotonic()-start:.3f}s", flush=True)
    return requests.pop()


def stale(origin, plan, request, run):
    from tix_event import cancel_stale
    pin = dict(repository_id=20, pr=7, base="b"*40, ticket=request["ticket"], project="ci-fixture",
               revision=1, plan_sha256=request["plan_sha256"], expires_at=int(time()) + 120)
    repo = dict(id=20, full_name=plan["repository"])
    pull = dict(number=7, state="open", base=dict(sha=pin["base"], ref="main", repo=repo),
                head=dict(sha="f"*40, repo=repo))

    def github(path):
        assert path == "pulls/7"
        return pull

    with tempfile.TemporaryDirectory() as home:
        env = dict(HOME=home, PATH=os.defpath, TIXOLOGY_SECRET_KEY=f"{1:064x}",
                   XDG_CONFIG_HOME=home+"/config", XDG_STATE_HOME=home+"/state")
        command = [os.environ["TIX_EVENT_TEST_CLI"], "--origin", origin]
        tix = requester(command, pin, env, home)
        start = monotonic()
        assert cancel_stale(pin, plan, request["request_id"], github, tix) == [run]
        assert cancel_stale(pin, plan, request["request_id"], github, tix) == []
        print(f"Stale cancellation and replay verified in {monotonic()-start:.3f}s", flush=True)


def supersede(origin, plan, request, expected_cancelled):
    from tix_event import supersede_stale
    pin = dict(repository_id=20, pr=7, base="b"*40, ticket=request["ticket"], project="ci-fixture",
               revision=1, plan_sha256=request["plan_sha256"], expires_at=int(time()) + 120)
    repo = dict(id=20, full_name=plan["repository"])
    pull = dict(number=7, state="open", base=dict(sha=pin["base"], ref="main", repo=repo),
                head=dict(sha="f"*40, repo=repo))

    def github(path):
        assert path == "pulls/7"
        return pull

    with tempfile.TemporaryDirectory() as home:
        env = dict(HOME=home, PATH=os.defpath, TIXOLOGY_SECRET_KEY=f"{1:064x}",
                   XDG_CONFIG_HOME=home+"/config", XDG_STATE_HOME=home+"/state")
        command = [os.environ["TIX_EVENT_TEST_CLI"], "--origin", origin]
        tix = requester(command, pin, env, home)
        start = monotonic()
        assert supersede_stale(pin, plan, request["request_id"], github, tix) == expected_cancelled
        assert supersede_stale(pin, plan, request["request_id"], github, tix) == expected_cancelled
        print(f"Stale supersession and replay verified in {monotonic()-start:.3f}s", flush=True)
