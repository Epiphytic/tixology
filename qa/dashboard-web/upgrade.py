"""Upgrade a live loopback browser profile and race two independent readers."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from functools import partial
import http.client
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from threading import Barrier
from urllib.parse import urlsplit

from access_hosts import MARKER, PROJECT, SCOPE, gateway, visit
from dashboard_invite_delivery import private_sender
from run import native, worker
from signing import OPERATOR


def concurrent_pair(server, origin, invite, signer):
    barrier = Barrier(2)
    route = f"/projects/{PROJECT}/dashboard/invitations/pair"
    body = json.dumps(invite).encode()

    def pair(actor):
        authorization = subprocess.check_output(
            [signer, "sign", "POST", origin + route], input=body, timeout=10,
            env={"TIXOLOGY_SECRET_KEY": f"{actor:064x}"}).decode().strip()
        with closing(http.client.HTTPConnection(server.upstream, timeout=10)) as conn:
            barrier.wait(timeout=12)
            conn.request("POST", route, body, {"Authorization": authorization, "Content-Type": "application/json"})
            response = conn.getresponse()
            response.read()
            return response.status

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(pair, (2, 3))) == [200, 403]


def upgrade(host, state, args):
    with gateway(args.previous, args.signer) as fixture:
        server, origin, _, admin = fixture
        with host(state / "db", advertised_origin=origin) as address:
            server.upstream = urlsplit(address).netloc
            admin("POST", PROJECT, "/bootstrap", {"recipient": OPERATOR}, 201)
            admin("POST", PROJECT, "/nodes", {"id": "example", "path": SCOPE, "title": MARKER}, 201)
            admin("POST", PROJECT, "/nodes", {"id": "outside", "path": "/task/outside/",
                                            "title": "private sibling"}, 201)
            issue = private_sender(state, args.cli.resolve(), origin, PROJECT)
            invitation = issue("issue")
            server.calls.clear()
            for method in ("HEAD", "GET"):
                with closing(http.client.HTTPConnection(urlsplit(origin).netloc, timeout=5)) as conn:
                    conn.request(method, "/dashboard/")
                    response = conn.getresponse()
                    assert response.status == 200 and response.getheader("Cache-Control") == "no-store"
                    assert MARKER.encode() not in response.read()
            assert not server.calls
            profile = state / "profile"
            timing = {"previous_pair": visit(fixture, profile, "pair", invitation)}
            original = server.approved_key
            for step, build in [("upgrade", args.assets), ("rollback", args.previous),
                                ("reinstall", args.assets)]:
                server.assets = build
                server.access_key = None
                timing[step] = visit(fixture, profile, "return")
                assert server.access_key == original
                assert ("explorer.mjs" in server.loaded) == (step != "rollback")
            visit(fixture, profile, "wrong-scope")
            assert server.calls[-2:] == ["access", "read"]
            visit(fixture, state / "separate", "guest")
            pending = issue("issue")
            visit(fixture, state / "denied", "blocked-storage", pending)
            assert not server.calls
            concurrent_pair(server, origin, pending, args.signer)
            admin("POST", PROJECT, f"/grants/{server.grant}/revoke")
            visit(fixture, profile, "revoked-return")
            assert "read" not in server.calls
            visit(fixture, profile, "forget")
            visit(fixture, profile, "guest")
            return timing


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("previous", "assets", "cli", "native", "worker-config", "signer"):
        parser.add_argument("--" + flag, type=Path, required=True)
    args = parser.parse_args()
    for name, host in [("sqlite", partial(native, executable=args.native.resolve())),
                       ("workerd", partial(worker, config=args.worker_config.resolve()))]:
        with TemporaryDirectory(prefix="dashboard-upgrade-") as scratch:
            print(name, "ms", json.dumps(upgrade(host, Path(scratch), args)), flush=True)
