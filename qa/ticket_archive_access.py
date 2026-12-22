"""Verify signed foreground archive access on both local HTTP hosts."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from hashlib import sha256
from http.client import HTTPConnection
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep, time
from urllib.parse import urlsplit

from run import JWT_CONFIG, native, suite_worker
from workflow_rework_profile import signed
from signing import OPERATOR, authorize, build_signer
from workflow_role_matching import ec, es256

PROJECT = "/projects/archive-access-fixture"


def check_bearer_detail(call, origin, route):
    config = json.loads(JWT_CONFIG)
    issuer, subject = config["issuer"], "archive-access-reader"
    principal = sha256(b"tixology/jwt-principal/v1")
    for field in (issuer, subject, PROJECT.rsplit("/", 1)[-1]):
        encoded = field.encode()
        principal.update(len(encoded).to_bytes(8, "big"))
        principal.update(encoded)
    call("POST", "/grants", {
        "id": "archive-detail-reader", "parent_id": "root-task",
        "recipient": "jwt:" + principal.hexdigest(), "branch": "/task/old/",
        "actions": ["read"], "delegable": False,
    }, expect=201)
    now = int(time())
    token = es256(ec.derive_private_key(1, ec.SECP256R1()),
                  {"alg": "ES256", "kid": "fixture", "typ": "at+jwt"},
                  {"iss": issuer, "aud": [config["audience"]], "sub": subject,
                   "iat": now - 1, "exp": now + 60})
    target = urlsplit(origin)
    with closing(HTTPConnection(target.hostname, target.port, timeout=5)) as conn:
        conn.request("GET", PROJECT + route, headers={"Authorization": "Bearer " + token})
        response = conn.getresponse()
        assert response.status == 200
        assert json.loads(response.read())["id"] == "old"


def exercise(host, signer):
    with TemporaryDirectory(prefix="tix-archive-access-") as state, host(state) as origin:
        def call(method, route, body=None, **kwargs):
            return signed(origin, signer, method, PROJECT + route, body, **kwargs)

        call("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
        call("POST", "/nodes", {"id": "old", "path": "/task/old/", "title": "Old"}, expect=201)
        lease = call("POST", "/tasks/old/claim", {"lease_seconds": 10})
        call("POST", "/tasks/old/complete", {"token": lease["token"], "revision": lease["revision"]})
        policy = {"scope": "/task/", "inactivity_seconds": 1}
        call("PUT", "/archive/policy", policy)
        sleep(2.1)
        def exclusions():
            return call("GET", "/archive/preview")["exclusions"]

        assert exclusions()["unknown_access"] == 1
        call("GET", "/nodes/old")
        call("GET", "/nodes/old?access=foreground&extra=1")
        assert exclusions()["unknown_access"] == 1
        call("GET", "/nodes/old?access=foreground", actor=2, expect=404)
        assert exclusions()["unknown_access"] == 1
        # An intermediary cannot add foreground provenance to a plain signed read.
        ordinary = PROJECT + "/nodes/old"
        authorization = authorize(signer, origin, "GET", ordinary, None)
        target = urlsplit(origin)
        with closing(HTTPConnection(target.hostname, target.port, timeout=5)) as conn:
            conn.request("GET", ordinary + "?access=foreground", headers={"Authorization": authorization})
            response = conn.getresponse()
            assert response.status == 401, response.read()
        assert exclusions()["unknown_access"] == 1
        check_bearer_detail(call, origin, "/nodes/old?access=foreground")
        assert exclusions()["unknown_access"] == 1

        def foreground(_):
            return call("GET", "/nodes/old?access=foreground")["id"]

        with ThreadPoolExecutor(max_workers=4) as clients:
            assert list(clients.map(foreground, range(8))) == ["old"] * 8
        assert exclusions()["within_threshold"] == 1
        call("PUT", "/archive/holds/old", {"held": True}, actor=2, expect=403)
        assert call("PUT", "/archive/holds/old", {"held": True})["held"]
        assert not call("PUT", "/archive/holds/old", {"held": False})["held"]
        call("PUT", "/archive/policy", policy)
        assert exclusions()["unknown_access"] == 1
        print("Verified signed detail access, background exclusion, scope generation and hold authority")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    # Older argparse compares the parsed value to the default to detect presence.
    # Bare --native must pass None to native() while still selecting the group.
    group.add_argument("--native", nargs="?", type=Path, default=argparse.SUPPRESS)
    group.add_argument("--worker", action="store_true")
    parser.add_argument("--signer", type=Path)
    args = parser.parse_args()
    host = suite_worker() if args.worker else lambda state: native(state, executable=args.native)
    exercise(host, args.signer or build_signer())
