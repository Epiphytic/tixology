"""Exercise bounded archive preview wakes on local project hosts."""
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time

from run import native, suite_worker
from signing import build_signer
from workflow_rework_profile import PHASE_REVIEWER, signed

PROJECT = "/projects/archive-fixture"


def exercise(host, signer):
    with TemporaryDirectory(prefix="tix-archive-policy-") as state, host(state) as origin:
        def call(method, route, body=None, **kwargs):
            return signed(origin, signer, method, PROJECT + route, body, **kwargs)

        call("POST", "/bootstrap", {"recipient": PHASE_REVIEWER}, expect=201)
        assert call("GET", "/archive/policy") == {"configured": False}
        call("GET", "/archive/policy", actor=3, expect=403)
        settings = {"scope": "/task/", "interval_seconds": 1, "batch_size": 1}
        generation = call("PUT", "/archive/policy", settings)["generation"]
        approval = {"generation": generation, "expires_at": int(time()) + 40}
        call("POST", "/archive/approve", approval, expect=403)
        call("POST", "/archive/resume", {}, expect=403)
        call("POST", "/archive/approve", approval, actor=2)
        before = call("GET", "/archive/policy")
        assert call("GET", "/archive/preview")["scanned"] == 0
        assert call("GET", "/archive/policy") == before
        call("POST", "/archive/resume", {})
        deadline = monotonic() + 8
        while monotonic() < deadline:
            report = call("GET", "/archive/policy")["last_report"]
            if report is not None:
                assert report["scanned"] == report["archived"] == 0
                break
            sleep(0.25)
        else:
            raise AssertionError("independent archive wake did not publish its report")
        renewed = {**approval, "expires_at": int(time()) + 60}
        call("POST", "/archive/approve", renewed, actor=2)
        assert call("GET", "/archive/policy")["paused"]
        call("POST", "/archive/resume", {})
        call("POST", "/archive/revoke", {}, actor=2)
        revoked = call("GET", "/archive/policy")
        assert revoked["paused"] and revoked["approved_until"] is None
        assert revoked["generation"] == generation + 1
        call("POST", "/archive/resume", {}, expect=403)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--native", nargs="?", type=Path)
    group.add_argument("--worker", action="store_true")
    parser.add_argument("--signer", type=Path)
    args = parser.parse_args()
    host = suite_worker() if args.worker else lambda state: native(state, executable=args.native)
    exercise(host, args.signer or build_signer())
