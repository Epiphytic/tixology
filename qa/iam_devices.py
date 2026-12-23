"""Qualify device enrollment and revocation using synthetic signed requests."""
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory

from iam_requests import COLD, ORIGIN, fixture_principal, signed
from run import native, suite_worker
from signing import build_signer

DEVICES = "/v1/deployment/devices"


def exercise(listener, signer):
    def send(method, route, body=None, *, actor, expect=200):
        return signed(listener, signer, method, route, body, actor=actor, expect=expect)

    owner, first, second, descendant, restored, stranger = [
        fixture_principal(signer, index) for index in (1, 2, 4, 5, 6, 7)
    ]
    send("POST", "/v1/deployment/epochs", {"id": "human", "recipient": owner}, actor=3, expect=201)

    send("POST", DEVICES + "/prove", {"owner": owner}, actor=7, expect=404)

    def enroll(key, actor, grant, *, delegable=False, owner_actor=1):
        send("POST", DEVICES + "/prepare", {"device": key}, actor=owner_actor, expect=201)
        send("POST", DEVICES + "/prove", {"owner": owner}, actor=actor, expect=200)
        result = send("POST", f"{DEVICES}/{key}/enroll", {
            "id": grant, "parent_id": "human", "recipient": key,
            "project": "device-test", "branch": "/task/", "actions": ["read"],
            "delegable": delegable,
        }, actor=owner_actor, expect=201)
        assert result["owner"] == owner and result["device"] == key
        assert result["enrolled_by"] == owner and result["proof_event_id"]
        return result

    enroll(first, 2, "first", delegable=True)
    enroll(second, 4, "second")
    sibling_request = send("POST", "/v1/deployment/requests", {
        "operation_id": "sibling-request", "kind": "elevation", "origin": ORIGIN,
        "project": "device-test", "principal": second, "scope": "/task/",
        "permissions": ["read"], "duration_seconds": 300, "delegable": False,
        "reason": "Sibling keys must not approve access for one another",
    }, actor=4, expect=201)
    send("POST", "/v1/deployment/requests/preview",
         {"proof": {"kind": "code", "value": sibling_request["handoff"]["code"]}},
         actor=2, expect=404)
    devices = send("GET", DEVICES, actor=1)["devices"]
    assert {row["device"] for row in devices} == {first, second}
    assert send("GET", DEVICES, actor=7)["devices"] == []
    send("POST", DEVICES + "/prove", {"owner": first}, actor=7, expect=403)
    send("POST", "/v1/deployment/grants", {
        "id": "descendant", "parent_id": "first", "recipient": descendant,
        "project": "device-test", "branch": "/task/", "actions": ["read"],
    }, actor=2, expect=201)
    send("POST", f"{DEVICES}/{first}/revoke", {}, actor=4, expect=404)
    send("POST", f"{DEVICES}/{first}/revoke", {}, actor=1)
    send("POST", "/v1/deployment/grants", {
        "id": "fenced-descendant", "parent_id": "descendant", "recipient": stranger,
        "project": "device-test", "branch": "/task/", "actions": ["read"],
    }, actor=5, expect=403)
    send("GET", DEVICES, actor=2, expect=403)
    send("POST", "/v1/deployment/grants", {
        "id": "second-independent", "parent_id": "human", "recipient": second,
        "project": "device-test", "branch": "/task/", "actions": ["read"],
    }, actor=1, expect=201)
    send("POST", "/v1/deployment/grants/second/revoke", {}, actor=1)
    inventory = send("GET", DEVICES, actor=1)["devices"]
    regranted = next(row for row in inventory if row["device"] == second)
    assert regranted["live"] and not regranted["revoked"], regranted
    send("POST", f"{DEVICES}/{second}/revoke", {}, actor=1)
    send("POST", DEVICES + "/prove", {"owner": owner}, actor=4, expect=403)
    recovered = enroll(restored, 6, "replacement")
    assert recovered["device"] == restored
    devices = send("GET", DEVICES, actor=1)["devices"]
    assert {row["device"] for row in devices if not row["revoked"]} == {restored}
    assert {row["revoked_by"] for row in devices if row["revoked"]} == {owner}


def exercise_rotation(listener, signer):
    owner = fixture_principal(signer, 1)
    revoked_device = fixture_principal(signer, 2)
    replacement = fixture_principal(signer, 9)
    promoted_device = fixture_principal(signer, 6)
    signer_epoch = fixture_principal(signer, 8)
    signed(listener, signer, "POST", "/v1/deployment/epochs",
           {"id": "epoch", "recipient": signer_epoch}, actor=6, expect=201)
    signed(listener, signer, "POST", "/v1/deployment/grants", {
        "id": "human", "parent_id": "epoch", "recipient": owner,
        "project": "device-test", "branch": "/task/", "actions": ["read"], "delegable": True,
    }, actor=8, expect=201)
    signed(listener, signer, "POST", f"{DEVICES}/{promoted_device}/revoke", {}, actor=1, expect=403)
    assert not signed(listener, signer, "GET", "/v1/deployment", actor=6)["cold_revoked"]
    before = signed(listener, signer, "GET", DEVICES, actor=1)["devices"]
    retired = next(row for row in before if row["device"] == revoked_device)
    assert retired["revoked"] and retired["revoked_by"] == owner and retired["revocation_event_id"]
    assert not any(row["live"] for row in before)
    signed(listener, signer, "POST", DEVICES + "/prove", {"owner": owner}, actor=2, expect=403)
    ordinary = fixture_principal(signer, 10)
    signed(listener, signer, "POST", DEVICES + "/prepare", {"device": ordinary}, actor=1, expect=201)
    signed(listener, signer, "POST", DEVICES + "/prove", {"owner": owner}, actor=10)
    signed(listener, signer, "POST", f"{DEVICES}/{ordinary}/enroll", {
        "id": "ordinary-device", "parent_id": "human", "recipient": ordinary,
        "project": "device-test", "branch": "/task/", "actions": ["read"],
    }, actor=1, expect=201)
    signed(listener, signer, "POST", f"/v1/deployment/keys/{ordinary}/revoke", {}, actor=1, expect=403)
    signed(listener, signer, "POST", f"{DEVICES}/{ordinary}/revoke", {}, actor=1)
    signed(listener, signer, "POST", DEVICES + "/prepare", {"device": replacement}, actor=1, expect=201)
    signed(listener, signer, "POST", DEVICES + "/prove", {"owner": owner}, actor=9)
    signed(listener, signer, "POST", f"{DEVICES}/{replacement}/enroll", {
        "id": "fresh-generation-device", "parent_id": "human", "recipient": replacement,
        "project": "device-test", "branch": "/task/", "actions": ["read"],
    }, actor=1, expect=201)
    signed(listener, signer, "POST", "/v1/deployment/epochs",
           {"id": "device-promoted-epoch", "recipient": replacement}, actor=6, expect=201)
    signed(listener, signer, "POST", f"/v1/deployment/keys/{replacement}/revoke", {}, actor=1, expect=403)
    signed(listener, signer, "POST", f"{DEVICES}/{replacement}/revoke", {}, actor=1, expect=403)
    signed(listener, signer, "POST", "/v1/deployment/roles", {
        "id": "device-promoted-administrator", "role": "deployment-superuser", "recipient": replacement,
    }, actor=6, expect=201)
    signed(listener, signer, "POST", f"/v1/deployment/keys/{replacement}/revoke", {}, actor=1, expect=403)
    signed(listener, signer, "POST", f"{DEVICES}/{replacement}/revoke", {}, actor=1, expect=403)
    after = signed(listener, signer, "GET", DEVICES, actor=1)["devices"]
    current = next(row for row in after if row["device"] == replacement)
    assert current["live"] and current["generation"] > retired["generation"]
    assert current["enrolled_by"] == owner and current["proof_event_id"]
    assert next(row for row in after if row["device"] == revoked_device) == retired


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", choices=["sqlite", "workerd"])
    parser.add_argument("--native")
    parser.add_argument("--worker-config")
    args = parser.parse_args()
    signer = build_signer()
    for name, launch in [("sqlite", native), ("workerd", suite_worker())]:
        if args.host and args.host != name:
            continue
        with TemporaryDirectory() as directory:
            options = {"cold_root": COLD, "advertised_origin": ORIGIN}
            if name == "sqlite" and args.native:
                options["executable"] = Path(args.native)
            if name == "workerd" and args.worker_config:
                options["config"] = Path(args.worker_config)
            with launch(Path(directory), **options) as listener:
                exercise(listener, signer)
            options["cold_root"] = fixture_principal(signer, 6)
            with launch(Path(directory), **options) as listener:
                exercise_rotation(listener, signer)
            options["cold_root"] = fixture_principal(signer, 11)
            with launch(Path(directory), **options) as listener:
                inventory = signed(listener, signer, "GET", DEVICES, actor=1)["devices"]
                former_root = fixture_principal(signer, 6)
                retired = next(row for row in inventory if row["device"] == former_root)
                assert retired["revoked"] and not retired["live"], retired
                signed(listener, signer, "GET", DEVICES, actor=6, expect=403)
            print(name, "device lifecycle and root rotation passed", flush=True)
