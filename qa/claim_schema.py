"""Signed claim-time schema snapshots on SQLite and local workerd."""
from functools import partial
from http.client import HTTPConnection
import json
import subprocess
from urllib.parse import urlsplit

from rdf_revision_index import PROJECT, authorize
from schema_enforce import run
from schema_registry import AUTH, COMPANY, PUBLISH
from schema_stage_enforce import ACT, BRANCH, KEY, PREVIEW, START, setup, signed_post


def exercise(host, state, signer):
    secret = f"{2:064x}"
    principal = subprocess.check_output(
        [signer, "pubkey"], env={"TIXOLOGY_SECRET_KEY": secret}, text=True).strip()
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        activation = setup(post)
        pin = post(ACT, activation)

        post(PUBLISH, {**KEY, "turtle": COMPANY})
        for name, path in [("ancestor", KEY["scope"]), ("project", KEY["scope"] + "team/"),
                           ("sibling", KEY["scope"] + "sibling/")]:
            post(PREVIEW, {**START, "id": name, "branch": path})
            post(ACT, {**activation, **KEY, "id": name, "branch": path, "preview": name})

        impossible = {**KEY, "name": "impossible"}
        # The required class assertion violates this class's own type rule.
        conflict = """
        c:Restricted a rdfs:Class .
        c:Restriction a sh:NodeShape ; sh:targetClass c:Restricted ;
          sh:property [ sh:path rdf:type ; sh:maxCount 0 ] .
        """
        post(PUBLISH, {**impossible, "turtle": COMPANY.replace(
            "sh:minCount 1 ; sh:maxCount 1", "sh:minCount 3") + conflict})
        hard = KEY["scope"] + "limited/"
        post(PREVIEW, {**START, **impossible, "id": "limit", "branch": hard})
        post(ACT, {**activation, **impossible, "id": "limit", "branch": hard, "preview": "limit"})

        def node(name, path):
            post("/nodes", {"id": name, "path": path, "title": name, "document": {}}, 201)

        node("work", "/task/work/")
        for i in range(22):
            name = f"spec{i}"
            node(name, BRANCH + name + "/")
            post("/edges", {"from_id": "work", "to_id": name, "kind": "references"}, 201)
        node("limited", hard)
        post("/edges", {"from_id": "work", "to_id": "limited", "kind": "references"}, 201)
        node("company", KEY["scope"] + "team/item/")
        post("/edges", {"from_id": "work", "to_id": "company", "kind": "references"}, 201)
        for name, path in [("holder", "/task/"), ("schema", KEY["scope"]), ("narrow", BRANCH)]:
            post("/grants", {"id": name, "recipient": principal, "branch": path,
                             "parent_id": "root-" + path.split("/")[1],
                             "actions": ["read", "claim", "write"] if name == "holder" else ["read"]}, 201)

        ticket = "work"

        def page(cursor="", status=200, archive=False):
            suffix = "revision/effective" if archive else "context"
            route = PROJECT + f"/tasks/{ticket}/" + suffix + ("?cursor=" + cursor if cursor else "")
            headers = {"Authorization": authorize(signer, origin, "GET", route, b"", secret)}
            conn = HTTPConnection(urlsplit(origin).netloc, timeout=10)
            try:
                conn.request("GET", route, headers=headers)
                response = conn.getresponse()
                data = response.read()
                assert response.status == status, (response.status, data[:200])
                result = json.loads(data)
                return result["context"] if archive else result
            finally:
                conn.close()

        def collect(first, archive=False):
            rows = []
            for _ in range(4):
                rows.extend(first.get("schema", []))
                if not first["next_cursor"]:
                    return rows
                first = page(first["next_cursor"], archive=archive)
            raise AssertionError("paging did not finish")

        claim = post("/tasks/claim-next", {"lease_seconds": 300}, secret=secret)
        cursor = claim["context"]["next_cursor"]
        assert cursor
        rows = collect(claim["context"])
        assert len(rows) == 4, rows
        entries = {row["pin"]["branch"]: row for row in rows}
        company, row = entries[KEY["scope"] + "team/"], entries[BRANCH]
        impossible_rows = [r for r in rows if r["pin"]["branch"] == hard]
        assert len(impossible_rows) == 2
        assert all(r["example"] is None and r["reason"] == "no_validated_example" for r in impossible_rows)
        assert company["pin"]["branch"] == KEY["scope"] + "team/"
        assert '"manager"' in company["example"]
        assert row["pin"] == pin and row["class"] == "urn:research:Claim"
        assert {r["path"] for r in row["rules"]} == {"urn:research:statement", "urn:research:evidence"}
        assert "<urn:research:Claim>" in row["example"]
        report = post("/imports/validate", {"destination": BRANCH, "content": row["example"]})
        assert report["applied"] and not report["findings"]
        post(ACT, {**activation, "id": "changed", "mode": "warn", "expected_generation": 1})
        assert collect(page()) == rows
        assert collect(page(archive=True), archive=True) == rows
        post("/grants/schema/revoke", {})
        page(cursor, 409)
        assert not collect(page())
        assert not collect(page(archive=True), archive=True)
        assert page()["specifications"]
        post("/tasks/work/complete", {"token": claim["token"], "revision": claim["revision"]}, secret=secret)
        ticket = "many"
        node(ticket, "/task/many/")
        post("/grants", {"id": "again", "recipient": principal, "branch": KEY["scope"],
                         "parent_id": "root-spec", "actions": ["read"], "delegable": False}, 201)
        post(AUTH, {"scope": BRANCH, "principal": principal, "enabled": True})
        for i in range(17):
            name = f"spec{i}"
            path = BRANCH + name + "/"
            manager = post if i < 8 else partial(post, secret=secret)
            manager(PREVIEW, {**START, "id": name, "branch": path})
            manager(ACT, {**activation, **KEY, "id": name, "branch": path, "preview": name})
            post("/edges", {"from_id": ticket, "to_id": name, "kind": "references"}, 201)
        claim = post("/tasks/claim-next", {"lease_seconds": 300}, secret=secret)
        rows = collect(claim["context"])
        assert len(rows) == 17 and rows[-1] == {"truncated": True}
        assert collect(page()) == rows
        post("/nodes/many/external-references", {"revision": claim["revision"], "leaseToken": claim["token"],
             "reference": {"relation": "references", "label": "edit", "target": "urn:new"}}, secret=secret)
        assert collect(page()) == rows
        post("/grants/again/revoke", {})
        assert not collect(page())
        print("claim schema checks passed")


if __name__ == "__main__":
    run(exercise)
