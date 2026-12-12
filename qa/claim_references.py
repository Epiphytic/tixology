"""Exercise signed, pinned external references on a disposable host."""
from functools import partial
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import socket
import subprocess
from time import monotonic
from urllib.parse import urlsplit

from rdf_revision_index import OPERATOR, PROJECT, authorize, signed_post
from schema_enforce import run


def exercise(host, state, signer):
    key = f"{2:064x}"
    reader = subprocess.check_output(
        [signer, "pubkey"], env={"TIXOLOGY_SECRET_KEY": key}, text=True,
    ).strip()
    with host(state) as origin, socket.create_server(("127.0.0.1", 0)) as sink:
        sink.setblocking(False)
        target = f"http://127.0.0.1:{sink.getsockname()[1]}/source"
        post = partial(signed_post, origin, signer)
        user = partial(post, secret=key)

        ticket = "work"

        def request(method, path, payload=None, status=200):
            route = PROJECT + path
            data = json.dumps(payload).encode() if payload else b""
            headers = {"Authorization": authorize(signer, origin, method, route, data, key),
                       "Content-Type": "application/json"}
            conn = HTTPConnection(urlsplit(origin).netloc, timeout=10)
            try:
                conn.request(method, route, body=data, headers=headers)
                response = conn.getresponse()
                data = response.read()
                assert response.status == status, (response.status, data[:200])
                return json.loads(data)
            finally:
                conn.close()

        def page(cursor=None, status=200):
            path = f"/tasks/{ticket}/context" + (f"?cursor={cursor}" if cursor else "")
            return request("GET", path, status=status)

        def collect(first):
            result, cursors = [], []
            current = first
            while True:
                result.extend(current["external_references"])
                cursor = current["next_cursor"]
                if not cursor:
                    break
                assert cursor not in cursors and len(cursors) < 30
                cursors.append(cursor)
                current = page(cursor)
            assert result == sorted(result, key=lambda x: tuple(x[k] for k in
                                    ("origin_id", "relation", "target", "id")))
            assert len(result) == len({r["id"] for r in result})
            return result, cursors

        def create(name, path, links):
            post("/nodes", {"id": name, "path": path, "title": name,
                            "document": {"externalReferences": links}}, 201)

        post("/bootstrap", {"recipient": OPERATOR}, 201)
        link = {"relation": "references", "label": "topic", "target": target}
        passages = [{**link, "relation": "cites", "selector": {
            "type": "line", "rangeConvention": "inclusive", "sourceVersion": "urn:v1",
            "value": value}} for value in ["4-7", "8-9"]]
        create("work", "/task/work/", [link])
        create("project", "/spec/project/", [link] * 24)
        create("adr", "/spec/adr/", passages)
        create("hidden", "/spec/hidden/", [link] * 257)
        post("/edges", {"from_id": "work", "to_id": "hidden", "kind": "references"}, 201)
        create("history", "/history/decision/", [link])
        post("/edges", {"from_id": "history", "to_id": "work", "kind": "records"}, 201)
        post("/edges", {"from_id": "work", "to_id": "adr", "kind": "references"}, 201)
        for name, branch in [("holder", "/task/work/"), ("spec", "/spec/project/"),
                             ("history", "/history/"), ("decision", "/spec/adr/")]:
            post("/grants", {"id": name, "recipient": reader, "branch": branch,
                             "parent_id": "root-" + branch.split("/")[1],
                             "actions": ["read", "write", "claim"] if name == "holder" else ["read"]}, 201)
        cli = os.environ.get("Q18_CLI")
        if cli:
            claim = json.loads(subprocess.check_output(
                [Path(cli).resolve(), "claim-next", "--lease-seconds", "300"],
                cwd=state.parent, timeout=30,
                env={"TIXOLOGY_SECRET_KEY": key, "TIXOLOGY_ORIGIN": origin,
                     "TIXOLOGY_PROJECT": PROJECT.split("/")[-1], "HOME": str(state.parent)},
            ))
        else:
            claim = user("/tasks/claim-next", {"lease_seconds": 300})
        start = monotonic()
        items, cursors = collect(page() if cli else claim["context"])
        print(f"{len(items)} references, {1+len(cursors)} pages, continuation {monotonic()-start:.3f}s")
        if cli:
            assert claim["context"]["external_references"] == items
            assert claim["context"]["next_cursor"] is None
        assert len(items) == 28 and cursors
        assert items[2]["origin_id"] == "history"
        assert {r["selector"]["value"] for r in items[:2]} == {"4-7", "8-9"}
        assert items[-1]["origin_id"] == "work" and items[-1]["origin_revision"] == claim["revision"]
        assert all(r["origin_revision"] == 1 for r in items[:-1])
        assert not page()["external_references_truncated"]
        post("/nodes/hidden/external-references", {"expectedVersion": 1, "reference": link})
        assert collect(page()) == (items, cursors)
        post("/nodes/adr/external-references", {"expectedVersion": 1, "reference": link})
        assert collect(page()) == (items, cursors)
        route = "/nodes/work/external-references"
        revised = user(route, {"revision": claim["revision"], "leaseToken": claim["token"],
                               "reference": {**link, "label": "again"}})
        current, _ = collect(page())
        assert current[:-2] == items[:-1] and items[-1]["id"] in [r["id"] for r in current[-2:]]
        proposed = post(route, {"revision": revised["revision"], "reference": {**link, "target": "urn:next"}})
        assert collect(page())[0] == current
        pending = proposed["pending_revision"]
        assert "document" in pending["changed_fields"]
        user("/tasks/work/ack", {"revision": pending["revision"], "token": claim["token"]})
        after, cursors = collect(page())
        assert after[:-3] == items[:-1] and after[-1]["target"] == "urn:next"
        post("/grants/decision/revoke", {})
        page(cursors[0], 409)
        assert collect(page())[0] == after[2:]
        edit = {"lease_token": claim["token"], "revision": pending["revision"],
                "document": {"externalReferences": [{**link, "label": "new text"}]}}
        request("PATCH", "/nodes/work", edit)
        request("PATCH", "/nodes/work", edit, 409)
        renamed = collect(page())[0][-1]
        assert renamed["label"] == "new text" and renamed["id"] == items[-1]["id"]
        ticket = "large"
        create(ticket, "/task/work/large/", [link] * 257)
        large = user("/tasks/large/claim", {"lease_seconds": 60})["context"]
        start = monotonic()
        counted, pages = collect(large)
        assert len(counted) == 256 and large["external_references_truncated"]
        print(f"256 reference cap, {len(pages)+1} pages in {monotonic()-start:.3f}s")

        ticket = "bytes"
        for i in range(10):
            create(f"long{i}", f"/spec/project/long{i}/", [{**link, "label": "x"*30000}])
        create(ticket, "/task/work/bytes/", [])
        heavy = user("/tasks/bytes/claim", {"lease_seconds": 60})["context"]
        limited, _ = collect(heavy)
        assert heavy["external_references_truncated"] and len(limited) == 8
        try:
            sink.accept()
            raise AssertionError("unexpected target request")
        except BlockingIOError:
            pass


if __name__ == "__main__":
    run(exercise)
