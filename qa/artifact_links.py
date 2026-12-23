"""Signed artifact link authority on disposable SQLite and workerd hosts."""
import argparse
import base64
from pathlib import Path
from tempfile import TemporaryDirectory

from run import native, suite_worker
from rdf_revision_index import manifest, validate
from signing import OPERATOR, build_signer, authorize
from urllib.request import Request, urlopen
from urllib.parse import urlencode
from urllib.error import HTTPError
import json
from time import perf_counter, sleep
import subprocess
import os


def exercise(origin, signer, profile, cli, browser, regression=None):
    def send(method, path, data=None, status=200, actor=1):
        raw = data if isinstance(data, bytes) else json.dumps(data).encode() if data is not None else None
        token = authorize(signer, origin, method, path, raw, f"{actor:064x}")
        req = Request(origin + path, raw, {"Authorization": token, "Content-Type": "application/json"},
                      method=method)
        try:
            response = urlopen(req, timeout=15)
        except HTTPError as error:
            response = error
        with response:
            body = json.load(response)
            assert response.status in (status if isinstance(status, tuple) else (status,)), (path, response.status, body)
            return body

    with urlopen(origin + "/v1/artifact-links", timeout=15) as page:
        assert b"artifact-links.js" in page.read()
        assert "default-src 'none'" in page.headers["Content-Security-Policy"]

    def key(actor):
        return subprocess.check_output([signer, "pubkey"], env={**os.environ, "TIXOLOGY_SECRET_KEY": f"{actor:064x}"}, text=True).strip()

    source = "/projects/source"
    dest = "/projects/destination"
    for project in (source, dest):
        send("POST", project + "/bootstrap", {"recipient": OPERATOR}, 201)
    artifact = "1" * 32
    send("PUT", source + "/artifacts/" + artifact,
         {"url": "https://example.invalid/report", "provenance": "qa"})
    assert send("GET", source + "/artifacts")["artifacts"][0]["id"] == artifact
    send("GET", source + "/artifacts", actor=2, status=404)
    send("POST", dest + "/nodes", {"id": "ticket", "path": "/task/ticket/", "title": "Ticket"}, 201)
    link = dest + "/nodes/ticket/artifact-links/exhibit"
    intent = {"source_project": "source", "artifact": artifact, "relation": "cites"}
    send("PUT", link, intent, status=201)
    assert send("PUT", link, intent)["id"] == "exhibit"
    preview_artifact = "ab" * 16
    send("PUT", source + "/artifacts/" + preview_artifact,
         {"url":"https://example.invalid/retention","provenance":"fixture"})
    node = dest + "/nodes/retention-attestation"
    send("POST", dest + "/nodes", {"id":"retention-attestation","path":"/task/retention/","title":"Retention"}, 201)
    preview_link = node + "/artifact-links/reference"
    send("PUT", preview_link, {**intent,"artifact":preview_artifact}, status=201)
    preview = source + "/artifact-retention/" + preview_artifact
    send("PUT", preview, {"finished_days":365,"unused_months":1,"pinned":False})
    report = send("GET", preview)
    assert "unfinished_ticket" in report["blockers"] and report["eligible_at"] is None, report
    assert not ({"projects","family","destination","ticket"} & report.keys())
    send("POST", dest + "/_artifact-links/attest-destination",
         {"source_project":"source","artifacts":[preview_artifact]}, status=404)
    resolve = dest + "/tasks/retention-attestation/resolve"
    closing = {"expected_version":send("GET",node)["version"],"outcome":"obsolete",
               "reason":"Retention fixture","evidence":["urn:fixture:retention"]}
    event = send("POST",resolve,closing)["current"]["event_id"]
    finished = send("GET",preview)
    assert "unfinished_ticket" not in finished["blockers"]
    assert finished["projected_deadline"] > report["projected_deadline"]
    assert finished["eligible_at"] is None
    send("POST",resolve,{**closing,"expected_version":send("GET",node)["version"],
         "expected_resolution":event,"outcome":"reopened"})
    assert send("GET",preview) == report
    if profile:
        started = perf_counter()
        for _ in range(30):
            assert send("GET",preview) == report
        print(f"30 signed remote reference previews in {(perf_counter() - started)*1000:.0f} ms",flush=True)
    send("DELETE",preview_link)
    assert send("GET", link)["artifact"]["id"] == artifact
    assert send("GET", link.rsplit("/", 1)[0])["links"] == [send("GET", link)]
    send("PUT", link, {**intent, "relation": "references"}, status=409)
    reverse = source + "/artifacts/" + artifact + "/reverse-links/destination"
    assert [entry["id"] for entry in send("GET", reverse)["links"]] == ["exhibit"]
    send("GET", dest + "/_artifact-links/node/ticket/exhibit", status=404)
    send("PUT", dest + "/nodes/ticket/artifact-links/missing",
         {**intent, "source_project": "unknown"}, status=404)
    send("POST", dest + "/nodes", {
        "id": "forgery", "path": "/task/forgery/", "title": "Forgery",
        "document": {"externalReferences": [{"label": "Reference", "relation": "cites",
            "target": send("GET", link)["artifact"]["iri"]}]},
    }, status=400)

    def grant(project, id, actions, actor=2):
        send("POST", project + "/grants", {
            "id": id, "parent_id": "root-task", "recipient": key(actor),
            "branch": "/task/", "actions": actions,
        }, status=201)

    grant(source, "read", ["read"])
    assert send("GET", reverse, actor=2)["links"] == []
    send("GET", link, actor=2, status=404)
    second = dest + "/nodes/ticket/artifact-links/second"
    grant(dest, "write", ["read", "write"])
    assert send("GET", link.rsplit("/", 1)[0], actor=2)["links"] == [send("GET", link, actor=2)]
    send("PUT", second, intent, actor=2, status=404)
    grant(source, "link", ["write"])
    send("PUT", second, intent, actor=2, status=201)
    assert send("GET", second, actor=2)["link"]["owner"] == key(2)
    send("POST", source + "/grants/read/revoke", {})
    send("GET", second, actor=2, status=404)
    assert send("GET", link.rsplit("/",1)[0], actor=2) == {"links":[],"after":None}
    send("GET", reverse, actor=2, status=404)
    assert send("DELETE", second, actor=2) == {"id":"second","detached":1}
    send("DELETE", second)
    send("DELETE", second)
    send("GET", second, status=404)
    missing = dest + "/nodes/ticket/artifact-links/interrupted"
    send("POST", missing + "/reconcile", intent)
    send("POST", missing + "/reconcile", intent)
    send("PUT", missing, intent, status=409)
    same_project = source + "/nodes/same/artifact-links/local"
    send("POST", source + "/nodes", {"id":"same","path":"/task/same/","title":"Same"}, 201)
    assert send("PUT", same_project, intent, status=201)["detached"] == 0
    assert send("DELETE", same_project)["detached"] == 1


    graph = {"destination": "/spec/links/", "graph_source": "research", "graph_version": 1}
    graph_path = dest + "/ontology-artifact-links/evidence"
    graph_intent = {"artifact_link": intent, "graph": graph}
    send("PUT", graph_path, graph_intent, status=404)
    send("POST", dest + "/grants", {
        "id": "ontology-author", "parent_id": "root-spec", "recipient": key(3),
        "branch": graph["destination"], "actions": ["read", "write", "suggest"],
    }, status=201)
    grant(source, "graph-artifact", ["read", "write"], actor=3)
    patch = {
        "kind": "ontology_patch", "destination": graph["destination"], "source": graph["graph_source"],
        "expected_version": 0, "add": '<urn:research> <urn:result> "standalone".', "retract": "",
    }
    proposal = send("POST", dest + "/proposals", patch, status=201, actor=3)["id"]
    send("PUT", graph_path, graph_intent, status=404, actor=3)
    send("POST", dest + f"/proposals/{proposal}/approve", {}, status=403, actor=3)
    approved = send("POST", dest + f"/proposals/{proposal}/approve", {})
    assert approved["outcome"] == "approved"
    send("GET", dest + "/nodes/research", status=404)
    send("PUT", graph_path, graph_intent, status=201, actor=3)
    assert send("PUT", graph_path, graph_intent, actor=3)["graph_version"] == 1
    assert send("GET", graph_path, actor=3)["link"]["owner"] == key(3)
    graph_list = graph_path.rsplit("/",1)[0] + "?" + urlencode(graph)
    assert send("GET", graph_list, actor=3)["links"] == [send("GET",graph_path,actor=3)]
    assert send("GET", reverse, actor=3)["links"][0]["graph_version"] == 1
    send("GET", graph_path, actor=2, status=404)
    send("POST", dest + "/grants/ontology-author/revoke", {})
    send("GET", graph_path, actor=3, status=404)
    assert send("GET", reverse, actor=3)["links"] == []
    if regression == "stale":
        next_patch = {**patch, "expected_version": 1, "add": '<urn:research> <urn:result> "updated".'}
        next_proposal = send("POST", dest + "/proposals", next_patch, status=201)["id"]
        # Proposals require a second authorized account.
        send("POST", dest + "/grants", {
            "id": "ontology-reviewer", "parent_id": "root-spec", "recipient": key(4),
            "branch": graph["destination"], "actions": ["read", "write", "approve"],
        }, status=201)
        assert send("POST", dest + f"/proposals/{next_proposal}/approve", {}, actor=4)["outcome"] == "approved"
        send("GET", graph_path, status=404)
        send("PUT", graph_path, graph_intent, status=404, actor=3)
        send("DELETE", graph_path, actor=3, status=404)
        assert send("PUT", graph_path, graph_intent)["graph_version"] == 1
        assert send("DELETE", graph_path)["detached"] == 1
    else:
        send("POST", dest + "/grants", {
            "id":"ontology-detacher", "parent_id":"root-spec", "recipient":key(5),
            "branch":graph["destination"], "actions":["read","write"],
        }, status=201)
        assert send("DELETE", graph_path, actor=5)["detached"] == 1
    send("DELETE", graph_path)
    send("GET", graph_path, status=404)


    def post_stage(path, data, status=200):
        return send("POST", dest + path, data, status=status)

    stage_route = "/imports/rdf-stage"
    for prior_version in (0, 1):
        rdf = f'<urn:subject> <urn:version> "{prior_version + 1}" .\n'.encode()
        stage = post_stage(stage_route, {
            "destination": graph["destination"], "source": "published", "expected_version": prior_version,
            "policy": "trust_import", "manifest": manifest([rdf]),
        })["id"]
        path = stage_route + "/" + stage
        post_stage(path + "/parts/0", rdf)
        validate(post_stage, path + "/commit")
        assert post_stage(path + "/commit", {})["version"] == prior_version + 1
    retained_paths = []
    for version in (1, 2):
        retained = dest + f"/ontology-artifact-links/version-{version}"
        send("PUT", retained, {
            "artifact_link": intent,
            "graph": {**graph, "graph_source": "published", "graph_version": version},
        }, status=201)
        assert send("GET", retained)["link"]["graph_version"] == version
        retained_paths.append(retained)
    assert [row["graph_version"] for row in send("GET", reverse)["links"] if "graph_version" in row] == [1, 2]
    for retained in retained_paths:
        send("DELETE", retained)


    resolution = dest + "/tasks/ticket/resolve"
    ticket = dest + "/nodes/ticket"
    evidence = {"reason": "Link lifecycle fixture", "evidence": ["fixture"]}
    rejected = send("POST", resolution, {
        **evidence, "outcome": "rejected", "expected_version": send("GET", ticket)["version"],
    })
    send("POST", resolution, {
        **evidence, "outcome": "reopened", "expected_version": send("GET", ticket)["version"],
        "expected_resolution": rejected["current"]["event_id"],
    })
    assert send("GET", link)["link"]["id"] == "exhibit"

    if regression == "reverse":
        from concurrent.futures import ThreadPoolExecutor

        jobs = []
        for node, count in [(f"hidden-{i}", 64) for i in range(5)] + [("visible-a", 64), ("visible-b", 37)]:
            branch = "hidden" if node.startswith("hidden") else "visible"
            send("POST", dest + "/nodes", {"id": node, "path": f"/task/{branch}/{node}/", "title": node}, 201)
            jobs.extend(dest + f"/nodes/{node}/artifact-links/link-{i:02}" for i in range(count))
        def attach(path):
            for _ in range(8):
                reply = send("PUT", path, intent, status=(200, 201, 503))
                if "id" in reply:
                    return
                sleep(0.1)
            raise AssertionError(f"Could not seed {path}")

        with ThreadPoolExecutor(max_workers=4) as clients:
            list(clients.map(attach, jobs))
        def register(index):
            record = source + "/artifacts/" + f"{index:032x}"
            for _ in range(8):
                reply = send("PUT", record, {"url": "https://example.invalid/catalog", "provenance": "page"},
                             status=(200, 503))
                if "id" in reply:
                    return
                sleep(0.1)
            raise AssertionError(f"Could not seed {record}")

        with ThreadPoolExecutor(max_workers=4) as clients:
            list(clients.map(register, range(1, 102)))
        catalog = send("GET", source + "/artifacts")
        assert len(catalog["artifacts"]) == 100 and catalog["after"]
        following = send("GET", source + "/artifacts?after=" + catalog["after"])
        assert len(following["artifacts"]) == 2 and following["after"] is None
        grant(source, "page-reader", ["read"], actor=5)
        send("POST", dest + "/grants", {
            "id": "only-visible", "parent_id": "root-task", "recipient": key(5),
            "branch": "/task/visible/", "actions": ["read"],
        }, status=201)
        first = send("GET", reverse, actor=5)
        assert len(first["links"]) == 100 and first["after"], first
        second = send("GET", reverse + "?after=" + first["after"], actor=5)
        assert len(second["links"]) == 1 and second["after"] is None
        entries = first["links"] + second["links"]
        assert len({(row["node"], row["id"]) for row in entries}) == 101
        assert all(row["node"].startswith("visible-") for row in entries)

    if regression == "claimed":
        send("POST", dest + "/nodes", {"id": "claimed", "path": "/task/claimed/", "title": "Claimed"}, 201)
        claim = send("POST", dest + "/tasks/claimed/claim", {"lease_seconds": 120})
        token, revision = claim["token"], claim["revision"]
        claimed = dest + "/nodes/claimed/artifact-links/work"
        send("PUT", claimed, intent, status=409)
        send("PUT", claimed, {**intent, "revision": revision, "lease_token": "stale"}, status=409)
        grant(source, "non-holder-source", ["read", "write"], actor=6)
        grant(dest, "non-holder-destination", ["read", "write", "claim"], actor=6)
        send("PUT", claimed, {**intent, "revision": revision, "lease_token": token}, status=409, actor=6)
        attached = send("PUT", claimed, {**intent, "revision": revision, "lease_token": token}, status=201)
        assert attached["work_revision"] > revision
        assert token not in json.dumps(attached)
        assert token not in json.dumps(send("GET", claimed))
        send("DELETE", claimed, status=409)
        send("DELETE", claimed, {"revision": revision, "lease_token": token}, status=409)
        removed = send("DELETE", claimed, {"revision": attached["work_revision"], "lease_token": token})
        assert removed["detached"] == 1 and token not in json.dumps(removed)
        send("GET", claimed, status=404)

    if cli:
        def run(project, *args, actor=1, input_data=None):
            with TemporaryDirectory() as cwd:
                env = {key: value for key, value in os.environ.items() if not key.startswith("TIXOLOGY_")}
                env.update(HOME=cwd, XDG_CONFIG_HOME=cwd, XDG_DATA_HOME=cwd, XDG_STATE_HOME=cwd,
                           TIXOLOGY_SECRET_KEY=f"{actor:064x}")
                return json.loads(subprocess.check_output(
                    [cli.resolve(), "--origin", origin, "--project", project, "artifact", *args],
                    env=env, cwd=cwd, timeout=15, input=input_data,
                ))
        listed = run("source", "list")
        if regression == "reverse":
            assert len(listed["artifacts"]) == 100
            assert len(run("source", "list", "--after", listed["after"])["artifacts"]) == 2
            links = run("source", "reverse", artifact, "destination", actor=5)
            assert len(links["links"]) == 100
            assert len(run("source", "reverse", artifact, "destination", "--after", links["after"], actor=5)["links"]) == 1
        else:
            assert listed["artifacts"][0]["id"] == artifact
        assert run("source", "inspect", artifact)["id"] == artifact
        run("destination", "attach", "ticket", "cli", "source", artifact)
        assert run("destination", "resolve", "ticket", "cli")["link"]["id"] == "cli"
        run("destination", "detach", "ticket", "cli")
        run("destination", "attach-graph", "cli-graph", "source", artifact, "/spec/links/", "published", "1")
        assert run("destination", "resolve-graph", "cli-graph")["link"]["graph_version"] == 1
        run("destination", "detach-graph", "cli-graph")
        if regression == "claimed":
            active = send("GET", dest + "/tasks/claimed/revision/effective")["revision"]
            attach = run("destination", "attach", "claimed", "cli-claim", "source", artifact,
                         "--revision", str(active), "--lease-stdin", input_data=(token + "\n").encode())
            assert token not in json.dumps(attach)
            run("destination", "detach", "claimed", "cli-claim", "--revision",
                str(attach["work_revision"]), "--lease-stdin", input_data=token.encode())
    if profile:
        send("POST", dest + "/nodes", {"id": "profile", "path": "/task/profile/", "title": "Profile"}, 201)
        directory = dest + "/nodes/profile/artifact-links/"
        start = perf_counter()
        for i in range(64):
            send("PUT", directory + f"profile-{i}", intent, status=201)
        send("PUT", directory + "overflow", intent, status=409)
        page_start = perf_counter()
        seen = []
        cursor = None
        for page_number in range(4):
            page = send("GET", directory.rstrip("/") + ("?after=" + cursor if cursor else ""))
            assert len(page["links"]) == 16
            seen.extend(row["link"]["id"] for row in page["links"])
            cursor = page["after"]
            assert bool(cursor) == (page_number < 3)
        assert len(set(seen)) == 64 and sorted(seen) == seen
        print(f"64 filtered links in four pages in {perf_counter()-page_start:.3f}s")
        attach_time = perf_counter() - start
        start = perf_counter()
        for i in range(32):
            send("GET", directory + f"profile-{i}")
        for _ in range(8):
            assert len(send("GET", reverse)["links"]) == 65
        print(f"64 attachments and overflow in {attach_time:.3f}s, 40 signed reads in {perf_counter() - start:.3f}s")

    if browser:
        work = (send("GET", dest + "/tasks/claimed/revision/effective")["revision"], token) if regression == "claimed" else None
        exercise_browser(origin, signer, regression == "reverse", work)


def exercise_browser(origin, signer, paged, work):
    from playwright.sync_api import expect, sync_playwright

    def sign_event(method, url, body):
        assert url.startswith(origin + "/projects/")
        raw = body.encode() if body is not None else None
        header = authorize(signer, origin, method, url.removeprefix(origin), raw)
        return json.loads(base64.b64decode(header.split()[1]))

    with sync_playwright() as pw, pw.chromium.launch(channel="chrome") as chromium:
        page = chromium.new_page()
        page.expose_function("fixtureSignArtifact", sign_event)
        page.add_init_script("""
        (() => {
          const digest = crypto.subtle.digest.bind(crypto.subtle);
          const bodies = new Map();
          crypto.subtle.digest = async (algorithm, bytes) => {
            const result = await digest(algorithm, bytes);
            const hash = Array.from(new Uint8Array(result), byte => byte.toString(16).padStart(2, "0")).join("");
            bodies.set(hash, new TextDecoder().decode(bytes));
            return result;
          };
          window.nostr = {
            getPublicKey: async () => ACCOUNT,
            signEvent: async event => {
              const tags = Object.fromEntries(event.tags);
              return fixtureSignArtifact(tags.method, tags.u, bodies.get(tags.payload) ?? null);
            },
          };
        })();
        """.replace("ACCOUNT", json.dumps(OPERATOR)))
        assert page.goto(origin + "/v1/artifact-links").ok
        legacy = page.locator("#artifacts")
        legacy.get_by_label("Source project", exact=True).fill("source")
        legacy.get_by_label("Artifact ID").fill("f" * 32)
        legacy.get_by_label("HTTPS URL").fill("https://example.invalid/browser")
        legacy.get_by_label("Provenance").fill("Browser fixture")
        legacy.get_by_label("Project", exact=True).fill("destination")
        legacy.get_by_label("Node ID").fill("ticket")
        legacy.get_by_label("Link ID").fill("browser")
        for operation in ("Create artifact", "Inspect artifact", "Attach", "Resolve", "Detach"):
            legacy.get_by_role("button", name=operation, exact=True).click()
            expect(page.locator("#status")).to_have_text("Request completed.")
        legacy.get_by_role("button", name="Resolve", exact=True).click()
        expect(page.locator("#status")).to_have_text("artifact or link not found")

        if work:
            revision, token = work
            legacy.get_by_label("Node ID").fill("claimed")
            legacy.get_by_label("Link ID").fill("browser-claim")
            legacy.get_by_label("Claimed ticket revision").fill(str(revision))
            legacy.get_by_label("Claim lease token").fill(token)
            legacy.get_by_role("button", name="Attach", exact=True).click()
            expect(page.locator("#status")).to_have_text("Request completed.")
            expect(legacy.get_by_label("Claim lease token")).to_be_empty()
            attached = json.loads(page.locator("#result").inner_text())
            assert attached["work_revision"] > revision and token not in json.dumps(attached)
            legacy.get_by_label("Claimed ticket revision").fill(str(attached["work_revision"]))
            legacy.get_by_label("Claim lease token").fill(token)
            legacy.get_by_role("button", name="Detach", exact=True).click()
            expect(page.locator("#status")).to_have_text("Request completed.")
        if paged:
            for first, next_page, key in [
                ("List artifacts", "Next catalog page", "artifacts"),
                ("Find destination links", "Next links page", "links"),
            ]:
                legacy.get_by_label("Artifact ID").fill("1" * 32)
                legacy.get_by_role("button", name=first, exact=True).click()
                expect(page.locator("#status")).to_have_text("Request completed.")
                first_page = json.loads(page.locator("#result").inner_text())
                assert len(first_page[key]) == 100 and first_page["after"]
                legacy.get_by_role("button", name=next_page, exact=True).click()
                expect(page.locator("#status")).to_have_text("Request completed.")
                second_page = json.loads(page.locator("#result").inner_text())
                assert second_page[key] and second_page[key] != first_page[key]


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", choices=["sqlite", "workerd"], default="sqlite")
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--profile", action="store_true")
    parser.add_argument("--cli", type=Path)
    parser.add_argument("--browser", action="store_true")
    parser.add_argument("--regression", choices=["reverse", "stale", "claimed"])
    args = parser.parse_args()
    signer = build_signer()
    with TemporaryDirectory() as state:
        launch = native if args.host == "sqlite" else suite_worker()
        kwargs = {"executable": args.native} if args.native else {}
        if args.worker_config:
            kwargs["config"] = args.worker_config
        with launch(Path(state), **kwargs) as origin:
            exercise(origin, signer, args.profile, args.cli, args.browser, args.regression)
